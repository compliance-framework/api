//go:build integration

package effects_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/compliance-framework/api/internal/tests"
	"github.com/compliance-framework/api/sdk/types"
	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/suite"
	"gorm.io/datatypes"
)

func TestEffectEngine(t *testing.T) {
	suite.Run(t, new(EngineSuite))
}

func (f *fakeScheduler) lastTick(id uuid.UUID) *time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := len(f.ticks) - 1; i >= 0; i-- {
		if f.ticks[i].EffectID == id {
			at := f.ticks[i].At
			return &at
		}
	}
	return nil
}

type EngineSuite struct {
	tests.IntegrationTestSuite
	sched  *fakeScheduler
	engine *effects.Engine
	clock  time.Time
	agent  *relational.Agent
	rule   effectors.Rule
	t0     time.Time
}

func (s *EngineSuite) SetupTest() {
	s.Require().NoError(s.Migrator.Refresh())
	s.sched = &fakeScheduler{}
	env, err := rules.NewEvidenceEnv(0)
	s.Require().NoError(err)
	s.t0 = time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)
	s.clock = s.t0
	s.engine = effects.NewEngine(s.DB, env, s.sched, 10*time.Minute, nil).WithClock(func() time.Time { return s.clock })
	s.agent = s.registerAgent("platform-notify")
	s.rule = s.createRule(10*time.Minute, `"slack-user:" + subject.labels["owner"]`, time.Hour, 2)
}

func (s *EngineSuite) registerAgent(name string) *relational.Agent {
	agent, err := s.CreateAgent(name)
	s.Require().NoError(err)
	instance := uuid.New()
	now := time.Now()
	s.Require().NoError(s.DB.Create(&effectors.AgentEffectorInstance{AgentID: *agent.ID, InstanceID: instance, RegisteredAt: now, HeartbeatAt: &now}).Error)
	s.Require().NoError(s.DB.Create(&effectors.EffectorAction{
		AgentID: *agent.ID, InstanceID: instance, Name: "notify-owner", Plugin: "slack", Effect: "notify",
		RuleKinds:     datatypes.NewJSONSlice([]string{"state"}),
		Targets:       datatypes.NewJSONType(types.EffectorActionTargets{Include: []string{"slack-user:*"}}),
		TargetSchemes: datatypes.NewJSONSlice([]types.EffectorTargetScheme{{Name: "slack-user", ValuePattern: "U[A-Z0-9]+"}}),
	}).Error)
	return agent
}

func (s *EngineSuite) createRule(forDur time.Duration, target string, repeat time.Duration, maxRepeats int) effectors.Rule {
	rule := effectors.Rule{
		Name: "failing evidence", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState,
		WhenExpr: `subject.status == "not-satisfied"`, ForSeconds: int64(forDur / time.Second), Enabled: true,
		Actions: []effectors.RuleAction{{
			AgentID: *s.agent.ID, EffectorAction: "notify-owner", TargetExpr: &target,
			RepeatSeconds: int64(repeat / time.Second), MaxRepeats: maxRepeats, Status: effectors.RuleActionStatusOK,
		}},
	}
	s.Require().NoError(s.DB.Create(&rule).Error)
	return rule
}

// collect stores evidence for a stream, ending now.
func (s *EngineSuite) collect(stream uuid.UUID, owner, status string) {
	labels := []relational.Labels{}
	if owner != "" {
		labels = append(labels, relational.Labels{Name: "owner", Value: owner})
	}
	s.Require().NoError(s.DB.Create(&relational.Evidence{
		UUID: stream, Title: "stream " + owner, Start: s.clock.Add(-time.Second), End: s.clock,
		Status: datatypes.NewJSONType(oscalTypes_1_1_3.ObjectiveStatus{State: status}),
		Labels: labels,
	}).Error)
}

func (s *EngineSuite) evaluate(stream uuid.UUID) {
	s.Require().NoError(s.engine.EvaluateSubject(context.Background(), effectors.SourceEvidence, stream))
}

func (s *EngineSuite) at(d time.Duration) { s.clock = s.t0.Add(d) }

func (s *EngineSuite) effect(target string) effectors.Effect {
	var e effectors.Effect
	s.Require().NoError(s.DB.First(&e, "target_identity = ?", target).Error)
	return e
}

func (s *EngineSuite) tick(target string) {
	s.Require().NoError(s.engine.Tick(context.Background(), s.effect(target).ID))
}

// report records the agent's report of the effect's current generation with status (only an
// applied one lets a repeat count).
func (s *EngineSuite) report(target, status string) {
	e := s.effect(target)
	s.Require().NoError(s.DB.Model(&effectors.Effect{}).Where("id = ?", e.ID).Updates(map[string]any{
		"applied_generation": e.Generation, "applied_status": status, "applied_at": s.clock,
	}).Error)
}

func (s *EngineSuite) applied(target string) { s.report(target, types.EffectStatusApplied) }

func (s *EngineSuite) history(id uuid.UUID) []effectors.EffectHistory {
	var rows []effectors.EffectHistory
	s.Require().NoError(s.DB.Where("effect_id = ?", id).Order("generation").Find(&rows).Error)
	return rows
}

func (s *EngineSuite) deliveredGenerations(id uuid.UUID) []int64 {
	var out []int64
	for _, d := range s.sched.deliveries {
		if d.EffectID == id {
			out = append(out, d.Generation)
		}
	}
	return out
}

func (s *EngineSuite) TestLifecycle() {
	const alice = "slack-user:UALICE"
	a, b := uuid.New(), uuid.New()

	// A starts failing: the effect is pending inside `for`; nothing is delivered.
	s.collect(a, "UALICE", "not-satisfied")
	s.evaluate(a)
	e := s.effect(alice)
	s.Equal(effectors.EffectStatePending, e.State)
	s.Zero(e.Generation)
	s.Empty(s.sched.deliveries)
	s.Require().NotNil(s.sched.lastTick(e.ID))
	s.True(s.sched.lastTick(e.ID).Equal(s.t0.Add(10 * time.Minute)))

	// Another collection of the still-failing stream inside `for` changes nothing.
	s.at(5 * time.Minute)
	s.collect(a, "UALICE", "not-satisfied")
	s.evaluate(a)
	s.Equal(effectors.EffectStatePending, s.effect(alice).State)

	// `for` elapsed: activated.
	s.at(10 * time.Minute)
	s.tick(alice)
	e = s.effect(alice)
	s.Equal(effectors.EffectStateActive, e.State)
	s.Equal(int64(1), e.Generation)
	s.Equal(effects.TransitionActivated, e.Transition)
	s.True(s.sched.lastTick(e.ID).Equal(s.t0.Add(70*time.Minute)), "the next repeat is scheduled")

	// Re-evaluating an active effect whose subjects didn't change delivers nothing.
	s.at(30 * time.Minute)
	s.collect(a, "UALICE", "not-satisfied")
	s.evaluate(a)
	s.Equal(int64(1), s.effect(alice).Generation)

	// A repeat, once the agent applied the activation.
	s.applied(alice)
	s.at(70 * time.Minute)
	s.tick(alice)
	e = s.effect(alice)
	s.Equal(effects.TransitionRepeated, e.Transition)
	s.Equal(1, e.RepeatCount)

	// B joins Alice's effect: pending until its own `for` elapses, then updated with the
	// repeat count reset.
	s.at(80 * time.Minute)
	s.collect(b, "UALICE", "not-satisfied")
	s.evaluate(b)
	s.Equal(int64(2), s.effect(alice).Generation)
	s.at(90 * time.Minute)
	s.tick(alice)
	e = s.effect(alice)
	s.Equal(effects.TransitionUpdated, e.Transition)
	s.Equal(0, e.RepeatCount)
	s.Equal(int64(3), e.Generation)

	// One more repeat, then the second (last, max_repeats 2) repeat is itself delivered
	// as finished, with repeat-count 2.
	s.applied(alice)
	s.at(150 * time.Minute)
	s.tick(alice)
	e = s.effect(alice)
	s.Equal(effects.TransitionRepeated, e.Transition)
	s.Equal(1, e.RepeatCount)
	s.applied(alice)
	s.at(210 * time.Minute)
	s.tick(alice)
	e = s.effect(alice)
	s.Equal(effectors.EffectStateFinished, e.State)
	s.Equal(effects.TransitionFinished, e.Transition)
	s.Equal(2, e.RepeatCount)
	s.Equal(int64(5), e.Generation)

	// No more repeats: a later tick changes nothing.
	s.at(270 * time.Minute)
	s.tick(alice)
	s.Equal(int64(5), s.effect(alice).Generation)

	// A passes: B still holds. Delivered as updated (A left) and still finished, with the
	// repeat count kept.
	s.at(280 * time.Minute)
	s.collect(a, "UALICE", "satisfied")
	s.evaluate(a)
	e = s.effect(alice)
	s.Equal(effectors.EffectStateFinished, e.State)
	s.Equal(effects.TransitionUpdated, e.Transition)
	s.Equal(2, e.RepeatCount)
	s.Equal(int64(6), e.Generation)

	// Still no repeats after that update.
	s.at(340 * time.Minute)
	s.tick(alice)
	s.Equal(int64(6), s.effect(alice).Generation)

	// B passes: cleared.
	s.at(350 * time.Minute)
	s.collect(b, "UALICE", "satisfied")
	s.evaluate(b)
	e = s.effect(alice)
	s.Equal(effectors.EffectStateInactive, e.State)
	s.Equal(effects.TransitionCleared, e.Transition)
	s.Equal(int64(7), e.Generation)

	s.Equal([]int64{1, 2, 3, 4, 5, 6, 7}, s.deliveredGenerations(e.ID))
	h := s.history(e.ID)
	s.Require().Len(h, 7)
	transitions := []string{}
	for _, row := range h {
		transitions = append(transitions, row.Transition)
	}
	s.Equal([]string{"activated", "repeated", "updated", "repeated", "finished", "updated", "cleared"}, transitions)
	s.Equal(2, h[4].RepeatCount, "the finished delivery is repeat 2 of 2")
	s.Equal([]string{a.String()}, []string(h[0].Entered))
	s.Equal([]string{b.String()}, []string(h[2].Entered))
	s.Equal([]string{a.String()}, []string(h[5].Left))
	s.Equal(effectors.EffectStateFinished, h[5].State)
	s.Equal([]string{b.String()}, []string(h[6].Left))

	var matches int64
	s.Require().NoError(s.DB.Model(&effectors.RuleSubjectMatch{}).Count(&matches).Error)
	s.Zero(matches)
}

// A repeat only counts when the delivery before it took: a failed or unreported one is retried
// (redelivered), the repeat count and state unchanged, so failed deliveries don't use up
// max_repeats. With repeat 1h the backoff stays at 1h (max(repeat, 1h)). After max(max_repeats,
// 3) = 3 retries the effect gives up: finished, its failed report kept, no more ticks.
func (s *EngineSuite) TestFailedDeliveriesDontUseUpRepeats() {
	const alice = "slack-user:UALICE"
	a := uuid.New()
	s.collect(a, "UALICE", "not-satisfied")
	s.evaluate(a)
	s.at(10 * time.Minute)
	s.tick(alice)
	e := s.effect(alice)
	s.Require().Equal(effects.TransitionActivated, e.Transition)

	// The activation failed (Slack user not found): every due repeat is a retry, the effect
	// stays active with no repeats counted.
	for i, at := range []time.Duration{70, 130, 190} {
		if i%2 == 0 {
			s.report(alice, types.EffectStatusFailed)
		} // otherwise not reported at all
		s.at(at * time.Minute)
		s.tick(alice)
		e = s.effect(alice)
		s.Equal(effectors.EffectStateActive, e.State, "retry %d", i)
		s.Equal(effects.TransitionRedelivered, e.Transition, "retry %d", i)
		s.Equal(0, e.RepeatCount, "retry %d", i)
		s.Equal(i+1, e.RetryCount, "retry %d", i)
		s.Equal(int64(i+2), e.Generation, "retry %d", i)
		s.True(e.LastRepeatAt.Equal(s.clock), "retry %d resets the interval", i)
		s.True(s.sched.lastTick(e.ID).Equal(s.clock.Add(time.Hour)), "retry %d schedules the next one", i)
	}

	// A tick before the interval passes delivers nothing.
	s.at(200 * time.Minute)
	s.tick(alice)
	s.Equal(int64(4), s.effect(alice).Generation)

	// The third retry failed too: the next due repeat gives up instead of retrying.
	s.report(alice, types.EffectStatusFailed)
	s.at(250 * time.Minute)
	s.tick(alice)
	e = s.effect(alice)
	s.Equal(effectors.EffectStateFinished, e.State)
	s.Equal(effects.TransitionFinished, e.Transition)
	s.Equal(0, e.RepeatCount)
	s.Equal(4, e.RetryCount)
	s.Equal(int64(5), e.Generation)
	s.Require().NotNil(e.AppliedStatus)
	s.Equal(types.EffectStatusFailed, *e.AppliedStatus, "the failed report stays")
	ticks := s.ticksOf(e.ID)
	s.at(400 * time.Minute)
	s.tick(alice)
	s.Equal(int64(5), s.effect(alice).Generation, "no more retries")
	s.Equal(ticks, s.ticksOf(e.ID), "nothing scheduled")

	transitions := []string{}
	for _, row := range s.history(e.ID) {
		transitions = append(transitions, row.Transition)
	}
	s.Equal([]string{"activated", "redelivered", "redelivered", "redelivered", "finished"}, transitions)
}

// Consecutive retries back off: the n-th waits min(repeat * 2^(n-1), max(repeat, 1h)) after
// the previous delivery. With repeat 10m and no max_repeats (3 retries): retries at 20m, 40m
// and 80m, and the effect gives up at 140m (the 1h cap). Ticks in between deliver nothing
// and schedule the next check at the retry's due time.
func (s *EngineSuite) TestRetriesBackOff() {
	const alice = "slack-user:UALICE"
	s.Require().NoError(s.DB.Model(&effectors.RuleAction{}).Where("rule_id = ?", s.rule.ID).
		Updates(map[string]any{"repeat_seconds": 600, "max_repeats": 0}).Error)
	a := uuid.New()
	s.collect(a, "UALICE", "not-satisfied")
	s.evaluate(a)
	s.at(10 * time.Minute)
	s.tick(alice)
	id := s.effect(alice).ID

	for i, c := range []struct{ check, retry time.Duration }{{20, 20}, {30, 40}, {50, 80}} {
		if c.check != c.retry {
			s.at(c.check * time.Minute)
			s.tick(alice)
			s.Equal(int64(i+1), s.effect(alice).Generation, "no delivery before retry %d is due", i+1)
			s.True(s.sched.lastTick(id).Equal(s.t0.Add(c.retry*time.Minute)), "retry %d checked at its due time", i+1)
			s.at(c.retry*time.Minute - time.Second)
			s.tick(alice)
			s.Equal(int64(i+1), s.effect(alice).Generation, "retry %d not due yet", i+1)
		}
		s.at(c.retry * time.Minute)
		s.tick(alice)
		e := s.effect(alice)
		s.Equal(effects.TransitionRedelivered, e.Transition, "retry %d", i+1)
		s.Equal(i+1, e.RetryCount)
		s.Equal(int64(i+2), e.Generation)
		s.True(s.sched.lastTick(id).Equal(s.clock.Add(10*time.Minute)), "a counted repeat would come one repeat later")
	}

	s.at(90 * time.Minute)
	s.tick(alice)
	s.True(s.sched.lastTick(id).Equal(s.t0.Add(140*time.Minute)), "the fourth would wait min(80m, 1h)")
	s.at(140 * time.Minute)
	s.tick(alice)
	e := s.effect(alice)
	s.Equal(effectors.EffectStateFinished, e.State, "gave up after 3 retries")
	s.Equal(effects.TransitionFinished, e.Transition)
	s.Equal(int64(5), e.Generation)
}

// An applied report resets the retries: the next repeat counts, and a later failure starts
// over from the first retry (one repeat interval, not the backoff reached before).
func (s *EngineSuite) TestAppliedReportResetsRetries() {
	const alice = "slack-user:UALICE"
	s.Require().NoError(s.DB.Model(&effectors.RuleAction{}).Where("rule_id = ?", s.rule.ID).
		Updates(map[string]any{"repeat_seconds": 600, "max_repeats": 0}).Error)
	a := uuid.New()
	s.collect(a, "UALICE", "not-satisfied")
	s.evaluate(a)
	s.at(10 * time.Minute)
	s.tick(alice)
	s.at(20 * time.Minute)
	s.tick(alice)
	s.at(40 * time.Minute)
	s.tick(alice)
	e := s.effect(alice)
	s.Require().Equal(2, e.RetryCount)

	// The second retry is applied: one repeat later it counts.
	s.applied(alice)
	s.at(50 * time.Minute)
	s.tick(alice)
	e = s.effect(alice)
	s.Equal(effects.TransitionRepeated, e.Transition)
	s.Equal(1, e.RepeatCount)
	s.Equal(0, e.RetryCount, "reset by a counted repeat")

	// That repeat isn't reported: the next is a first retry again, one repeat later.
	s.at(60 * time.Minute)
	s.tick(alice)
	e = s.effect(alice)
	s.Equal(effects.TransitionRedelivered, e.Transition)
	s.Equal(1, e.RetryCount)
	s.Equal(1, e.RepeatCount)
}

// What a due repeat does depends on the current generation's report: applied and waiting
// count it; dismissed stops the repeats (nothing delivered or counted, the effect stays
// active); in-progress
// waits for the next report without delivering or counting, checking again one interval
// later; failed and no report retry it.
func (s *EngineSuite) TestRepeatByReportedStatus() {
	cases := []struct {
		owner, status string
		state         string
		transition    string
		repeats       int
		generation    int64
	}{
		{"UAPPLIED", types.EffectStatusApplied, effectors.EffectStateActive, effects.TransitionRepeated, 1, 2},
		{"UWAITING", types.EffectStatusWaiting, effectors.EffectStateActive, effects.TransitionRepeated, 1, 2},
		{"UDISMISSED", types.EffectStatusDismissed, effectors.EffectStateActive, effects.TransitionActivated, 0, 1},
		{"UINPROGRESS", types.EffectStatusInProgress, effectors.EffectStateActive, effects.TransitionActivated, 0, 1},
		{"UFAILED", types.EffectStatusFailed, effectors.EffectStateActive, effects.TransitionRedelivered, 0, 2},
		{"UNOREPORT", "", effectors.EffectStateActive, effects.TransitionRedelivered, 0, 2},
	}
	for _, c := range cases {
		stream := uuid.New()
		s.collect(stream, c.owner, "not-satisfied")
		s.evaluate(stream)
	}
	s.at(10 * time.Minute)
	for _, c := range cases {
		s.tick("slack-user:" + c.owner)
		if c.status != "" {
			s.report("slack-user:"+c.owner, c.status)
		}
	}
	s.at(70 * time.Minute)
	for _, c := range cases {
		target := "slack-user:" + c.owner
		s.tick(target)
		e := s.effect(target)
		s.Equal(c.state, e.State, c.owner)
		s.Equal(c.transition, e.Transition, c.owner)
		s.Equal(c.repeats, e.RepeatCount, c.owner)
		s.Equal(c.generation, e.Generation, c.owner)
	}

	// In-progress: the repeat stays due, checked again one interval later, and counts once
	// the next report says it took.
	const inProgress = "slack-user:UINPROGRESS"
	e := s.effect(inProgress)
	s.True(e.LastRepeatAt.Equal(s.t0.Add(10*time.Minute)), "the repeat stays due")
	s.True(s.sched.lastTick(e.ID).Equal(s.t0.Add(130*time.Minute)), "checked again one interval later")
	s.Equal(0, e.RetryCount)
	s.applied(inProgress)
	s.at(130 * time.Minute)
	s.tick(inProgress)
	e = s.effect(inProgress)
	s.Equal(effects.TransitionRepeated, e.Transition)
	s.Equal(1, e.RepeatCount)
	s.Equal(int64(2), e.Generation)
}

// An in-progress report holds a due repeat for max(repeat, 1h) after the report (1h here):
// a fresh one waits, an older one is taken as failed (the plugin may have crashed) and
// retried with the usual backoff, and a plugin that keeps reporting in-progress and going
// silent makes the effect give up at its retry cap (3: repeat 1h, max 2).
func (s *EngineSuite) TestStaleInProgressRetries() {
	const alice = "slack-user:UALICE"
	a := uuid.New()
	s.collect(a, "UALICE", "not-satisfied")
	s.evaluate(a)
	s.at(10 * time.Minute)
	s.tick(alice)
	id := s.effect(alice).ID

	// Each delivery is reported in-progress at once, and nothing follows. The due repeat one
	// interval later finds a report 1h old: it waits. One more interval and it's stale: retried.
	for i, c := range []struct{ deliveredAt, waitAt, retryAt time.Duration }{{10, 70, 130}, {130, 190, 250}, {250, 310, 370}} {
		s.at(c.deliveredAt * time.Minute)
		s.report(alice, types.EffectStatusInProgress)
		s.at(c.waitAt * time.Minute)
		s.tick(alice)
		e := s.effect(alice)
		s.Equal(int64(i+1), e.Generation, "a fresh in-progress waits (%d)", i)
		s.Equal(i, e.RetryCount)
		s.True(e.LastRepeatAt.Equal(s.t0.Add(c.deliveredAt*time.Minute)), "the repeat stays due (%d)", i)
		s.True(s.sched.lastTick(id).Equal(s.t0.Add(c.retryAt*time.Minute)), "checked again one interval later (%d)", i)

		s.at(c.retryAt * time.Minute)
		s.tick(alice)
		e = s.effect(alice)
		s.Equal(effectors.EffectStateActive, e.State)
		s.Equal(effects.TransitionRedelivered, e.Transition, "a stale in-progress is retried (%d)", i)
		s.Equal(int64(i+2), e.Generation)
		s.Equal(i+1, e.RetryCount)
		s.Equal(0, e.RepeatCount)
	}

	// The third retry goes the same way: the next due repeat gives up instead.
	s.report(alice, types.EffectStatusInProgress)
	s.at(430 * time.Minute)
	s.tick(alice)
	s.Equal(int64(4), s.effect(alice).Generation, "waits")
	s.at(490 * time.Minute)
	s.tick(alice)
	e := s.effect(alice)
	s.Equal(effectors.EffectStateFinished, e.State, "gave up")
	s.Equal(effects.TransitionFinished, e.Transition)
	s.Equal(4, e.RetryCount)
	s.Equal(int64(5), e.Generation)
	s.Require().NotNil(e.AppliedStatus)
	s.Equal(types.EffectStatusInProgress, *e.AppliedStatus, "the last report stays")
}

func (s *EngineSuite) TestFinishedEffectActsAgainWhenASubjectEnters() {
	rule := s.rule
	s.Require().NoError(s.DB.Model(&effectors.RuleAction{}).Where("rule_id = ?", rule.ID).Update("max_repeats", 0).Error)
	s.Require().NoError(s.DB.Model(&effectors.RuleAction{}).Where("rule_id = ?", rule.ID).Update("repeat_seconds", 0).Error)
	s.Require().NoError(s.DB.Model(&effectors.Rule{}).Where("id = ?", rule.ID).Update("for_seconds", 0).Error)
	const alice = "slack-user:UALICE"
	a, b := uuid.New(), uuid.New()
	s.collect(a, "UALICE", "not-satisfied")
	s.evaluate(a)
	e := s.effect(alice)
	s.Equal(effectors.EffectStateActive, e.State, "no for: activated at once")
	s.Require().NoError(s.DB.Model(&effectors.Effect{}).Where("id = ?", e.ID).Update("state", effectors.EffectStateFinished).Error)

	s.at(time.Minute)
	s.collect(b, "UALICE", "not-satisfied")
	s.evaluate(b)
	e = s.effect(alice)
	s.Equal(effectors.EffectStateActive, e.State)
	s.Equal(effects.TransitionActivated, e.Transition)
	s.Equal(0, e.RepeatCount)
}

// Subjects of one effect enter each at its own matched_since + for: a tick enters only the
// due ones (those due together in one generation), the next tick is the earliest one still
// pending, and a pending subject leaving an active effect delivers nothing.
func (s *EngineSuite) TestSubjectsEnterAtTheirOwnTime() {
	const alice = "slack-user:UALICE"
	a, b, c, d := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	for _, x := range []uuid.UUID{a, b} {
		s.collect(x, "UALICE", "not-satisfied")
		s.evaluate(x)
	}
	s.at(4 * time.Minute)
	for _, x := range []uuid.UUID{c, d} {
		s.collect(x, "UALICE", "not-satisfied")
		s.evaluate(x)
	}
	e := s.effect(alice)
	s.Equal(effectors.EffectStatePending, e.State)
	s.True(s.sched.lastTick(e.ID).Equal(s.t0.Add(10*time.Minute)), "the earliest pending subject's entry")

	s.at(10 * time.Minute)
	s.tick(alice)
	e = s.effect(alice)
	s.Equal(effectors.EffectStateActive, e.State)
	s.Equal(int64(1), e.Generation)
	s.ElementsMatch([]string{a.String(), b.String()}, []string(s.history(e.ID)[0].Entered), "both due subjects, one generation")
	s.True(s.sched.lastTick(e.ID).Equal(s.t0.Add(14*time.Minute)), "the pending subjects' entry comes before the repeat")
	var pending int64
	s.Require().NoError(s.DB.Model(&effectors.EffectSubject{}).Where("effect_id = ? AND entered_at IS NULL", e.ID).Count(&pending).Error)
	s.Equal(int64(2), pending)

	// D passes before it enters: it leaves silently.
	s.at(12 * time.Minute)
	s.collect(d, "UALICE", "satisfied")
	s.evaluate(d)
	s.Equal(int64(1), s.effect(alice).Generation)

	s.at(14 * time.Minute)
	s.tick(alice)
	e = s.effect(alice)
	s.Equal(effects.TransitionUpdated, e.Transition)
	s.Equal(int64(2), e.Generation)
	s.Equal([]string{c.String()}, []string(s.history(e.ID)[1].Entered))
	s.True(s.sched.lastTick(e.ID).Equal(s.t0.Add(74*time.Minute)), "nothing pending: the next repeat, an hour after the last entry")
}

func (s *EngineSuite) TestFlappingInsideForNeverDelivers() {
	a := uuid.New()
	s.collect(a, "UALICE", "not-satisfied")
	s.evaluate(a)
	s.at(5 * time.Minute)
	s.collect(a, "UALICE", "satisfied")
	s.evaluate(a)
	e := s.effect("slack-user:UALICE")
	s.Equal(effectors.EffectStateInactive, e.State)

	s.at(10 * time.Minute)
	s.tick("slack-user:UALICE")
	s.Equal(effectors.EffectStateInactive, s.effect("slack-user:UALICE").State)
	s.Empty(s.sched.deliveries)

	// Failing again restarts `for` from now.
	s.at(20 * time.Minute)
	s.collect(a, "UALICE", "not-satisfied")
	s.evaluate(a)
	s.at(29 * time.Minute)
	s.tick("slack-user:UALICE")
	s.Equal(effectors.EffectStatePending, s.effect("slack-user:UALICE").State)
	s.at(30 * time.Minute)
	s.tick("slack-user:UALICE")
	s.Equal(effectors.EffectStateActive, s.effect("slack-user:UALICE").State)
}

func (s *EngineSuite) TestTargetChangeMovesTheSubject() {
	a := uuid.New()
	s.collect(a, "UALICE", "not-satisfied")
	s.evaluate(a)
	s.at(10 * time.Minute)
	s.tick("slack-user:UALICE")

	// The owner label changes: A leaves Alice's effect and enters Bob's. A has matched
	// since t0, so it counts for Bob at once.
	s.at(20 * time.Minute)
	s.collect(a, "UBOB", "not-satisfied")
	s.evaluate(a)
	alice := s.effect("slack-user:UALICE")
	s.Equal(effectors.EffectStateInactive, alice.State)
	s.Equal(effects.TransitionCleared, alice.Transition)
	bob := s.effect("slack-user:UBOB")
	s.Equal(effectors.EffectStateActive, bob.State)
	s.Equal(effects.TransitionActivated, bob.Transition)
}

func (s *EngineSuite) TestDelayIsPerAction() {
	target := `"slack-user:" + subject.labels["owner"]`
	s.Require().NoError(s.DB.Create(&effectors.RuleAction{
		RuleID: s.rule.ID, AgentID: *s.agent.ID, EffectorAction: "notify-owner", TargetExpr: &target,
		DelaySeconds: int64((7 * 24 * time.Hour) / time.Second),
	}).Error)
	a := uuid.New()
	s.collect(a, "UALICE", "not-satisfied")
	s.evaluate(a)
	s.at(10 * time.Minute)
	var list []effectors.Effect
	s.Require().NoError(s.DB.Order("created_at").Find(&list).Error)
	s.Require().Len(list, 2)
	for _, e := range list {
		s.Require().NoError(s.engine.Tick(context.Background(), e.ID))
	}
	states := map[uuid.UUID]string{}
	s.Require().NoError(s.DB.Find(&list).Error)
	for _, e := range list {
		states[e.RuleActionID] = e.State
	}
	s.Equal(effectors.EffectStateActive, states[s.rule.Actions[0].ID])
	pending := 0
	for _, st := range states {
		if st == effectors.EffectStatePending {
			pending++
		}
	}
	s.Equal(1, pending, "the delayed action waits 7 days more")
}

func (s *EngineSuite) TestEvaluationErrorsAreRecorded() {
	noOwner, badOwner := uuid.New(), uuid.New()
	s.collect(noOwner, "", "not-satisfied")
	s.collect(badOwner, "bob", "not-satisfied")
	s.evaluate(noOwner)
	s.evaluate(badOwner)
	s.evaluate(noOwner)

	var errs []effectors.RuleError
	s.Require().NoError(s.DB.Order("subject_id").Find(&errs).Error)
	s.Require().Len(errs, 2)
	bySubject := map[uuid.UUID]effectors.RuleError{}
	for _, e := range errs {
		bySubject[e.SubjectID] = e
	}
	s.Contains(bySubject[noOwner].Error, "no such key")
	s.Equal(int64(2), bySubject[noOwner].Count)
	s.Contains(bySubject[badOwner].Error, "must match")
	var effectCount int64
	s.Require().NoError(s.DB.Model(&effectors.Effect{}).Count(&effectCount).Error)
	s.Zero(effectCount, "no target, no effect")

	// A failing when counts as no match.
	s.Require().NoError(s.DB.Model(&effectors.Rule{}).Where("id = ?", s.rule.ID).Update("when_expr", `subject.labels["missing"] == "x"`).Error)
	s.evaluate(noOwner)
	var whenErr effectors.RuleError
	s.Require().NoError(s.DB.First(&whenErr, "rule_action_id IS NULL").Error)
	s.Equal(noOwner, whenErr.SubjectID)
}

func (s *EngineSuite) countRows(model any) int64 {
	var n int64
	s.Require().NoError(s.DB.Model(model).Count(&n).Error)
	return n
}

func (s *EngineSuite) TestDisabledRulesAreNotEvaluated() {
	s.Require().NoError(s.DB.Model(&effectors.Rule{}).Where("id = ?", s.rule.ID).Update("enabled", false).Error)
	a := uuid.New()
	s.collect(a, "UALICE", "not-satisfied")
	s.evaluate(a)
	var count int64
	s.Require().NoError(s.DB.Model(&effectors.Effect{}).Count(&count).Error)
	s.Zero(count)
}

// The engine writes its jobs to the outbox with the transaction that decided them: once
// enqueued they're marked processed, and when the enqueue fails they stay for the
// dispatcher, the evaluation still succeeding.
func (s *EngineSuite) TestJobsAreWrittenToTheOutbox() {
	a := uuid.New()
	s.collect(a, "UALICE", "not-satisfied")
	s.evaluate(a)
	pending, err := engineJobs(s.DB, false)
	s.Require().NoError(err)
	s.Empty(pending)
	done, err := engineJobs(s.DB, true)
	s.Require().NoError(err)
	s.Len(done, 1, "the tick at the end of `for`, enqueued")

	env, err := rules.NewEvidenceEnv(0)
	s.Require().NoError(err)
	failing := effects.NewEngine(s.DB, env, failingScheduler{}, 10*time.Minute, nil).WithClock(func() time.Time { return s.clock })
	s.at(10 * time.Minute)
	s.Require().NoError(failing.Tick(context.Background(), s.effect("slack-user:UALICE").ID))
	e := s.effect("slack-user:UALICE")
	s.Equal(int64(1), e.Generation)

	pending, err = engineJobs(s.DB, false)
	s.Require().NoError(err)
	s.Require().Len(pending, 2, "the delivery and the next repeat's tick")
	byKind := map[string]effectors.DomainEvent{}
	for _, row := range pending {
		byKind[row.Kind] = row
	}
	deliver := byKind[effectors.DomainEventEffectDeliver]
	s.Equal(e.ID, deliver.SubjectID)
	var dp effects.DeliverPayload
	s.Require().NoError(json.Unmarshal(deliver.Payload, &dp))
	s.Equal(int64(1), dp.Generation)
	var tp effects.TickPayload
	s.Require().NoError(json.Unmarshal(byKind[effectors.DomainEventEffectTick].Payload, &tp))
	s.True(tp.At.Equal(s.t0.Add(70*time.Minute)), "next repeat at %s", tp.At)
}

// A tick for an effect whose action was deleted or repointed, or whose rule was disabled,
// changes nothing; so does a tick for an effect that doesn't exist.
func (s *EngineSuite) TestTickSkipsGoneActionsAndDisabledRules() {
	a := uuid.New()
	s.collect(a, "UALICE", "not-satisfied")
	s.evaluate(a)
	s.at(10 * time.Minute)
	action := s.rule.Actions[0]

	s.Require().NoError(s.DB.Model(&effectors.Rule{}).Where("id = ?", s.rule.ID).Update("enabled", false).Error)
	s.tick("slack-user:UALICE")
	s.Equal(effectors.EffectStatePending, s.effect("slack-user:UALICE").State, "disabled rule")
	s.Require().NoError(s.DB.Model(&effectors.Rule{}).Where("id = ?", s.rule.ID).Update("enabled", true).Error)

	s.Require().NoError(s.DB.Model(&effectors.RuleAction{}).Where("id = ?", action.ID).Update("effector_action", "other").Error)
	s.tick("slack-user:UALICE")
	s.Equal(effectors.EffectStatePending, s.effect("slack-user:UALICE").State, "repointed action")

	s.Require().NoError(s.DB.Delete(&effectors.RuleAction{}, "id = ?", action.ID).Error)
	s.tick("slack-user:UALICE")
	s.Equal(effectors.EffectStatePending, s.effect("slack-user:UALICE").State, "deleted action")

	s.Require().NoError(s.engine.Tick(context.Background(), uuid.New()))
	s.Empty(s.sched.deliveries)
	s.Equal(int64(0), s.effect("slack-user:UALICE").Generation)
}

// A stream whose evidence is gone leaves its effects.
func (s *EngineSuite) TestGoneSubjectLeaves() {
	s.Require().NoError(s.DB.Model(&effectors.Rule{}).Where("id = ?", s.rule.ID).Update("for_seconds", 0).Error)
	a := uuid.New()
	s.collect(a, "UALICE", "not-satisfied")
	s.evaluate(a)
	s.Equal(effectors.EffectStateActive, s.effect("slack-user:UALICE").State)

	s.Require().NoError(s.DB.Exec(`DELETE FROM evidences WHERE uuid = ?`, a).Error)
	s.evaluate(a)
	e := s.effect("slack-user:UALICE")
	s.Equal(effectors.EffectStateInactive, e.State)
	s.Equal(effects.TransitionCleared, e.Transition)
	s.Zero(s.countRows(&effectors.RuleSubjectMatch{}))
}

// A rule whose `when` reads now records which subjects depend on it: a match whose result
// could change as time passes is flagged, a non-match that could start matching is watched,
// and one decided by its data alone is neither.
func (s *EngineSuite) TestNowDependentSubjectsAreRecorded() {
	bob := "slack-user:UBOB"
	stale := effectors.Rule{
		Name: "stale failing evidence", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState,
		WhenExpr: `subject.status == "not-satisfied" && now - subject.end > duration("1h")`, Enabled: true,
		Actions: []effectors.RuleAction{{AgentID: *s.agent.ID, EffectorAction: "notify-owner", TargetIdentity: &bob, Status: effectors.RuleActionStatusOK}},
	}
	s.Require().NoError(s.DB.Create(&stale).Error)

	failing, passing := uuid.New(), uuid.New()
	s.collect(failing, "UALICE", "not-satisfied")
	s.collect(passing, "UALICE", "satisfied")
	s.evaluate(failing)
	s.evaluate(passing)
	var watches []effectors.RuleSubjectWatch
	s.Require().NoError(s.DB.Find(&watches).Error)
	s.Require().Len(watches, 1, "only the failing stream can start matching as time passes")
	s.Equal(failing, watches[0].SubjectID)
	s.Equal(stale.ID, watches[0].RuleID)

	// Two hours on, the failing stream matches: flagged now-dependent, no longer watched.
	s.at(2 * time.Hour)
	s.evaluate(failing)
	var match effectors.RuleSubjectMatch
	s.Require().NoError(s.DB.First(&match, "rule_id = ? AND subject_id = ?", stale.ID, failing).Error)
	s.True(match.NowDependent)
	s.Zero(s.countRows(&effectors.RuleSubjectWatch{}))
	var other effectors.RuleSubjectMatch
	s.Require().NoError(s.DB.First(&other, "rule_id = ? AND subject_id = ?", s.rule.ID, failing).Error)
	s.False(other.NowDependent, "the status-only rule doesn't read now")
}

func (s *EngineSuite) TestBackfill() {
	streams := []uuid.UUID{uuid.New(), uuid.New(), uuid.New()}
	for i, id := range streams {
		status := "not-satisfied"
		if i == 2 {
			status = "satisfied"
		}
		s.collect(id, "UALICE", status)
	}
	s.Require().NoError(s.engine.Backfill(context.Background(), s.rule.ID, nil))
	s.at(10 * time.Minute)
	s.tick("slack-user:UALICE")
	e := s.effect("slack-user:UALICE")
	s.Equal(effectors.EffectStateActive, e.State)

	hook, _, err := effects.LoadWebhook(context.Background(), s.DB, e.ID, "https://ccf.example")
	s.Require().NoError(err)
	doc := hook.Effect
	s.Equal(int64(1), doc.Generation)
	want := []string{streams[0].String(), streams[1].String()}
	s.ElementsMatch(want, doc.Trigger.Changes.Entered)
	s.Require().Len(doc.Trigger.Subjects, 2)
	s.Equal("stream UALICE", doc.Trigger.Subjects[0].Title)

	// A backfill of a rule that doesn't exist or isn't enabled does nothing.
	s.Require().NoError(s.engine.Backfill(context.Background(), uuid.New(), nil))
}

// A backfill of one action evaluates only that action; the rule's other actions are left
// as they are.
func (s *EngineSuite) TestBackfillOfOneAction() {
	s.Require().NoError(s.DB.Model(&effectors.Rule{}).Where("id = ?", s.rule.ID).Update("for_seconds", 0).Error)
	a := uuid.New()
	s.collect(a, "UALICE", "not-satisfied")
	channel := "slack-user:UCHANNEL"
	second := effectors.RuleAction{RuleID: s.rule.ID, AgentID: *s.agent.ID, EffectorAction: "notify-owner", TargetIdentity: &channel, Status: effectors.RuleActionStatusOK}
	s.Require().NoError(s.DB.Create(&second).Error)

	s.Require().NoError(s.engine.Backfill(context.Background(), s.rule.ID, &second.ID))
	s.Equal(effectors.EffectStateActive, s.effect(channel).State)
	var count int64
	s.Require().NoError(s.DB.Model(&effectors.Effect{}).Where("rule_action_id = ?", s.rule.Actions[0].ID).Count(&count).Error)
	s.Zero(count, "the other action wasn't evaluated")

	// An action that's gone: nothing.
	gone := uuid.New()
	s.Require().NoError(s.engine.Backfill(context.Background(), s.rule.ID, &gone))
	s.Require().NoError(s.DB.Model(&effectors.Effect{}).Count(&count).Error)
	s.Equal(int64(1), count)
}

// The now sweep re-evaluates only subjects whose result depends on now, and leaves rules a
// backfill is evaluating alone.
func (s *EngineSuite) TestSweepReevaluatesNowDependentSubjects() {
	bob := "slack-user:UBOB"
	stale := effectors.Rule{
		Name: "stale failing evidence", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState,
		WhenExpr: `subject.status == "not-satisfied" && now - subject.end > duration("1h")`, Enabled: true,
		Actions: []effectors.RuleAction{{AgentID: *s.agent.ID, EffectorAction: "notify-owner", TargetIdentity: &bob, Status: effectors.RuleActionStatusOK}},
	}
	s.Require().NoError(s.DB.Create(&stale).Error)

	failing, passing := uuid.New(), uuid.New()
	s.collect(failing, "UALICE", "not-satisfied")
	s.collect(passing, "UALICE", "satisfied")
	s.evaluate(failing)
	s.evaluate(passing)

	// A backfill of the rule is running: the sweep leaves it alone.
	s.at(2 * time.Hour)
	res, err := s.engine.Sweep(context.Background(), map[uuid.UUID]struct{}{stale.ID: {}})
	s.Require().NoError(err)
	s.Equal(effects.SweepResult{}, res)

	res, err = s.engine.Sweep(context.Background(), nil)
	s.Require().NoError(err)
	s.Equal(effects.SweepResult{Rules: 1, Subjects: 1}, res)
	var match effectors.RuleSubjectMatch
	s.Require().NoError(s.DB.First(&match, "rule_id = ? AND subject_id = ?", stale.ID, failing).Error)
	s.True(match.NowDependent, "the match is swept too")
	s.Zero(s.countRows(&effectors.RuleSubjectWatch{}))
	s.Equal(effectors.EffectStateActive, s.effect(bob).State)

	// The status-only rule wasn't re-evaluated by the sweep (its effect is still pending).
	s.Equal(effectors.EffectStatePending, s.effect("slack-user:UALICE").State)

	// The swept match stays now-dependent: a later sweep evaluates it again.
	res, err = s.engine.Sweep(context.Background(), nil)
	s.Require().NoError(err)
	s.Equal(effects.SweepResult{Rules: 1, Subjects: 1}, res)
}

// A `when` that reads now and errors for a subject (here on a label the stream lacks) is no
// match, and the subject is watched: once now makes the expression true, the sweep matches
// it. A `when` that errors without reading now isn't watched.
func (s *EngineSuite) TestErroringNowDependentWhenIsWatched() {
	ops := "slack-user:UOPS"
	staleOrHigh := s.ruleWithTarget("stale or high", `now > subject.end + duration("24h") || subject.labels["severity"] == "high"`, effectors.RuleAction{TargetIdentity: &ops})
	high := s.ruleWithTarget("high", `subject.labels["severity"] == "high"`, effectors.RuleAction{TargetIdentity: &ops})
	stream := uuid.New()
	s.collect(stream, "UALICE", "not-satisfied")
	s.evaluate(stream)
	watched := func(ruleID uuid.UUID) bool {
		var n int64
		s.Require().NoError(s.DB.Model(&effectors.RuleSubjectWatch{}).Where("rule_id = ? AND subject_id = ?", ruleID, stream).Count(&n).Error)
		return n == 1
	}
	s.Zero(s.matches(staleOrHigh.ID, stream))
	s.NotEmpty(s.ruleErrors(staleOrHigh.ID), "the missing label is an error, so no match")
	s.True(watched(staleOrHigh.ID), "the erroring when reads now")
	s.NotEmpty(s.ruleErrors(high.ID))
	s.False(watched(high.ID), "the erroring when doesn't read now")

	s.at(25 * time.Hour)
	res, err := s.engine.Sweep(context.Background(), nil)
	s.Require().NoError(err)
	s.Equal(effects.SweepResult{Rules: 1, Subjects: 1}, res)
	s.Equal(int64(1), s.matches(staleOrHigh.ID, stream), "a day after the evidence ended, the expression is true")
	s.False(watched(staleOrHigh.ID))
	s.Zero(s.matches(high.ID, stream))
}
