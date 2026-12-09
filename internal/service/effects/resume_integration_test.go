//go:build integration

package effects_test

import (
	"context"
	"encoding/json"
	"time"

	"github.com/compliance-framework/api/internal/service/effector"
	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

const aliceTarget = "slack-user:UALICE"

// finishAlice drives Alice's effect (for 10m, repeat 1h, max 2) to finished at 130m:
// activated, repeated, finished (generation 3, repeat count 2). The agent applied the first
// two generations; the finished one is unreported.
func (s *EngineSuite) finishAlice() effectors.Effect {
	stream := uuid.New()
	s.collect(stream, "UALICE", "not-satisfied")
	s.evaluate(stream)
	for i, at := range []time.Duration{10 * time.Minute, 70 * time.Minute, 130 * time.Minute} {
		if i > 0 {
			s.applied(aliceTarget)
		}
		s.at(at)
		s.tick(aliceTarget)
	}
	e := s.effect(aliceTarget)
	s.Require().Equal(effectors.EffectStateFinished, e.State)
	s.Require().Equal(2, e.RepeatCount)
	s.Require().Equal(int64(3), e.Generation)
	return e
}

// changeRepeats saves the action's repeat and max repeats and applies the change as the
// rule action route does.
func (s *EngineSuite) changeRepeats(repeat time.Duration, maxRepeats int, repeatsChanged bool) {
	action := s.rule.Actions[0]
	action.RepeatSeconds, action.MaxRepeats = int64(repeat/time.Second), maxRepeats
	s.Require().NoError(s.DB.Model(&effectors.RuleAction{}).Where("id = ?", action.ID).
		Updates(map[string]any{"repeat_seconds": action.RepeatSeconds, "max_repeats": action.MaxRepeats}).Error)
	s.rule.Actions[0] = action
	s.apply(rules.Change{Kind: rules.ActionChanged, Rule: s.rule, Action: &action, RepeatsChanged: repeatsChanged})
}

func (s *EngineSuite) ticksOf(id uuid.UUID) int {
	s.sched.mu.Lock()
	defer s.sched.mu.Unlock()
	n := 0
	for _, t := range s.sched.ticks {
		if t.EffectID == id {
			n++
		}
	}
	return n
}

// Raising max_repeats resumes a finished effect with its repeat count kept: nothing changes
// or is delivered then, the next repeat comes one interval after the last (active again),
// and the effect finishes again at the new max.
func (s *EngineSuite) TestRaisingMaxRepeatsResumes() {
	e := s.finishAlice()

	s.at(150 * time.Minute)
	s.changeRepeats(time.Hour, 4, true)
	e = s.effect(aliceTarget)
	s.Equal(effectors.EffectStateFinished, e.State, "finished until the next repeat is delivered")
	s.Equal(2, e.RepeatCount)
	s.Equal(int64(3), e.Generation, "nothing delivered on resume")
	s.Equal([]int64{1, 2, 3}, s.deliveredGenerations(e.ID))
	s.True(s.sched.lastTick(e.ID).Equal(s.t0.Add(190*time.Minute)), "next repeat one interval after the last")

	s.at(170 * time.Minute)
	s.tick(aliceTarget) // e.g. a tick scheduled before: not due yet
	s.Equal(int64(3), s.effect(aliceTarget).Generation)
	s.True(s.sched.lastTick(e.ID).Equal(s.t0.Add(190*time.Minute)), "the next repeat stays scheduled")

	s.applied(aliceTarget)
	s.at(190 * time.Minute)
	s.tick(aliceTarget)
	e = s.effect(aliceTarget)
	s.Equal(effects.TransitionRepeated, e.Transition)
	s.Equal(effectors.EffectStateActive, e.State)
	s.Equal(3, e.RepeatCount)
	s.applied(aliceTarget)
	s.at(250 * time.Minute)
	s.tick(aliceTarget)
	e = s.effect(aliceTarget)
	s.Equal(effectors.EffectStateFinished, e.State)
	s.Equal(effects.TransitionFinished, e.Transition)
	s.Equal(4, e.RepeatCount)
	s.Equal([]int64{1, 2, 3, 4, 5}, s.deliveredGenerations(e.ID))

	s.at(310 * time.Minute)
	s.tick(aliceTarget)
	s.Equal(int64(5), s.effect(aliceTarget).Generation)
}

// Changing only the interval of an effect already at its max doesn't resume it; clearing
// max_repeats (unlimited) with the new interval does, and a repeat already due fires at once.
func (s *EngineSuite) TestRepeatChangeAtMax() {
	e := s.finishAlice()
	ticks := s.ticksOf(e.ID)

	s.at(150 * time.Minute)
	s.changeRepeats(30*time.Minute, 2, true)
	e = s.effect(aliceTarget)
	s.Equal(effectors.EffectStateFinished, e.State, "still at its max")
	s.Equal(ticks, s.ticksOf(e.ID))

	s.applied(aliceTarget)
	s.at(170 * time.Minute)
	s.changeRepeats(30*time.Minute, 0, true)
	e = s.effect(aliceTarget)
	s.Equal(effectors.EffectStateFinished, e.State)
	s.Equal(int64(3), e.Generation)
	s.True(s.sched.lastTick(e.ID).Equal(s.t0.Add(170*time.Minute)), "due since 160m: at once")
	s.tick(aliceTarget)
	e = s.effect(aliceTarget)
	s.Equal(effects.TransitionRepeated, e.Transition)
	s.Equal(3, e.RepeatCount)
	s.Equal(effectors.EffectStateActive, e.State, "unlimited")
}

// A change that doesn't raise repeats leaves finished effects alone: another kind of action
// change, or lowering max_repeats. Lowering it below an active effect's count finishes that
// effect at its next repeat, delivered as finished with the count it reached.
func (s *EngineSuite) TestNoResumeWithoutRaisedRepeats() {
	e := s.finishAlice()
	s.at(150 * time.Minute)
	s.changeRepeats(time.Hour, 5, false) // e.g. a delay change: the route says repeats didn't change
	s.Equal(effectors.EffectStateFinished, s.effect(aliceTarget).State)
	s.changeRepeats(time.Hour, 1, true)
	s.Equal(effectors.EffectStateFinished, s.effect(aliceTarget).State)
	s.Equal([]int64{1, 2, 3}, s.deliveredGenerations(e.ID))
}

func (s *EngineSuite) TestLoweringMaxRepeatsFinishesAtTheNextRepeat() {
	stream := uuid.New()
	s.collect(stream, "UALICE", "not-satisfied")
	s.evaluate(stream)
	for _, at := range []time.Duration{10 * time.Minute, 70 * time.Minute} {
		s.at(at)
		s.tick(aliceTarget)
		s.applied(aliceTarget)
	}
	s.Equal(1, s.effect(aliceTarget).RepeatCount)

	s.at(80 * time.Minute)
	s.changeRepeats(time.Hour, 1, true)
	e := s.effect(aliceTarget)
	s.Equal(effectors.EffectStateActive, e.State, "nothing happens until the next repeat")
	s.at(130 * time.Minute)
	s.tick(aliceTarget)
	e = s.effect(aliceTarget)
	s.Equal(effectors.EffectStateFinished, e.State)
	s.Equal(effects.TransitionFinished, e.Transition)
	s.Equal(2, e.RepeatCount)
}

// Repeats raised while the finished generation is unreported (the agent is down): the effect
// stays finished, so the agent's later applied report of that generation drops it from the
// held set as the agent drops it (wire-interface.md, What the agent holds). Its next repeat
// is then delivered as repeated, state active.
func (s *EngineSuite) TestFinishedReportAfterResume() {
	e := s.finishAlice()
	s.Require().True(e.Held)
	s.at(150 * time.Minute)
	s.changeRepeats(time.Hour, 4, true)

	ctx := context.Background()
	svc := effector.NewService(s.DB, nil, nil, nil, nil, nil)
	s.Require().NoError(svc.ReportStatus(ctx, *s.agent.ID, e.ID, types.EffectStatusReport{Generation: 3, Status: types.EffectStatusApplied}))
	s.False(s.effect(aliceTarget).Held, "the applied finished generation is final, as the agent drops it")

	s.at(190 * time.Minute)
	s.tick(aliceTarget)
	e = s.effect(aliceTarget)
	s.Equal(int64(4), e.Generation)
	s.Equal(effects.TransitionRepeated, e.Transition)
	s.Equal(effectors.EffectStateActive, e.State)
	s.True(e.Held)
	h := s.history(e.ID)
	s.Equal(effectors.EffectStateActive, h[len(h)-1].State, "delivered as active")
}

// Repeats raised on a finished effect whose finished delivery failed: its next repeat is a
// retry (redelivered), still finished and with its repeat count kept, until a delivery is
// applied; the repeat after that counts.
func (s *EngineSuite) TestResumeRetriesAFailedFinishedDelivery() {
	e := s.finishAlice()
	s.report(aliceTarget, types.EffectStatusFailed)
	s.at(150 * time.Minute)
	s.changeRepeats(time.Hour, 4, true)

	s.at(190 * time.Minute)
	s.tick(aliceTarget)
	e = s.effect(aliceTarget)
	s.Equal(effects.TransitionRedelivered, e.Transition)
	s.Equal(effectors.EffectStateFinished, e.State)
	s.Equal(2, e.RepeatCount)
	s.Equal(int64(4), e.Generation)
	s.True(s.sched.lastTick(e.ID).Equal(s.t0.Add(250*time.Minute)), "retried again one interval later")

	s.applied(aliceTarget)
	s.at(250 * time.Minute)
	s.tick(aliceTarget)
	e = s.effect(aliceTarget)
	s.Equal(effects.TransitionRepeated, e.Transition)
	s.Equal(effectors.EffectStateActive, e.State)
	s.Equal(3, e.RepeatCount)
}

// giveUpAlice drives Alice's effect (repeat 1h, max 2, so 3 retries) to give up at 250m: its
// activation and every retry reported failed, the fourth due repeat delivered as finished
// (generation 5, retry count 4).
func (s *EngineSuite) giveUpAlice() effectors.Effect {
	stream := uuid.New()
	s.collect(stream, "UALICE", "not-satisfied")
	s.evaluate(stream)
	s.at(10 * time.Minute)
	s.tick(aliceTarget)
	for _, at := range []time.Duration{70, 130, 190, 250} {
		s.report(aliceTarget, types.EffectStatusFailed)
		s.at(at * time.Minute)
		s.tick(aliceTarget)
	}
	e := s.effect(aliceTarget)
	s.Require().Equal(effectors.EffectStateFinished, e.State)
	s.Require().Equal(effects.TransitionFinished, e.Transition)
	s.Require().Equal(4, e.RetryCount)
	s.Require().Equal(int64(5), e.Generation)
	return e
}

// pendingTicks are the effect's tick times written to the outbox and not enqueued yet.
func (s *EngineSuite) pendingTicks(id uuid.UUID) []time.Time {
	rows, err := engineJobs(s.DB, false)
	s.Require().NoError(err)
	var out []time.Time
	for _, row := range rows {
		if row.Kind != effectors.DomainEventEffectTick || row.SubjectID != id {
			continue
		}
		var tp effects.TickPayload
		s.Require().NoError(json.Unmarshal(row.Payload, &tp))
		out = append(out, tp.At)
	}
	return out
}

// An effect that gave up resumes its repeats once a redelivered generation (a person's
// redeliver, or a params change) is reported applied: its retries reset and its next repeat
// is scheduled one repeat after its last one, where it counts as usual. The finished delivery
// that gave up being applied doesn't resume it.
func (s *EngineSuite) TestGaveUpEffectResumesWhenARedeliveryIsApplied() {
	e := s.giveUpAlice()
	ctx := context.Background()
	svc := effector.NewService(s.DB, nil, nil, nil, nil, nil).WithClock(func() time.Time { return s.clock })

	s.at(255 * time.Minute)
	s.Require().NoError(svc.ReportStatus(ctx, *s.agent.ID, e.ID, types.EffectStatusReport{Generation: 5, Status: types.EffectStatusApplied}))
	s.Equal(4, s.effect(aliceTarget).RetryCount, "the finished delivery that gave up doesn't resume it")
	s.Empty(s.pendingTicks(e.ID))

	// A person redelivers it (the Slack user was fixed) and the agent applies it.
	s.at(260 * time.Minute)
	s.Require().NoError(s.DB.Transaction(func(tx *gorm.DB) error {
		_, err := effects.NewMachine(tx, s.clock, &effects.Outcome{}).Redeliver(e.ID)
		return err
	}))
	s.Require().Equal(int64(6), s.effect(aliceTarget).Generation)
	s.Equal(4, s.effect(aliceTarget).RetryCount, "a redelivery alone doesn't resume it")
	s.at(270 * time.Minute)
	s.Require().NoError(svc.ReportStatus(ctx, *s.agent.ID, e.ID, types.EffectStatusReport{Generation: 6, Status: types.EffectStatusApplied}))
	e = s.effect(aliceTarget)
	s.Equal(0, e.RetryCount, "retries reset")
	s.Equal(effectors.EffectStateFinished, e.State, "nothing delivered until its next repeat")
	ticks := s.pendingTicks(e.ID)
	s.Require().Len(ticks, 1)
	s.True(ticks[0].Equal(s.t0.Add(310*time.Minute)), "next repeat one repeat after the last (250m): %s", ticks[0])

	// The repeats resume and count: repeated (active again), then finished at max_repeats 2.
	s.at(310 * time.Minute)
	s.tick(aliceTarget)
	e = s.effect(aliceTarget)
	s.Equal(effects.TransitionRepeated, e.Transition)
	s.Equal(effectors.EffectStateActive, e.State)
	s.Equal(1, e.RepeatCount)
	s.Equal(0, e.RetryCount)
	s.Equal(int64(7), e.Generation)
	s.True(s.sched.lastTick(e.ID).Equal(s.t0.Add(370 * time.Minute)))
	s.applied(aliceTarget)
	s.at(370 * time.Minute)
	s.tick(aliceTarget)
	e = s.effect(aliceTarget)
	s.Equal(effects.TransitionFinished, e.Transition)
	s.Equal(effectors.EffectStateFinished, e.State)
	s.Equal(2, e.RepeatCount)
	s.Equal(int64(8), e.Generation)
}

// A redelivery of an effect that gave up reported waiting (the plugin did its part, such as
// a pull request open for review) took, as it does for counting repeats: it resumes too.
func (s *EngineSuite) TestGaveUpEffectResumesWhenARedeliveryIsWaiting() {
	e := s.giveUpAlice()
	ctx := context.Background()
	svc := effector.NewService(s.DB, nil, nil, nil, nil, nil).WithClock(func() time.Time { return s.clock })
	s.at(260 * time.Minute)
	s.Require().NoError(s.DB.Transaction(func(tx *gorm.DB) error {
		_, err := effects.NewMachine(tx, s.clock, &effects.Outcome{}).Redeliver(e.ID)
		return err
	}))
	s.Require().NoError(svc.ReportStatus(ctx, *s.agent.ID, e.ID, types.EffectStatusReport{Generation: 6, Status: types.EffectStatusWaiting}))
	e = s.effect(aliceTarget)
	s.Equal(0, e.RetryCount, "retries reset")
	s.Equal(effectors.EffectStateFinished, e.State, "nothing delivered until its next repeat")
	ticks := s.pendingTicks(e.ID)
	s.Require().Len(ticks, 1)
	s.True(ticks[0].Equal(s.t0.Add(310*time.Minute)), "next repeat one repeat after the last (250m): %s", ticks[0])

	s.at(310 * time.Minute)
	s.tick(aliceTarget)
	e = s.effect(aliceTarget)
	s.Equal(effects.TransitionRepeated, e.Transition, "the waiting redelivery counts")
	s.Equal(effectors.EffectStateActive, e.State)
	s.Equal(1, e.RepeatCount)
}

// A redelivery of an effect that gave up that fails again keeps it given up: no retries.
func (s *EngineSuite) TestGaveUpEffectStaysWhenARedeliveryFails() {
	e := s.giveUpAlice()
	ctx := context.Background()
	svc := effector.NewService(s.DB, nil, nil, nil, nil, nil).WithClock(func() time.Time { return s.clock })
	s.at(260 * time.Minute)
	s.Require().NoError(s.DB.Transaction(func(tx *gorm.DB) error {
		_, err := effects.NewMachine(tx, s.clock, &effects.Outcome{}).Redeliver(e.ID)
		return err
	}))
	s.Require().NoError(svc.ReportStatus(ctx, *s.agent.ID, e.ID, types.EffectStatusReport{Generation: 6, Status: types.EffectStatusFailed}))
	s.Equal(4, s.effect(aliceTarget).RetryCount)
	s.Empty(s.pendingTicks(e.ID))
	s.at(400 * time.Minute)
	s.tick(aliceTarget)
	s.Equal(int64(6), s.effect(aliceTarget).Generation, "still given up")
}

// A dismissed report (a person rejected the plugin's result) stops the repeats without a
// delivery: the due repeat delivers nothing, the effect stays active with its dismissed
// report, and nothing is repeated or retried after it: not on later ticks, not when the
// action's repeats are raised. Only a person's redelivery is delivered, and it doesn't resume
// the repeats either. Once the condition clears and fires again, the new activation repeats
// as usual.
func (s *EngineSuite) TestDismissedStopsRepeats() {
	stream := uuid.New()
	s.collect(stream, "UALICE", "not-satisfied")
	s.evaluate(stream)
	s.at(10 * time.Minute)
	s.tick(aliceTarget)
	id := s.effect(aliceTarget).ID
	ctx := context.Background()
	svc := effector.NewService(s.DB, nil, nil, nil, nil, nil).WithClock(func() time.Time { return s.clock })
	s.Require().NoError(svc.ReportStatus(ctx, *s.agent.ID, id, types.EffectStatusReport{Generation: 1, Status: types.EffectStatusDismissed}))
	ticks := s.ticksOf(id)

	s.at(70 * time.Minute)
	s.tick(aliceTarget)
	e := s.effect(aliceTarget)
	s.Equal(effectors.EffectStateActive, e.State, "the state doesn't change")
	s.Equal(effects.TransitionActivated, e.Transition)
	s.Equal(int64(1), e.Generation, "nothing delivered")
	s.Equal(0, e.RepeatCount, "a dismissed delivery doesn't count")
	s.Equal(0, e.RetryCount)
	s.True(e.RepeatsStopped)
	s.True(e.LastRepeatAt.Equal(s.t0.Add(10*time.Minute)), "the last repeat is kept")
	s.True(e.Held, "an active effect stays held")
	s.Require().NotNil(e.AppliedStatus)
	s.Equal(types.EffectStatusDismissed, *e.AppliedStatus, "the dismissed report stays")
	s.Equal(ticks, s.ticksOf(id), "no repeat scheduled")

	// Several repeats later: still nothing delivered or scheduled.
	for _, at := range []time.Duration{130, 190, 250, 310} {
		s.at(at * time.Minute)
		s.tick(aliceTarget)
	}
	e = s.effect(aliceTarget)
	s.Equal([]int64{1}, s.deliveredGenerations(id), "the dismissed generation is the last one delivered")
	s.Equal(int64(1), e.Generation)
	s.Equal(effectors.EffectStateActive, e.State)
	s.Equal(types.EffectStatusDismissed, *e.AppliedStatus)
	s.Equal(ticks, s.ticksOf(id), "nothing scheduled")

	// Raising the repeats doesn't resume it.
	s.at(320 * time.Minute)
	s.changeRepeats(time.Hour, 5, true)
	s.Equal(ticks, s.ticksOf(id), "not resumed by a raise")
	s.Empty(s.pendingTicks(id))
	s.at(400 * time.Minute)
	s.tick(aliceTarget)
	s.Equal(int64(1), s.effect(aliceTarget).Generation)

	// A person's redelivery is delivered; the agent applies it, and the repeats stay stopped.
	s.Require().NoError(s.DB.Transaction(func(tx *gorm.DB) error {
		_, err := effects.NewMachine(tx, s.clock, &effects.Outcome{}).Redeliver(id)
		return err
	}))
	s.Require().NoError(svc.ReportStatus(ctx, *s.agent.ID, id, types.EffectStatusReport{Generation: 2, Status: types.EffectStatusApplied}))
	s.Empty(s.pendingTicks(id))
	s.at(500 * time.Minute)
	s.tick(aliceTarget)
	e = s.effect(aliceTarget)
	s.Equal(int64(2), e.Generation, "only the redelivery")
	s.True(e.RepeatsStopped)

	// The condition clears, then fires again: a new activation, repeating as usual.
	s.at(510 * time.Minute)
	s.collect(stream, "UALICE", "satisfied")
	s.evaluate(stream)
	e = s.effect(aliceTarget)
	s.Equal(effects.TransitionCleared, e.Transition)
	s.False(e.RepeatsStopped)
	s.at(520 * time.Minute)
	s.collect(stream, "UALICE", "not-satisfied")
	s.evaluate(stream)
	s.at(530 * time.Minute)
	s.tick(aliceTarget)
	e = s.effect(aliceTarget)
	s.Require().Equal(effects.TransitionActivated, e.Transition)
	s.applied(aliceTarget)
	s.at(590 * time.Minute)
	s.tick(aliceTarget)
	e = s.effect(aliceTarget)
	s.Equal(effects.TransitionRepeated, e.Transition)
	s.Equal(effectors.EffectStateActive, e.State)
	s.Equal(1, e.RepeatCount)
}

// A subject entering an effect whose repeats a dismissed report stopped resets the stop: it
// is delivered as updated, and its repeats count afresh.
func (s *EngineSuite) TestDismissedStopResetsWhenASubjectEnters() {
	a, b := uuid.New(), uuid.New()
	s.collect(a, "UALICE", "not-satisfied")
	s.evaluate(a)
	s.at(10 * time.Minute)
	s.tick(aliceTarget)
	s.report(aliceTarget, types.EffectStatusDismissed)
	s.at(70 * time.Minute)
	s.tick(aliceTarget)
	s.Require().True(s.effect(aliceTarget).RepeatsStopped)

	s.collect(b, "UALICE", "not-satisfied")
	s.evaluate(b)
	s.at(80 * time.Minute)
	s.tick(aliceTarget)
	e := s.effect(aliceTarget)
	s.Equal(effects.TransitionUpdated, e.Transition, "a new subject entered the active effect")
	s.Equal(effectors.EffectStateActive, e.State)
	s.Equal(int64(2), e.Generation)
	s.False(e.RepeatsStopped)
	s.True(s.sched.lastTick(e.ID).Equal(s.t0.Add(140*time.Minute)), "the next repeat is scheduled")
	s.applied(aliceTarget)
	s.at(140 * time.Minute)
	s.tick(aliceTarget)
	e = s.effect(aliceTarget)
	s.Equal(effects.TransitionRepeated, e.Transition)
	s.Equal(1, e.RepeatCount)
}

// A finished effect (max_repeats reached) whose finished delivery was dismissed, then resumed
// by raising its repeats: the due repeat stops it instead, without a delivery, and it stays
// finished. A subject entering it activates it again, repeats counted afresh.
func (s *EngineSuite) TestDismissedStopsAResumedFinishedEffect() {
	e := s.finishAlice()
	s.report(aliceTarget, types.EffectStatusDismissed)
	s.at(150 * time.Minute)
	s.changeRepeats(time.Hour, 4, true)
	s.at(190 * time.Minute)
	s.tick(aliceTarget)
	e = s.effect(aliceTarget)
	s.Equal(effectors.EffectStateFinished, e.State)
	s.Equal(effects.TransitionFinished, e.Transition)
	s.Equal(int64(3), e.Generation, "nothing delivered")
	s.True(e.RepeatsStopped)
	s.Equal(types.EffectStatusDismissed, *e.AppliedStatus)
	ticks := s.ticksOf(e.ID)
	s.at(400 * time.Minute)
	s.tick(aliceTarget)
	s.Equal(int64(3), s.effect(aliceTarget).Generation)
	s.Equal(ticks, s.ticksOf(e.ID), "nothing scheduled")

	b := uuid.New()
	s.collect(b, "UALICE", "not-satisfied")
	s.evaluate(b)
	s.at(410 * time.Minute)
	s.tick(aliceTarget)
	e = s.effect(aliceTarget)
	s.Equal(effects.TransitionActivated, e.Transition)
	s.Equal(effectors.EffectStateActive, e.State)
	s.False(e.RepeatsStopped)
	s.Equal(0, e.RepeatCount)
}
