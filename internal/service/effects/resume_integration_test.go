//go:build integration

package effects_test

import (
	"context"
	"time"

	"github.com/compliance-framework/api/internal/service/effector"
	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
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
