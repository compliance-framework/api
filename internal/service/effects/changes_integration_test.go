//go:build integration

package effects_test

import (
	"context"
	"time"

	"github.com/compliance-framework/api/internal/service/effector"
	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
)

// trigger.changes count from the latest generation the agent reported acting on (applied,
// waiting or dismissed) in the effect's current activation, or from that activation: a failed
// or in-progress report doesn't move it, so a failed delivery's changes are sent again, and a
// new activation doesn't carry the changes of the one before.
func (s *EngineSuite) TestChangesCountFromTheLastGenerationActedOn() {
	ctx := context.Background()
	svc := effector.NewService(s.DB, nil, nil, nil, nil, nil)
	report := func(generation int64, status string) {
		s.Require().NoError(svc.ReportStatus(ctx, *s.agent.ID, s.effect(aliceTarget).ID, types.EffectStatusReport{Generation: generation, Status: status}))
	}
	changes := func() *types.EffectChanges {
		hook, _, err := effects.LoadWebhook(ctx, s.DB, s.effect(aliceTarget).ID, "")
		s.Require().NoError(err)
		return hook.Effect.Trigger.Changes
	}
	a, b := uuid.New(), uuid.New()

	s.collect(a, "UALICE", "not-satisfied")
	s.evaluate(a)
	s.at(10 * time.Minute)
	s.tick(aliceTarget)
	e := s.effect(aliceTarget)
	s.Require().Equal(int64(1), e.Generation)
	s.Require().NotNil(e.ChangesFrom)
	s.Equal(int64(0), *e.ChangesFrom, "from the activation")
	s.Equal([]string{a.String()}, changes().Entered)
	report(1, types.EffectStatusApplied)
	s.Equal(int64(1), *s.effect(aliceTarget).ChangesFrom)

	// B enters (generation 2) and its delivery fails: the next document still has B.
	s.at(11 * time.Minute)
	s.collect(b, "UALICE", "not-satisfied")
	s.evaluate(b)
	s.at(21 * time.Minute)
	s.tick(aliceTarget)
	s.Require().Equal(int64(2), s.effect(aliceTarget).Generation)
	report(2, types.EffectStatusFailed)
	s.Equal(int64(1), *s.effect(aliceTarget).ChangesFrom, "failed isn't acting on it")
	got := changes()
	s.Equal([]string{b.String()}, got.Entered, "since generation 1, which the agent applied: not A")
	s.Equal([]string{}, got.Left)

	// A leaves (generation 3, reported in progress), then B (cleared, unreported).
	s.at(22 * time.Minute)
	s.collect(a, "UALICE", "satisfied")
	s.evaluate(a)
	report(3, types.EffectStatusInProgress)
	got = changes()
	s.Equal([]string{b.String()}, got.Entered)
	s.Equal([]string{a.String()}, got.Left)
	s.at(23 * time.Minute)
	s.collect(b, "UALICE", "satisfied")
	s.evaluate(b)
	s.Require().Equal(effects.TransitionCleared, s.effect(aliceTarget).Transition)
	s.Require().Equal(int64(4), s.effect(aliceTarget).Generation)

	// A fails again and the effect activates anew (generation 5): its changes start there,
	// not at generation 1, the last the agent acted on.
	s.at(30 * time.Minute)
	s.collect(a, "UALICE", "not-satisfied")
	s.evaluate(a)
	s.at(40 * time.Minute)
	s.tick(aliceTarget)
	e = s.effect(aliceTarget)
	s.Require().Equal(effects.TransitionActivated, e.Transition)
	s.Require().Equal(int64(5), e.Generation)
	s.Equal(int64(4), *e.ChangesFrom)
	got = changes()
	s.Equal([]string{a.String()}, got.Entered)
	s.Equal([]string{}, got.Left, "B left in the activation before")

	// A late report of the cleared generation doesn't move it; dismissed (acted on) does.
	report(4, types.EffectStatusApplied)
	s.Equal(int64(4), *s.effect(aliceTarget).ChangesFrom)
	report(5, types.EffectStatusDismissed)
	e = s.effect(aliceTarget)
	s.Equal(int64(5), *e.ChangesFrom)
	s.Equal(effectors.EffectStateActive, e.State)
	s.Equal([]string{a.String()}, changes().Entered, "a generation acted on carries its own changes")
}
