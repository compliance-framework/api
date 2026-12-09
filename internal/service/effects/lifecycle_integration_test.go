//go:build integration

package effects_test

import (
	"context"
	"time"

	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

func (s *EngineSuite) TestDisableEnableDeleteRule() {
	a, b := uuid.New(), uuid.New()
	s.collect(a, "UALICE", "not-satisfied")
	s.evaluate(a)
	s.at(10 * time.Minute)
	s.tick("slack-user:UALICE")
	s.collect(b, "UBOB", "not-satisfied")
	s.evaluate(b) // pending

	rule := s.rule
	s.apply(rules.Change{Kind: rules.RuleDisabled, Rule: rule})
	alice := s.effect("slack-user:UALICE")
	s.Equal(effectors.EffectStateInactive, alice.State)
	s.Equal(effects.TransitionDisabled, alice.Transition)
	s.Equal(int64(2), alice.Generation)
	bob := s.effect("slack-user:UBOB")
	s.Equal(effectors.EffectStateInactive, bob.State)
	s.Zero(bob.Generation, "a pending effect was never delivered, so nothing is cleared")
	var matches, subjects int64
	s.Require().NoError(s.DB.Model(&effectors.RuleSubjectMatch{}).Count(&matches).Error)
	s.Require().NoError(s.DB.Model(&effectors.EffectSubject{}).Count(&subjects).Error)
	s.Zero(matches)
	s.Zero(subjects)

	// Enabling backfills: every stream is evaluated from scratch, with `for` again.
	s.sched.backfills = nil
	s.Require().NoError(s.DB.Model(&effectors.Rule{}).Where("id = ?", rule.ID).Update("enabled", true).Error)
	s.apply(rules.Change{Kind: rules.RuleEnabled, Rule: rule})
	s.Require().Len(s.sched.backfills, 1)
	// Enqueued for its outbox row, so the dispatcher claiming the row too is the same job.
	var row effectors.DomainEvent
	s.Require().NoError(s.DB.Where("kind = ?", effectors.DomainEventRuleBackfill).Order("id DESC").First(&row).Error)
	s.Equal([]int64{row.ID}, s.sched.backfillEvents[len(s.sched.backfillEvents)-1:])
	s.at(20 * time.Minute)
	s.Require().NoError(s.engine.Backfill(context.Background(), rule.ID, nil))
	s.Equal(effectors.EffectStatePending, s.effect("slack-user:UALICE").State)
	s.Equal(effectors.EffectStatePending, s.effect("slack-user:UBOB").State)
	s.at(30 * time.Minute)
	s.tick("slack-user:UALICE")
	alice = s.effect("slack-user:UALICE")
	s.Equal(effectors.EffectStateActive, alice.State)
	s.Equal(int64(3), alice.Generation, "generations keep increasing across activations")

	// Deleting the rule removes its effects.
	s.Require().NoError(s.DB.Delete(&effectors.RuleAction{}, "rule_id = ?", rule.ID).Error)
	s.Require().NoError(s.DB.Delete(&effectors.Rule{}, "id = ?", rule.ID).Error)
	s.apply(rules.Change{Kind: rules.RuleDeleted, Rule: rule})
	alice = s.effect("slack-user:UALICE")
	s.Equal(effects.TransitionRemoved, alice.Transition)
	s.Equal(effectors.EffectStateInactive, alice.State)

	// The removed effect's document still builds (soft-deleted rule) as effect.clear.
	hook, _, err := effects.LoadWebhook(context.Background(), s.DB, alice.ID, "https://ccf.example")
	s.Require().NoError(err)
	s.Equal(types.EffectEventClear, hook.Type)
	s.Equal(rule.Name, hook.Effect.Rule.Name)
	s.Equal([]string{a.String()}, hook.Effect.Trigger.Changes.Left)
}

func (s *EngineSuite) apply(change rules.Change) {
	var after rules.AfterCommit
	s.Require().NoError(s.DB.Transaction(func(tx *gorm.DB) error {
		var err error
		after, err = s.engine.Apply(context.Background(), tx, change)
		return err
	}))
	s.Require().NoError(after(context.Background()))
}

func (s *EngineSuite) TestRepointAndDeleteAction() {
	a := uuid.New()
	s.collect(a, "UALICE", "not-satisfied")
	s.evaluate(a)
	s.at(10 * time.Minute)
	s.tick("slack-user:UALICE")
	old := s.effect("slack-user:UALICE")

	other := s.registerAgent("eu-notify")
	action := s.rule.Actions[0]
	action.AgentID = *other.ID
	s.Require().NoError(s.DB.Model(&effectors.RuleAction{}).Where("id = ?", action.ID).Update("agent_id", action.AgentID).Error)
	s.apply(rules.Change{Kind: rules.ActionRepointed, Rule: s.rule, Action: &action})

	var removed effectors.Effect
	s.Require().NoError(s.DB.First(&removed, "id = ?", old.ID).Error)
	s.Equal(effects.TransitionRemoved, removed.Transition)
	s.Equal(*s.agent.ID, removed.AgentID, "removed is delivered to the old agent")
	s.Require().Len(s.sched.backfills, 1)
	s.Equal(action.ID, *s.sched.backfills[0].ActionID)

	// The backfill starts the action from scratch on the new agent. A has matched since t0,
	// so it enters at once.
	s.at(20 * time.Minute)
	s.Require().NoError(s.engine.Backfill(context.Background(), s.rule.ID, &action.ID))
	var fresh effectors.Effect
	s.Require().NoError(s.DB.First(&fresh, "agent_id = ?", *other.ID).Error)
	s.Equal(effectors.EffectStateActive, fresh.State)
	s.Equal(int64(1), fresh.Generation)

	// An old tick for the removed effect is a no-op.
	s.Require().NoError(s.engine.Tick(context.Background(), old.ID))
	s.Require().NoError(s.DB.First(&removed, "id = ?", old.ID).Error)
	s.Equal(effects.TransitionRemoved, removed.Transition)

	s.Require().NoError(s.DB.Delete(&effectors.RuleAction{}, "id = ?", action.ID).Error)
	s.apply(rules.Change{Kind: rules.ActionDeleted, Rule: s.rule, Action: &action})
	s.Require().NoError(s.DB.First(&fresh, "id = ?", fresh.ID).Error)
	s.Equal(effects.TransitionRemoved, fresh.Transition)
	s.Equal(effectors.EffectStateInactive, fresh.State)
}

// Changing a rule action's params redelivers its active and finished effects (transition
// redelivered), and the document carries the new params.
func (s *EngineSuite) TestParamsChangeRedelivers() {
	alice, bob, carol := uuid.New(), uuid.New(), uuid.New()
	s.collect(alice, "UALICE", "not-satisfied")
	s.collect(bob, "UBOB", "not-satisfied")
	s.collect(carol, "UCAROL", "not-satisfied")
	s.evaluate(alice)
	s.evaluate(bob)
	s.evaluate(carol)
	s.at(10 * time.Minute)
	s.tick("slack-user:UALICE")
	s.tick("slack-user:UBOB")
	// Carol's evidence passes: her effect clears (inactive), and isn't redelivered.
	s.collect(carol, "UCAROL", "satisfied")
	s.evaluate(carol)
	s.tick("slack-user:UCAROL")
	// Bob's effect finishes (max 2 repeats), its deliveries applied.
	s.applied("slack-user:UBOB")
	s.at(70 * time.Minute)
	s.tick("slack-user:UBOB")
	s.applied("slack-user:UBOB")
	s.at(130 * time.Minute)
	s.tick("slack-user:UBOB")
	aliceEffect, bobEffect, carolEffect := s.effect("slack-user:UALICE"), s.effect("slack-user:UBOB"), s.effect("slack-user:UCAROL")
	s.Equal(effectors.EffectStateActive, aliceEffect.State)
	s.Equal(effectors.EffectStateFinished, bobEffect.State)
	s.NotEqual(effectors.EffectStateActive, carolEffect.State)
	s.NotEqual(effectors.EffectStateFinished, carolEffect.State)

	hook, _, err := effects.LoadWebhook(context.Background(), s.DB, aliceEffect.ID, "")
	s.Require().NoError(err)
	s.Equal(map[string]any{}, hook.Effect.Action.Params, "no params: {}")

	// Alice's latest generation and Carol's cleared one weren't delivered. A params change
	// still gives Alice a new generation (the agent may hold hers with the old params), and
	// leaves inactive Carol alone: re-sending an undelivered generation is a person's call.
	for _, e := range []effectors.Effect{aliceEffect, carolEffect} {
		s.Require().NoError(s.DB.Model(&effectors.Effect{}).Where("id = ?", e.ID).Update("undelivered_generation", e.Generation).Error)
	}

	action := s.rule.Actions[0]
	action.Params = datatypes.JSON(`{"layout":"short"}`)
	s.Require().NoError(s.DB.Model(&effectors.RuleAction{}).Where("id = ?", action.ID).Update("params", action.Params).Error)
	before := len(s.sched.deliveries)
	s.apply(rules.Change{Kind: rules.ActionParamsChanged, Rule: s.rule, Action: &action, ParamsChanged: true})
	s.Empty(s.sched.backfills, "a params change doesn't re-evaluate")
	s.Len(s.sched.deliveries, before+2)

	for _, prev := range []effectors.Effect{aliceEffect, bobEffect} {
		now := s.effect(prev.TargetIdentity)
		s.Equal(prev.Generation+1, now.Generation, prev.TargetIdentity)
		s.Equal(effects.TransitionRedelivered, now.Transition)
		s.Equal(prev.State, now.State, "redelivery keeps the state")
		s.True(now.Held)
		s.Contains(s.deliveredGenerations(now.ID), now.Generation)
		hook, _, err := effects.LoadWebhook(context.Background(), s.DB, now.ID, "")
		s.Require().NoError(err)
		s.Equal(types.EffectEventApply, hook.Type)
		s.Equal(effects.TransitionRedelivered, hook.Effect.Transition)
		s.Equal(map[string]any{"layout": "short"}, hook.Effect.Action.Params)
	}
	s.Equal(carolEffect.Generation, s.effect("slack-user:UCAROL").Generation, "an inactive effect isn't redelivered")

	// Params changed with the timing: re-evaluated and redelivered.
	action.Params = datatypes.JSON(`{"layout":"detailed"}`)
	s.Require().NoError(s.DB.Model(&effectors.RuleAction{}).Where("id = ?", action.ID).Update("params", action.Params).Error)
	s.apply(rules.Change{Kind: rules.ActionChanged, Rule: s.rule, Action: &action, ParamsChanged: true})
	s.Len(s.sched.backfills, 1)
	s.Equal(aliceEffect.Generation+2, s.effect("slack-user:UALICE").Generation)

	// A timing change alone doesn't redeliver.
	s.apply(rules.Change{Kind: rules.ActionChanged, Rule: s.rule, Action: &action})
	s.Equal(aliceEffect.Generation+2, s.effect("slack-user:UALICE").Generation)
}

// Disabling a rule locks it; an evaluation or backfill that starts meanwhile waits, then
// sees it disabled and writes nothing for it.
func (s *EngineSuite) TestEvaluationWaitsForADisableAndSkipsTheRule() {
	ctx := context.Background()
	s.Require().NoError(s.DB.Model(&effectors.Rule{}).Where("id = ?", s.rule.ID).Update("for_seconds", 0).Error)
	a := uuid.New()
	s.collect(a, "UALICE", "not-satisfied")

	tx := s.DB.Begin()
	defer tx.Rollback()
	s.Require().NoError(tx.Model(&effectors.Rule{}).Where("id = ?", s.rule.ID).Update("enabled", false).Error)
	_, err := s.engine.Apply(ctx, tx, rules.Change{Kind: rules.RuleDisabled, Rule: s.rule})
	s.Require().NoError(err)

	done := make(chan error, 2)
	go func() { done <- s.engine.EvaluateSubject(ctx, effectors.SourceEvidence, a) }()
	go func() { done <- s.engine.Backfill(ctx, s.rule.ID, nil) }()
	select {
	case err := <-done:
		s.Failf("an evaluation finished while the disable held the rule", "err: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	s.Require().NoError(tx.Commit().Error)
	for range 2 {
		select {
		case err := <-done:
			s.Require().NoError(err)
		case <-time.After(10 * time.Second):
			s.FailNow("evaluation still blocked after the disable committed")
		}
	}

	s.Zero(s.countRows(&effectors.RuleSubjectMatch{}), "no match written for a disabled rule")
	s.Zero(s.countRows(&effectors.EffectSubject{}), "no subject joined an effect of a disabled rule")
	s.Empty(s.sched.deliveries)
}

// A rule change's jobs (a backfill) are written to the outbox with the change, so a failed
// enqueue after commit only delays them.
func (s *EngineSuite) TestRuleChangeJobsAreWrittenToTheOutbox() {
	env, err := rules.NewEvidenceEnv(0)
	s.Require().NoError(err)
	failing := effects.NewEngine(s.DB, env, failingScheduler{}, 10*time.Minute, nil).WithClock(func() time.Time { return s.clock })
	var after rules.AfterCommit
	s.Require().NoError(s.DB.Transaction(func(tx *gorm.DB) error {
		var err error
		after, err = failing.Apply(context.Background(), tx, rules.Change{Kind: rules.RuleTriggerChanged, Rule: s.rule})
		return err
	}))
	s.Error(after(context.Background()))
	pending, err := engineJobs(s.DB, false)
	s.Require().NoError(err)
	s.Require().Len(pending, 1)
	s.Equal(effectors.DomainEventRuleBackfill, pending[0].Kind)
	s.Equal(s.rule.ID, pending[0].SubjectID)

	_, err = s.engine.Apply(context.Background(), s.DB, rules.Change{Kind: "nope", Rule: s.rule})
	s.Error(err)
}

// Only active and finished effects can be redelivered.
func (s *EngineSuite) TestRedeliver() {
	a := uuid.New()
	s.collect(a, "UALICE", "not-satisfied")
	s.evaluate(a)
	pending := s.effect("slack-user:UALICE")

	redeliver := func(id uuid.UUID) (*effectors.Effect, error) {
		var out *effectors.Effect
		err := s.DB.Transaction(func(tx *gorm.DB) error {
			var err error
			out, err = effects.NewMachine(tx, s.clock, &effects.Outcome{}).Redeliver(id)
			return err
		})
		return out, err
	}
	_, err := redeliver(pending.ID)
	s.ErrorIs(err, effects.ErrNotRedeliverable)
	_, err = redeliver(uuid.New())
	s.ErrorIs(err, effects.ErrEffectNotFound)

	s.at(10 * time.Minute)
	s.tick("slack-user:UALICE")
	e, err := redeliver(pending.ID)
	s.Require().NoError(err)
	s.Equal(int64(2), e.Generation)
	s.Equal(effects.TransitionRedelivered, s.effect("slack-user:UALICE").Transition)
	s.Equal(effectors.EffectStateActive, s.effect("slack-user:UALICE").State)
}

// A trigger change drops the subjects still inside `for`: a tick before the backfill reaches
// them must not enter (and deliver) a subject the new condition excludes. The backfill adds
// back the ones that still match, with the time they started matching.
func (s *EngineSuite) TestTriggerChangeDropsPendingSubjects() {
	a, b := uuid.New(), uuid.New()
	s.collect(a, "UALICE", "not-satisfied")
	s.collect(b, "UBOB", "not-satisfied")
	s.evaluate(a)
	s.evaluate(b)
	s.Equal(effectors.EffectStatePending, s.effect("slack-user:UALICE").State)
	s.Equal(effectors.EffectStatePending, s.effect("slack-user:UBOB").State)

	// Only Alice's stream matches the new condition.
	rule := s.rule
	rule.WhenExpr = `subject.status == "not-satisfied" && subject.labels["owner"] == "UALICE"`
	s.Require().NoError(s.DB.Model(&effectors.Rule{}).Where("id = ?", rule.ID).Update("when_expr", rule.WhenExpr).Error)
	s.apply(rules.Change{Kind: rules.RuleTriggerChanged, Rule: rule})
	s.Equal(effectors.EffectStateInactive, s.effect("slack-user:UBOB").State, "never delivered: inactive silently")
	s.Equal(effectors.EffectStateInactive, s.effect("slack-user:UALICE").State)

	// Ticks past `for`, before the backfill: nobody enters, nothing is delivered.
	s.at(11 * time.Minute)
	s.tick("slack-user:UBOB")
	s.tick("slack-user:UALICE")
	s.Zero(s.effect("slack-user:UBOB").Generation)
	s.Zero(s.effect("slack-user:UALICE").Generation)
	s.Empty(s.sched.deliveries)

	// The backfill adds Alice back; she has matched since t0, so she's past `for` already.
	s.Require().NoError(s.engine.Backfill(context.Background(), rule.ID, nil))
	alice := s.effect("slack-user:UALICE")
	s.Equal(effectors.EffectStateActive, alice.State)
	s.Equal(effects.TransitionActivated, alice.Transition)
	s.Equal(effectors.EffectStateInactive, s.effect("slack-user:UBOB").State)
	s.Zero(s.effect("slack-user:UBOB").Generation)
}

// A target change drops the action's subjects still inside `for` the same way; entered
// subjects stay until the backfill re-evaluates them.
func (s *EngineSuite) TestTargetChangeDropsPendingSubjects() {
	a, b := uuid.New(), uuid.New()
	s.collect(a, "UALICE", "not-satisfied")
	s.evaluate(a)
	s.at(10 * time.Minute)
	s.tick("slack-user:UALICE") // Alice's stream entered: active
	s.collect(b, "UBOB", "not-satisfied")
	s.evaluate(b) // Bob's stream is pending

	action := s.rule.Actions[0]
	target := `"slack-user:UTEAM"`
	action.TargetExpr = &target
	s.Require().NoError(s.DB.Model(&effectors.RuleAction{}).Where("id = ?", action.ID).Update("target_expr", target).Error)
	s.apply(rules.Change{Kind: rules.ActionChanged, Rule: s.rule, Action: &action, TargetChanged: true})
	s.Equal(effectors.EffectStateInactive, s.effect("slack-user:UBOB").State)
	s.Equal(effectors.EffectStateActive, s.effect("slack-user:UALICE").State, "an entered subject stays until re-evaluated")

	s.at(30 * time.Minute)
	s.tick("slack-user:UBOB")
	s.Zero(s.effect("slack-user:UBOB").Generation, "no activated delivery on the old target")
}
