//go:build integration

package effects

import (
	"context"
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/tests"
	"github.com/google/uuid"
	"github.com/stretchr/testify/suite"
	"gorm.io/datatypes"
)

func TestPruneIntegration(t *testing.T) {
	suite.Run(t, new(PruneSuite))
}

type PruneSuite struct {
	tests.IntegrationTestSuite
}

func (s *PruneSuite) SetupTest() {
	s.Require().NoError(s.Migrator.Refresh())
}

func (s *PruneSuite) TestRetention() {
	agent, err := s.CreateAgent("a")
	s.Require().NoError(err)
	now := time.Now().UTC()
	old := now.Add(-25 * time.Hour)
	target := "slack-user:UA"
	mk := func(name string) effectors.Rule {
		r := effectors.Rule{Name: name, Source: effectors.SourceEvidence, Kind: effectors.RuleKindState, WhenExpr: "true", Enabled: true,
			Actions: []effectors.RuleAction{{AgentID: *agent.ID, EffectorAction: "n", TargetIdentity: &target}, {AgentID: *agent.ID, EffectorAction: "m", TargetIdentity: &target}}}
		s.Require().NoError(s.DB.Create(&r).Error)
		return r
	}
	live, deletedOld, deletedNew := mk("live"), mk("deleted-old"), mk("deleted-new")
	effect := func(r effectors.Rule, a int) effectors.Effect {
		e := effectors.Effect{RuleID: r.ID, RuleActionID: r.Actions[a].ID, AgentID: *agent.ID, EffectorAction: r.Actions[a].EffectorAction, TargetIdentity: target, State: effectors.EffectStateInactive}
		s.Require().NoError(s.DB.Create(&e).Error)
		return e
	}
	liveEffect := effect(live, 0)
	removedActionEffect := effect(live, 1)
	effect(deletedOld, 0)
	keptEffect := effect(deletedNew, 0)

	s.Require().NoError(s.DB.Model(&effectors.Rule{}).Where("id = ?", deletedOld.ID).Update("deleted_at", old).Error)
	s.Require().NoError(s.DB.Model(&effectors.Rule{}).Where("id = ?", deletedNew.ID).Update("deleted_at", now).Error)
	s.Require().NoError(s.DB.Model(&effectors.RuleAction{}).Where("id = ?", live.Actions[1].ID).Update("deleted_at", old).Error)

	s.Require().NoError(s.DB.Create(&[]effectors.EffectHistory{
		{EffectID: liveEffect.ID, Generation: 1, Transition: "activated", State: "active", Entered: datatypes.NewJSONSlice([]string{}), Left: datatypes.NewJSONSlice([]string{}), At: old},
		{EffectID: liveEffect.ID, Generation: 2, Transition: "cleared", State: "inactive", Entered: datatypes.NewJSONSlice([]string{}), Left: datatypes.NewJSONSlice([]string{}), At: now},
	}).Error)
	s.Require().NoError(s.DB.Create(&[]effectors.EffectDelivery{
		{EffectID: liveEffect.ID, Generation: 1, WebhookID: "a", Attempt: 1, At: old},
		{EffectID: liveEffect.ID, Generation: 2, WebhookID: "b", Attempt: 1, At: now},
	}).Error)
	processedOld, processedNew := old, now
	s.Require().NoError(s.DB.Create(&[]effectors.DomainEvent{
		{Source: "evidence", Kind: "subject-changed", SubjectID: uuid.New(), OccurredAt: old, ProcessedAt: &processedOld},
		{Source: "evidence", Kind: "subject-changed", SubjectID: uuid.New(), OccurredAt: now, ProcessedAt: &processedNew},
		{Source: "evidence", Kind: "subject-changed", SubjectID: uuid.New(), OccurredAt: old},
	}).Error)

	res, err := Prune(context.Background(), s.DB, now.Add(-Retention))
	s.Require().NoError(err)
	s.Equal(PruneResult{History: 1, Deliveries: 1, DomainEvents: 1, Rules: 1, RuleActions: 3}, res)

	count := func(model any, where string, args ...any) int64 {
		var n int64
		s.Require().NoError(s.DB.Unscoped().Model(model).Where(where, args...).Count(&n).Error)
		return n
	}
	s.Equal(int64(1), count(&effectors.EffectHistory{}, "true"))
	s.Equal(int64(1), count(&effectors.EffectDelivery{}, "true"))
	s.Equal(int64(2), count(&effectors.DomainEvent{}, "true"))
	s.Equal(int64(2), count(&effectors.Rule{}, "true"), "live and recently deleted rules stay")
	s.Equal(int64(1), count(&effectors.Effect{}, "id = ?", liveEffect.ID))
	s.Equal(int64(0), count(&effectors.Effect{}, "id = ?", removedActionEffect.ID))
	s.Equal(int64(1), count(&effectors.Effect{}, "id = ?", keptEffect.ID))
	s.Equal(int64(3), count(&effectors.RuleAction{}, "true"))
}

// Inactive effects the agent no longer holds are pruned once old; held ones (a clear not
// applied yet) are kept, with the deleted rule and action they belong to.
func (s *PruneSuite) TestInactiveAndHeldEffects() {
	agent, err := s.CreateAgent("a")
	s.Require().NoError(err)
	now := time.Now().UTC()
	old := now.Add(-25 * time.Hour)
	mk := func(name string) effectors.Rule {
		target := "slack-user:UA"
		r := effectors.Rule{Name: name, Source: effectors.SourceEvidence, Kind: effectors.RuleKindState, WhenExpr: "true", Enabled: true,
			Actions: []effectors.RuleAction{{AgentID: *agent.ID, EffectorAction: "n", TargetIdentity: &target}}}
		s.Require().NoError(s.DB.Create(&r).Error)
		return r
	}
	live, deleted := mk("live"), mk("deleted")
	effect := func(r effectors.Rule, target, state string, held bool, updated time.Time) effectors.Effect {
		e := effectors.Effect{RuleID: r.ID, RuleActionID: r.Actions[0].ID, AgentID: *agent.ID, EffectorAction: "n",
			TargetIdentity: target, State: state, Held: held}
		s.Require().NoError(s.DB.Create(&e).Error)
		s.Require().NoError(s.DB.Model(&effectors.Effect{}).Where("id = ?", e.ID).UpdateColumn("updated_at", updated).Error)
		return e
	}
	clearedApplied := effect(live, "slack-user:U1", effectors.EffectStateInactive, false, old)
	clearedHeld := effect(live, "slack-user:U2", effectors.EffectStateInactive, true, old)
	clearedRecent := effect(live, "slack-user:U3", effectors.EffectStateInactive, false, now)
	active := effect(live, "slack-user:U4", effectors.EffectStateActive, true, old)
	removedHeld := effect(deleted, "slack-user:U5", effectors.EffectStateInactive, true, old)

	s.Require().NoError(s.DB.Model(&effectors.RuleAction{}).Where("rule_id = ?", deleted.ID).Update("deleted_at", old).Error)
	s.Require().NoError(s.DB.Model(&effectors.Rule{}).Where("id = ?", deleted.ID).Update("deleted_at", old).Error)

	res, err := Prune(context.Background(), s.DB, now.Add(-Retention))
	s.Require().NoError(err)
	s.Equal(int64(1), res.Effects)
	s.Zero(res.Rules, "a rule with a held removed effect stays")
	s.Zero(res.RuleActions)

	exists := func(id uuid.UUID) bool {
		var n int64
		s.Require().NoError(s.DB.Model(&effectors.Effect{}).Where("id = ?", id).Count(&n).Error)
		return n == 1
	}
	s.False(exists(clearedApplied.ID), "an old applied clear is pruned")
	s.True(exists(clearedHeld.ID), "a clear not applied yet is held")
	s.True(exists(clearedRecent.ID))
	s.True(exists(active.ID))
	s.True(exists(removedHeld.ID), "a removed effect not applied yet is held")

	// Once the agent applies it, the effect, its action and rule go.
	s.Require().NoError(s.DB.Model(&effectors.Effect{}).Where("id = ?", removedHeld.ID).UpdateColumn("held", false).Error)
	res, err = Prune(context.Background(), s.DB, now.Add(-Retention))
	s.Require().NoError(err)
	s.Equal(int64(1), res.Rules)
	s.Equal(int64(1), res.RuleActions)
	s.False(exists(removedHeld.ID))
}

// An effect someone has locked (an evaluation joining it, a rule change clearing it) is
// skipped rather than waited for: waiting while holding the rows already deleted could
// deadlock with a transaction locking several effects. A later run prunes it.
func (s *PruneSuite) TestPruneSkipsLockedEffects() {
	agent, err := s.CreateAgent("a")
	s.Require().NoError(err)
	now := time.Now().UTC()
	target := "slack-user:UA"
	rule := effectors.Rule{Name: "r", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState, WhenExpr: "true", Enabled: true,
		Actions: []effectors.RuleAction{{AgentID: *agent.ID, EffectorAction: "n", TargetIdentity: &target}}}
	s.Require().NoError(s.DB.Create(&rule).Error)
	var ids []uuid.UUID
	for _, t := range []string{"slack-user:U1", "slack-user:U2"} {
		e := effectors.Effect{RuleID: rule.ID, RuleActionID: rule.Actions[0].ID, AgentID: *agent.ID, EffectorAction: "n", TargetIdentity: t, State: effectors.EffectStateInactive}
		s.Require().NoError(s.DB.Create(&e).Error)
		s.Require().NoError(s.DB.Model(&effectors.Effect{}).Where("id = ?", e.ID).UpdateColumn("updated_at", now.Add(-25*time.Hour)).Error)
		ids = append(ids, e.ID)
	}

	locker := s.DB.Begin()
	defer locker.Rollback()
	var locked []uuid.UUID
	s.Require().NoError(locker.Raw(`SELECT id FROM ccf_effects WHERE id = ? FOR UPDATE`, ids[0]).Scan(&locked).Error)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := Prune(ctx, s.DB, now.Add(-Retention))
	s.Require().NoError(err, "prune doesn't wait for the locked effect")
	s.Equal(int64(1), res.Effects)
	s.Require().NoError(locker.Rollback().Error)

	res, err = Prune(context.Background(), s.DB, now.Add(-Retention))
	s.Require().NoError(err)
	s.Equal(int64(1), res.Effects, "the skipped effect goes on the next run")
}
