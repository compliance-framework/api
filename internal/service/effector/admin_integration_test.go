//go:build integration

package effector

import (
	"time"

	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

// inTx runs f in its own transaction in the background: it sends the transaction's backend
// pid, then its result.
func (s *RegistrationSuite) inTx(f func(tx *gorm.DB) error) (<-chan int, <-chan error) {
	pid, done := make(chan int, 1), make(chan error, 1)
	go func() {
		done <- s.DB.Transaction(func(tx *gorm.DB) error {
			var p int
			if err := tx.Raw(`SELECT pg_backend_pid()`).Scan(&p).Error; err != nil {
				pid <- 0
				return err
			}
			pid <- p
			return f(tx)
		})
	}()
	return pid, done
}

// waitBlocked waits until the backend waits for a lock.
func (s *RegistrationSuite) waitBlocked(pid int) {
	s.Require().NotZero(pid)
	s.Require().Eventually(func() bool {
		var waiting bool
		err := s.DB.Raw(`SELECT COALESCE(wait_event_type = 'Lock', false) FROM pg_stat_activity WHERE pid = ?`, pid).Scan(&waiting).Error
		return err == nil && waiting
	}, 10*time.Second, 10*time.Millisecond)
}

// Deleting an agent drops its effects in id order, the order a rule change clears a rule's
// effects in. A rule whose action on the agent was removed (not locked by the agent delete)
// is disabled meanwhile: its Clear waits for an effect a third transaction holds, and the
// delete, taking the effects in scan order, used to hold the other one and wait for the
// same row (40P01 once the third ended).
func (s *RegistrationSuite) TestDeleteAgentEffectorLocksEffectsInIDOrder() {
	target := "slack-user:UA"
	rule := effectors.Rule{Name: "r", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState, WhenExpr: "true", Enabled: true,
		Actions: []effectors.RuleAction{{AgentID: s.agent, EffectorAction: "notify-owner", TargetIdentity: &target}}}
	s.Require().NoError(s.DB.Create(&rule).Error)
	action := rule.Actions[0]
	// first is scanned first but has the larger id; Clear locks second first.
	first := effectors.Effect{ID: uuid.MustParse("ffffffff-ffff-4fff-bfff-ffffffffffff"), RuleID: rule.ID, RuleActionID: action.ID, AgentID: s.agent, EffectorAction: "notify-owner", TargetIdentity: "slack-user:UA", State: effectors.EffectStateInactive}
	second := effectors.Effect{ID: uuid.MustParse("00000000-0000-4000-8000-000000000001"), RuleID: rule.ID, RuleActionID: action.ID, AgentID: s.agent, EffectorAction: "notify-owner", TargetIdentity: "slack-user:UB", State: effectors.EffectStateInactive}
	s.Require().NoError(s.DB.Create(&first).Error)
	s.Require().NoError(s.DB.Create(&second).Error)
	s.Require().NoError(s.DB.Model(&effectors.RuleAction{}).Where("id = ?", action.ID).Update("deleted_at", time.Now()).Error)

	locker := s.DB.Begin()
	defer locker.Rollback()
	var held []uuid.UUID
	s.Require().NoError(locker.Raw(`SELECT id FROM ccf_effects WHERE id = ? FOR UPDATE`, second.ID).Scan(&held).Error)

	clearPID, cleared := s.inTx(func(tx *gorm.DB) error {
		return effects.NewMachine(tx, time.Now(), &effects.Outcome{}).Clear([]uuid.UUID{first.ID, second.ID}, effects.TransitionDisabled)
	})
	s.waitBlocked(<-clearPID)
	deletePID, deleted := s.inTx(func(tx *gorm.DB) error { return DeleteAgentEffector(tx, s.agent) })
	s.waitBlocked(<-deletePID)
	s.Require().NoError(locker.Rollback().Error)

	s.Require().NoError(<-cleared, "the rule change completes")
	s.Require().NoError(<-deleted, "the agent delete completes")
	var n int64
	s.Require().NoError(s.DB.Model(&effectors.Effect{}).Where("agent_id = ?", s.agent).Count(&n).Error)
	s.Zero(n)
}
