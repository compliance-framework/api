//go:build integration

package effects_test

import (
	"time"

	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

// reconcileIn runs ReconcileSubject for the rule's action in its own transaction, in the
// background: it sends the transaction's backend pid, then the transaction's result.
func (s *EngineSuite) reconcileIn(subject uuid.UUID, targets []string, since time.Time) (<-chan int, <-chan error) {
	pid, done := make(chan int, 1), make(chan error, 1)
	rule, action, now := s.rule, s.rule.Actions[0], s.clock
	go func() {
		done <- s.DB.Transaction(func(tx *gorm.DB) error {
			var p int
			if err := tx.Raw(`SELECT pg_backend_pid()`).Scan(&p).Error; err != nil {
				pid <- 0
				return err
			}
			pid <- p
			return effects.NewMachine(tx, now, &effects.Outcome{}).ReconcileSubject(&rule, &action, subject, targets, since)
		})
	}()
	return pid, done
}

// waitBlocked waits until the backend waits for a lock.
func (s *EngineSuite) waitBlocked(pid int) {
	s.Require().NotZero(pid)
	s.Require().Eventually(func() bool {
		var waiting bool
		err := s.DB.Raw(`SELECT COALESCE(wait_event_type = 'Lock', false) FROM pg_stat_activity WHERE pid = ?`, pid).Scan(&waiting).Error
		return err == nil && waiting
	}, 10*time.Second, 10*time.Millisecond)
}

func (s *EngineSuite) subjectsOf(target string) []uuid.UUID {
	var ids []uuid.UUID
	s.Require().NoError(s.DB.Model(&effectors.EffectSubject{}).Where("effect_id = ?", s.effect(target).ID).
		Order("subject_id").Pluck("subject_id", &ids).Error)
	return ids
}

// Subject A joins [U1, U2] while subject B, in both, now resolves to [U2] only. Without one
// lock order A holds U1's effect and waits for U2's while B holds U2's and waits for U1's
// (40P01, one transaction aborted). A third transaction holding U2's effect (a tick) lines
// them up: B queues for it first, then A, then the tick ends.
func (s *EngineSuite) TestConcurrentReconcilesDontDeadlock() {
	const u1, u2 = "slack-user:U1", "slack-user:U2"
	since := s.clock.Add(-time.Hour)
	a, b := uuid.New(), uuid.New()
	_, done := s.reconcileIn(b, []string{u1, u2}, since)
	s.Require().NoError(<-done)

	tick := s.DB.Begin()
	defer tick.Rollback()
	var held []uuid.UUID
	s.Require().NoError(tick.Raw(`SELECT id FROM ccf_effects WHERE id = ? FOR UPDATE`, s.effect(u2).ID).Scan(&held).Error)
	s.Require().Len(held, 1)

	pidB, doneB := s.reconcileIn(b, []string{u2}, since)
	s.waitBlocked(<-pidB)
	pidA, doneA := s.reconcileIn(a, []string{u1, u2}, since)
	s.waitBlocked(<-pidA)
	s.Require().NoError(tick.Rollback().Error)

	s.Require().NoError(<-doneB, "B completes")
	s.Require().NoError(<-doneA, "A completes")
	s.Equal([]uuid.UUID{a}, s.subjectsOf(u1), "B left U1, A joined it")
	s.ElementsMatch([]uuid.UUID{a, b}, s.subjectsOf(u2))
}
