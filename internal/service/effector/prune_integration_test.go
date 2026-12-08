//go:build integration

package effector

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// pauseKey marks the context of the call pauseAtActionDelete pauses.
type pauseKey struct{}

// pauseAtActionDelete pauses the first delete of effector actions made with a context
// carrying pauseKey, before it runs, until release is called. The test's cleanup releases it
// and removes the pause.
func (s *RegistrationSuite) pauseAtActionDelete(name string) (reached <-chan struct{}, release func()) {
	paused, resume := make(chan struct{}), make(chan struct{})
	var fired atomic.Bool
	var released sync.Once
	s.Require().NoError(s.DB.Callback().Delete().Before("gorm:delete").Register(name, func(db *gorm.DB) {
		if db.Statement.Table != (effectors.EffectorAction{}).TableName() || db.Statement.Context.Value(pauseKey{}) == nil ||
			!fired.CompareAndSwap(false, true) {
			return
		}
		close(paused)
		<-resume
	}))
	release = func() { released.Do(func() { close(resume) }) }
	s.T().Cleanup(func() {
		release()
		_ = s.DB.Callback().Delete().Remove(name)
	})
	return paused, release
}

func (s *RegistrationSuite) waitReached(reached <-chan struct{}) {
	select {
	case <-reached:
	case <-time.After(10 * time.Second):
		s.FailNow("the paused call never reached its action delete")
	}
}

// waitLockedOrDone waits until a background call waits for a row lock (false), or finished
// without waiting (its result, true).
func waitLockedOrDone[T any](s *RegistrationSuite, done <-chan T) (T, bool) {
	var out T
	finished := false
	s.Require().Eventually(func() bool {
		select {
		case out = <-done:
			finished = true
			return true
		default:
		}
		var waiting int64
		err := s.DB.Raw(`SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&waiting).Error
		return err == nil && waiting > 0
	}, 10*time.Second, 10*time.Millisecond)
	return out, finished
}

type pruned struct {
	n   int64
	err error
}

// registerStale registers the suite's instance and makes it last seen long ago.
func (s *RegistrationSuite) registerStale() {
	s.setBaseURL("https://agent.example", effectors.AgentEffectorReady)
	_, err := s.register(notifyRegistration("https://agent.example"))
	s.Require().NoError(err)
	s.Require().NoError(s.DB.Model(&effectors.AgentEffectorInstance{}).Where("agent_id = ? AND instance_id = ?", s.agent, s.instance).
		Updates(map[string]any{"registered_at": time.Now().Add(-30 * 24 * time.Hour), "heartbeat_at": nil}).Error)
}

func (s *RegistrationSuite) registrationRows() (instances, actions int64) {
	s.Require().NoError(s.DB.Model(&effectors.AgentEffectorInstance{}).Where("agent_id = ? AND instance_id = ?", s.agent, s.instance).Count(&instances).Error)
	s.Require().NoError(s.DB.Model(&effectors.EffectorAction{}).Where("agent_id = ? AND instance_id = ?", s.agent, s.instance).Count(&actions).Error)
	return instances, actions
}

func (s *RegistrationSuite) prune() <-chan pruned {
	out := make(chan pruned, 1)
	go func() {
		n, err := PruneInstances(context.Background(), s.DB, time.Now().Add(-7*24*time.Hour))
		out <- pruned{n, err}
	}()
	return out
}

// A stale instance re-registering while the prune runs: the prune skips it rather than
// waiting for it, and the registration keeps it. Before, the prune deleted its actions and
// waited for it, and the registration then deadlocked with it rewriting them (40P01).
func (s *RegistrationSuite) TestPruneSkipsAnInstanceBeingRegistered() {
	s.registerStale()
	reached, release := s.pauseAtActionDelete("test:prune-skips-registration")
	registered := make(chan error, 1)
	go func() {
		_, err := s.svc.Register(context.WithValue(context.Background(), pauseKey{}, true), s.agent, nil, s.instance, notifyRegistration("https://agent.example"))
		registered <- err
	}()
	s.waitReached(reached)

	res, finished := waitLockedOrDone(s, s.prune())
	s.Require().True(finished, "the prune doesn't wait for the registration")
	s.Require().NoError(res.err)
	s.Zero(res.n)
	release()
	s.Require().NoError(<-registered)

	instances, actions := s.registrationRows()
	s.Equal(int64(1), instances)
	s.Equal(int64(1), actions)
}

// A registration of an instance the prune has locked waits for the prune, then registers the
// instance again. Before, it committed between the prune's read and its deletes, which then
// deleted the fresh registration.
func (s *RegistrationSuite) TestRegistrationRacingPrune() {
	s.registerStale()
	reached, release := s.pauseAtActionDelete("test:registration-waits-for-prune")
	done := make(chan pruned, 1)
	go func() {
		n, err := PruneInstances(context.WithValue(context.Background(), pauseKey{}, true), s.DB, time.Now().Add(-7*24*time.Hour))
		done <- pruned{n, err}
	}()
	s.waitReached(reached)

	registered := make(chan error, 1)
	go func() {
		_, err := s.register(notifyRegistration("https://agent.example"))
		registered <- err
	}()
	regErr, finished := waitLockedOrDone(s, registered)
	release()
	res := <-done
	s.Require().NoError(res.err)
	s.Equal(int64(1), res.n)
	if !finished {
		regErr = <-registered
	}
	s.Require().NoError(regErr)

	instances, actions := s.registrationRows()
	s.Equal(int64(1), instances, "the registration survives the prune")
	s.Equal(int64(1), actions)
}

// The agent's delete while the prune holds one of its stale instances: the delete waits for
// the instance before touching its actions, so the prune completes and then the delete.
// Before, the delete took the actions first and the prune deadlocked with it (40P01).
func (s *RegistrationSuite) TestPruneRacingAgentDelete() {
	s.registerStale()
	reached, release := s.pauseAtActionDelete("test:prune-vs-agent-delete")
	done := make(chan pruned, 1)
	go func() {
		n, err := PruneInstances(context.WithValue(context.Background(), pauseKey{}, true), s.DB, time.Now().Add(-7*24*time.Hour))
		done <- pruned{n, err}
	}()
	s.waitReached(reached)

	deletePID, deleted := s.inTx(func(tx *gorm.DB) error {
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&relational.Agent{}, "id = ?", s.agent).Error; err != nil {
			return err
		}
		return DeleteAgentEffector(tx, s.agent)
	})
	s.waitBlocked(<-deletePID)
	release()

	res := <-done
	s.Require().NoError(res.err, "the prune completes")
	s.Equal(int64(1), res.n)
	s.Require().NoError(<-deleted, "the agent delete completes")
	instances, actions := s.registrationRows()
	s.Zero(instances)
	s.Zero(actions)
}
