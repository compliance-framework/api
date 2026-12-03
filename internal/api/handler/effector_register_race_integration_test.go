//go:build integration

package handler

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/compliance-framework/api/internal/service/effector"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/tests"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

// pauseAtFirstActionDelete pauses the next delete of effector actions, before it runs, until
// release is called. The test's cleanup releases it and removes the pause.
func (s *EffectorAgentApiSuite) pauseAtFirstActionDelete(name string) (reached <-chan struct{}, release func()) {
	paused, resume := make(chan struct{}), make(chan struct{})
	var fired atomic.Bool
	var released sync.Once
	s.Require().NoError(s.DB.Callback().Delete().Before("gorm:delete").Register(name, func(db *gorm.DB) {
		if db.Statement.Table != (effectors.EffectorAction{}).TableName() || !fired.CompareAndSwap(false, true) {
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

// waitLockedOrDone waits until a background call waits for a row lock (false), or finished
// without waiting (its result, true).
func waitLockedOrDone[T any](s *tests.IntegrationTestSuite, done <-chan T) (T, bool) {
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

func (s *EffectorAgentApiSuite) effectorRows(agentID uuid.UUID) (instances, actions int64) {
	s.Require().NoError(s.DB.Model(&effectors.AgentEffectorInstance{}).Where("agent_id = ?", agentID).Count(&instances).Error)
	s.Require().NoError(s.DB.Model(&effectors.EffectorAction{}).Where("agent_id = ?", agentID).Count(&actions).Error)
	return instances, actions
}

// The agent's delete starts while a registration holds its instance: the delete waits for
// the registration (both take the agent's row first) and then removes what it stored. Before,
// the delete took the actions the registration was about to rewrite and waited for the
// instance (40P01, a 500).
func (s *EffectorAgentApiSuite) TestAgentDeleteRacingRegistration() {
	ctx := context.Background()
	s.setBaseURL("https://agent.example", effectors.AgentEffectorReady)
	reg := notifyRegistration("https://agent.example")
	_, err := s.client.Effector.Register(ctx, s.instance, reg)
	s.Require().NoError(err)

	reached, release := s.pauseAtFirstActionDelete("test:register-vs-agent-delete")
	registered := make(chan error, 1)
	go func() {
		_, err := s.client.Effector.Register(ctx, s.instance, reg)
		registered <- err
	}()
	select {
	case <-reached:
	case <-time.After(10 * time.Second):
		s.FailNow("the registration never reached its action delete")
	}
	sent := sendAs(&s.IntegrationTestSuite, s.server, http.MethodDelete, "/api/admin/agents/"+s.agent.ID.String(), nil)
	s.Require().Nil(waitLockedOut(&s.IntegrationTestSuite, sent), "the delete waits for the registration")
	release()

	s.Require().NoError(<-registered, "the registration completes first")
	rec := <-sent
	s.Require().Equal(http.StatusNoContent, rec.Code, rec.Body.String())
	instances, actions := s.effectorRows(*s.agent.ID)
	s.Zero(instances)
	s.Zero(actions)
}

// A registration while the agent's delete holds the agent's row waits for it, then fails as
// for a deleted agent (401) and stores nothing for it, whether the instance registered
// before or is new.
func (s *EffectorAgentApiSuite) TestRegistrationRacingAgentDelete() {
	ctx := context.Background()
	for _, tc := range []struct {
		name  string
		known bool
	}{{"known instance", true}, {"new instance", false}} {
		s.Run(tc.name, func() {
			agent, client, srv := newEffectorAgentClient(&s.IntegrationTestSuite, s.server, "racing "+tc.name)
			defer srv.Close()
			s.Require().NoError(s.DB.Save(&effectors.AgentEffector{AgentID: *agent.ID, BaseURL: "https://agent.example", Status: effectors.AgentEffectorReady}).Error)
			instance := uuid.New()
			reg := notifyRegistration("https://agent.example")
			if tc.known {
				_, err := client.Effector.Register(ctx, instance, reg)
				s.Require().NoError(err)
			}

			del := lockAgentForDelete(&s.IntegrationTestSuite, *agent.ID)
			defer del.Rollback()
			registered := make(chan error, 1)
			go func() {
				_, err := client.Effector.Register(ctx, instance, reg)
				registered <- err
			}()
			_, finished := waitLockedOrDone(&s.IntegrationTestSuite, registered)
			s.Require().False(finished, "the registration waits for the agent's delete")
			s.Require().NoError(effector.DeleteAgentEffector(del, *agent.ID))
			finishAgentDelete(&s.IntegrationTestSuite, del, *agent.ID)

			err := <-registered
			s.Require().Error(err)
			s.Equal(http.StatusUnauthorized, apiStatus(err), err.Error())
			instances, actions := s.effectorRows(*agent.ID)
			s.Zero(instances)
			s.Zero(actions)
		})
	}
}
