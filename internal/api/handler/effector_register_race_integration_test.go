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

// A registration of agent B (which updates B's rule actions) racing the confirmed delete of
// agent A, whose rules B also has actions on, doesn't deadlock: both take the rule actions in
// id order. Rules "a-first" and "z-second" have actions on A and B, and B's action of
// z-second is stored first, so B's scan order and A's rule-by-rule name order cross.
func (s *EffectorAgentApiSuite) TestRegistrationRacingOtherAgentDelete() {
	ctx := context.Background()
	s.setBaseURL("https://agent.example", effectors.AgentEffectorReady)
	reg := notifyRegistration("https://agent.example")
	_, err := s.client.Effector.Register(ctx, s.instance, reg)
	s.Require().NoError(err)

	doomed, err := s.CreateAgent("doomed")
	s.Require().NoError(err)
	second := seedRule(&s.IntegrationTestSuite, "z-second", *doomed.ID, *s.agent.ID)
	first := seedRule(&s.IntegrationTestSuite, "a-first", *doomed.ID, *s.agent.ID)
	// B's actions are degraded, so the registration sets both ok.
	s.Require().NoError(s.DB.Model(&effectors.RuleAction{}).Where("agent_id = ?", *s.agent.ID).
		Update("status", effectors.RuleActionStatusDegraded).Error)

	// Holding a-first's action on B stops the delete there; the registration then runs
	// until it waits too.
	hold := s.DB.Begin()
	defer hold.Rollback()
	s.Require().NoError(hold.Exec(`SELECT id FROM ccf_rule_actions WHERE id = ? FOR UPDATE`, first.Actions[1].ID).Error)
	delAgent := sendAs(&s.IntegrationTestSuite, s.server, http.MethodDelete, "/api/admin/agents/"+doomed.ID.String()+"?confirm=delete-rules", nil)
	s.Require().Nil(waitLockedOut(&s.IntegrationTestSuite, delAgent), "the delete waits for a-first's action on B")
	registered := make(chan error, 1)
	go func() {
		_, err := s.client.Effector.Register(ctx, s.instance, reg)
		registered <- err
	}()
	waitLockWaiters(&s.IntegrationTestSuite, 2)
	s.Require().NoError(hold.Rollback().Error)

	rec := <-delAgent
	s.Equal(http.StatusNoContent, rec.Code, rec.Body.String())
	s.NoError(<-registered)
	var live int64
	s.Require().NoError(s.DB.Model(&effectors.Rule{}).Where("id IN ?", []uuid.UUID{first.ID, second.ID}).Count(&live).Error)
	s.Zero(live, "both rules used the deleted agent")
}
