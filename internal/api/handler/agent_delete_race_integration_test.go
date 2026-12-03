//go:build integration

package handler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/compliance-framework/api/internal/api"
	"github.com/compliance-framework/api/internal/service/effector"
	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/tests"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// sendAs sends an authenticated user request to server in the background (the body, when
// not nil, as JSON).
func sendAs(s *tests.IntegrationTestSuite, server *api.Server, method, path string, body any) <-chan *httptest.ResponseRecorder {
	token, err := s.GetAuthToken()
	s.Require().NoError(err)
	var raw []byte
	if body != nil {
		raw, err = json.Marshal(body)
		s.Require().NoError(err)
	}
	out := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		req := httptest.NewRequest(method, path, bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+*token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		server.E().ServeHTTP(rec, req)
		out <- rec
	}()
	return out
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

// waitLockedOut waits until a request sent with sendAs waits for a row lock, and returns
// nil; or returns its response when it finished without waiting.
func waitLockedOut(s *tests.IntegrationTestSuite, sent <-chan *httptest.ResponseRecorder) *httptest.ResponseRecorder {
	done, _ := waitLockedOrDone(s, sent)
	return done
}

// lockAgentForDelete starts the agent's delete as DeleteAgent does: it locks the agent's row
// in a transaction the caller commits or rolls back.
func lockAgentForDelete(s *tests.IntegrationTestSuite, id uuid.UUID) *gorm.DB {
	tx := s.DB.Begin()
	s.Require().NoError(tx.Error)
	s.Require().NoError(tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&relational.Agent{}, "id = ?", id).Error)
	return tx
}

// finishAgentDelete deactivates and soft-deletes the agent locked by lockAgentForDelete, and
// commits.
func finishAgentDelete(s *tests.IntegrationTestSuite, tx *gorm.DB, id uuid.UUID) {
	s.Require().NoError(tx.Model(&relational.Agent{}).Where("id = ?", id).Update("is_active", false).Error)
	s.Require().NoError(tx.Delete(&relational.Agent{}, "id = ?", id).Error)
	s.Require().NoError(tx.Commit().Error)
}

// A rule save validates its agent, then the agent's delete commits: the save waits for the
// delete's lock on the agent, finds it gone (422, as for an unknown agent) and saves nothing.
func (suite *RulesApiIntegrationSuite) TestRuleSaveRacingAgentDelete() {
	del := lockAgentForDelete(&suite.IntegrationTestSuite, *suite.agent.ID)
	defer del.Rollback()

	sent := sendAs(&suite.IntegrationTestSuite, suite.server, http.MethodPost, "/api/rules", suite.validRule())
	suite.Require().Nil(waitLockedOut(&suite.IntegrationTestSuite, sent), "the save waits for the agent's row")
	finishAgentDelete(&suite.IntegrationTestSuite, del, *suite.agent.ID)

	rec := <-sent
	suite.Require().Equal(http.StatusUnprocessableEntity, rec.Code, rec.Body.String())
	errs := suite.errorsOf(rec)
	suite.Contains(errs["actions[0].effector.agent"], "no agent with ID "+suite.agent.ID.String())
	suite.Contains(errs["actions[1].effector.agent"], "no agent with ID "+suite.agent.ID.String())
	var count int64
	suite.Require().NoError(suite.DB.Model(&effectors.Rule{}).Count(&count).Error)
	suite.Zero(count)
	suite.Require().NoError(suite.DB.Model(&effectors.RuleAction{}).Count(&count).Error)
	suite.Zero(count)
	suite.Empty(suite.lifecycle.kinds())
}

// An action save (create, or repoint) racing its agent's delete fails the same way and
// leaves the rule's actions as they were.
func (suite *RulesApiIntegrationSuite) TestActionSaveRacingAgentDelete() {
	rule := suite.createRule()
	suite.lifecycle.reset()
	var before []effectors.RuleAction
	suite.Require().NoError(suite.DB.Where("rule_id = ?", rule.ID).Order("id").Find(&before).Error)
	base := "/api/rules/" + rule.ID.String() + "/actions"

	for _, save := range []struct{ method, path string }{
		{http.MethodPost, base},
		{http.MethodPut, base + "/" + rule.Actions[1].ID.String()},
	} {
		suite.Run(save.method, func() {
			other := suite.registerAgent("other-"+save.method, time.Now())
			action := ruleAction(suite.validRule(), 1)
			action["effector"] = map[string]any{"agent": other.ID.String(), "action": "notify-owner"}
			del := lockAgentForDelete(&suite.IntegrationTestSuite, *other.ID)
			defer del.Rollback()

			sent := sendAs(&suite.IntegrationTestSuite, suite.server, save.method, save.path, action)
			suite.Require().Nil(waitLockedOut(&suite.IntegrationTestSuite, sent), "the save waits for the agent's row")
			finishAgentDelete(&suite.IntegrationTestSuite, del, *other.ID)

			rec := <-sent
			suite.Require().Equal(http.StatusUnprocessableEntity, rec.Code, rec.Body.String())
			suite.Contains(suite.errorsOf(rec)["effector.agent"], "no agent with ID "+other.ID.String())
		})
	}
	var after []effectors.RuleAction
	suite.Require().NoError(suite.DB.Where("rule_id = ?", rule.ID).Order("id").Find(&after).Error)
	suite.Require().Len(after, len(before))
	for i := range after {
		suite.Equal(before[i].AgentID, after[i].AgentID)
		suite.Equal(before[i].TargetIdentity, after[i].TargetIdentity)
	}
	suite.Empty(suite.lifecycle.kinds())
}

// A rule saved for the agent commits while the agent's delete waits for its row: the delete
// lists the rule and refuses without confirm (409), so no rule is left on a deleted agent.
func (s *EffectorAdminApiSuite) TestDeleteAgentRacingRuleSave() {
	agent, err := s.CreateAgent("racing")
	s.Require().NoError(err)

	save := s.DB.Begin()
	defer save.Rollback()
	s.Require().NoError(save.Clauses(clause.Locking{Strength: "SHARE"}).First(&relational.Agent{}, "id = ?", *agent.ID).Error)
	target := "slack-user:UA"
	rule := effectors.Rule{Name: "saved meanwhile", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState, WhenExpr: "true", Enabled: true,
		Actions: []effectors.RuleAction{{AgentID: *agent.ID, EffectorAction: "notify-owner", TargetIdentity: &target, Status: effectors.RuleActionStatusOK}}}
	s.Require().NoError(save.Create(&rule).Error)

	sent := sendAs(&s.IntegrationTestSuite, s.server, http.MethodDelete, "/api/admin/agents/"+agent.ID.String(), nil)
	s.Require().Nil(waitLockedOut(&s.IntegrationTestSuite, sent), "the delete waits for the save")
	s.Require().NoError(save.Commit().Error)

	rec := <-sent
	s.Require().Equal(http.StatusConflict, rec.Code, rec.Body.String())
	var body struct {
		Errors struct {
			Rules []effector.RuleRef `json:"rules"`
		} `json:"errors"`
	}
	s.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &body))
	s.Equal([]effector.RuleRef{{ID: rule.ID, Name: "saved meanwhile"}}, body.Errors.Rules)
	var kept relational.Agent
	s.Require().NoError(s.DB.First(&kept, "id = ?", agent.ID).Error, "the 409 rolls the delete back")
	s.True(kept.IsActive)
}

// Setting an agent's base URL or asking for a resync while the agent's delete runs waits for
// the delete (both share-lock the agent's row in their transaction), then answers 404: no
// effector row is re-created for the deleted agent and no verification is enqueued.
func (s *EffectorAdminApiSuite) TestEffectorWritesRacingAgentDelete() {
	for _, write := range []struct {
		name, method, suffix string
		body                 any
	}{
		{"base url", http.MethodPut, "/effector", map[string]any{"base-url": "https://new.example"}},
		{"resync", http.MethodPost, "/effector/resync", nil},
	} {
		s.Run(write.name, func() {
			agent, err := s.CreateAgent("deleted-meanwhile-" + write.method)
			s.Require().NoError(err)
			s.Require().NoError(s.DB.Create(&effectors.AgentEffector{AgentID: *agent.ID, BaseURL: "https://old.example", Status: effectors.AgentEffectorReady}).Error)
			s.jobs.reset()

			// The delete as DeleteAgent runs it: the agent's row, then its effector side.
			del := lockAgentForDelete(&s.IntegrationTestSuite, *agent.ID)
			defer del.Rollback()
			s.Require().NoError(effector.DeleteAgentEffector(del, *agent.ID))

			sent := sendAs(&s.IntegrationTestSuite, s.server, write.method, "/api/admin/agents/"+agent.ID.String()+write.suffix, write.body)
			s.Require().Nil(waitLockedOut(&s.IntegrationTestSuite, sent), "the write waits for the delete")
			finishAgentDelete(&s.IntegrationTestSuite, del, *agent.ID)

			rec := <-sent
			s.Equal(http.StatusNotFound, rec.Code, rec.Body.String())
			var rows int64
			s.Require().NoError(s.DB.Model(&effectors.AgentEffector{}).Where("agent_id = ?", agent.ID).Count(&rows).Error)
			s.Zero(rows, "no effector row for the deleted agent")
			s.Zero(s.jobs.verifyCount(), "no verification for the deleted agent")
		})
	}
}

// waitLockWaiters waits until at least n backends of the test database wait for a lock.
func waitLockWaiters(s *tests.IntegrationTestSuite, n int64) {
	s.Require().Eventually(func() bool {
		var waiting int64
		err := s.DB.Raw(`SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&waiting).Error
		return err == nil && waiting >= n
	}, 10*time.Second, 10*time.Millisecond)
}

// A confirmed agent delete running while a rule's only action on the agent is deleted keeps
// the rule: the action delete commits first (the agent delete waits for it) and the rule no
// longer uses the agent, so its action and effect on another agent are left as they were.
func (s *EffectorAdminApiSuite) TestDeleteAgentRacingActionDelete() {
	doomed, err := s.CreateAgent("doomed")
	s.Require().NoError(err)
	other, err := s.CreateAgent("other")
	s.Require().NoError(err)
	rule := seedRule(&s.IntegrationTestSuite, "uses doomed through one action", *doomed.ID, *other.ID)
	onDoomed := activeEffect(&s.IntegrationTestSuite, rule, rule.Actions[0])
	onOther := activeEffect(&s.IntegrationTestSuite, rule, rule.Actions[1])

	// Holding the doomed action's effect stops the action delete in its Clear, after it took
	// its locks and soft-deleted the action.
	hold := s.DB.Begin()
	defer hold.Rollback()
	s.Require().NoError(hold.Clauses(clause.Locking{Strength: "UPDATE"}).First(&effectors.Effect{}, "id = ?", onDoomed.ID).Error)
	delAction := sendAs(&s.IntegrationTestSuite, s.server, http.MethodDelete, "/api/rules/"+rule.ID.String()+"/actions/"+rule.Actions[0].ID.String(), nil)
	s.Require().Nil(waitLockedOut(&s.IntegrationTestSuite, delAction), "the action delete waits in its Clear")
	delAgent := sendAs(&s.IntegrationTestSuite, s.server, http.MethodDelete, "/api/admin/agents/"+doomed.ID.String()+"?confirm=delete-rules", nil)
	waitLockWaiters(&s.IntegrationTestSuite, 2)
	s.Require().NoError(hold.Rollback().Error)

	rec := <-delAction
	s.Require().Equal(http.StatusNoContent, rec.Code, rec.Body.String())
	rec = <-delAgent
	s.Require().Equal(http.StatusNoContent, rec.Code, rec.Body.String())
	var kept effectors.Rule
	s.Require().NoError(s.DB.Preload("Actions").First(&kept, "id = ?", rule.ID).Error, "the rule no longer used the agent")
	s.Require().Len(kept.Actions, 1)
	s.Equal(*other.ID, kept.Actions[0].AgentID)
	var effect effectors.Effect
	s.Require().NoError(s.DB.First(&effect, "id = ?", onOther.ID).Error)
	s.Equal(effectors.EffectStateActive, effect.State)
	s.Equal(int64(1), effect.Generation)
	var gone relational.Agent
	s.Require().NoError(s.DB.Unscoped().First(&gone, "id = ?", doomed.ID).Error)
	s.True(gone.DeletedAt.Valid, "the agent is deleted")
}
