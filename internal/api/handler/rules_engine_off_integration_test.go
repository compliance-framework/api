//go:build integration

package handler

import (
	"context"

	"github.com/compliance-framework/api/internal/api"
	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
)

// A server whose rule engine isn't running (no RulesLifecycle: effectors off, or
// CCF_WORKER_ENABLED=false) refuses every rule and rule action write, and an agent delete
// that would delete rules, with a 503: saved there, the change would never reach effects.
// Nothing changes. Reads, previews and an agent delete that deletes no rule still work.
func (suite *RulesApiIntegrationSuite) TestRuleWritesNeedTheRuleEngine() {
	off := api.NewServer(context.Background(), suite.logger, suite.Config, api.NewMetricsHandler(context.Background(), suite.logger))
	RegisterHandlers(off, suite.logger, suite.DB, suite.Config, &APIServices{})
	rule := suite.createRule()
	suite.lifecycle.reset()
	before := suite.do("GET", "/api/rules/"+rule.ID.String(), nil)
	suite.Require().Equal(200, before.Code, before.Body.String())

	ruleURL := "/api/rules/" + rule.ID.String()
	actionURL := ruleURL + "/actions/" + rule.Actions[0].ID.String()
	edited := suite.validRule()
	edited["name"] = "edited"
	writes := []struct {
		method, path string
		body         any
	}{
		{"POST", "/api/rules", suite.validRule()},
		{"PUT", ruleURL, edited},
		{"PUT", ruleURL + "/enabled", map[string]any{"enabled": false}},
		{"DELETE", ruleURL, nil},
		{"POST", ruleURL + "/actions", ruleAction(suite.validRule(), 1)},
		{"PUT", actionURL, ruleAction(suite.validRule(), 1)},
		{"DELETE", actionURL, nil},
		{"DELETE", "/api/admin/agents/" + suite.agent.ID.String() + "?confirm=delete-rules", nil},
	}
	for _, w := range writes {
		rec := suite.doOn(off, w.method, w.path, w.body)
		suite.Equal(503, rec.Code, "%s %s: %s", w.method, w.path, rec.Body.String())
		suite.Contains(rec.Body.String(), "rule engine isn't running", "%s %s", w.method, w.path)
	}
	agentDelete := suite.doOn(off, "DELETE", "/api/admin/agents/"+suite.agent.ID.String(), nil)
	suite.Equal(503, agentDelete.Code, "without confirm too: %s", agentDelete.Body.String())
	suite.Contains(suite.errorsOf(agentDelete), "rules")

	// Nothing changed.
	suite.Empty(suite.lifecycle.kinds())
	var rulesN, actionsN, agentsN int64
	suite.Require().NoError(suite.DB.Model(&effectors.Rule{}).Count(&rulesN).Error)
	suite.Require().NoError(suite.DB.Model(&effectors.RuleAction{}).Count(&actionsN).Error)
	suite.Require().NoError(suite.DB.Model(&relational.Agent{}).Where("id = ?", suite.agent.ID).Count(&agentsN).Error)
	suite.Equal(int64(1), rulesN)
	suite.Equal(int64(2), actionsN)
	suite.Equal(int64(1), agentsN, "the agent is kept")
	after := suite.doOn(off, "GET", ruleURL, nil)
	suite.Require().Equal(200, after.Code, "reads work: %s", after.Body.String())
	suite.JSONEq(before.Body.String(), after.Body.String(), "the rule is unchanged")

	// Reads, previews and deleting an agent no rule uses don't need the engine.
	suite.Equal(200, suite.doOn(off, "GET", "/api/rules", nil).Code)
	suite.Equal(200, suite.doOn(off, "GET", actionURL, nil).Code)
	suite.Equal(200, suite.doOn(off, "POST", "/api/rules/preview", suite.validRule()).Code)
	unused := suite.registerAgent("unused", rule.CreatedAt)
	suite.Equal(204, suite.doOn(off, "DELETE", "/api/admin/agents/"+unused.ID.String(), nil).Code)
}
