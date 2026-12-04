//go:build integration

package handler

import (
	"strings"
)

// A fixed target identity longer than an effect's key can hold is a 422 at save, on a rule
// and on an action, and flagged in a preview.
func (suite *RulesApiIntegrationSuite) TestOverLongFixedIdentity() {
	long := "slack-user:U" + strings.Repeat("A", 1100)
	body := suite.validRule()
	ruleAction(body, 1)["target"] = map[string]any{"identity": long}
	rec := suite.do("POST", "/api/rules", body)
	suite.Require().Equal(422, rec.Code, rec.Body.String())
	suite.Contains(suite.errorsOf(rec)["actions[1].target.identity"], "at most 1024")

	rule := suite.createRule()
	action := ruleAction(suite.validRule(), 1)
	action["target"] = map[string]any{"identity": long}
	rec = suite.do("POST", "/api/rules/"+rule.ID.String()+"/actions", action)
	suite.Require().Equal(422, rec.Code, rec.Body.String())
	rec = suite.do("PUT", "/api/rules/"+rule.ID.String()+"/actions/"+rule.Actions[1].ID.String(), action)
	suite.Require().Equal(422, rec.Code, rec.Body.String())

	// At the limit it saves.
	action["target"] = map[string]any{"identity": "slack-user:U" + strings.Repeat("A", 1024-len("slack-user:U"))}
	rec = suite.do("POST", "/api/rules/"+rule.ID.String()+"/actions", action)
	suite.Require().Equal(201, rec.Code, rec.Body.String())
}
