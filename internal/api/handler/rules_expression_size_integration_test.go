//go:build integration

package handler

import (
	"fmt"
	"strings"

	"github.com/compliance-framework/api/internal/service/rules"
)

// An expression longer than rules.MaxExpressionLength characters is a 422 that says so, on
// every save and on preview, for the when and for a target.
func (suite *RulesApiIntegrationSuite) TestOverLongExpression() {
	rule := suite.createRule()
	long := `subject.title == "` + strings.Repeat("a", rules.MaxExpressionLength) + `"`
	longTarget := `"slack-user:U" + "` + strings.Repeat("A", rules.MaxExpressionLength) + `"`
	want := fmt.Sprintf("at most %d are allowed", rules.MaxExpressionLength)

	when := suite.validRule()
	when["trigger"].(map[string]any)["when"] = long
	target := suite.validRule()
	ruleAction(target, 1)["target"] = map[string]any{"expr": longTarget}
	for _, c := range []struct {
		method, path, field string
		body                any
	}{
		{"POST", "/api/rules", "trigger.when", when},
		{"POST", "/api/rules/preview", "trigger.when", when},
		{"PUT", "/api/rules/" + rule.ID.String(), "trigger.when", when},
		{"POST", "/api/rules", "actions[1].target.expr", target},
		{"POST", "/api/rules/preview", "actions[1].target.expr", target},
		{"POST", "/api/rules/" + rule.ID.String() + "/actions", "target.expr", ruleAction(target, 1)},
		{"PUT", "/api/rules/" + rule.ID.String() + "/actions/" + rule.Actions[1].ID.String(), "target.expr", ruleAction(target, 1)},
	} {
		rec := suite.do(c.method, c.path, c.body)
		suite.Require().Equal(422, rec.Code, "%s %s: %s", c.method, c.path, rec.Body.String())
		suite.Contains(fmt.Sprint(suite.errorsOf(rec)[c.field]), want, "%s %s", c.method, c.path)
	}
}
