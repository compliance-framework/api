//go:build integration

package handler

import (
	"github.com/compliance-framework/api/internal/service/relational/effectors"
)

// A NUL character in anything a rule or action save stores (text or jsonb, which Postgres
// rejects) is a 422 with a field error on every save route, never a 500, and nothing is
// saved.
func (suite *RulesApiIntegrationSuite) TestNULInSavedTextIsUnprocessable() {
	rule := suite.createRule()
	ruleCases := map[string]func(r map[string]any){
		"name":         func(r map[string]any) { r["name"] = "a\x00b" },
		"description":  func(r map[string]any) { r["description"] = "a\x00b" },
		"trigger.when": func(r map[string]any) { r["trigger"].(map[string]any)["when"] = `subject.title == "a` + "\x00" + `b"` },
	}
	actionCases := map[string]func(a map[string]any){
		"target.identity": func(a map[string]any) { a["target"] = map[string]any{"identity": "slack-user:U\x00A"} },
		"target.expr": func(a map[string]any) {
			a["target"] = map[string]any{"expr": `"slack-user:U" + subject.labels["owner"] // ` + "\x00"}
		},
		"params.on.repeated.text": func(a map[string]any) {
			a["params"] = map[string]any{"on": map[string]any{"repeated": map[string]any{"text": "a\x00b"}}}
		},
	}
	for field, mutate := range ruleCases {
		body := suite.validRule()
		mutate(body)
		rec := suite.do("POST", "/api/rules", body)
		suite.Require().Equal(422, rec.Code, "POST /rules with a NUL in %s: %s", field, rec.Body.String())
		suite.Contains(suite.errorsOf(rec), field)
		rec = suite.do("PUT", "/api/rules/"+rule.ID.String(), body)
		suite.Require().Equal(422, rec.Code, "PUT /rules/{id} with a NUL in %s: %s", field, rec.Body.String())
		suite.Contains(suite.errorsOf(rec), field)
	}
	for field, mutate := range actionCases {
		body := suite.validRule()
		mutate(ruleAction(body, 0))
		rec := suite.do("POST", "/api/rules", body)
		suite.Require().Equal(422, rec.Code, "POST /rules with a NUL in actions[0].%s: %s", field, rec.Body.String())
		suite.Contains(suite.errorsOf(rec), "actions[0]."+field)

		action := ruleAction(suite.validRule(), 0)
		mutate(action)
		rec = suite.do("POST", "/api/rules/"+rule.ID.String()+"/actions", action)
		suite.Require().Equal(422, rec.Code, "POST /rules/{id}/actions with a NUL in %s: %s", field, rec.Body.String())
		suite.Contains(suite.errorsOf(rec), field)
		rec = suite.do("PUT", "/api/rules/"+rule.ID.String()+"/actions/"+rule.Actions[0].ID.String(), action)
		suite.Require().Equal(422, rec.Code, "PUT /rules/{id}/actions/{actionId} with a NUL in %s: %s", field, rec.Body.String())
		suite.Contains(suite.errorsOf(rec), field)
	}

	var rulesSaved, actionsSaved int64
	suite.Require().NoError(suite.DB.Model(&effectors.Rule{}).Count(&rulesSaved).Error)
	suite.Require().NoError(suite.DB.Model(&effectors.RuleAction{}).Count(&actionsSaved).Error)
	suite.Equal(int64(1), rulesSaved, "only the valid rule")
	suite.Equal(int64(2), actionsSaved, "only the valid rule's actions")
	rec := suite.do("GET", "/api/rules/"+rule.ID.String(), nil)
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	got := decodeData[ruleResponse](suite, rec)
	suite.Equal(rule.Name, got.Name, "the rule is unchanged")
	// The create response lists actions in request order and GET by (created_at, id), so
	// compare them by ID.
	type saved struct {
		Target ruleActionTarget
		Params map[string]any
	}
	byID := func(actions []ruleActionResponse) map[string]saved {
		out := make(map[string]saved, len(actions))
		for _, a := range actions {
			out[a.ID.String()] = saved{Target: a.Target, Params: a.Params}
		}
		return out
	}
	suite.Require().Len(got.Actions, 2)
	suite.Equal(byID(rule.Actions), byID(got.Actions), "the actions are unchanged")
}
