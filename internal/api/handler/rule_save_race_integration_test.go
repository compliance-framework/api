//go:build integration

package handler

import (
	"net/http"

	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

// lockRuleRow takes the rule's row as a rule save or delete does (an update of the row), in
// a transaction the caller commits or rolls back.
func (suite *RulesApiIntegrationSuite) lockRuleRow(id uuid.UUID, column string, value any) *gorm.DB {
	tx := suite.DB.Begin()
	suite.Require().NoError(tx.Error)
	suite.Require().NoError(tx.Model(&effectors.Rule{}).Where("id = ?", id).Update(column, value).Error)
	return tx
}

// A save of one of a rule's actions waits for the rule's delete, then finds the rule gone:
// 404, and no action is created, changed or deleted, and no change is applied.
func (suite *RulesApiIntegrationSuite) TestActionSaveRacingRuleDelete() {
	for _, save := range []struct {
		name, method string
		path         func(rule ruleResponse) string
		body         func() map[string]any
	}{
		{"create", http.MethodPost,
			func(r ruleResponse) string { return "/api/rules/" + r.ID.String() + "/actions" },
			func() map[string]any { return ruleAction(suite.validRule(), 1) }},
		{"change", http.MethodPut,
			func(r ruleResponse) string {
				return "/api/rules/" + r.ID.String() + "/actions/" + r.Actions[1].ID.String()
			},
			func() map[string]any {
				a := ruleAction(suite.validRule(), 1)
				a["target"] = map[string]any{"identity": "slack-channel:#platform-ops"}
				return a
			}},
		{"delete", http.MethodDelete,
			func(r ruleResponse) string {
				return "/api/rules/" + r.ID.String() + "/actions/" + r.Actions[1].ID.String()
			},
			func() map[string]any { return nil }},
	} {
		suite.Run(save.name, func() {
			rule := suite.createRule()
			suite.lifecycle.reset()

			del := suite.lockRuleRow(rule.ID, "enabled", false)
			defer del.Rollback()
			var body any
			if b := save.body(); b != nil {
				body = b
			}
			sent := sendAs(&suite.IntegrationTestSuite, suite.server, save.method, save.path(rule), body)
			suite.Require().Nil(waitLockedOut(&suite.IntegrationTestSuite, sent), "the save waits for the rule's row")
			suite.Require().NoError(del.Where("rule_id = ?", rule.ID).Delete(&effectors.RuleAction{}).Error)
			suite.Require().NoError(del.Delete(&effectors.Rule{}, "id = ?", rule.ID).Error)
			suite.Require().NoError(del.Commit().Error)

			rec := <-sent
			suite.Require().Equal(http.StatusNotFound, rec.Code, rec.Body.String())
			suite.Contains(rec.Body.String(), "rule not found")
			var live []effectors.RuleAction
			suite.Require().NoError(suite.DB.Where("rule_id = ?", rule.ID).Find(&live).Error)
			suite.Empty(live, "no live action on the deleted rule")
			var stored effectors.RuleAction
			suite.Require().NoError(suite.DB.Unscoped().First(&stored, "id = ?", rule.Actions[1].ID).Error)
			suite.Equal("slack-channel:#platform", strPtrValue(stored.TargetIdentity))
			suite.Empty(suite.lifecycle.kinds())
		})
	}
}

// A second delete of a rule waits for the first and finds the rule gone (404).
func (suite *RulesApiIntegrationSuite) TestRuleDeleteRacingRuleDelete() {
	rule := suite.createRule()
	suite.lifecycle.reset()

	del := suite.lockRuleRow(rule.ID, "enabled", false)
	defer del.Rollback()
	sent := sendAs(&suite.IntegrationTestSuite, suite.server, http.MethodDelete, "/api/rules/"+rule.ID.String(), nil)
	suite.Require().Nil(waitLockedOut(&suite.IntegrationTestSuite, sent), "the delete waits for the rule's row")
	suite.Require().NoError(del.Delete(&effectors.Rule{}, "id = ?", rule.ID).Error)
	suite.Require().NoError(del.Commit().Error)

	rec := <-sent
	suite.Require().Equal(http.StatusNotFound, rec.Code, rec.Body.String())
	suite.Empty(suite.lifecycle.kinds())
}

// A save on a disabled rule waits for the rule's enable, then judges the change against the
// enabled rule: it applies the change (a trigger change drops pending effects and
// backfills, a new action backfills, a target change re-evaluates the action).
func (suite *RulesApiIntegrationSuite) TestSaveRacingRuleEnable() {
	for _, save := range []struct {
		name, method string
		path         func(rule ruleResponse) string
		body         func() map[string]any
		want         rules.ChangeKind
	}{
		{"trigger change", http.MethodPut,
			func(r ruleResponse) string { return "/api/rules/" + r.ID.String() },
			func() map[string]any {
				r := suite.validRule()
				r["trigger"].(map[string]any)["when"] = `"owner" in subject.labels && subject.status != "satisfied"`
				return r
			},
			rules.RuleTriggerChanged},
		{"action create", http.MethodPost,
			func(r ruleResponse) string { return "/api/rules/" + r.ID.String() + "/actions" },
			func() map[string]any { return ruleAction(suite.validRule(), 1) },
			rules.ActionCreated},
		{"target change", http.MethodPut,
			func(r ruleResponse) string {
				return "/api/rules/" + r.ID.String() + "/actions/" + r.Actions[1].ID.String()
			},
			func() map[string]any {
				a := ruleAction(suite.validRule(), 1)
				a["target"] = map[string]any{"identity": "slack-channel:#platform-ops"}
				return a
			},
			rules.ActionChanged},
	} {
		suite.Run(save.name, func() {
			disabled := suite.validRule()
			disabled["name"] = save.name // names are unique
			disabled["enabled"] = false
			rec := suite.do(http.MethodPost, "/api/rules", disabled)
			suite.Require().Equal(http.StatusCreated, rec.Code, rec.Body.String())
			rule := decodeData[ruleResponse](suite, rec)
			suite.Require().False(rule.Enabled)
			suite.lifecycle.reset()

			enable := suite.lockRuleRow(rule.ID, "enabled", true)
			defer enable.Rollback()
			sent := sendAs(&suite.IntegrationTestSuite, suite.server, save.method, save.path(rule), save.body())
			suite.Require().Nil(waitLockedOut(&suite.IntegrationTestSuite, sent), "the save waits for the rule's row")
			suite.Require().NoError(enable.Commit().Error)

			rec = <-sent
			suite.Require().Less(rec.Code, 300, rec.Body.String())
			suite.Equal([]rules.ChangeKind{save.want}, suite.lifecycle.kinds())
			suite.lifecycle.mu.Lock()
			defer suite.lifecycle.mu.Unlock()
			suite.True(suite.lifecycle.changes[0].Rule.Enabled, "the change carries the enabled rule")
		})
	}
}

// A deactivated agent named by its ID is accepted, as validation accepts it: a rule and a
// target-only change of an action on it save. A deleted agent is unknown (422).
func (suite *RulesApiIntegrationSuite) TestSaveOnDeactivatedAgent() {
	rule := suite.createRule()
	suite.Require().NoError(suite.DB.Model(&relational.Agent{}).Where("id = ?", *suite.agent.ID).Update("is_active", false).Error)

	byID := suite.validRule()
	byID["name"] = "by agent ID"
	byID["actions"] = []any{ruleAction(byID, 1)}
	rec := suite.do(http.MethodPost, "/api/rules", byID)
	suite.Require().Equal(http.StatusCreated, rec.Code, rec.Body.String())

	change := ruleAction(suite.validRule(), 1)
	change["target"] = map[string]any{"identity": "slack-channel:#platform-ops"}
	rec = suite.do(http.MethodPut, "/api/rules/"+rule.ID.String()+"/actions/"+rule.Actions[1].ID.String(), change)
	suite.Require().Equal(http.StatusOK, rec.Code, rec.Body.String())
	suite.Equal("slack-channel:#platform-ops", decodeData[ruleActionResponse](suite, rec).Target.Identity)

	suite.Require().NoError(suite.DB.Delete(&relational.Agent{}, "id = ?", *suite.agent.ID).Error)
	byID["name"] = "by deleted agent ID"
	rec = suite.do(http.MethodPost, "/api/rules", byID)
	suite.Require().Equal(http.StatusUnprocessableEntity, rec.Code, rec.Body.String())
	suite.Contains(suite.errorsOf(rec)["actions[0].effector.agent"], "no agent with ID "+suite.agent.ID.String())
}
