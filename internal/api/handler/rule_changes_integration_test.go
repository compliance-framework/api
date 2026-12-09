//go:build integration

package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/compliance-framework/api/internal/api"
	"github.com/compliance-framework/api/internal/api/middleware"
	"github.com/compliance-framework/api/internal/authz"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/google/uuid"
)

func (suite *RulesApiIntegrationSuite) TestListIsPaginated() {
	for i := range 3 {
		body := suite.validRule()
		body["name"] = fmt.Sprintf("rule %d", i) // names are unique
		rec := suite.do("POST", "/api/rules", body)
		suite.Require().Equal(201, rec.Code, rec.Body.String())
	}
	rec := suite.do("GET", "/api/rules?page=1&limit=2", nil)
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	var page struct {
		Data  []ruleResponse `json:"data"`
		Total int64          `json:"total"`
		Limit int            `json:"limit"`
	}
	suite.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &page))
	suite.Len(page.Data, 2)
	suite.Equal(int64(3), page.Total)
	suite.Equal(2, page.Limit)
	suite.NotEmpty(page.Data[0].Actions, "actions are loaded for the page")
	suite.Equal(400, suite.do("GET", "/api/rules?limit=x", nil).Code)
}

func (suite *RulesApiIntegrationSuite) TestListFiltersByEnabled() {
	suite.createRule()
	var listed GenericDataListResponse[ruleResponse]
	list := suite.do("GET", "/api/rules?enabled=true", nil)
	suite.Require().Equal(200, list.Code)
	suite.Require().NoError(json.Unmarshal(list.Body.Bytes(), &listed))
	suite.Len(listed.Data, 1)
	none := suite.do("GET", "/api/rules?enabled=false", nil)
	suite.Require().NoError(json.Unmarshal(none.Body.Bytes(), &listed))
	suite.Empty(listed.Data)
	suite.Equal(400, suite.do("GET", "/api/rules?enabled=yes", nil).Code)
}

func (suite *RulesApiIntegrationSuite) TestCreateDisabledDoesNotEvaluate() {
	body := suite.validRule()
	body["enabled"] = false
	rec := suite.do("POST", "/api/rules", body)
	suite.Require().Equal(201, rec.Code, rec.Body.String())
	suite.False(decodeData[ruleResponse](suite, rec).Enabled)
	suite.Empty(suite.lifecycle.kinds())
}

func (suite *RulesApiIntegrationSuite) TestAmbiguousAgentName() {
	suite.registerAgent("platform-notify", time.Now())
	rec := suite.do("POST", "/api/rules", suite.validRule())
	suite.Require().Equal(422, rec.Code, rec.Body.String())
	suite.Contains(suite.errorsOf(rec)["actions[0].effector.agent"], "several active agents")
}

func (suite *RulesApiIntegrationSuite) TestStaleAgentSavesDegraded() {
	stale := suite.registerAgent("stale-notify", time.Now().Add(-time.Hour))
	body := suite.validRule()
	body["actions"] = []any{map[string]any{
		"effector": map[string]any{"agent": stale.ID.String(), "action": "notify-owner"},
		"target":   map[string]any{"identity": "slack-channel:#platform"},
	}}
	rec := suite.do("POST", "/api/rules", body)
	suite.Require().Equal(201, rec.Code, rec.Body.String())
	rule := decodeData[ruleResponse](suite, rec)
	suite.Equal("degraded", rule.Actions[0].Status)
	suite.Contains(rule.Warnings[len(rule.Warnings)-1], "no fresh instance")
}

// Changing a rule or its actions needs the source read, like creating one; deleting doesn't.
func (suite *RulesApiIntegrationSuite) TestChangesNeedSourceRead() {
	metrics := api.NewMetricsHandler(context.Background(), suite.logger)
	server := api.NewServer(context.Background(), suite.logger, suite.Config, metrics)
	pep := middleware.NewPEP(denyEvidenceRead{}, authz.FailClosed, suite.logger)
	RegisterHandlers(server, suite.logger, suite.DB, suite.Config, &APIServices{PEP: pep, RulesLifecycle: suite.lifecycle})

	rule := suite.createRule()
	upd := suite.doOn(server, "PUT", "/api/rules/"+rule.ID.String(), map[string]any{"name": "x", "trigger": map[string]any{"when": "true"}})
	suite.Equal(403, upd.Code, upd.Body.String())
	suite.Equal(403, suite.doOn(server, "PUT", "/api/rules/"+rule.ID.String()+"/enabled", map[string]any{"enabled": false}).Code)
	suite.Equal(403, suite.doOn(server, "POST", "/api/rules/"+rule.ID.String()+"/actions", ruleAction(suite.validRule(), 1)).Code)
	// The route that can repoint an action.
	repoint := ruleAction(suite.validRule(), 1)
	repoint["target"] = map[string]any{"identity": "slack-channel:#platform-ops"}
	one := "/api/rules/" + rule.ID.String() + "/actions/" + rule.Actions[1].ID.String()
	act := suite.doOn(server, "PUT", one, repoint)
	suite.Equal(403, act.Code, act.Body.String())
	suite.Contains(act.Body.String(), "evidence:read")
	unchanged := decodeData[ruleActionResponse](suite, suite.do("GET", one, nil))
	suite.Equal("slack-channel:#platform", unchanged.Target.Identity, "nothing saved")
	suite.Equal(204, suite.doOn(server, "DELETE", "/api/rules/"+rule.ID.String(), nil).Code)
}

func (suite *RulesApiIntegrationSuite) TestUpdateTrigger() {
	rule := suite.createRule()
	suite.Require().NoError(rules.RecordError(suite.DB, rule.ID, nil, uuid.New(), "w", assertErr("e"), time.Now()))
	suite.lifecycle.reset()
	path := "/api/rules/" + rule.ID.String()

	// Name only: no re-evaluation, errors kept.
	rec := suite.do("PUT", path, map[string]any{"name": "renamed", "trigger": map[string]any{"when": rule.Trigger.When, "for": "15m"}})
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	suite.Equal("renamed", decodeData[ruleResponse](suite, rec).Name)
	suite.Empty(suite.lifecycle.kinds())

	// when changes: re-evaluated, its errors cleared.
	rec = suite.do("PUT", path, map[string]any{"name": "renamed", "trigger": map[string]any{"when": `subject.status == "not-satisfied"`}})
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	got := decodeData[ruleResponse](suite, rec)
	suite.Equal(`subject.status == "not-satisfied"`, got.Trigger.When)
	suite.Equal("", got.Trigger.For)
	suite.Len(got.Actions, 2, "actions are untouched")
	suite.Equal([]rules.ChangeKind{rules.RuleTriggerChanged}, suite.lifecycle.kinds())
	var errs int64
	suite.Require().NoError(suite.DB.Model(&effectors.RuleError{}).Count(&errs).Error)
	suite.Zero(errs)

	suite.Equal(422, suite.do("PUT", path, map[string]any{"name": "x", "trigger": map[string]any{"source": "risk", "when": "true"}}).Code)
	suite.Equal(404, suite.do("PUT", "/api/rules/"+uuid.NewString(), map[string]any{"name": "x", "trigger": map[string]any{"when": "true"}}).Code)
}

func (suite *RulesApiIntegrationSuite) TestEnableDisableAndDelete() {
	rule := suite.createRule()
	suite.lifecycle.reset()
	path := "/api/rules/" + rule.ID.String()

	rec := suite.do("PUT", path+"/enabled", map[string]any{"enabled": false})
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	suite.False(decodeData[ruleResponse](suite, rec).Enabled)
	// Same state again: nothing to do.
	suite.Require().Equal(200, suite.do("PUT", path+"/enabled", map[string]any{"enabled": false}).Code)
	rec = suite.do("PUT", path+"/enabled", map[string]any{"enabled": true})
	suite.True(decodeData[ruleResponse](suite, rec).Enabled)
	suite.Equal([]rules.ChangeKind{rules.RuleDisabled, rules.RuleEnabled}, suite.lifecycle.kinds())

	suite.Require().Equal(204, suite.do("DELETE", path, nil).Code)
	suite.Equal(404, suite.do("GET", path, nil).Code)
	suite.Equal(rules.RuleDeleted, suite.lifecycle.kinds()[2])
	// Soft-deleted, so removed effects can still be delivered.
	var count int64
	suite.Require().NoError(suite.DB.Unscoped().Model(&effectors.RuleAction{}).Where("rule_id = ? AND deleted_at IS NOT NULL", rule.ID).Count(&count).Error)
	suite.Equal(int64(2), count)
}

// PUT /rules/{id}/enabled without enabled (no body, {}, null, a misspelled key) is a 422,
// never a disable: the rule stays enabled and no change is applied.
func (suite *RulesApiIntegrationSuite) TestEnabledIsRequired() {
	rule := suite.createRule()
	suite.lifecycle.reset()
	path := "/api/rules/" + rule.ID.String() + "/enabled"
	for name, body := range map[string]any{
		"no body":       nil,
		"{}":            map[string]any{},
		"null":          map[string]any{"enabled": nil},
		"misspelled":    map[string]any{"enable": true},
		"misspelled no": map[string]any{"Enable": false},
	} {
		rec := suite.do("PUT", path, body)
		suite.Require().Equal(422, rec.Code, "%s: %s", name, rec.Body.String())
		suite.Contains(suite.errorsOf(rec), "enabled", name)
	}
	suite.Empty(suite.lifecycle.kinds(), "no change applied")
	rec := suite.do("GET", "/api/rules/"+rule.ID.String(), nil)
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	suite.True(decodeData[ruleResponse](suite, rec).Enabled, "the rule stays enabled")
}

func (suite *RulesApiIntegrationSuite) TestActions() {
	rule := suite.createRule()
	suite.lifecycle.reset()
	base := "/api/rules/" + rule.ID.String() + "/actions"
	fixed := func(agent, identity string, extra map[string]any) map[string]any {
		body := map[string]any{
			"effector": map[string]any{"agent": agent, "action": "notify-owner"},
			"target":   map[string]any{"identity": identity},
		}
		for k, v := range extra {
			body[k] = v
		}
		return body
	}

	rec := suite.do("POST", base, fixed("platform-notify", "slack-channel:#platform-alerts", nil))
	suite.Require().Equal(201, rec.Code, rec.Body.String())
	created := decodeData[ruleActionResponse](suite, rec)
	suite.NotEqual(uuid.Nil, created.ID)
	one := base + "/" + created.ID.String()

	rec = suite.do("GET", one, nil)
	suite.Require().Equal(200, rec.Code)
	suite.Equal("slack-channel:#platform-alerts", decodeData[ruleActionResponse](suite, rec).Target.Identity)

	// A timing change re-evaluates the action; the ID stays.
	rec = suite.do("PUT", one, fixed("platform-notify", "slack-channel:#platform-alerts", map[string]any{"repeat": "24h"}))
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	updated := decodeData[ruleActionResponse](suite, rec)
	suite.Equal(created.ID, updated.ID)
	suite.Equal("1d", updated.Repeat)
	suite.True(suite.lastChange().RepeatsChanged, "finished effects with repeats left resume")
	suite.False(suite.lastChange().TargetChanged)

	// A target change: flagged, so subjects not entered yet are dropped until re-evaluated.
	rec = suite.do("PUT", one, fixed("platform-notify", "slack-channel:#platform-ops", map[string]any{"repeat": "24h"}))
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	suite.Equal(rules.ActionChanged, suite.lastChange().Kind)
	suite.True(suite.lastChange().TargetChanged)
	suite.False(suite.lastChange().RepeatsChanged)

	// Repointing to another agent.
	other := suite.registerAgent("eu-notify", time.Now())
	rec = suite.do("PUT", one, fixed(other.ID.String(), "slack-channel:#platform-alerts", nil))
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	suite.Equal("eu-notify", decodeData[ruleActionResponse](suite, rec).Effector.AgentName)

	// Nothing changed: no lifecycle call.
	suite.Require().Equal(200, suite.do("PUT", one, fixed(other.ID.String(), "slack-channel:#platform-alerts", nil)).Code)
	suite.Equal(422, suite.do("PUT", one, fixed(other.ID.String(), "slack-channel:#random", nil)).Code)

	suite.Require().Equal(204, suite.do("DELETE", one, nil).Code)
	suite.Equal(404, suite.do("GET", one, nil).Code)
	suite.Equal([]rules.ChangeKind{rules.ActionCreated, rules.ActionChanged, rules.ActionChanged, rules.ActionRepointed, rules.ActionDeleted}, suite.lifecycle.kinds())
	suite.Equal(404, suite.do("GET", base+"/"+uuid.NewString(), nil).Code)
	suite.Equal(400, suite.do("GET", base+"/not-a-uuid", nil).Code)
}

func (suite *RulesApiIntegrationSuite) lastChange() rules.Change {
	suite.lifecycle.mu.Lock()
	defer suite.lifecycle.mu.Unlock()
	suite.Require().NotEmpty(suite.lifecycle.changes)
	return suite.lifecycle.changes[len(suite.lifecycle.changes)-1]
}

func (suite *RulesApiIntegrationSuite) TestActionParams() {
	rule := suite.createRule()
	// Adding an action: the same checks as on rule create, without the actions[i] prefix.
	base := "/api/rules/" + rule.ID.String() + "/actions"
	action := func(params map[string]any, extra map[string]any) map[string]any {
		body := map[string]any{
			"effector": map[string]any{"agent": "platform-notify", "action": "notify-owner"},
			"target":   map[string]any{"identity": "slack-channel:#platform"},
		}
		if params != nil {
			body["params"] = params
		}
		for k, v := range extra {
			body[k] = v
		}
		return body
	}
	rec := suite.do("POST", base, action(map[string]any{"on": map[string]any{"cleared": map[string]any{}}}, nil))
	suite.Require().Equal(422, rec.Code, rec.Body.String())
	suite.Contains(suite.errorsOf(rec)["params.on.cleared"], "unknown parameter")

	rec = suite.do("POST", base, action(map[string]any{"mention": true}, nil))
	suite.Require().Equal(201, rec.Code, rec.Body.String())
	one := base + "/" + decodeData[ruleActionResponse](suite, rec).ID.String()

	// Only params change: the action's effects are redelivered, not re-evaluated.
	suite.lifecycle.reset()
	rec = suite.do("PUT", one, action(map[string]any{"mention": false}, nil))
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	suite.Equal(map[string]any{"mention": false}, decodeData[ruleActionResponse](suite, rec).Params)
	change := suite.lastChange()
	suite.Equal(rules.ActionParamsChanged, change.Kind)
	suite.True(change.ParamsChanged)

	// The same params again: nothing to apply.
	suite.lifecycle.reset()
	suite.Require().Equal(200, suite.do("PUT", one, action(map[string]any{"mention": false}, nil)).Code)
	suite.Empty(suite.lifecycle.kinds())

	// Params and timing: re-evaluated, and flagged for redelivery.
	rec = suite.do("PUT", one, action(map[string]any{"mention": true}, map[string]any{"delay": "1h"}))
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	change = suite.lastChange()
	suite.Equal(rules.ActionChanged, change.Kind)
	suite.True(change.ParamsChanged)

	// Clearing params is a change too.
	suite.lifecycle.reset()
	rec = suite.do("PUT", one, action(nil, map[string]any{"delay": "1h"}))
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	suite.Equal(map[string]any{}, decodeData[ruleActionResponse](suite, rec).Params)
	suite.Equal([]rules.ChangeKind{rules.ActionParamsChanged}, suite.lifecycle.kinds())

	// A locked field on update: 422.
	rec = suite.do("PUT", one, action(map[string]any{"layout": "detailed"}, nil))
	suite.Require().Equal(422, rec.Code, rec.Body.String())
	suite.Contains(suite.errorsOf(rec)["params.layout"], "locked by the operator")

	// An action that registers no schema takes no params.
	suite.Require().NoError(suite.DB.Model(&effectors.EffectorAction{}).Where("agent_id = ? AND name = ?", suite.agent.ID, "notify-owner").
		Updates(map[string]any{"params_schema": nil, "params_defaults": nil, "params_locked": nil}).Error)
	rec = suite.do("PUT", one, action(map[string]any{"mention": true}, nil))
	suite.Require().Equal(422, rec.Code, rec.Body.String())
	suite.Contains(suite.errorsOf(rec)["params"], "declares no parameters")
	suite.Require().Equal(200, suite.do("PUT", one, action(nil, nil)).Code)
}
