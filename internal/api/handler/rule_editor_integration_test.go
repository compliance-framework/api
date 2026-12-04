//go:build integration

package handler

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"time"

	"github.com/compliance-framework/api/internal/api"
	"github.com/compliance-framework/api/internal/api/middleware"
	"github.com/compliance-framework/api/internal/authz"
	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/compliance-framework/api/sdk/types"
	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"gorm.io/datatypes"
)

func (suite *RulesApiIntegrationSuite) TestSources() {
	rec := suite.do("GET", "/api/rules/sources", nil)
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	var resp GenericDataListResponse[rules.Source]
	suite.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &resp))
	suite.Require().Len(resp.Data, 1)
	suite.Equal("evidence", resp.Data[0].Name)
	suite.Equal([]string{"state"}, resp.Data[0].Kinds)
	suite.NotEmpty(resp.Data[0].Types)
}

func (suite *RulesApiIntegrationSuite) TestSourcesNeedsAuth() {
	req := httptest.NewRequest("GET", "/api/rules/sources", nil)
	rec := httptest.NewRecorder()
	suite.server.E().ServeHTTP(rec, req)
	suite.Equal(401, rec.Code)
}

func (suite *RulesApiIntegrationSuite) seedEvidence(owner, status string) uuid.UUID {
	stream := uuid.New()
	labels := []relational.Labels{{Name: "team", Value: "payments"}}
	if owner != "" {
		labels = append(labels, relational.Labels{Name: "owner", Value: owner})
	}
	now := time.Now().UTC()
	suite.Require().NoError(suite.DB.Create(&relational.Evidence{
		UUID: stream, Title: "check " + owner, Start: now.Add(-time.Minute), End: now,
		Status: datatypes.NewJSONType(oscalTypes_1_1_3.ObjectiveStatus{State: status}),
		Labels: labels,
	}).Error)
	return stream
}

func (suite *RulesApiIntegrationSuite) TestPreview() {
	alice := suite.seedEvidence("UALICE", "not-satisfied")
	alice2 := suite.seedEvidence("UALICE", "not-satisfied")
	suite.seedEvidence("UBOB", "satisfied")
	noOwner := suite.seedEvidence("", "not-satisfied")
	lower := suite.seedEvidence("bob", "not-satisfied")

	body := suite.validRule()
	body["trigger"].(map[string]any)["when"] = `subject.status == "not-satisfied"`
	rec := suite.do("POST", "/api/rules/preview", body)
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	p := decodeData[rulePreviewResponse](suite, rec)
	suite.Equal(5, p.Evaluated)
	suite.Equal(4, p.Matched)
	suite.Len(p.Subjects, 4)
	suite.Positive(p.WhenCost.Max)

	// Action 0: one target for Alice's two streams, bob's lowercase ID rejected, and the
	// stream without an owner fails its target expression.
	a0 := p.Actions[0]
	suite.Equal("platform-notify", a0.Effector.AgentName)
	suite.Equal("not-set", a0.EffectorStatus)
	suite.Require().Len(a0.Targets, 2)
	suite.Equal("slack-user:UALICE", a0.Targets[0].Identity)
	suite.True(a0.Targets[0].Allowed)
	suite.ElementsMatch([]string{alice.String(), alice2.String()}, a0.Targets[0].Subjects)
	effect := a0.Targets[0].Effect
	suite.Require().NotNil(effect)
	suite.Equal("activated", effect.Transition)
	suite.Equal("slack-user", effect.Target.Scheme)
	suite.Equal("UALICE", effect.Target.Value)
	suite.Equal("notify", effect.Action.Effect)
	suite.Len(effect.Trigger.Subjects, 2)
	suite.Len(effect.Trigger.Changes.Entered, 2)
	suite.Equal("slack-user:bob", a0.Targets[1].Identity)
	suite.False(a0.Targets[1].Allowed)
	suite.Contains(a0.Targets[1].Error, "must match")
	suite.Equal([]string{lower.String()}, a0.Targets[1].Subjects)
	suite.Equal(1, a0.NoTarget)
	suite.Require().Len(p.Errors, 1)
	suite.Equal(1, p.ErrorCount)
	suite.False(p.ErrorsTruncated)
	suite.Contains(rec.Body.String(), `"error-count":1,"errors-truncated":false`)
	suite.Equal(noOwner.String(), p.Errors[0].SubjectID)
	suite.Contains(p.Errors[0].Error, "no such key")
	suite.Require().NotNil(p.Errors[0].ActionIndex)

	// Action 1: a fixed target collects every matching subject.
	suite.Require().Len(p.Actions[1].Targets, 1)
	suite.Len(p.Actions[1].Targets[0].Subjects, 4)
	suite.NotEmpty(p.Warnings)

	bad := suite.validRule()
	bad["trigger"].(map[string]any)["when"] = "1"
	suite.Equal(422, suite.do("POST", "/api/rules/preview", bad).Code)
	var count int64
	suite.Require().NoError(suite.DB.Model(&effectors.Rule{}).Count(&count).Error)
	suite.Zero(count, "a preview saves nothing")
}

func (suite *RulesApiIntegrationSuite) TestPreviewNeedsSourceRead() {
	metrics := api.NewMetricsHandler(context.Background(), suite.logger)
	server := api.NewServer(context.Background(), suite.logger, suite.Config, metrics)
	pep := middleware.NewPEP(denyEvidenceRead{}, authz.FailClosed, suite.logger)
	RegisterHandlers(server, suite.logger, suite.DB, suite.Config, &APIServices{PEP: pep})
	suite.Equal(403, suite.doOn(server, "POST", "/api/rules/preview", suite.validRule()).Code)
}

func (suite *RulesApiIntegrationSuite) TestEffectorActions() {
	rec := suite.do("GET", "/api/effector-actions", nil)
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	var resp GenericDataListResponse[effectorActionResponse]
	suite.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &resp))
	suite.Require().Len(resp.Data, 2)
	suite.Equal("block-repo", resp.Data[0].Name)
	suite.Equal("platform-notify", resp.Data[0].AgentName)
	suite.True(resp.Data[0].Fresh)

	rec = suite.do("GET", "/api/effector-actions?kind=state&target-scheme=slack-user", nil)
	suite.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &resp))
	suite.Require().Len(resp.Data, 1)
	notify := resp.Data[0]
	suite.Equal("notify-owner", notify.Name)
	suite.Equal([]string{"slack-user:*", "slack-channel:#platform*"}, notify.Targets.Include)
	suite.Len(notify.TargetSchemes, 3)
	// slack-group is declared but no include pattern uses it.
	suite.Equal([]types.EffectorTargetScheme{{Name: "slack-user", ValuePattern: "U[A-Z0-9]+", Description: "Slack user ID"}, {Name: "slack-channel", ValuePattern: "#[a-z0-9-]+"}}, notify.AcceptedSchemes)
	suite.JSONEq(notifyOwnerSchema, string(notify.Params.Schema))
	suite.Equal(map[string]any{"layout": "short"}, notify.Params.Defaults)
	suite.Equal([]string{"layout"}, notify.Params.Locked)
	suite.Equal(map[string]any{"layout": "short", "mention": false}, notify.Params.EffectiveDefaults)

	rec = suite.do("GET", "/api/effector-actions?kind=event", nil)
	var events GenericDataListResponse[effectorActionResponse]
	suite.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &events))
	suite.Require().Len(events.Data, 1)
	block := events.Data[0]
	suite.Equal("github-repo", block.AcceptedSchemes[0].Name)
	suite.Equal("null", string(block.Params.Schema), "an action without a schema takes no parameters")
	suite.Equal(map[string]any{}, block.Params.Defaults)
	suite.Equal([]string{}, block.Params.Locked)
	suite.Contains(rec.Body.String(), `"params":{"schema":null,"defaults":{},"locked":[],"effective-defaults":{}}`)

	rec = suite.do("GET", "/api/effector-actions?agent="+uuid.NewString(), nil)
	suite.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &resp))
	suite.Empty(resp.Data)
}

// A stored lock list that doesn't decode is shown as everything locked, like the save check.
func (suite *RulesApiIntegrationSuite) TestEffectorActionsUndecodableLocks() {
	suite.Require().NoError(suite.DB.Model(&effectors.EffectorAction{}).Where("agent_id = ? AND name = ?", suite.agent.ID, "notify-owner").
		Update("params_locked", datatypes.JSON(`{"layout":true}`)).Error)
	rec := suite.do("GET", "/api/effector-actions?kind=state", nil)
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	var resp GenericDataListResponse[effectorActionResponse]
	suite.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &resp))
	suite.Require().Len(resp.Data, 1)
	suite.Equal([]string{"*"}, resp.Data[0].Params.Locked)
}
