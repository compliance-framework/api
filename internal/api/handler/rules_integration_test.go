//go:build integration

package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/api"
	"github.com/compliance-framework/api/internal/api/middleware"
	"github.com/compliance-framework/api/internal/authz"
	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/compliance-framework/api/internal/tests"
	"github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
	"github.com/stretchr/testify/suite"
	"go.uber.org/zap"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

func TestRulesApi(t *testing.T) {
	suite.Run(t, new(RulesApiIntegrationSuite))
}

// recordingLifecycle records the rule changes the handler applies.
type recordingLifecycle struct {
	mu      sync.Mutex
	changes []rules.Change
	after   int
}

func (l *recordingLifecycle) Apply(_ context.Context, _ *gorm.DB, change rules.Change) (rules.AfterCommit, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.changes = append(l.changes, change)
	return func(context.Context) error {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.after++
		return nil
	}, nil
}

func (l *recordingLifecycle) kinds() []rules.ChangeKind {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := []rules.ChangeKind{}
	for _, c := range l.changes {
		out = append(out, c.Kind)
	}
	return out
}

func (l *recordingLifecycle) reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.changes, l.after = nil, 0
}

// denyEvidenceRead allows everything except type-level evidence read.
type denyEvidenceRead struct{}

func (denyEvidenceRead) Evaluate(_ context.Context, _ authz.Subject, action string, r authz.Resource, _ map[string]any) (authz.Decision, error) {
	return authz.Decision{Allow: r.Type != authz.ResourceEvidence || action != authz.ActionRead}, nil
}

func (d denyEvidenceRead) Evaluations(ctx context.Context, reqs []authz.EvalRequest) ([]authz.Decision, error) {
	out := make([]authz.Decision, len(reqs))
	for i, r := range reqs {
		out[i], _ = d.Evaluate(ctx, r.Subject, r.Action, r.Resource, r.Context)
	}
	return out, nil
}

// failingEvidenceRead allows everything but fails the type-level evidence read with an error
// (an unreachable decision engine), so the route guard passes and the handler's own check
// fails.
type failingEvidenceRead struct{}

func (failingEvidenceRead) Evaluate(_ context.Context, _ authz.Subject, action string, r authz.Resource, _ map[string]any) (authz.Decision, error) {
	if r.Type == authz.ResourceEvidence && action == authz.ActionRead {
		return authz.Decision{}, assertErr("decision engine unreachable")
	}
	return authz.Decision{Allow: true}, nil
}

func (d failingEvidenceRead) Evaluations(ctx context.Context, reqs []authz.EvalRequest) ([]authz.Decision, error) {
	out := make([]authz.Decision, len(reqs))
	for i, r := range reqs {
		var err error
		if out[i], err = d.Evaluate(ctx, r.Subject, r.Action, r.Resource, r.Context); err != nil {
			return nil, err
		}
	}
	return out, nil
}

type assertErr string

func (e assertErr) Error() string { return string(e) }

type RulesApiIntegrationSuite struct {
	tests.IntegrationTestSuite
	server    *api.Server
	logger    *zap.SugaredLogger
	lifecycle *recordingLifecycle
	agent     *relational.Agent
}

func (suite *RulesApiIntegrationSuite) SetupSuite() {
	suite.IntegrationTestSuite.SetupSuite()
	logger, _ := zap.NewDevelopment()
	suite.logger = logger.Sugar()
	suite.lifecycle = &recordingLifecycle{}
	metrics := api.NewMetricsHandler(context.Background(), suite.logger)
	suite.server = api.NewServer(context.Background(), suite.logger, suite.Config, metrics)
	RegisterHandlers(suite.server, suite.logger, suite.DB, suite.Config, &APIServices{RulesLifecycle: suite.lifecycle})
}

func (suite *RulesApiIntegrationSuite) SetupTest() {
	suite.Require().NoError(suite.Migrator.Refresh())
	suite.lifecycle.reset()
	suite.agent = suite.registerAgent("platform-notify", time.Now())
}

// registerAgent creates an agent whose instance (seen at seenAt) registered notify-owner
// (slack-user and slack-channel, state rules) and block-repo (event rules only).
func (suite *RulesApiIntegrationSuite) registerAgent(name string, seenAt time.Time) *relational.Agent {
	agent, err := suite.CreateAgent(name)
	suite.Require().NoError(err)
	instance := uuid.New()
	suite.Require().NoError(suite.DB.Create(&effectors.AgentEffectorInstance{AgentID: *agent.ID, InstanceID: instance, RegisteredAt: seenAt, HeartbeatAt: &seenAt}).Error)
	actions := []effectors.EffectorAction{
		{
			AgentID: *agent.ID, InstanceID: instance, Name: "notify-owner", Plugin: "slack", Effect: "notify",
			RuleKinds:      datatypes.NewJSONSlice([]string{"state"}),
			Targets:        datatypes.NewJSONType(types.EffectorActionTargets{Include: []string{"slack-user:*", "slack-channel:#platform*"}, Exclude: []string{"slack-user:UBOT"}}),
			TargetSchemes:  datatypes.NewJSONSlice([]types.EffectorTargetScheme{{Name: "slack-user", ValuePattern: "U[A-Z0-9]+", Description: "Slack user ID"}, {Name: "slack-channel", ValuePattern: "#[a-z0-9-]+"}, {Name: "slack-group"}}),
			ParamsSchema:   datatypes.JSON(notifyOwnerSchema),
			ParamsDefaults: datatypes.JSON(`{"layout":"short"}`),
			ParamsLocked:   datatypes.JSON(`["layout"]`),
		},
		{
			AgentID: *agent.ID, InstanceID: instance, Name: "block-repo", Plugin: "github", Effect: "block",
			RuleKinds:     datatypes.NewJSONSlice([]string{"event"}),
			Targets:       datatypes.NewJSONType(types.EffectorActionTargets{Include: []string{"github-repo:**"}}),
			TargetSchemes: datatypes.NewJSONSlice([]types.EffectorTargetScheme{{Name: "github-repo", ValuePattern: ".+"}}),
		},
	}
	suite.Require().NoError(suite.DB.Create(&actions).Error)
	return agent
}

// notifyOwnerSchema is notify-owner's parameter schema; its operator defaults layout to short
// and locks it.
const notifyOwnerSchema = `{"type":"object","properties":{
	"layout":{"type":"string","enum":["short","detailed"],"default":"detailed"},
	"mention":{"type":"boolean","default":false},
	"on":{"type":"object","properties":{"repeated":{"type":"object","properties":{"text":{"type":"string","format":"template","maxLength":50}}}}}}}`

func (suite *RulesApiIntegrationSuite) doOn(server *api.Server, method, path string, body any) *httptest.ResponseRecorder {
	token, err := suite.GetAuthToken()
	suite.Require().NoError(err)
	var raw []byte
	if body != nil {
		raw, err = json.Marshal(body)
		suite.Require().NoError(err)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+*token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.E().ServeHTTP(rec, req)
	return rec
}

func (suite *RulesApiIntegrationSuite) do(method, path string, body any) *httptest.ResponseRecorder {
	return suite.doOn(suite.server, method, path, body)
}

func decodeData[T any](suite *RulesApiIntegrationSuite, rec *httptest.ResponseRecorder) T {
	var resp GenericDataResponse[T]
	suite.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &resp), rec.Body.String())
	return resp.Data
}

func (suite *RulesApiIntegrationSuite) errorsOf(rec *httptest.ResponseRecorder) map[string]any {
	var e api.Error
	suite.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &e), rec.Body.String())
	return e.Errors
}

func (suite *RulesApiIntegrationSuite) validRule() map[string]any {
	return map[string]any{
		"name": "Failing evidence notifies its owner",
		"trigger": map[string]any{
			"source": "evidence",
			"when":   `"owner" in subject.labels && subject.status == "not-satisfied"`,
			"for":    "15m",
		},
		"actions": []any{
			map[string]any{
				"effector":    map[string]any{"agent": "platform-notify", "action": "notify-owner"},
				"target":      map[string]any{"expr": `"slack-user:" + subject.labels["owner"]`},
				"repeat":      "1d",
				"max-repeats": 3,
			},
			map[string]any{
				"effector": map[string]any{"agent": suite.agent.ID.String(), "action": "notify-owner"},
				"target":   map[string]any{"identity": "slack-channel:#platform"},
				"delay":    "7d",
			},
		},
	}
}

func ruleAction(r map[string]any, i int) map[string]any {
	return r["actions"].([]any)[i].(map[string]any)
}

func (suite *RulesApiIntegrationSuite) createRule() ruleResponse {
	rec := suite.do("POST", "/api/rules", suite.validRule())
	suite.Require().Equal(201, rec.Code, rec.Body.String())
	return decodeData[ruleResponse](suite, rec)
}

func (suite *RulesApiIntegrationSuite) TestNeedsAuth() {
	req := httptest.NewRequest("GET", "/api/rules/"+uuid.NewString(), nil)
	rec := httptest.NewRecorder()
	suite.server.E().ServeHTTP(rec, req)
	suite.Equal(401, rec.Code)
}

func (suite *RulesApiIntegrationSuite) TestCreateAndGet() {
	rule := suite.createRule()
	suite.NotEqual(uuid.Nil, rule.ID)
	suite.True(rule.Enabled, "rules are enabled unless saved disabled")
	suite.Equal("state", rule.Trigger.Kind)
	suite.Equal("15m", rule.Trigger.For)
	suite.Require().Len(rule.Actions, 2)
	suite.Equal(suite.agent.ID.String(), rule.Actions[0].Effector.Agent, "agents are stored by ID")
	suite.Equal("platform-notify", rule.Actions[0].Effector.AgentName)
	suite.Equal("1d", rule.Actions[0].Repeat)
	suite.Equal(3, rule.Actions[0].MaxRepeats)
	suite.Equal("7d", rule.Actions[1].Delay)
	suite.Equal("ok", rule.Actions[0].Status)
	suite.Empty(rule.Warnings, "the when guards the target's owner lookup")
	suite.Equal([]rules.ChangeKind{rules.RuleCreated}, suite.lifecycle.kinds())
	suite.Equal(1, suite.lifecycle.after)

	// Errors recorded at evaluation show on the rule, one row per (rule, action, subject).
	subject := uuid.New()
	suite.Require().NoError(rules.RecordError(suite.DB, rule.ID, &rule.Actions[0].ID, subject, "x", assertErr("no such key: owner"), time.Now()))
	suite.Require().NoError(rules.RecordError(suite.DB, rule.ID, &rule.Actions[0].ID, subject, "x", assertErr("no such key: owner"), time.Now()))
	suite.Require().NoError(rules.RecordError(suite.DB, rule.ID, nil, subject, "w", assertErr("when failed"), time.Now()))

	rec := suite.do("GET", "/api/rules/"+rule.ID.String(), nil)
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	got := decodeData[ruleResponse](suite, rec)
	suite.Equal(rule.ID, got.ID)
	suite.Len(got.Actions, 2)
	suite.Require().Len(got.Errors, 2)
	counts := map[bool]int64{}
	for _, e := range got.Errors {
		counts[e.RuleActionID == nil] = e.Count
	}
	suite.Equal(int64(2), counts[false])
	suite.Equal(int64(1), counts[true])

}

// targetWarnings are the warnings about action target expressions.
func targetWarnings(warnings []string) []string {
	out := []string{}
	for _, w := range warnings {
		if strings.Contains(w, "target.expr") {
			out = append(out, w)
		}
	}
	return out
}

func (suite *RulesApiIntegrationSuite) TestTargetWarningsCountTheConditionsGuards() {
	// validRule's when guards owner at its top level: neither saving nor previewing warns.
	rule := suite.createRule()
	suite.Empty(targetWarnings(rule.Warnings))
	rec := suite.do("POST", "/api/rules/preview", suite.validRule())
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	suite.Empty(targetWarnings(decodeData[rulePreviewResponse](suite, rec).Warnings))

	// An action added to the saved rule counts its when too; a key the when doesn't guard warns.
	base := "/api/rules/" + rule.ID.String() + "/actions"
	rec = suite.do("POST", base, ruleAction(suite.validRule(), 0))
	suite.Require().Equal(201, rec.Code, rec.Body.String())
	suite.Empty(decodeData[ruleActionResponse](suite, rec).Warnings)
	team := ruleAction(suite.validRule(), 0)
	team["target"] = map[string]any{"expr": `"slack-channel:#platform-" + subject.labels["team"]`}
	rec = suite.do("POST", base, team)
	suite.Require().Equal(201, rec.Code, rec.Body.String())
	warnings := decodeData[ruleActionResponse](suite, rec).Warnings
	suite.Require().Len(warnings, 1)
	suite.Contains(warnings[0], `"team" in subject.labels`)

	// Changing the when so it no longer guards owner shows the saved targets' warnings.
	update := suite.validRule()
	update["trigger"].(map[string]any)["when"] = `subject.status == "not-satisfied"`
	rec = suite.do("PUT", "/api/rules/"+rule.ID.String(), update)
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	warnings = targetWarnings(decodeData[ruleResponse](suite, rec).Warnings)
	suite.Len(warnings, 3, "two owner targets and the team target")
	rec = suite.do("PUT", "/api/rules/"+rule.ID.String(), suite.validRule())
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	warnings = targetWarnings(decodeData[ruleResponse](suite, rec).Warnings)
	suite.Require().Len(warnings, 1, "only the team target")
	suite.Contains(warnings[0], `"team" in subject.labels`)

	// A guard under || may not hold when the rule matches, so the target still warns.
	body := suite.validRule()
	body["trigger"].(map[string]any)["when"] = `"owner" in subject.labels || subject.status == "not-satisfied"`
	rec = suite.do("POST", "/api/rules/preview", body)
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	warnings = targetWarnings(decodeData[rulePreviewResponse](suite, rec).Warnings)
	suite.Require().Len(warnings, 1)
	suite.Contains(warnings[0], `actions[0].target.expr: `)
}

func (suite *RulesApiIntegrationSuite) TestValidation() {
	// The target checks themselves (grammar, allowlist) are covered by rules.TestCheckTarget.
	cases := []struct {
		name  string
		edit  func(r map[string]any)
		field string
		want  string
	}{
		{"unknown field", func(r map[string]any) { r["trigger"].(map[string]any)["when"] = `subject.staus == "x"` }, "trigger.when", "undefined field 'staus'"},
		{"when not bool", func(r map[string]any) { r["trigger"].(map[string]any)["when"] = `subject.title` }, "trigger.when", "expected bool"},
		{"unknown source", func(r map[string]any) { r["trigger"].(map[string]any)["source"] = "risk" }, "trigger.source", "unknown source"},
		{"event rule", func(r map[string]any) { r["trigger"].(map[string]any)["on"] = []string{"evidence.status-changed"} }, "trigger.on", "no event rules"},
		{"bad for", func(r map[string]any) { r["trigger"].(map[string]any)["for"] = "soon" }, "trigger.for", "invalid duration"},
		{"no name", func(r map[string]any) { r["name"] = "" }, "name", "required"},
		{"target type", func(r map[string]any) { ruleAction(r, 0)["target"] = map[string]any{"expr": `subject.labels`} }, "actions[0].target.expr", "expected string or list(string)"},
		{"unknown agent", func(r map[string]any) {
			ruleAction(r, 0)["effector"] = map[string]any{"agent": "platform-gihub", "action": "notify-owner"}
		}, "actions[0].effector.agent", "no active agent named"},
		{"unknown action", func(r map[string]any) {
			ruleAction(r, 0)["effector"] = map[string]any{"agent": "platform-notify", "action": "apply"}
		}, "actions[0].effector.action", `has no effector action "apply"`},
		{"wrong kind", func(r map[string]any) {
			ruleAction(r, 1)["effector"] = map[string]any{"agent": "platform-notify", "action": "block-repo"}
		}, "actions[1].effector.action", "only registered event rules"},
		{"identity format", func(r map[string]any) { ruleAction(r, 1)["target"] = map[string]any{"identity": "slack-user:alice"} }, "actions[1].target.identity", "must match U[A-Z0-9]+ (Slack user ID)"},
		{"identity scheme", func(r map[string]any) { ruleAction(r, 1)["target"] = map[string]any{"identity": "github-repo:x"} }, "actions[1].target.identity", "isn't one of the schemes"},
		{"both targets", func(r map[string]any) {
			ruleAction(r, 1)["target"] = map[string]any{"identity": "slack-channel:#platform", "expr": `"x"`}
		}, "actions[1].target", "not both"},
		{"no target", func(r map[string]any) { ruleAction(r, 1)["target"] = map[string]any{} }, "actions[1].target", "required"},
		{"max repeats needs repeat", func(r map[string]any) { ruleAction(r, 1)["max-repeats"] = 2 }, "actions[1].max-repeats", "needs repeat"},
	}
	for _, tc := range cases {
		suite.Run(tc.name, func() {
			body := suite.validRule()
			tc.edit(body)
			rec := suite.do("POST", "/api/rules", body)
			suite.Require().Equal(422, rec.Code, rec.Body.String())
			errs := suite.errorsOf(rec)
			suite.Require().Contains(errs, tc.field, rec.Body.String())
			suite.Contains(errs[tc.field], tc.want)
		})
	}
	var count int64
	suite.Require().NoError(suite.DB.Model(&effectors.Rule{}).Count(&count).Error)
	suite.Zero(count)
}

func (suite *RulesApiIntegrationSuite) TestSourceReadIsRequired() {
	metrics := api.NewMetricsHandler(context.Background(), suite.logger)
	server := api.NewServer(context.Background(), suite.logger, suite.Config, metrics)
	pep := middleware.NewPEP(denyEvidenceRead{}, authz.FailClosed, suite.logger)
	RegisterHandlers(server, suite.logger, suite.DB, suite.Config, &APIServices{PEP: pep, RulesLifecycle: suite.lifecycle})

	rec := suite.doOn(server, "POST", "/api/rules", suite.validRule())
	suite.Require().Equal(403, rec.Code, rec.Body.String())
	suite.Contains(rec.Body.String(), "evidence:read")

	// Reading doesn't need the source.
	rule := suite.createRule()
	suite.Equal(200, suite.doOn(server, "GET", "/api/rules/"+rule.ID.String(), nil).Code)
}

// The source read check fails closed: an error from the PDP is a 403, and nothing is saved.
func (suite *RulesApiIntegrationSuite) TestSourceReadFailsClosed() {
	metrics := api.NewMetricsHandler(context.Background(), suite.logger)
	server := api.NewServer(context.Background(), suite.logger, suite.Config, metrics)
	pep := middleware.NewPEP(failingEvidenceRead{}, authz.FailClosed, suite.logger)
	RegisterHandlers(server, suite.logger, suite.DB, suite.Config, &APIServices{PEP: pep, RulesLifecycle: suite.lifecycle})

	rec := suite.doOn(server, "POST", "/api/rules", suite.validRule())
	suite.Require().Equal(403, rec.Code, rec.Body.String())
	suite.Contains(rec.Body.String(), "evidence:read", "refused by the handler's source check, not the route guard")
	var count int64
	suite.Require().NoError(suite.DB.Model(&effectors.Rule{}).Count(&count).Error)
	suite.Zero(count)
}

func (suite *RulesApiIntegrationSuite) TestCreateWithParams() {
	// Saved with the rule, rendered back; an action without params renders {}.
	body := suite.validRule()
	ruleAction(body, 0)["params"] = map[string]any{"mention": true, "on": map[string]any{"repeated": map[string]any{"text": "Still failing: {{.Subject.Title}}"}}}
	rec := suite.do("POST", "/api/rules", body)
	suite.Require().Equal(201, rec.Code, rec.Body.String())
	rule := decodeData[ruleResponse](suite, rec)
	suite.Equal(map[string]any{"mention": true, "on": map[string]any{"repeated": map[string]any{"text": "Still failing: {{.Subject.Title}}"}}}, rule.Actions[0].Params)
	suite.Equal(map[string]any{}, rule.Actions[1].Params)
	var stored effectors.RuleAction
	suite.Require().NoError(suite.DB.First(&stored, "id = ?", rule.Actions[1].ID).Error)
	suite.Nil(stored.Params, "no params are stored as null")

	// Invalid params: 422 with a field per failing path.
	bad := suite.validRule()
	ruleAction(bad, 0)["params"] = map[string]any{
		"layout": "detailed", "colour": "red", "mention": "yes",
		"on": map[string]any{"repeated": map[string]any{"text": strings.Repeat("x", 51)}},
	}
	rec = suite.do("POST", "/api/rules", bad)
	suite.Require().Equal(422, rec.Code, rec.Body.String())
	errs := suite.errorsOf(rec)
	suite.Contains(errs["actions[0].params.layout"], "locked by the operator")
	suite.Contains(errs["actions[0].params.colour"], "unknown parameter")
	suite.Contains(errs["actions[0].params.mention"], "must be a boolean")
	suite.Contains(errs["actions[0].params.on.repeated.text"], "at most 50")
	suite.Len(errs, 4)

	// An action that registers no schema takes no params.
	suite.Require().NoError(suite.DB.Model(&effectors.EffectorAction{}).Where("agent_id = ? AND name = ?", suite.agent.ID, "notify-owner").
		Updates(map[string]any{"params_schema": nil, "params_defaults": nil, "params_locked": nil}).Error)
	rec = suite.do("POST", "/api/rules", body)
	suite.Require().Equal(422, rec.Code, rec.Body.String())
	suite.Contains(suite.errorsOf(rec)["actions[0].params"], "declares no parameters")
}
