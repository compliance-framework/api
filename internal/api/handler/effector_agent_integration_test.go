//go:build integration

package handler

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/api"
	"github.com/compliance-framework/api/internal/service/effector"
	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/compliance-framework/api/internal/tests"
	"github.com/compliance-framework/api/sdk"
	"github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
	"github.com/stretchr/testify/suite"
	"go.uber.org/zap"
)

func TestEffectorAgentApi(t *testing.T) {
	suite.Run(t, new(EffectorAgentApiSuite))
}

// recordingEffectorJobs records the effector jobs routes enqueue.
type recordingEffectorJobs struct {
	mu         sync.Mutex
	verify     []uuid.UUID
	deliveries []effectsDeliverCall
	// failDeliver makes EnqueueEffectDeliver fail.
	failDeliver bool
}

type effectsDeliverCall struct {
	EffectID   uuid.UUID
	Generation int64
}

func (j *recordingEffectorJobs) EnqueueEffectorVerify(_ context.Context, agentID uuid.UUID) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.verify = append(j.verify, agentID)
	return nil
}

func (j *recordingEffectorJobs) EnqueueEffectDeliver(_ context.Context, effectID uuid.UUID, generation int64) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.failDeliver {
		return errors.New("queue down")
	}
	j.deliveries = append(j.deliveries, effectsDeliverCall{effectID, generation})
	return nil
}

func (j *recordingEffectorJobs) reset() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.verify, j.deliveries, j.failDeliver = nil, nil, false
}

func (j *recordingEffectorJobs) verifyCount() int {
	j.mu.Lock()
	defer j.mu.Unlock()
	return len(j.verify)
}

type EffectorAgentApiSuite struct {
	tests.IntegrationTestSuite
	server *api.Server
	signer *effector.Signer
	jobs   *recordingEffectorJobs

	agent    *relational.Agent
	client   *sdk.Client
	http     *httptest.Server
	instance uuid.UUID
}

func (s *EffectorAgentApiSuite) SetupSuite() {
	s.IntegrationTestSuite.SetupSuite()
	logger := zap.NewNop().Sugar()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	s.Require().NoError(err)
	s.signer = effector.NewSigner(priv, nil)
	s.jobs = &recordingEffectorJobs{}
	env, err := rules.NewEvidenceEnv(0)
	s.Require().NoError(err)
	engine := effects.NewEngine(s.DB, env, &recordingScheduler{}, time.Hour, logger)
	metrics := api.NewMetricsHandler(context.Background(), logger)
	s.server = api.NewServer(context.Background(), logger, s.Config, metrics)
	RegisterHandlers(s.server, logger, s.DB, s.Config, &APIServices{EffectorSigner: s.signer, EffectorJobs: s.jobs, RulesLifecycle: engine})
}

func (s *EffectorAgentApiSuite) SetupTest() {
	s.Require().NoError(s.Migrator.Refresh())
	s.jobs.reset()
	s.agent, s.client, s.http = newEffectorAgentClient(&s.IntegrationTestSuite, s.server, "platform-notify")
	s.T().Cleanup(s.http.Close)
	s.instance = uuid.New()
}

// newEffectorAgentClient creates an agent and key, and an SDK client for it against the
// server; the token route returns a token minted for the key.
func newEffectorAgentClient(suite *tests.IntegrationTestSuite, server *api.Server, name string) (*relational.Agent, *sdk.Client, *httptest.Server) {
	agent, err := suite.CreateAgent(name)
	suite.Require().NoError(err)
	key, secret, err := suite.CreateAgentKey(agent, "key")
	suite.Require().NoError(err)
	token, err := suite.GetAgentToken(agent, key)
	suite.Require().NoError(err)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/auth/agent/token" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": *token, "token_type": "Bearer", "expires_in": 3600})
			return
		}
		server.E().ServeHTTP(w, r)
	}))
	client := sdk.NewClient(srv.Client(), &sdk.Config{BaseURL: srv.URL, AgentAuth: &sdk.AgentAuthConfig{ClientID: key.ClientID, ClientSecret: secret}})
	return agent, client, srv
}

func notifyRegistration(baseURL string) types.EffectorRegistration {
	return types.EffectorRegistration{
		Version: "1.9.0",
		BaseURL: baseURL,
		Plugins: []types.EffectorPlugin{{Name: "slack", Version: "1.0.0", Digest: "sha256:41ab"}},
		Actions: []types.EffectorAction{{
			Name: "notify-owner", Description: "DM the owner", Plugin: "slack", Effect: "notify",
			RuleKinds:     []string{"state"},
			Targets:       types.EffectorActionTargets{Include: []string{"slack-user:*"}, Exclude: []string{}},
			TargetSchemes: []types.EffectorTargetScheme{{Name: "slack-user", ValuePattern: "U[A-Z0-9]+"}},
			OnClear:       "resolve",
			Observations:  []types.EffectorObservationType{},
		}},
	}
}

func (s *EffectorAgentApiSuite) setBaseURL(url, status string) {
	s.Require().NoError(s.DB.Save(&effectors.AgentEffector{AgentID: *s.agent.ID, BaseURL: url, Status: status}).Error)
}

func apiStatus(err error) int {
	var apiErr *sdk.APIStatusError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode
	}
	return 0
}

func (s *EffectorAgentApiSuite) TestRegistration() {
	ctx := context.Background()
	reg := notifyRegistration("https://agent.example:443/")

	// No base URL set: 409, but the actions are stored and the instance row exists.
	_, err := s.client.Effector.Register(ctx, s.instance, reg)
	s.Equal(http.StatusConflict, apiStatus(err), "%v", err)
	var actions []effectors.EffectorAction
	s.Require().NoError(s.DB.Where("agent_id = ?", s.agent.ID).Find(&actions).Error)
	s.Require().Len(actions, 1)
	s.Equal("notify-owner", actions[0].Name)
	var inst relational.AgentInstance
	s.Require().NoError(s.DB.Where("agent_id = ? AND instance_id = ?", s.agent.ID, s.instance).First(&inst).Error)

	// A different base URL: 409.
	s.setBaseURL("https://other.example", effectors.AgentEffectorPendingVerify)
	_, err = s.client.Effector.Register(ctx, s.instance, reg)
	s.Equal(http.StatusConflict, apiStatus(err))

	// The matching URL (after normalisation): 200, keys, verification enqueued.
	s.setBaseURL("https://agent.example", effectors.AgentEffectorPendingVerify)
	res, err := s.client.Effector.Register(ctx, s.instance, reg)
	s.Require().NoError(err)
	s.Equal(int64(1), res.Revision)
	s.Equal(s.signer.DeliveryKeys(), res.DeliveryKeys)
	s.Equal(1, s.jobs.verifyCount())

	// Idempotent; a changed body bumps the revision.
	res, err = s.client.Effector.Register(ctx, s.instance, reg)
	s.Require().NoError(err)
	s.Equal(int64(1), res.Revision)
	reg.Actions[0].Description = "changed"
	res, err = s.client.Effector.Register(ctx, s.instance, reg)
	s.Require().NoError(err)
	s.Equal(int64(2), res.Revision)

	// Invalid bodies: 422.
	for _, mutate := range []func(*types.EffectorRegistration){
		func(r *types.EffectorRegistration) { r.Actions[0].OnClear = "explode" },
		func(r *types.EffectorRegistration) { r.Actions[0].RuleKinds = []string{"nope"} },
		func(r *types.EffectorRegistration) { r.Actions = append(r.Actions, r.Actions[0]) },
		func(r *types.EffectorRegistration) { r.Actions[0].Targets.Include = []string{"slack-channel:#x"} },
		func(r *types.EffectorRegistration) { r.Actions[0].TargetSchemes[0].ValuePattern = "(" },
		func(r *types.EffectorRegistration) { r.Actions[0].Effect = "Not A Label" },
	} {
		bad := notifyRegistration("https://agent.example")
		mutate(&bad)
		_, err := s.client.Effector.Register(ctx, s.instance, bad)
		s.Equal(http.StatusUnprocessableEntity, apiStatus(err), "%v", err)
	}
}

// notifyParams is a parameter schema with a layout enum and a per-transition template.
func notifyParams() *types.EffectorActionParams {
	return &types.EffectorActionParams{
		Schema: json.RawMessage(`{"type":"object","properties":{
			"layout":{"type":"string","enum":["short","detailed"],"default":"detailed"},
			"on":{"type":"object","properties":{"repeated":{"type":"object","properties":{"text":{"type":"string","format":"template","maxLength":100}}}}}}}`),
		Defaults: map[string]any{"layout": "short"},
		Locked:   []string{"layout"},
	}
}

// Registration field errors reach the agent as 422 with the field's path (the service tests
// cover every check).
func (s *EffectorAgentApiSuite) TestRegistrationParamsFieldErrors() {
	ctx := context.Background()
	s.setBaseURL("https://agent.example", effectors.AgentEffectorReady)
	reg := notifyRegistration("https://agent.example")
	reg.Actions[0].Params = notifyParams()
	_, err := s.client.Effector.Register(ctx, s.instance, reg)
	s.Require().NoError(err)

	bad := notifyRegistration("https://agent.example")
	bad.Actions[0].Params = notifyParams()
	bad.Actions[0].Params.Defaults = map[string]any{"layout": "huge"}
	_, err = s.client.Effector.Register(ctx, s.instance, bad)
	s.Equal(http.StatusUnprocessableEntity, apiStatus(err), "%v", err)
	var apiErr *sdk.APIStatusError
	s.Require().True(errors.As(err, &apiErr))
	s.Contains(apiErr.Body, `"actions[0].params.defaults.layout"`)
}

// seedEffect creates a rule action and an effect for the agent at generation gen.
func (s *EffectorAgentApiSuite) seedEffect(agentID uuid.UUID, target, state string, gen int64, held bool) effectors.Effect {
	rule := effectors.Rule{
		Name: "r-" + target, Source: effectors.SourceEvidence, Kind: effectors.RuleKindState, WhenExpr: "true", Enabled: true,
		Actions: []effectors.RuleAction{{AgentID: agentID, EffectorAction: "notify-owner", TargetIdentity: &target, Status: effectors.RuleActionStatusOK}},
	}
	s.Require().NoError(s.DB.Create(&rule).Error)
	e := effectors.Effect{
		RuleID: rule.ID, RuleActionID: rule.Actions[0].ID, AgentID: agentID, EffectorAction: "notify-owner",
		TargetIdentity: target, State: state, Generation: gen, Transition: types.EffectTransitionActivated, Held: held,
	}
	s.Require().NoError(s.DB.Create(&e).Error)
	return e
}

func (s *EffectorAgentApiSuite) TestEffectsAndStatus() {
	ctx := context.Background()
	// Before registering, the effects routes answer 403.
	_, err := s.client.Effector.ListEffects(ctx, types.EffectListOptions{})
	s.Equal(http.StatusForbidden, apiStatus(err))

	s.setBaseURL("https://agent.example", effectors.AgentEffectorReady)
	_, err = s.client.Effector.Register(ctx, s.instance, notifyRegistration("https://agent.example"))
	s.Require().NoError(err)

	active := s.seedEffect(*s.agent.ID, "slack-user:UA", effectors.EffectStateActive, 2, true)
	cleared := s.seedEffect(*s.agent.ID, "slack-user:UB", effectors.EffectStateInactive, 3, true)
	s.seedEffect(*s.agent.ID, "slack-user:UC", effectors.EffectStateInactive, 1, false)
	other, _, otherSrv := newEffectorAgentClient(&s.IntegrationTestSuite, s.server, "other")
	defer otherSrv.Close()
	foreign := s.seedEffect(*other.ID, "slack-user:UD", effectors.EffectStateActive, 1, true)

	all, err := s.client.Effector.ListAllEffects(ctx, "", "")
	s.Require().NoError(err)
	ids := map[string]int64{}
	for _, e := range all {
		ids[e.ID] = e.Generation
	}
	s.Equal(map[string]int64{active.ID.String(): 2, cleared.ID.String(): 3}, ids, "only the agent's held effects")
	onlyActive, err := s.client.Effector.ListAllEffects(ctx, "slack", effectors.EffectStateActive)
	s.Require().NoError(err)
	s.Len(onlyActive, 1)
	none, err := s.client.Effector.ListAllEffects(ctx, "github", "")
	s.Require().NoError(err)
	s.Empty(none)

	got, err := s.client.Effector.GetEffect(ctx, active.ID.String())
	s.Require().NoError(err)
	s.Equal(int64(2), got.Generation)
	s.Equal("UA", got.Target.Value)
	_, err = s.client.Effector.GetEffect(ctx, foreign.ID.String())
	s.ErrorIs(err, sdk.ErrEffectNotFound)

	// Status: refs merged key by key, links replaced only when present.
	report := func(id uuid.UUID, r types.EffectStatusReport) error {
		return s.client.Effector.ReportStatus(ctx, id.String(), r)
	}
	s.Require().NoError(report(active.ID, types.EffectStatusReport{
		Generation: 2, Status: types.EffectStatusInProgress,
		Refs:  map[string]any{"ts": "1.2", "channel": "D1"},
		Links: []types.EffectLink{{Rel: "message", Href: "https://slack.example/m/1", Title: "DM"}},
	}))
	s.Require().NoError(report(active.ID, types.EffectStatusReport{Generation: 2, Status: types.EffectStatusApplied, Refs: map[string]any{"channel": nil, "n": 1}}))
	got, err = s.client.Effector.GetEffect(ctx, active.ID.String())
	s.Require().NoError(err)
	s.Require().NotNil(got.Applied)
	s.Equal(types.EffectStatusApplied, got.Applied.Status)
	s.Equal(map[string]any{"ts": "1.2", "n": float64(1)}, got.Applied.Refs)
	s.Require().Len(got.Applied.Links, 1)
	s.Equal("message", got.Applied.Links[0].Rel)

	// Lower generation: 409; unknown generation or status: 422.
	s.ErrorIs(report(active.ID, types.EffectStatusReport{Generation: 1, Status: types.EffectStatusApplied}), sdk.ErrEffectGenerationConflict)
	s.Equal(http.StatusUnprocessableEntity, apiStatus(report(active.ID, types.EffectStatusReport{Generation: 3, Status: types.EffectStatusApplied})))
	s.Equal(http.StatusUnprocessableEntity, apiStatus(report(active.ID, types.EffectStatusReport{Generation: 2, Status: "done"})))
	s.ErrorIs(report(foreign.ID, types.EffectStatusReport{Generation: 1, Status: types.EffectStatusApplied}), sdk.ErrEffectNotFound)

	// A non-https link is dropped, not rejected: the status is kept and the message says so.
	s.Require().NoError(report(active.ID, types.EffectStatusReport{
		Generation: 2, Status: types.EffectStatusApplied, Message: "posted",
		Links: []types.EffectLink{{Rel: "x", Href: "http://x"}},
	}))
	got, err = s.client.Effector.GetEffect(ctx, active.ID.String())
	s.Require().NoError(err)
	s.Equal(types.EffectStatusApplied, got.Applied.Status)
	s.Contains(got.Applied.Message, "dropped 1 invalid link")

	// An active effect stays held when applied; a cleared one is dropped once applied.
	s.Require().NoError(report(cleared.ID, types.EffectStatusReport{Generation: 3, Status: types.EffectStatusInProgress}))
	held := func(id uuid.UUID) bool {
		var e effectors.Effect
		s.Require().NoError(s.DB.First(&e, "id = ?", id).Error)
		return e.Held
	}
	s.True(held(cleared.ID))
	s.Require().NoError(report(cleared.ID, types.EffectStatusReport{Generation: 3, Status: types.EffectStatusApplied}))
	s.False(held(cleared.ID))
	s.True(held(active.ID))
	all, err = s.client.Effector.ListAllEffects(ctx, "", "")
	s.Require().NoError(err)
	s.Len(all, 1)
}

func (s *EffectorAgentApiSuite) TestHeartbeat() {
	ctx := context.Background()
	s.setBaseURL("https://agent.example", effectors.AgentEffectorPendingVerify)
	_, err := s.client.Effector.Register(ctx, s.instance, notifyRegistration("https://agent.example"))
	s.Require().NoError(err)
	a := s.seedEffect(*s.agent.ID, "slack-user:UA", effectors.EffectStateActive, 2, true)
	b := s.seedEffect(*s.agent.ID, "slack-user:UB", effectors.EffectStateActive, 5, true)
	s.seedEffect(*s.agent.ID, "slack-user:UC", effectors.EffectStateInactive, 1, false)

	held := effector.HeldDigest([]effector.HeldPair{{ID: b.ID.String(), Generation: 5}, {ID: a.ID.String(), Generation: 2}})
	send := func(digest string) *types.HeartbeatResponse {
		resp, err := s.client.Heartbeat.Send(ctx, types.Heartbeat{
			UUID: s.instance, CreatedAt: time.Now(),
			Effector: &types.EffectorHeartbeat{RegistrationRevision: 1, HeldDigest: digest},
		})
		s.Require().NoError(err)
		s.Require().NotNil(resp.Effector)
		return resp
	}
	s.jobs.reset()
	resp := send(held)
	s.False(resp.Effector.Resync)
	s.Equal(s.signer.DeliveryKeys(), resp.Effector.DeliveryKeys)
	s.Equal(1, s.jobs.verifyCount(), "pending-verify enqueues verification")

	s.True(send(effector.HeldDigest(nil)).Effector.Resync, "a different held set resyncs")

	// An admin's resync is answered once.
	s.Require().NoError(s.DB.Model(&effectors.AgentEffector{}).Where("agent_id = ?", s.agent.ID).Update("resync_requested", true).Error)
	s.True(send(held).Effector.Resync)
	s.False(send(held).Effector.Resync)

	var inst effectors.AgentEffectorInstance
	s.Require().NoError(s.DB.First(&inst, "agent_id = ? AND instance_id = ?", s.agent.ID, s.instance).Error)
	s.Equal(held, *inst.HeldDigest)
	s.NotNil(inst.HeartbeatAt)

	// Without an effector block: no body.
	resp2, err := s.client.Heartbeat.Send(ctx, types.Heartbeat{UUID: s.instance, CreatedAt: time.Now()})
	s.Require().NoError(err)
	s.Nil(resp2.Effector)
}

// A NUL character from an agent never gives a 500 (Postgres rejects it in text and jsonb, and
// the agent's retries would fail the same way): free text is stored without it, and JSON
// stored as jsonb that holds one is a 400 naming the field.
func (s *EffectorAgentApiSuite) TestNULInAgentText() {
	ctx := context.Background()
	s.setBaseURL("https://agent.example", effectors.AgentEffectorReady)
	reg := notifyRegistration("https://agent.example")
	reg.Version = "1.9\x00.0"
	reg.Actions[0].Description = "DM\x00 the owner"
	reg.Actions[0].TargetSchemes[0].Description = "Slack\x00 user"
	_, err := s.client.Effector.Register(ctx, s.instance, reg)
	s.Require().NoError(err)
	var action effectors.EffectorAction
	s.Require().NoError(s.DB.First(&action, "agent_id = ?", s.agent.ID).Error)
	s.Equal("DM the owner", action.Description)
	s.Equal("Slack user", action.TargetSchemes[0].Description)
	var inst effectors.AgentEffectorInstance
	s.Require().NoError(s.DB.First(&inst, "agent_id = ? AND instance_id = ?", s.agent.ID, s.instance).Error)
	s.Equal("1.9.0", inst.Version)

	for field, mutate := range map[string]func(*types.EffectorRegistration){
		"actions[0].params.schema.properties.layout.description": func(r *types.EffectorRegistration) {
			r.Actions[0].Params = &types.EffectorActionParams{Schema: json.RawMessage(`{"type":"object","properties":{"layout":{"type":"string","description":"a\u0000b"}}}`)}
		},
		"actions[0].params.defaults.layout": func(r *types.EffectorRegistration) {
			r.Actions[0].Params = notifyParams()
			r.Actions[0].Params.Defaults = map[string]any{"layout": "short\x00"}
		},
		"actions[0].plugin": func(r *types.EffectorRegistration) { r.Actions[0].Plugin = "sl\x00ack" },
	} {
		bad := notifyRegistration("https://agent.example")
		mutate(&bad)
		_, err := s.client.Effector.Register(ctx, s.instance, bad)
		s.Equal(http.StatusBadRequest, apiStatus(err), "%s: %v", field, err)
		var apiErr *sdk.APIStatusError
		s.Require().True(errors.As(err, &apiErr))
		s.Contains(apiErr.Body, `"`+field+`"`)
	}

	// Status: the message and a link's text are stored without the NUL; refs with one are a 400.
	active := s.seedEffect(*s.agent.ID, "slack-user:UA", effectors.EffectStateActive, 2, true)
	s.Require().NoError(s.client.Effector.ReportStatus(ctx, active.ID.String(), types.EffectStatusReport{
		Generation: 2, Status: types.EffectStatusFailed, Message: "github: bad\x00byte",
		Links: []types.EffectLink{{Rel: "pull\x00-request", Href: "https://github.example/pr/1", Title: "PR\x00 1"}},
	}))
	got, err := s.client.Effector.GetEffect(ctx, active.ID.String())
	s.Require().NoError(err)
	s.Require().NotNil(got.Applied)
	s.Equal(types.EffectStatusFailed, got.Applied.Status)
	s.Equal("github: badbyte", got.Applied.Message)
	s.Equal([]types.EffectLink{{Rel: "pull-request", Href: "https://github.example/pr/1", Title: "PR 1"}}, got.Applied.Links)
	err = s.client.Effector.ReportStatus(ctx, active.ID.String(), types.EffectStatusReport{Generation: 2, Status: types.EffectStatusFailed, Refs: map[string]any{"k": "a\x00b"}})
	s.Equal(http.StatusBadRequest, apiStatus(err), "%v", err)
	var apiErr *sdk.APIStatusError
	s.Require().True(errors.As(err, &apiErr))
	s.Contains(apiErr.Body, `"refs.k"`)

	// Heartbeat: a NUL in held_digest is a 400, not a silently dropped effector block.
	_, err = s.client.Heartbeat.Send(ctx, types.Heartbeat{
		UUID: s.instance, CreatedAt: time.Now(),
		Effector: &types.EffectorHeartbeat{RegistrationRevision: 1, HeldDigest: "sha256:\x00"},
	})
	s.Equal(http.StatusBadRequest, apiStatus(err), "%v", err)
}

// A params schema holding bytes jsonb rejects (an unpaired surrogate escape, invalid UTF-8)
// never gives a 500: the registration is stored with U+FFFD in their place.
func (s *EffectorAgentApiSuite) TestUnstorableSchemaBytes() {
	ctx := context.Background()
	s.setBaseURL("https://agent.example", effectors.AgentEffectorReady)
	for name, schema := range map[string]string{
		"lone surrogate": `{"type":"object","properties":{"layout":{"type":"string","description":"a\ud800b"}}}`,
		"invalid utf-8":  "{\"type\":\"object\",\"properties\":{\"layout\":{\"type\":\"string\",\"description\":\"a\xffb\"}}}",
	} {
		reg := notifyRegistration("https://agent.example")
		reg.Actions[0].Params = &types.EffectorActionParams{Schema: json.RawMessage(schema)}
		_, err := s.client.Effector.Register(ctx, s.instance, reg)
		s.Require().NoError(err, "%s: status %d", name, apiStatus(err))
		var action effectors.EffectorAction
		s.Require().NoError(s.DB.First(&action, "agent_id = ?", s.agent.ID).Error)
		var stored struct {
			Properties map[string]struct {
				Description string `json:"description"`
			} `json:"properties"`
		}
		s.Require().NoError(json.Unmarshal(action.ParamsSchema, &stored), name)
		s.Equal("a\uFFFDb", stored.Properties["layout"].Description, name)
	}
}

// The effector routes take agent tokens only: a user session is refused.
func (s *EffectorAgentApiSuite) TestUserTokensAreRefused() {
	token, err := s.GetAuthToken()
	s.Require().NoError(err)
	for _, r := range []struct{ method, path string }{
		{http.MethodPut, "/api/agent/instances/" + s.instance.String() + "/effector"},
		{http.MethodGet, "/api/agent/effects"},
		{http.MethodGet, "/api/agent/effects/" + uuid.NewString()},
		{http.MethodPut, "/api/agent/effects/" + uuid.NewString() + "/status"},
	} {
		req := httptest.NewRequest(r.method, r.path, nil)
		req.Header.Set("Authorization", "Bearer "+*token)
		rec := httptest.NewRecorder()
		s.server.E().ServeHTTP(rec, req)
		s.Equal(http.StatusUnauthorized, rec.Code, "%s %s", r.method, r.path)
	}
}
