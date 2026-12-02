//go:build integration

package worker_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/api"
	"github.com/compliance-framework/api/internal/api/handler"
	"github.com/compliance-framework/api/internal/config"
	"github.com/compliance-framework/api/internal/service/effector"
	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	evidencesvc "github.com/compliance-framework/api/internal/service/relational/evidence"
	"github.com/compliance-framework/api/internal/service/worker"
	"github.com/compliance-framework/api/internal/tests"
	"github.com/compliance-framework/api/sdk"
	"github.com/compliance-framework/api/sdk/types"
	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/suite"
	"go.uber.org/zap"
	"gorm.io/datatypes"
)

func TestEffectorsEndToEndIntegration(t *testing.T) {
	suite.Run(t, new(EffectorsEndToEndSuite))
}

// EffectorsEndToEndSuite runs the API routes, the real River jobs and a fake effector agent
// that verifies signatures as the agent does.
type EffectorsEndToEndSuite struct {
	tests.IntegrationTestSuite
}

func (s *EffectorsEndToEndSuite) SetupTest() {
	s.Require().NoError(s.Migrator.Refresh())
}

// fakeEffector is an effector agent's listener: it installs the delivery keys from the
// registration, rejects unsigned or badly signed deliveries (401) and answers the verify
// challenge.
type fakeEffector struct {
	mu       sync.Mutex
	keys     []ed25519.PublicKey
	hooks    []types.EffectorWebhook
	rejected int
}

func (f *fakeEffector) setKeys(keys []types.DeliveryKey) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keys = nil
	for _, k := range keys {
		raw, err := base64.StdEncoding.DecodeString(k.PublicKey)
		if err != nil {
			return err
		}
		f.keys = append(f.keys, ed25519.PublicKey(raw))
	}
	return nil
}

func (f *fakeEffector) verify(r *http.Request, body []byte) bool {
	ts := r.Header.Get(effector.HeaderWebhookTimestamp)
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || time.Since(time.Unix(sec, 0)).Abs() > 5*time.Minute {
		return false
	}
	if r.Header.Get(types.EffectorProtocolHeader) != "1" {
		return false
	}
	msg := []byte(r.Header.Get(effector.HeaderWebhookID) + "." + ts + "." + string(body))
	for _, part := range strings.Fields(r.Header.Get(effector.HeaderWebhookSignature)) {
		version, sig, ok := strings.Cut(part, ",")
		if !ok || version != "v1a" {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(sig)
		if err != nil {
			continue
		}
		for _, k := range f.keys {
			if ed25519.Verify(k, msg, raw) {
				return true
			}
		}
	}
	return false
}

func (f *fakeEffector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.URL.Path != "/v1/webhook" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if len(f.keys) == 0 {
		w.WriteHeader(http.StatusServiceUnavailable) // not registered yet: the API retries
		return
	}
	if !f.verify(r, body) {
		f.rejected++
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var hook types.EffectorWebhook
	if err := json.Unmarshal(body, &hook); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	f.hooks = append(f.hooks, hook)
	if hook.Type == types.EffectorEventVerify {
		_ = json.NewEncoder(w).Encode(map[string]string{"challenge": hook.Challenge})
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func (f *fakeEffector) effectHooks() []types.EffectorWebhook {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []types.EffectorWebhook
	for _, h := range f.hooks {
		if h.Effect != nil {
			out = append(out, h)
		}
	}
	return out
}

func (s *EffectorsEndToEndSuite) TestEvidenceToSignedDeliveries() {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	logger := zap.NewNop().Sugar()

	// The effector agent's listener.
	agentListener := &fakeEffector{}
	agentSrv := httptest.NewServer(agentListener)
	defer agentSrv.Close()

	// Effectors on (http allowed for the test listener), River running the real jobs.
	cfg := *s.Config
	cfg.Effector = &config.EffectorConfig{AllowInsecureWebhooks: true, SigningKeyPath: "/unused"}
	cfg.WebBaseURL = "https://ccf.example"
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	s.Require().NoError(err)
	signer := effector.NewSigner(priv, nil)
	effectorsSvc := worker.StartEffectorsForTest(s.T(), s.DB, &cfg, signer)
	engine, scheduler := effectorsSvc.EffectsEngine(), effectorsSvc.EffectorJobs()
	s.Require().NotNil(engine)
	s.Require().NotNil(scheduler)

	// The API.
	evidence := evidencesvc.NewEvidenceService(s.DB, logger, &config.Config{EvidenceDefaultExpiryMonths: 1}, nil, evidencesvc.WithDomainEvents())
	metrics := api.NewMetricsHandler(context.Background(), logger)
	server := api.NewServer(context.Background(), logger, &cfg, metrics)
	handler.RegisterHandlers(server, logger, s.DB, &cfg, &handler.APIServices{
		EvidenceService: evidence, RulesLifecycle: engine, EffectorSigner: signer, EffectorJobs: scheduler,
	})
	userToken, err := s.GetAuthToken()
	s.Require().NoError(err)
	asUser := func(method, path string, body any) (int, []byte) {
		raw, err := json.Marshal(body)
		s.Require().NoError(err)
		req := httptest.NewRequest(method, path, bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+*userToken)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		server.E().ServeHTTP(rec, req)
		return rec.Code, rec.Body.Bytes()
	}

	// 1. The admin creates the agent and its key, and sets its base URL.
	agent, err := s.CreateAgent("platform-notify")
	s.Require().NoError(err)
	key, secret, err := s.CreateAgentKey(agent, "key")
	s.Require().NoError(err)
	agentToken, err := s.GetAgentToken(agent, key)
	s.Require().NoError(err)
	code, body := asUser(http.MethodPut, "/api/admin/agents/"+agent.ID.String()+"/effector", map[string]any{"base-url": agentSrv.URL})
	s.Require().Equal(http.StatusOK, code, string(body))

	// 2. The agent registers its instance and action through the SDK.
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/auth/agent/token" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": *agentToken, "token_type": "Bearer", "expires_in": 3600})
			return
		}
		server.E().ServeHTTP(w, r)
	}))
	defer apiSrv.Close()
	agentClient := sdk.NewClient(apiSrv.Client(), &sdk.Config{BaseURL: apiSrv.URL, AgentAuth: &sdk.AgentAuthConfig{ClientID: key.ClientID, ClientSecret: secret}})
	instance := uuid.New()
	reg, err := agentClient.Effector.Register(ctx, instance, types.EffectorRegistration{
		Version: "1.9.0", BaseURL: agentSrv.URL + "/",
		Plugins: []types.EffectorPlugin{{Name: "slack", Version: "1.0.0", Digest: "sha256:41ab"}},
		Actions: []types.EffectorAction{{
			Name: "notify-owner", Plugin: "slack", Effect: "notify", RuleKinds: []string{"state"},
			Targets:       types.EffectorActionTargets{Include: []string{"slack-user:*"}, Exclude: []string{}},
			TargetSchemes: []types.EffectorTargetScheme{{Name: "slack-user", ValuePattern: "U[A-Z0-9]+"}},
			OnClear:       "resolve", Observations: []types.EffectorObservationType{},
		}},
	})
	s.Require().NoError(err)
	s.Require().NoError(agentListener.setKeys(reg.DeliveryKeys))

	// 3. effector.verify makes the agent ready.
	s.waitFor(ctx, "the agent effector to be ready", func() bool {
		var ae effectors.AgentEffector
		return s.DB.First(&ae, "agent_id = ?", agent.ID).Error == nil && ae.Status == effectors.AgentEffectorReady
	})

	// 4. A rule on evidence labels.
	code, body = asUser(http.MethodPost, "/api/rules", map[string]any{
		"name": "Failing evidence notifies its owner",
		"trigger": map[string]any{
			"source": "evidence",
			"when":   `"owner" in subject.labels && subject.status == "not-satisfied"`,
		},
		"actions": []any{map[string]any{
			"effector":    map[string]any{"agent": "platform-notify", "action": "notify-owner"},
			"target":      map[string]any{"expr": `"slack-user:" + subject.labels["owner"]`},
			"repeat":      "1d",
			"max-repeats": 2,
		}},
	})
	s.Require().Equal(http.StatusCreated, code, string(body))

	// 5. Failing evidence: a signed effect.apply arrives.
	stream := uuid.New()
	ingest := func(status string) {
		ts := time.Now().UTC()
		_, err := evidence.Create(ctx, evidencesvc.CreateEvidenceParams{
			Evidence: relational.Evidence{
				UUID: stream, Title: "Branch protection on main", Start: ts.Add(-time.Second), End: ts,
				Status: datatypes.NewJSONType(oscalTypes_1_1_3.ObjectiveStatus{State: status}),
			},
			Labels: []relational.Labels{{Name: "owner", Value: "UALICE"}, {Name: "team", Value: "platform"}},
		})
		s.Require().NoError(err)
	}
	ingest("not-satisfied")
	s.waitFor(ctx, "effect.apply", func() bool { return len(agentListener.effectHooks()) >= 1 })
	apply := agentListener.effectHooks()[0]
	s.Equal(types.EffectEventApply, apply.Type)
	doc := apply.Effect
	s.Equal(int64(1), doc.Generation)
	s.Equal(types.EffectTransitionActivated, doc.Transition)
	s.Equal(types.EffectStateActive, doc.State)
	s.NotNil(doc.ActiveSince)
	s.Equal("Failing evidence notifies its owner", doc.Rule.Name)
	s.Equal("state", doc.Rule.Kind)
	s.Equal("notify-owner", doc.Action.EffectorAction)
	s.Equal("notify", doc.Action.Effect)
	s.Equal(2, doc.Action.MaxRepeats)
	s.Equal(types.EffectTarget{Identity: "slack-user:UALICE", Scheme: "slack-user", Value: "UALICE"}, doc.Target)
	s.Equal("evidence", doc.Trigger.Source)
	s.Require().Len(doc.Trigger.Subjects, 1)
	subject := doc.Trigger.Subjects[0]
	s.Equal(stream.String(), subject.ID)
	s.Equal("Branch protection on main", subject.Title)
	s.Equal("https://ccf.example/evidence/history/"+stream.String(), subject.URL, "the UI's page for the stream, not an evidence record")
	var subjectDoc struct {
		Status string            `json:"status"`
		Labels map[string]string `json:"labels"`
	}
	s.Require().NoError(json.Unmarshal(subject.Document, &subjectDoc))
	s.Equal("not-satisfied", subjectDoc.Status)
	s.Equal("UALICE", subjectDoc.Labels["owner"])
	s.Equal(&types.EffectChanges{Entered: []string{stream.String()}, Left: []string{}}, doc.Trigger.Changes)
	s.Equal("https://ccf.example/admin/rules/"+doc.Rule.ID+"/effects/"+doc.ID, doc.Links["ui"])
	s.Nil(doc.Applied)
	s.Zero(agentListener.rejected)

	// 6. The agent reports the status; its held digest matches.
	s.Require().NoError(agentClient.Effector.ReportStatus(ctx, doc.ID, types.EffectStatusReport{
		Generation: 1, Status: types.EffectStatusApplied, Refs: map[string]any{"ts": "1700000000.1"},
		Links: []types.EffectLink{{Rel: "message", Href: "https://slack.example/archives/D1/p1"}}, ObservedAt: time.Now(),
	}))
	held := effector.HeldDigest([]effector.HeldPair{{ID: doc.ID, Generation: 1}})
	hb, err := agentClient.Heartbeat.Send(ctx, types.Heartbeat{UUID: instance, CreatedAt: time.Now(), Effector: &types.EffectorHeartbeat{RegistrationRevision: reg.Revision, HeldDigest: held}})
	s.Require().NoError(err)
	s.False(hb.Effector.Resync)
	listed, err := agentClient.Effector.ListAllEffects(ctx, "", "")
	s.Require().NoError(err)
	s.Require().Len(listed, 1)
	s.Equal(doc.ID, listed[0].ID)

	// 7. Passing evidence: effect.clear, carrying what the agent reported.
	ingest("satisfied")
	s.waitFor(ctx, "effect.clear", func() bool { return len(agentListener.effectHooks()) >= 2 })
	clear := agentListener.effectHooks()[1]
	s.Equal(types.EffectEventClear, clear.Type)
	s.Equal(doc.ID, clear.Effect.ID)
	s.Equal(int64(2), clear.Effect.Generation)
	s.Equal(types.EffectTransitionCleared, clear.Effect.Transition)
	s.Equal(types.EffectStateInactive, clear.Effect.State)
	s.Empty(clear.Effect.Trigger.Subjects)
	s.Equal(&types.EffectChanges{Entered: []string{}, Left: []string{stream.String()}}, clear.Effect.Trigger.Changes)
	s.Require().NotNil(clear.Effect.Applied)
	s.Equal(int64(1), clear.Effect.Applied.Generation)
	s.Equal(map[string]any{"ts": "1700000000.1"}, clear.Effect.Applied.Refs)
	s.Require().Len(clear.Effect.Applied.Links, 1)

	// 8. Once the clear is applied, the effect leaves the held set.
	s.Require().NoError(agentClient.Effector.ReportStatus(ctx, doc.ID, types.EffectStatusReport{Generation: 2, Status: types.EffectStatusApplied, ObservedAt: time.Now()}))
	listed, err = agentClient.Effector.ListAllEffects(ctx, "", "")
	s.Require().NoError(err)
	s.Empty(listed)
	hb, err = agentClient.Heartbeat.Send(ctx, types.Heartbeat{UUID: instance, CreatedAt: time.Now(), Effector: &types.EffectorHeartbeat{RegistrationRevision: reg.Revision, HeldDigest: effector.HeldDigest(nil)}})
	s.Require().NoError(err)
	s.False(hb.Effector.Resync)

	var deliveries []effectors.EffectDelivery
	s.Require().NoError(s.DB.Where("effect_id = ?", doc.ID).Order("id").Find(&deliveries).Error)
	s.Require().Len(deliveries, 2)
	for _, d := range deliveries {
		s.Equal(http.StatusAccepted, *d.StatusCode)
	}
}

func (s *EffectorsEndToEndSuite) waitFor(ctx context.Context, what string, cond func() bool) {
	for !cond() {
		select {
		case <-ctx.Done():
			s.FailNow("timed out waiting for " + what)
		case <-time.After(100 * time.Millisecond):
		}
	}
}
