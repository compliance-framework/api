//go:build integration

package handler

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/api"
	"github.com/compliance-framework/api/internal/config"
	"github.com/compliance-framework/api/internal/service/effector"
	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/compliance-framework/api/internal/tests"
	"github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
	"github.com/stretchr/testify/suite"
	"go.uber.org/zap"
	"gorm.io/datatypes"
)

func TestEffectorAdminApi(t *testing.T) {
	suite.Run(t, new(EffectorAdminApiSuite))
}

// recordingScheduler records the effect engine's jobs.
type recordingScheduler struct {
	mu         sync.Mutex
	deliveries []effects.DeliverArgs
}

func (r *recordingScheduler) EnqueueTick(context.Context, uuid.UUID, time.Time) error { return nil }
func (r *recordingScheduler) EnqueueBackfill(context.Context, uuid.UUID, *uuid.UUID, int64) error {
	return nil
}
func (r *recordingScheduler) EnqueueExpiry(context.Context, string, uuid.UUID, time.Time) error {
	return nil
}
func (r *recordingScheduler) EnqueueDeliver(_ context.Context, d effects.DeliverArgs) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.deliveries = append(r.deliveries, d)
	return nil
}
func (r *recordingScheduler) EnqueueUpdate(ctx context.Context, d effects.DeliverArgs) error {
	return r.EnqueueDeliver(ctx, d)
}

type EffectorAdminApiSuite struct {
	tests.IntegrationTestSuite
	server    *api.Server
	insecure  *api.Server
	jobs      *recordingEffectorJobs
	scheduler *recordingScheduler
}

func (s *EffectorAdminApiSuite) SetupSuite() {
	s.IntegrationTestSuite.SetupSuite()
	logger := zap.NewNop().Sugar()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	s.Require().NoError(err)
	signer := effector.NewSigner(priv, nil)
	s.jobs = &recordingEffectorJobs{}
	s.scheduler = &recordingScheduler{}
	env, err := rules.NewEvidenceEnv(0)
	s.Require().NoError(err)
	engine := effects.NewEngine(s.DB, env, s.scheduler, time.Hour, logger)
	metrics := api.NewMetricsHandler(context.Background(), logger)
	s.server = api.NewServer(context.Background(), logger, s.Config, metrics)
	RegisterHandlers(s.server, logger, s.DB, s.Config, &APIServices{EffectorSigner: signer, EffectorJobs: s.jobs, RulesLifecycle: engine})

	insecureCfg := *s.Config
	insecureCfg.Effector = &config.EffectorConfig{AllowInsecureWebhooks: true}
	s.insecure = api.NewServer(context.Background(), logger, &insecureCfg, api.NewMetricsHandler(context.Background(), logger))
	RegisterHandlers(s.insecure, logger, s.DB, &insecureCfg, &APIServices{EffectorSigner: signer, EffectorJobs: s.jobs, RulesLifecycle: engine})
}

func (s *EffectorAdminApiSuite) SetupTest() {
	s.Require().NoError(s.Migrator.Refresh())
	s.jobs.reset()
	s.scheduler.mu.Lock()
	s.scheduler.deliveries = nil
	s.scheduler.mu.Unlock()
}

func (s *EffectorAdminApiSuite) doOn(server *api.Server, method, path string, body any) *httptest.ResponseRecorder {
	return doAs(&s.IntegrationTestSuite, server, method, path, body)
}

func (s *EffectorAdminApiSuite) do(method, path string, body any) *httptest.ResponseRecorder {
	return s.doOn(s.server, method, path, body)
}

func (s *EffectorAdminApiSuite) view(agentID uuid.UUID) effector.AgentEffectorView {
	rec := s.do(http.MethodGet, "/api/admin/agents/"+agentID.String()+"/effector", nil)
	s.Require().Equal(http.StatusOK, rec.Code, rec.Body.String())
	var resp GenericDataResponse[effector.AgentEffectorView]
	s.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &resp))
	return resp.Data
}

func (s *EffectorAdminApiSuite) TestBaseURL() {
	agent, err := s.CreateAgent("platform-notify")
	s.Require().NoError(err)
	path := "/api/admin/agents/" + agent.ID.String() + "/effector"

	v := s.view(*agent.ID)
	s.Equal(effectors.AgentEffectorNotSet, v.Status)
	s.Equal("platform-notify", v.AgentName)
	s.Len(v.DeliveryKeys, 1)

	// https only, unless insecure webhooks are allowed.
	s.Equal(http.StatusUnprocessableEntity, s.do(http.MethodPut, path, map[string]any{"base-url": "http://agent.local:8080"}).Code)
	s.Equal(http.StatusOK, s.doOn(s.insecure, http.MethodPut, path, map[string]any{"base-url": "http://agent.local:8080"}).Code)
	s.Equal(http.StatusUnprocessableEntity, s.do(http.MethodPut, path, map[string]any{"base-url": "https://agent.example/?q=1"}).Code)
	s.Equal(http.StatusNotFound, s.do(http.MethodPut, "/api/admin/agents/"+uuid.NewString()+"/effector", map[string]any{"base-url": "https://agent.example"}).Code)

	s.jobs.reset()
	rec := s.do(http.MethodPut, path, map[string]any{"base-url": "HTTPS://Agent.Example:443/"})
	s.Require().Equal(http.StatusOK, rec.Code, rec.Body.String())
	v = s.view(*agent.ID)
	s.Equal("https://agent.example", v.BaseURL)
	s.Equal("https://agent.example/v1/webhook", v.WebhookURL)
	s.Equal(effectors.AgentEffectorPendingVerify, v.Status)
	s.Equal(1, s.jobs.verifyCount())

	// Verified, then the same URL again: unchanged. A changed URL resets verification.
	kid := "k1"
	now := time.Now()
	s.Require().NoError(s.DB.Model(&effectors.AgentEffector{}).Where("agent_id = ?", agent.ID).
		Updates(map[string]any{"status": effectors.AgentEffectorReady, "verified_kid": kid, "verified_at": now}).Error)
	s.Equal(http.StatusOK, s.do(http.MethodPut, path, map[string]any{"base-url": "https://agent.example"}).Code)
	s.Equal(effectors.AgentEffectorReady, s.view(*agent.ID).Status)
	s.Equal(http.StatusOK, s.do(http.MethodPut, path, map[string]any{"base-url": "https://agent2.example"}).Code)
	v = s.view(*agent.ID)
	s.Equal(effectors.AgentEffectorPendingVerify, v.Status)
	s.Empty(v.VerifiedKid)
	s.Nil(v.VerifiedAt)

	// There's no admin resync (agents fetch their effects at startup only).
	s.Equal(http.StatusNotFound, s.do(http.MethodPost, path+"/resync", nil).Code)

	// Instances, actions and rule actions show up.
	instance := uuid.New()
	s.Require().NoError(s.DB.Create(&effectors.AgentEffectorInstance{AgentID: *agent.ID, InstanceID: instance, Revision: 2, Version: "1.9.0", RegisteredAt: now, HeartbeatAt: &now}).Error)
	s.Require().NoError(s.DB.Create(&effectors.EffectorAction{
		AgentID: *agent.ID, InstanceID: instance, Name: "notify-owner", Plugin: "slack", Effect: "notify",
		RuleKinds: datatypes.NewJSONSlice([]string{"state"}), Targets: datatypes.NewJSONType(types.EffectorActionTargets{Include: []string{"slack-user:*"}}),
		TargetSchemes: datatypes.NewJSONSlice([]types.EffectorTargetScheme{{Name: "slack-user"}}),
	}).Error)
	rule := seedRule(&s.IntegrationTestSuite, "uses agent", *agent.ID)
	v = s.view(*agent.ID)
	s.Require().Len(v.Instances, 1)
	s.True(v.Instances[0].Fresh)
	s.Require().Len(v.Actions, 1)
	s.Equal("notify-owner", v.Actions[0].Name)
	s.Require().Len(v.UsedBy, 1)
	s.Equal(rule.ID, v.UsedBy[0].RuleID)
}

func (s *EffectorAdminApiSuite) TestDeleteAgentWithRules() {
	doomed, err := s.CreateAgent("doomed")
	s.Require().NoError(err)
	other, err := s.CreateAgent("other")
	s.Require().NoError(err)
	shared := seedRule(&s.IntegrationTestSuite, "shared", *doomed.ID, *other.ID)
	untouched := seedRule(&s.IntegrationTestSuite, "untouched", *other.ID)
	doomedEffect := activeEffect(&s.IntegrationTestSuite, shared, shared.Actions[0])
	otherEffect := activeEffect(&s.IntegrationTestSuite, shared, shared.Actions[1])
	untouchedEffect := activeEffect(&s.IntegrationTestSuite, untouched, untouched.Actions[0])
	s.Require().NoError(s.DB.Create(&effectors.AgentEffector{AgentID: *doomed.ID, BaseURL: "https://doomed.example", Status: effectors.AgentEffectorReady}).Error)

	path := "/api/admin/agents/" + doomed.ID.String()
	rec := s.do(http.MethodDelete, path, nil)
	s.Require().Equal(http.StatusConflict, rec.Code, rec.Body.String())
	var body struct {
		Errors struct {
			Rules []effector.RuleRef `json:"rules"`
		} `json:"errors"`
	}
	s.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &body))
	s.Equal([]effector.RuleRef{{ID: shared.ID, Name: "shared"}}, body.Errors.Rules)

	rec = s.do(http.MethodDelete, path+"?confirm=delete-rules", nil)
	s.Require().Equal(http.StatusNoContent, rec.Code, rec.Body.String())

	var count int64
	s.Require().NoError(s.DB.Model(&effectors.Rule{}).Where("id = ?", shared.ID).Count(&count).Error)
	s.Zero(count, "the shared rule is deleted")
	s.Require().NoError(s.DB.Model(&effectors.Effect{}).Where("id = ?", doomedEffect.ID).Count(&count).Error)
	s.Zero(count, "the agent's own effects are dropped")
	s.Require().NoError(s.DB.Model(&effectors.AgentEffector{}).Where("agent_id = ?", doomed.ID).Count(&count).Error)
	s.Zero(count)

	var cleared effectors.Effect
	s.Require().NoError(s.DB.First(&cleared, "id = ?", otherEffect.ID).Error)
	s.Equal(effectors.EffectStateInactive, cleared.State)
	s.Equal(effects.TransitionRemoved, cleared.Transition)
	s.Equal(int64(2), cleared.Generation)
	s.Equal([]effects.DeliverArgs{{EffectID: otherEffect.ID, Generation: 2}}, s.scheduler.deliveries)

	var kept effectors.Effect
	s.Require().NoError(s.DB.First(&kept, "id = ?", untouchedEffect.ID).Error)
	s.Equal(effectors.EffectStateActive, kept.State)

	var deleted relational.Agent
	s.Require().NoError(s.DB.Unscoped().First(&deleted, "id = ?", doomed.ID).Error)
	s.False(deleted.IsActive)

	// An agent no rule uses is deleted without confirmation.
	lone, err := s.CreateAgent("lone")
	s.Require().NoError(err)
	s.Equal(http.StatusNoContent, s.do(http.MethodDelete, "/api/admin/agents/"+lone.ID.String(), nil).Code)
}

// The deliveries summary counts the last 24h of webhook calls and the agent's effects whose
// latest report is failed.
func (s *EffectorAdminApiSuite) TestDeliveriesSummary() {
	agent, err := s.CreateAgent("notify")
	s.Require().NoError(err)
	other, err := s.CreateAgent("other")
	s.Require().NoError(err)
	rule := seedRule(&s.IntegrationTestSuite, "summary", *agent.ID, *agent.ID, *agent.ID, *agent.ID, *other.ID)
	now := time.Now()
	failed, applied, stale, otherStatus := types.EffectStatusFailed, types.EffectStatusApplied, types.EffectStatusFailed, types.EffectStatusFailed
	effectsByStatus := []struct {
		status *string
		at     time.Time
	}{
		{&failed, now.Add(-time.Hour)},      // counted
		{&applied, now.Add(-time.Hour)},     // applied
		{&stale, now.Add(-25 * time.Hour)},  // failed, but more than 24h ago
		{nil, time.Time{}},                  // no report
		{&otherStatus, now.Add(-time.Hour)}, // another agent's
	}
	var effectIDs []uuid.UUID
	for i, es := range effectsByStatus {
		e := activeEffect(&s.IntegrationTestSuite, rule, rule.Actions[i])
		effectIDs = append(effectIDs, e.ID)
		if es.status != nil {
			at := es.at
			gen := int64(1)
			s.Require().NoError(s.DB.Model(&effectors.Effect{}).Where("id = ?", e.ID).Updates(map[string]any{
				"applied_generation": gen, "applied_status": *es.status, "applied_at": at,
			}).Error)
		}
	}
	ok, unavailable := 200, 503
	for _, d := range []effectors.EffectDelivery{
		{EffectID: effectIDs[0], Generation: 1, WebhookID: "w1", Attempt: 1, StatusCode: &unavailable, At: now.Add(-time.Hour)},
		{EffectID: effectIDs[0], Generation: 1, WebhookID: "w1", Attempt: 2, StatusCode: &ok, At: now.Add(-time.Hour)},
		{EffectID: effectIDs[1], Generation: 1, WebhookID: "w2", Attempt: 1, StatusCode: &ok, At: now.Add(-25 * time.Hour)},
		{EffectID: effectIDs[4], Generation: 1, WebhookID: "w3", Attempt: 1, StatusCode: &ok, At: now.Add(-time.Hour)},
	} {
		s.Require().NoError(s.DB.Create(&d).Error)
	}

	got := s.view(*agent.ID).Deliveries
	s.Equal(effector.EffectorDeliveriesView{Attempts: 2, Delivered: 1, Failed: 1, AppliedFailed: 1}, got)
}

// Only admins change an agent's effector side; reading it needs agent:read.
func (s *EffectorAdminApiSuite) TestRoutesNeedAUser() {
	agent, err := s.CreateAgent("notify")
	s.Require().NoError(err)
	for _, r := range []struct{ method, path string }{
		{http.MethodGet, "/api/admin/agents/" + agent.ID.String() + "/effector"},
		{http.MethodPut, "/api/admin/agents/" + agent.ID.String() + "/effector"},
	} {
		rec := httptest.NewRecorder()
		s.server.E().ServeHTTP(rec, httptest.NewRequest(r.method, r.path, nil))
		s.Equal(http.StatusUnauthorized, rec.Code, "%s %s", r.method, r.path)
	}
	s.Equal(http.StatusBadRequest, s.do(http.MethodGet, "/api/admin/agents/nope/effector", nil).Code)
	s.Equal(http.StatusNotFound, s.do(http.MethodGet, "/api/admin/agents/"+uuid.NewString()+"/effector", nil).Code)
}
