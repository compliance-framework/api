//go:build integration

package worker

import (
	"context"
	"crypto/ed25519"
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

	"github.com/compliance-framework/api/internal/config"
	"github.com/compliance-framework/api/internal/service/effector"
	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	evidencesvc "github.com/compliance-framework/api/internal/service/relational/evidence"
	"github.com/compliance-framework/api/internal/tests"
	"github.com/compliance-framework/api/sdk/types"
	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/stretchr/testify/suite"
	"go.uber.org/zap"
	"gorm.io/datatypes"
)

func TestEffectorsPipelineIntegration(t *testing.T) {
	suite.Run(t, new(EffectorsPipelineSuite))
}

type EffectorsPipelineSuite struct {
	tests.IntegrationTestSuite
}

func (s *EffectorsPipelineSuite) SetupTest() {
	s.Require().NoError(s.Migrator.Refresh())
}

// fakeAgent is an effector agent's listener: it checks each delivery's Standard Webhooks
// signature against the published delivery keys (401 otherwise), answers the verify
// challenge, and records what it received.
type fakeAgent struct {
	*httptest.Server
	keys  []types.DeliveryKey
	mu    sync.Mutex
	hooks []types.EffectorWebhook
}

func newFakeAgent(keys []types.DeliveryKey) *fakeAgent {
	a := &fakeAgent{keys: keys}
	a.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path != effector.WebhookPath || !a.verified(r.Header, body) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var hook types.EffectorWebhook
		_ = json.Unmarshal(body, &hook)
		a.mu.Lock()
		a.hooks = append(a.hooks, hook)
		a.mu.Unlock()
		if hook.Type == types.EffectorEventVerify {
			_ = json.NewEncoder(w).Encode(map[string]string{"challenge": hook.Challenge})
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	return a
}

func (a *fakeAgent) verified(h http.Header, body []byte) bool {
	if _, err := strconv.ParseInt(h.Get(effector.HeaderWebhookTimestamp), 10, 64); err != nil {
		return false
	}
	msg := []byte(h.Get(effector.HeaderWebhookID) + "." + h.Get(effector.HeaderWebhookTimestamp) + "." + string(body))
	for _, part := range strings.Fields(h.Get(effector.HeaderWebhookSignature)) {
		version, sig, ok := strings.Cut(part, ",")
		raw, err := base64.StdEncoding.DecodeString(sig)
		if !ok || version != effector.SignatureVersion || err != nil {
			continue
		}
		for _, k := range a.keys {
			pub, err := base64.StdEncoding.DecodeString(k.PublicKey)
			if err == nil && ed25519.Verify(ed25519.PublicKey(pub), msg, raw) {
				return true
			}
		}
	}
	return false
}

// transitions lists the effect webhooks received for an effect, as "type:transition".
func (a *fakeAgent) transitions(effectID uuid.UUID) []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []string
	for _, h := range a.hooks {
		if h.Effect != nil && h.Effect.ID == effectID.String() {
			out = append(out, h.Type+":"+h.Effect.Transition)
		}
	}
	return out
}

// TestEvidenceToDelivery runs the real River jobs as the worker service registers them:
// evidence ingest writes the outbox, the dispatcher enqueues an evaluation, the effect
// activates, its signed delivery reaches the agent once verification made it ready, and
// passing evidence clears it.
func (s *EffectorsPipelineSuite) TestEvidenceToDelivery() {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	logger := zap.NewNop().Sugar()
	signer := newTestSigner(s.T())
	agentSrv := newFakeAgent(signer.DeliveryKeys())
	defer agentSrv.Close()

	agent, err := s.CreateAgent("platform-notify")
	s.Require().NoError(err)
	now := time.Now()
	instance := uuid.New()
	s.Require().NoError(s.DB.Create(&effectors.AgentEffectorInstance{AgentID: *agent.ID, InstanceID: instance, RegisteredAt: now, HeartbeatAt: &now}).Error)
	s.Require().NoError(s.DB.Create(&effectors.EffectorAction{
		AgentID: *agent.ID, InstanceID: instance, Name: "notify-owner", Plugin: "slack", Effect: "notify",
		RuleKinds:     datatypes.NewJSONSlice([]string{"state"}),
		Targets:       datatypes.NewJSONType(types.EffectorActionTargets{Include: []string{"slack-user:*"}}),
		TargetSchemes: datatypes.NewJSONSlice([]types.EffectorTargetScheme{{Name: "slack-user", ValuePattern: "U[A-Z0-9]+"}}),
	}).Error)
	s.Require().NoError(s.DB.Create(&effectors.AgentEffector{AgentID: *agent.ID, BaseURL: agentSrv.URL, Status: effectors.AgentEffectorPendingVerify}).Error)
	target := `"slack-user:" + subject.labels["owner"]`
	rule := effectors.Rule{
		Name: "notify owners", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState,
		WhenExpr: `subject.status == "not-satisfied"`, Enabled: true,
		Actions: []effectors.RuleAction{{AgentID: *agent.ID, EffectorAction: "notify-owner", TargetExpr: &target}},
	}
	s.Require().NoError(s.DB.Create(&rule).Error)

	cfg := &config.Config{Effector: &config.EffectorConfig{SigningKeyPath: "/loaded-by-the-test", DeliveryTimeout: time.Second}, WebBaseURL: "https://ccf.example"}
	s.Require().True(effectorsEnabled(cfg))
	workers := river.NewWorkers()
	pool, _ := newTestRiver(s.T(), s.DB, river.NewWorkers())
	rt, err := newEffectorRuntime(workers, s.DB, pool, cfg, signer, logger)
	s.Require().NoError(err)
	riverCfg := river.Config{
		Queues:            map[string]river.QueueConfig{"scheduler": {MaxWorkers: 1}},
		Workers:           workers,
		PeriodicJobs:      rt.periodic,
		FetchPollInterval: 50 * time.Millisecond,
		FetchCooldown:     20 * time.Millisecond,
	}
	addEffectorQueues(&riverCfg, cfg.Effector)
	client, err := river.NewClient(riverpgxv5.New(pool), &riverCfg)
	s.Require().NoError(err)
	rt.scheduler.client = client
	s.Require().NoError(client.Start(ctx))
	defer func() { _ = client.Stop(context.Background()) }()

	// Verification makes the agent's effector ready (registration enqueues it in production).
	s.Require().NoError(rt.scheduler.EnqueueEffectorVerify(ctx, *agent.ID))

	evidence := evidencesvc.NewEvidenceService(s.DB, logger, &config.Config{EvidenceDefaultExpiryMonths: 1}, nil, evidencesvc.WithDomainEvents())
	stream := uuid.New()
	ingest := func(status string) {
		ts := time.Now().UTC()
		_, err := evidence.Create(ctx, evidencesvc.CreateEvidenceParams{
			Evidence: relational.Evidence{
				UUID: stream, Title: "branch protection", Start: ts.Add(-time.Second), End: ts,
				Status: datatypes.NewJSONType(oscalTypes_1_1_3.ObjectiveStatus{State: status}),
			},
			Labels: []relational.Labels{{Name: "owner", Value: "UALICE"}},
		})
		s.Require().NoError(err)
	}

	ingest("not-satisfied")
	effect := s.waitForEffect(ctx, "slack-user:UALICE", effectors.EffectStateActive)
	s.Equal(int64(1), effect.Generation)
	s.waitFor(ctx, "the activation delivered", func() bool {
		return len(agentSrv.transitions(effect.ID)) == 1
	})
	s.Equal([]string{types.EffectEventApply + ":" + effects.TransitionActivated}, agentSrv.transitions(effect.ID))

	ingest("satisfied")
	effect = s.waitForEffect(ctx, "slack-user:UALICE", effectors.EffectStateInactive)
	s.Equal(effects.TransitionCleared, effect.Transition)
	s.Equal(int64(2), effect.Generation)
	s.waitFor(ctx, "the clear delivered", func() bool {
		return len(agentSrv.transitions(effect.ID)) == 2
	})
	s.Equal(types.EffectEventClear+":"+effects.TransitionCleared, agentSrv.transitions(effect.ID)[1])

	// The agent sees a webhook before the worker records its delivery row, so wait for the rows too.
	var deliveries []effectors.EffectDelivery
	s.waitFor(ctx, "both deliveries recorded", func() bool {
		s.Require().NoError(s.DB.Where("effect_id = ?", effect.ID).Order("generation").Find(&deliveries).Error)
		return len(deliveries) >= 2
	})
	s.Require().Len(deliveries, 2)
	for i, d := range deliveries {
		s.Equal(int64(i+1), d.Generation)
		s.Equal(http.StatusAccepted, *d.StatusCode)
		s.Equal(effector.WebhookID(effect.ID, d.Generation), d.WebhookID)
	}
	s.waitFor(ctx, "every outbox row dispatched or enqueued directly", func() bool {
		var pending int64
		s.Require().NoError(s.DB.Model(&effectors.DomainEvent{}).Where("processed_at IS NULL").Count(&pending).Error)
		return pending == 0
	})
}

func (s *EffectorsPipelineSuite) waitFor(ctx context.Context, what string, done func() bool) {
	for !done() {
		select {
		case <-ctx.Done():
			s.FailNow("timed out waiting: " + what)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func (s *EffectorsPipelineSuite) waitForEffect(ctx context.Context, target, state string) effectors.Effect {
	var e effectors.Effect
	s.waitFor(ctx, "effect "+target+" "+state, func() bool {
		return s.DB.Where("target_identity = ? AND state = ?", target, state).First(&e).Error == nil
	})
	return e
}
