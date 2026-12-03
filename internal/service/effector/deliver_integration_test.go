//go:build integration

package effector

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/tests"
	"github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
	"github.com/stretchr/testify/suite"
)

func TestDelivererIntegration(t *testing.T) {
	suite.Run(t, new(DelivererSuite))
}

type DelivererSuite struct {
	tests.IntegrationTestSuite
	signer *Signer
	srv    *httptest.Server

	mu       sync.Mutex
	status   int
	body     string
	received []received
}

type received struct {
	header http.Header
	body   []byte
	hook   types.EffectorWebhook
}

func (s *DelivererSuite) SetupTest() {
	s.Require().NoError(s.Migrator.Refresh())
	s.signer = NewSigner(newKey(s.T()), nil)
	s.status = http.StatusAccepted
	s.body = ""
	s.received = nil
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path != WebhookPath || agentVerify(s.signer.DeliveryKeys(), r.Header.Get(HeaderWebhookID), r.Header.Get(HeaderWebhookTimestamp), body, r.Header.Get(HeaderWebhookSignature)) != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var hook types.EffectorWebhook
		_ = json.Unmarshal(body, &hook)
		s.mu.Lock()
		s.received = append(s.received, received{header: r.Header.Clone(), body: body, hook: hook})
		status, respBody := s.status, s.body
		s.mu.Unlock()
		if hook.Type == types.EffectorEventVerify {
			_ = json.NewEncoder(w).Encode(map[string]string{"challenge": hook.Challenge})
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(respBody))
	}))
	s.T().Cleanup(s.srv.Close)
}

func (s *DelivererSuite) deliverer() *Deliverer {
	return NewDeliverer(s.DB, NewClient(s.signer, time.Second), "https://ccf.example", nil)
}

// seed creates an agent (effector at status), a rule with one action and an active effect at
// generation 1.
func (s *DelivererSuite) seed(status string) (effectors.Effect, uuid.UUID) {
	agent, err := s.CreateAgent("notify")
	s.Require().NoError(err)
	s.Require().NoError(s.DB.Create(&effectors.AgentEffector{AgentID: *agent.ID, BaseURL: s.srv.URL, Status: status}).Error)
	rule := effectors.Rule{
		Name: "r", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState, WhenExpr: "true", Enabled: true,
		Actions: []effectors.RuleAction{{AgentID: *agent.ID, EffectorAction: "notify-owner", TargetIdentity: new("slack-user:UALICE"), RepeatSeconds: 60, MaxRepeats: 3, Status: effectors.RuleActionStatusOK}},
	}
	s.Require().NoError(s.DB.Create(&rule).Error)
	now := time.Now().UTC()
	effect := effectors.Effect{
		RuleID: rule.ID, RuleActionID: rule.Actions[0].ID, AgentID: *agent.ID, EffectorAction: "notify-owner",
		TargetIdentity: "slack-user:UALICE", State: effectors.EffectStateActive, Generation: 1,
		Transition: types.EffectTransitionActivated, ActiveSince: &now, Held: true,
	}
	s.Require().NoError(s.DB.Create(&effect).Error)
	return effect, *agent.ID
}

func (s *DelivererSuite) deliveries(effectID uuid.UUID) []effectors.EffectDelivery {
	var rows []effectors.EffectDelivery
	s.Require().NoError(s.DB.Where("effect_id = ?", effectID).Order("id").Find(&rows).Error)
	return rows
}

func (s *DelivererSuite) TestDeliversSignedDocument() {
	effect, _ := s.seed(effectors.AgentEffectorReady)
	out := s.deliverer().Deliver(context.Background(), effect.ID, 1, 1, time.Now(), false)
	s.Equal(Done, out.Next)
	s.Require().Len(s.received, 1)
	got := s.received[0]
	s.Equal(WebhookID(effect.ID, 1), got.header.Get(HeaderWebhookID))
	s.Equal("1", got.header.Get(types.EffectorProtocolHeader))
	s.Equal(types.EffectEventApply, got.hook.Type)
	s.Require().NotNil(got.hook.Effect)
	s.Equal(effect.ID.String(), got.hook.Effect.ID)
	s.Equal(int64(1), got.hook.Effect.Generation)
	s.Equal(3, got.hook.Effect.Action.MaxRepeats)
	s.Equal("UALICE", got.hook.Effect.Target.Value)

	rows := s.deliveries(effect.ID)
	s.Require().Len(rows, 1)
	s.Equal(http.StatusAccepted, *rows[0].StatusCode)
	s.Equal(1, rows[0].Attempt)
}

func (s *DelivererSuite) TestSupersededAndNotReady() {
	effect, agentID := s.seed(effectors.AgentEffectorPendingVerify)
	d := s.deliverer()
	s.Equal(Done, d.Deliver(context.Background(), effect.ID, 0, 1, time.Now(), false).Next, "an older generation is skipped")
	s.Equal(Snooze, d.Deliver(context.Background(), effect.ID, 1, 1, time.Now(), false).Next, "pending-verify snoozes")
	s.Empty(s.received)

	// Past 24h it gives up: applied status unknown.
	s.Equal(Done, d.Deliver(context.Background(), effect.ID, 1, 1, time.Now().Add(-25*time.Hour), false).Next)
	var reloaded effectors.Effect
	s.Require().NoError(s.DB.First(&reloaded, "id = ?", effect.ID).Error)
	s.Require().NotNil(reloaded.AppliedStatus)
	s.Equal(types.EffectStatusUnknown, *reloaded.AppliedStatus)
	s.Equal(int64(1), *reloaded.AppliedGeneration)

	// Verification makes it ready.
	s.Require().NoError(d.Verify(context.Background(), agentID))
	var ae effectors.AgentEffector
	s.Require().NoError(s.DB.First(&ae, "agent_id = ?", agentID).Error)
	s.Equal(effectors.AgentEffectorReady, ae.Status)
	s.Equal(s.signer.CurrentKid(), *ae.VerifiedKid)
	s.Require().Len(s.received, 1)
	s.Equal(types.EffectorEventVerify, s.received[0].hook.Type)
	s.Equal(agentID.String(), s.received[0].hook.AgentID)
}

func (s *DelivererSuite) TestResponses() {
	effect, agentID := s.seed(effectors.AgentEffectorReady)
	d := s.deliverer()
	deliver := func(status int, last bool) Outcome {
		s.mu.Lock()
		s.status = status
		s.mu.Unlock()
		return d.Deliver(context.Background(), effect.ID, 1, len(s.deliveries(effect.ID))+1, time.Now(), last)
	}
	s.Equal(Retry, deliver(http.StatusServiceUnavailable, false).Next)
	s.Equal(Retry, deliver(http.StatusTooManyRequests, false).Next)
	s.Equal(Done, deliver(http.StatusConflict, false).Next)

	s.Equal(Done, deliver(http.StatusGone, false).Next)
	var action effectors.RuleAction
	s.Require().NoError(s.DB.First(&action, "id = ?", effect.RuleActionID).Error)
	s.Equal(effectors.RuleActionStatusDegraded, action.Status)

	// A refused target is the rule action's problem: recorded against it, the agent stays
	// ready.
	s.body = `{"error":"target-not-allowed","message":"effect x"}`
	s.Equal(Done, deliver(http.StatusForbidden, false).Next, "403 isn't retried")
	s.body = ""
	var ae effectors.AgentEffector
	s.Require().NoError(s.DB.First(&ae, "agent_id = ?", agentID).Error)
	s.Equal(effectors.AgentEffectorReady, ae.Status, "a refused target doesn't make the agent failing")
	var ruleErr effectors.RuleError
	s.Require().NoError(s.DB.First(&ruleErr, "rule_action_id = ?", effect.RuleActionID).Error)
	s.Equal(effect.RuleID, ruleErr.RuleID)
	s.Equal("slack-user:UALICE", ruleErr.Expression)
	s.Contains(ruleErr.Error, "target-not-allowed")

	// A rejected signature is the agent's problem.
	s.Equal(Done, deliver(http.StatusUnauthorized, false).Next, "401 isn't retried")
	s.Require().NoError(s.DB.First(&ae, "agent_id = ?", agentID).Error)
	s.Equal(effectors.AgentEffectorFailing, ae.Status)

	s.Equal(Done, deliver(http.StatusOK, false).Next)
	s.Require().NoError(s.DB.First(&ae, "agent_id = ?", agentID).Error)
	s.Equal(effectors.AgentEffectorReady, ae.Status, "a success turns a failing effector ready")

	s.Equal(Done, deliver(http.StatusInternalServerError, true).Next, "the last attempt gives up")
	var reloaded effectors.Effect
	s.Require().NoError(s.DB.First(&reloaded, "id = ?", effect.ID).Error)
	s.Equal(types.EffectStatusUnknown, *reloaded.AppliedStatus)

	rows := s.deliveries(effect.ID)
	s.Len(rows, 8)
	for i, r := range rows {
		s.Equal(i+1, r.Attempt)
		s.Equal(WebhookID(effect.ID, 1), r.WebhookID, "the same webhook-id on every attempt")
	}
}

func (s *DelivererSuite) TestTimeoutRetries() {
	effect, agentID := s.seed(effectors.AgentEffectorReady)
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
	}))
	defer slow.Close()
	s.Require().NoError(s.DB.Model(&effectors.AgentEffector{}).Where("agent_id = ?", agentID).Update("base_url", slow.URL).Error)
	d := NewDeliverer(s.DB, NewClient(s.signer, 50*time.Millisecond), "", nil)
	out := d.Deliver(context.Background(), effect.ID, 1, 1, time.Now(), false)
	s.Equal(Retry, out.Next)
	rows := s.deliveries(effect.ID)
	s.Require().Len(rows, 1)
	s.Nil(rows[0].StatusCode)
	s.NotNil(rows[0].Error)
}

// roundTripFunc is an http.RoundTripper.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A transport error can quote the agent (a certificate's names, say): it is stored without
// its NUL, with the attempt and, when retries run out, as the applied message.
func (s *DelivererSuite) TestTransportErrorIsStorable() {
	effect, _ := s.seed(effectors.AgentEffectorReady)
	failing := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("x509: certificate is valid for evil\x00name, not agent")
	})}
	d := NewDeliverer(s.DB, NewClient(s.signer, time.Second).WithHTTPClient(failing), "", nil)

	out := d.Deliver(context.Background(), effect.ID, 1, 1, time.Now(), false)
	s.Equal(Retry, out.Next)
	rows := s.deliveries(effect.ID)
	s.Require().Len(rows, 1, "the attempt is recorded")
	s.Require().NotNil(rows[0].Error)
	s.Contains(*rows[0].Error, "certificate is valid for evilname, not agent")

	s.Equal(Done, d.Deliver(context.Background(), effect.ID, 1, 2, time.Now(), true).Next)
	var reloaded effectors.Effect
	s.Require().NoError(s.DB.First(&reloaded, "id = ?", effect.ID).Error)
	s.Require().NotNil(reloaded.AppliedMessage, "the give-up is recorded")
	s.Contains(*reloaded.AppliedMessage, "certificate is valid for evilname, not agent")
	s.Equal(types.EffectStatusUnknown, *reloaded.AppliedStatus)
}

func (s *DelivererSuite) TestOtherOutcomes() {
	ctx := context.Background()
	d := s.deliverer()
	s.Equal(Done, d.Deliver(ctx, uuid.New(), 1, 1, time.Now(), false).Next, "an effect that's gone")

	effect, agentID := s.seed(effectors.AgentEffectorFailing)
	s.mu.Lock()
	s.status = http.StatusBadRequest
	s.mu.Unlock()
	s.Equal(Done, d.Deliver(ctx, effect.ID, 1, 1, time.Now(), false).Next, "a failing effector is still delivered to; a 400 isn't retried")
	s.Len(s.deliveries(effect.ID), 1)

	// No effector row at all: wait for one.
	s.Require().NoError(s.DB.Where("agent_id = ?", agentID).Delete(&effectors.AgentEffector{}).Error)
	s.Equal(Snooze, d.Deliver(ctx, effect.ID, 1, 2, time.Now(), false).Next)
}
