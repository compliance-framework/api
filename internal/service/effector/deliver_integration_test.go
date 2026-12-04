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

	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/compliance-framework/api/internal/service/relational/agentcfg"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/tests"
	"github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
	"github.com/stretchr/testify/suite"
	"gorm.io/gorm"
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
	effect, agentID := s.seed(effectors.AgentEffectorReady)
	out := s.deliverer().Deliver(context.Background(), effect.ID, 1, 1, time.Now(), false)
	s.Equal(Done, out.Next)
	s.Require().Len(s.received, 1)
	got := s.received[0]
	s.Equal(WebhookID(effect.ID, 1), got.header.Get(HeaderWebhookID))
	s.Equal("1", got.header.Get(types.EffectorProtocolHeader))
	s.Equal(types.EffectEventApply, got.hook.Type)
	s.Equal(agentID.String(), got.hook.AgentID, "the recipient is inside the signed body")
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

	// Past 24h it gives up: generation 1 is undelivered, which isn't a report.
	s.Equal(Done, d.Deliver(context.Background(), effect.ID, 1, 1, time.Now().Add(-25*time.Hour), false).Next)
	var reloaded effectors.Effect
	s.Require().NoError(s.DB.First(&reloaded, "id = ?", effect.ID).Error)
	s.Nil(reloaded.AppliedGeneration, "nothing was reported")
	s.Require().NotNil(reloaded.UndeliveredGeneration)
	s.Equal(int64(1), *reloaded.UndeliveredGeneration)
	s.Require().NotNil(reloaded.UndeliveredReason)
	s.Contains(*reloaded.UndeliveredReason, "not ready for 24h")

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
	s.Require().NotNil(s.reload(effect.ID).UndeliveredGeneration, "a 410 is recorded, for a re-send once the action is back")
	s.Equal(Done, deliver(http.StatusOK, false).Next)
	s.Nil(s.reload(effect.ID).UndeliveredGeneration)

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
	s.Nil(reloaded.AppliedStatus, "a give-up isn't a report")
	s.Require().NotNil(reloaded.UndeliveredGeneration)
	s.Equal(int64(1), *reloaded.UndeliveredGeneration)

	rows := s.deliveries(effect.ID)
	s.Len(rows, 9)
	for i, r := range rows {
		s.Equal(i+1, r.Attempt)
		s.Equal(WebhookID(effect.ID, 1), r.WebhookID, "the same webhook-id on every attempt")
	}
}

// An answer the agent will give again on a retry (a body or headers it can't take) is
// recorded like a give-up, for people to see and re-send: undelivered, with the agent's
// answer. It isn't retried, and the agent, which answered, stays ready.
func (s *DelivererSuite) TestPermanentRefusalsAreRecorded() {
	effect, agentID := s.seed(effectors.AgentEffectorReady)
	d := s.deliverer()
	for _, tc := range []struct {
		status int
		body   string
		reason string
	}{
		{http.StatusBadRequest, `{"error":"malformed-body","message":"missing effect"}`, "(400, not retried): malformed-body: missing effect"},
		{http.StatusRequestEntityTooLarge, `{"error":"too-large","message":"body exceeds 10 MiB"}`, "(413, not retried): too-large: body exceeds 10 MiB"},
		{http.StatusUnprocessableEntity, `{"error":"unknown-event","message":"unknown event type effect.apply"}`, "(422, not retried): unknown-event"},
		{http.StatusRequestHeaderFieldsTooLarge, "", "(431, not retried): Request Header Fields Too Large"},
	} {
		s.Require().NoError(s.DB.Model(&effectors.Effect{}).Where("id = ?", effect.ID).
			Updates(map[string]any{"undelivered_generation": nil, "undelivered_at": nil, "undelivered_reason": nil}).Error)
		s.mu.Lock()
		s.status, s.body = tc.status, tc.body
		s.mu.Unlock()
		s.Equal(Done, d.Deliver(context.Background(), effect.ID, 1, 1, time.Now(), false).Next, "%d isn't retried", tc.status)

		var e effectors.Effect
		s.Require().NoError(s.DB.First(&e, "id = ?", effect.ID).Error)
		s.Require().NotNil(e.UndeliveredGeneration, "%d", tc.status)
		s.Equal(int64(1), *e.UndeliveredGeneration)
		s.NotNil(e.UndeliveredAt)
		s.Require().NotNil(e.UndeliveredReason)
		s.Contains(*e.UndeliveredReason, tc.reason)
		s.Nil(e.AppliedGeneration, "a refusal isn't a report")
		var ae effectors.AgentEffector
		s.Require().NoError(s.DB.First(&ae, "agent_id = ?", agentID).Error)
		s.Equal(effectors.AgentEffectorReady, ae.Status, "%d doesn't make the agent failing", tc.status)
	}
}

func (s *DelivererSuite) reload(id uuid.UUID) effectors.Effect {
	var e effectors.Effect
	s.Require().NoError(s.DB.First(&e, "id = ?", id).Error)
	return e
}

// Every answer that ends a delivery without delivering it is recorded as undelivered, with
// the agent's answer, so a person sees it and can re-send that generation: nothing else
// brings it back. A 401 or 421 means the agent can't take any delivery (its keys, or the URL
// reaching another agent): the agent turns failing too. Any other answer leaves its status.
func (s *DelivererSuite) TestUndeliveredAnswersAreRecordedAndResent() {
	ctx := context.Background()
	for _, tc := range []struct {
		status  int
		body    string
		reason  string
		failing bool
	}{
		{http.StatusUnauthorized, `{"error":"bad-signature","message":"no key verifies it"}`, "(401, not retried): bad-signature: no key verifies it", true},
		{http.StatusMisdirectedRequest, `{"error":"wrong-recipient","message":"addressed to another agent"}`, "(421, not retried): wrong-recipient: addressed to another agent", true},
		{http.StatusGone, `{"error":"unknown-action","message":"notify-owner"}`, "(410, not retried): unknown-action", false},
		{http.StatusNotFound, "404 page not found\n", "(404, not retried): 404 page not found", false},
		{http.StatusMethodNotAllowed, "", "(405, not retried): Method Not Allowed", false},
		{http.StatusFound, "", "(302, not retried): Found", false},
		{http.StatusTeapot, "", "(418, not retried)", false},
	} {
		s.Run(http.StatusText(tc.status), func() {
			effect, agentID := s.seed(effectors.AgentEffectorReady)
			// A clear: the generation a lost delivery can't otherwise bring back.
			s.Require().NoError(s.DB.Model(&effectors.Effect{}).Where("id = ?", effect.ID).
				Updates(map[string]any{"generation": 2, "state": effectors.EffectStateInactive, "transition": types.EffectTransitionCleared}).Error)
			d := s.deliverer()
			s.mu.Lock()
			s.status, s.body = tc.status, tc.body
			s.mu.Unlock()
			s.Equal(Done, d.Deliver(ctx, effect.ID, 2, 1, time.Now(), false).Next, "%d isn't retried", tc.status)

			e := s.reload(effect.ID)
			s.Require().NotNil(e.UndeliveredGeneration, "%d is recorded", tc.status)
			s.Equal(int64(2), *e.UndeliveredGeneration)
			s.NotNil(e.UndeliveredAt)
			s.Require().NotNil(e.UndeliveredReason)
			s.Contains(*e.UndeliveredReason, tc.reason)
			var ae effectors.AgentEffector
			s.Require().NoError(s.DB.First(&ae, "agent_id = ?", agentID).Error)
			if tc.failing {
				s.Equal(effectors.AgentEffectorFailing, ae.Status, "%d makes the agent failing", tc.status)
			} else {
				s.Equal(effectors.AgentEffectorReady, ae.Status, "%d leaves the agent ready", tc.status)
			}

			// A person re-sends it: the same generation, delivered once the agent takes it.
			out := &effects.Outcome{}
			s.Require().NoError(s.DB.Transaction(func(tx *gorm.DB) error {
				_, err := effects.NewMachine(tx, time.Now(), out).Redeliver(effect.ID)
				return err
			}))
			s.Require().Len(out.Deliveries, 1)
			s.Equal(int64(2), out.Deliveries[0].Generation, "no new generation")
			s.mu.Lock()
			s.status, s.body, s.received = http.StatusAccepted, "", nil
			s.mu.Unlock()
			s.Equal(Done, d.Deliver(ctx, effect.ID, 2, 1, time.Now(), false).Next)
			s.Require().Len(s.received, 1)
			s.Equal(types.EffectEventClear, s.received[0].hook.Type)
			s.Nil(s.reload(effect.ID).UndeliveredGeneration, "the delivery clears the record")
			s.Require().NoError(s.DB.First(&ae, "agent_id = ?", agentID).Error)
			s.Equal(effectors.AgentEffectorReady, ae.Status)
		})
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
// its NUL, with the attempt and, when retries run out, as the undelivered reason.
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
	s.Require().NotNil(reloaded.UndeliveredReason, "the give-up is recorded")
	s.Contains(*reloaded.UndeliveredReason, "certificate is valid for evilname, not agent")
	s.Nil(reloaded.AppliedStatus)
}

// agentEntry is the agent's effect store entry (compliance-framework/agent,
// internal/effector/entry.go), verbatim but for its name and the fields the test doesn't
// use. At startup the agent applies a fetched effect only when Behind.
type agentEntry struct {
	Effect types.Effect
}

func (e *agentEntry) Generation() int64 { return e.Effect.Generation }
func (e *agentEntry) AppliedGeneration() int64 {
	if e.Effect.Applied == nil {
		return 0
	}
	return e.Effect.Applied.Generation
}
func (e *agentEntry) Behind() bool {
	return e.Effect.Applied == nil || e.AppliedGeneration() < e.Generation()
}

// A delivery that gives up isn't a report of its generation: the applied report stays the
// agent's last one, so the effect the agent fetches at its next start is behind and the agent
// applies it. The agent's report of that generation releases it (held) and clears the
// undelivered record, and so does a later generation's successful delivery.
func (s *DelivererSuite) TestGiveUpIsNotAReport() {
	ctx := context.Background()
	effect, agentID := s.seed(effectors.AgentEffectorReady)
	s.Require().NoError(s.DB.Create(&effectors.EffectorAction{AgentID: agentID, InstanceID: uuid.New(), Name: "notify-owner", Plugin: "slack", Effect: "notify"}).Error)
	svc := NewService(s.DB, s.Config, s.signer, &recordingJobs{}, agentcfg.NewService(s.DB, agentcfg.Settings{}, nil), nil)
	reload := func() effectors.Effect {
		var e effectors.Effect
		s.Require().NoError(s.DB.First(&e, "id = ?", effect.ID).Error)
		return e
	}
	setGeneration := func(generation int64, state, transition string) {
		s.Require().NoError(s.DB.Model(&effectors.Effect{}).Where("id = ?", effect.ID).
			Updates(map[string]any{"generation": generation, "state": state, "transition": transition}).Error)
	}
	d := s.deliverer()

	// The agent applied generation 1; the subject then passes, and generation 2 (cleared)
	// can't be delivered: the last attempt gives up.
	s.Require().NoError(svc.ReportStatus(ctx, agentID, effect.ID, types.EffectStatusReport{Generation: 1, Status: types.EffectStatusApplied}))
	setGeneration(2, effectors.EffectStateInactive, types.EffectTransitionCleared)
	s.mu.Lock()
	s.status = http.StatusServiceUnavailable
	s.mu.Unlock()
	s.Equal(Done, d.Deliver(ctx, effect.ID, 2, 1, time.Now(), true).Next)
	e := reload()
	s.Require().NotNil(e.AppliedGeneration)
	s.Equal(int64(1), *e.AppliedGeneration, "the applied report is the agent's last one")
	s.Equal(types.EffectStatusApplied, *e.AppliedStatus)
	s.Require().NotNil(e.UndeliveredGeneration)
	s.Equal(int64(2), *e.UndeliveredGeneration)
	s.Require().NotNil(e.UndeliveredAt)
	s.Contains(*e.UndeliveredReason, "503")
	s.True(e.Held)

	// The agent restarts: it fetches its effects, and generation 2 is behind.
	docs, _, err := svc.ListEffects(ctx, agentID, "", "", "", 100)
	s.Require().NoError(err)
	s.Require().Len(docs, 1)
	entry := agentEntry{Effect: docs[0]}
	s.Equal(int64(2), entry.Generation())
	s.Equal(int64(1), entry.AppliedGeneration())
	s.True(entry.Behind(), "the agent applies the given-up generation")
	one, err := svc.GetEffect(ctx, agentID, effect.ID)
	s.Require().NoError(err)
	s.True((&agentEntry{Effect: *one}).Behind())

	// The agent clears it and reports generation 2: it's released, and no longer undelivered.
	s.Require().NoError(svc.ReportStatus(ctx, agentID, effect.ID, types.EffectStatusReport{Generation: 2, Status: types.EffectStatusApplied}))
	e = reload()
	s.False(e.Held, "the applied report of the given-up generation releases it")
	s.Equal(int64(2), *e.AppliedGeneration)
	s.Nil(e.UndeliveredGeneration)
	s.Nil(e.UndeliveredAt)
	s.Nil(e.UndeliveredReason)

	// A given-up generation is cleared by a later generation's successful delivery too.
	setGeneration(3, effectors.EffectStateActive, types.EffectTransitionActivated)
	s.Equal(Done, d.Deliver(ctx, effect.ID, 3, 1, time.Now(), true).Next)
	s.Require().NotNil(reload().UndeliveredGeneration)
	setGeneration(4, effectors.EffectStateActive, types.EffectTransitionRedelivered)
	s.mu.Lock()
	s.status = http.StatusAccepted
	s.mu.Unlock()
	s.Equal(Done, d.Deliver(ctx, effect.ID, 4, 1, time.Now(), false).Next)
	s.Nil(reload().UndeliveredGeneration)
	s.Equal(int64(2), *reload().AppliedGeneration, "a delivery isn't a report either")
}

// A cleared generation the agent never got is re-sent as that generation (Machine.Redeliver):
// the agent gets the clear, and the successful delivery clears the undelivered record.
func (s *DelivererSuite) TestResendOfAnUndeliveredClear() {
	ctx := context.Background()
	effect, _ := s.seed(effectors.AgentEffectorReady)
	s.Require().NoError(s.DB.Model(&effectors.Effect{}).Where("id = ?", effect.ID).
		Updates(map[string]any{"generation": 2, "state": effectors.EffectStateInactive, "transition": types.EffectTransitionCleared}).Error)
	d := s.deliverer()
	s.mu.Lock()
	s.status = http.StatusUnprocessableEntity
	s.mu.Unlock()
	s.Equal(Done, d.Deliver(ctx, effect.ID, 2, 1, time.Now(), false).Next)

	out := &effects.Outcome{}
	var resent *effectors.Effect
	s.Require().NoError(s.DB.Transaction(func(tx *gorm.DB) error {
		var err error
		resent, err = effects.NewMachine(tx, time.Now(), out).Redeliver(effect.ID)
		return err
	}))
	s.Equal(int64(2), resent.Generation, "no new generation")
	s.Require().Len(out.Deliveries, 1)
	s.Equal(int64(2), out.Deliveries[0].Generation)
	s.NotZero(out.Deliveries[0].Resend)

	s.mu.Lock()
	s.status = http.StatusAccepted
	s.received = nil
	s.mu.Unlock()
	s.Equal(Done, d.Deliver(ctx, effect.ID, out.Deliveries[0].Generation, 1, time.Now(), false).Next)
	s.Require().Len(s.received, 1)
	s.Equal(types.EffectEventClear, s.received[0].hook.Type)
	s.Equal(int64(2), s.received[0].hook.Effect.Generation)
	s.Equal(WebhookID(effect.ID, 2), s.received[0].header.Get(HeaderWebhookID), "the generation's webhook-id")
	var e effectors.Effect
	s.Require().NoError(s.DB.First(&e, "id = ?", effect.ID).Error)
	s.Nil(e.UndeliveredGeneration)
	s.Nil(e.UndeliveredReason)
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
