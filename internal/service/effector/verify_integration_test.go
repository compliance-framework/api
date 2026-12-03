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
	"time"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/sdk/types"
)

// agentServer answers effector.verify like an agent; answer changes the reply.
type agentServer struct {
	*httptest.Server
	mu       sync.Mutex
	answer   func(challenge string) (int, string)
	received []types.EffectorWebhook
}

func (a *agentServer) setAnswer(answer func(challenge string) (int, string)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.answer = answer
}

func (a *agentServer) hooks() []types.EffectorWebhook {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]types.EffectorWebhook{}, a.received...)
}

func (s *RegistrationSuite) newAgentServer() *agentServer {
	a := &agentServer{answer: func(challenge string) (int, string) {
		raw, _ := json.Marshal(map[string]string{"challenge": challenge})
		return http.StatusOK, string(raw)
	}}
	a.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path != WebhookPath || agentVerify(s.signer.DeliveryKeys(), r.Header.Get(HeaderWebhookID), r.Header.Get(HeaderWebhookTimestamp), body, r.Header.Get(HeaderWebhookSignature)) != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var hook types.EffectorWebhook
		_ = json.Unmarshal(body, &hook)
		a.mu.Lock()
		a.received = append(a.received, hook)
		answer := a.answer
		a.mu.Unlock()
		status, reply := answer(hook.Challenge)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(reply))
	}))
	s.T().Cleanup(a.Close)
	return a
}

func (s *RegistrationSuite) effectorStatus() effectors.AgentEffector {
	var ae effectors.AgentEffector
	s.Require().NoError(s.DB.First(&ae, "agent_id = ?", s.agent).Error)
	return ae
}

func (s *RegistrationSuite) TestVerify() {
	ctx := context.Background()
	srv := s.newAgentServer()
	d := NewDeliverer(s.DB, NewClient(s.signer, time.Second), "", nil)

	// Nothing to verify: no effector row, or no base URL.
	s.Require().NoError(d.Verify(ctx, s.agent))
	s.setBaseURL("", effectors.AgentEffectorNotSet)
	s.Require().NoError(d.Verify(ctx, s.agent))
	s.Empty(srv.hooks())

	// The agent answers the challenge: ready, with the current kid.
	s.setBaseURL(srv.URL, effectors.AgentEffectorPendingVerify)
	s.Require().NoError(d.Verify(ctx, s.agent))
	ae := s.effectorStatus()
	s.Equal(effectors.AgentEffectorReady, ae.Status)
	s.Equal(s.signer.CurrentKid(), *ae.VerifiedKid)
	s.NotNil(ae.VerifiedAt)
	hooks := srv.hooks()
	s.Require().Len(hooks, 1)
	s.Equal(types.EffectorEventVerify, hooks[0].Type)
	s.Equal(s.agent.String(), hooks[0].AgentID)
	s.NotEmpty(hooks[0].Challenge)

	// Already verified with the current key: nothing is sent.
	s.Require().NoError(d.Verify(ctx, s.agent))
	s.Len(srv.hooks(), 1)

	// A wrong answer, or an error status, fails (the job retries) and changes nothing.
	s.setBaseURL(srv.URL, effectors.AgentEffectorPendingVerify)
	srv.setAnswer(func(string) (int, string) { return http.StatusOK, `{"challenge":"wrong"}` })
	s.ErrorIs(d.Verify(ctx, s.agent), ErrVerifyFailed)
	srv.setAnswer(func(string) (int, string) { return http.StatusServiceUnavailable, "later" })
	err := d.Verify(ctx, s.agent)
	s.ErrorIs(err, ErrVerifyFailed)
	s.Contains(err.Error(), "503")
	s.Equal(effectors.AgentEffectorPendingVerify, s.effectorStatus().Status)
	// The agent's text in the error is storable (River keeps it in jsonb): no NUL.
	srv.setAnswer(func(string) (int, string) { return http.StatusBadRequest, "bad\x00request" })
	err = d.Verify(ctx, s.agent)
	s.ErrorIs(err, ErrVerifyFailed)
	s.Equal("effector verification failed: agent answered 400: badrequest", err.Error())

	// The base URL changes while the agent answers: the new URL isn't marked verified.
	srv.setAnswer(func(challenge string) (int, string) {
		// Checked below: the handler runs off the test goroutine.
		_ = s.DB.Model(&effectors.AgentEffector{}).Where("agent_id = ?", s.agent).Update("base_url", "https://new.example").Error
		raw, _ := json.Marshal(map[string]string{"challenge": challenge})
		return http.StatusOK, string(raw)
	})
	s.Require().NoError(d.Verify(ctx, s.agent))
	ae = s.effectorStatus()
	s.Equal("https://new.example", ae.BaseURL)
	s.Equal(effectors.AgentEffectorPendingVerify, ae.Status)

	// Unreachable.
	s.setBaseURL("http://127.0.0.1:1", effectors.AgentEffectorPendingVerify)
	s.ErrorIs(d.Verify(ctx, s.agent), ErrVerifyFailed)
}

// Deliveries go only to the URL the admin set: redirects aren't followed.
func (s *RegistrationSuite) TestClientDoesNotFollowRedirects() {
	target := s.newAgentServer()
	redirect := httptest.NewServer(http.RedirectHandler(target.URL+WebhookPath, http.StatusTemporaryRedirect))
	defer redirect.Close()
	resp, err := NewClient(s.signer, 0).Post(context.Background(), redirect.URL, "id", []byte(`{}`))
	s.Require().NoError(err)
	s.Equal(http.StatusTemporaryRedirect, resp.StatusCode)
	s.Empty(target.hooks())

	_, err = NewClient(s.signer, 0).Post(context.Background(), "http://127.0.0.1:1", "id", []byte(`{}`))
	s.Error(err)
	s.False(errors.Is(err, ErrVerifyFailed))
}
