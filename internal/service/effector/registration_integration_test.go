//go:build integration

package effector

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/agentcfg"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/tests"
	"github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
	"github.com/stretchr/testify/suite"
	"gorm.io/datatypes"
)

func TestRegistrationIntegration(t *testing.T) {
	suite.Run(t, new(RegistrationSuite))
}

// recordingJobs records the verifications registration enqueues.
type recordingJobs struct {
	mu     sync.Mutex
	verify []uuid.UUID
}

func (j *recordingJobs) EnqueueEffectorVerify(_ context.Context, agentID uuid.UUID) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.verify = append(j.verify, agentID)
	return nil
}

// EnqueueEffectDeliver is never called by registration.
func (j *recordingJobs) EnqueueEffectDeliver(context.Context, effects.DeliverArgs) error {
	return nil
}

func (j *recordingJobs) count() int {
	j.mu.Lock()
	defer j.mu.Unlock()
	return len(j.verify)
}

type RegistrationSuite struct {
	tests.IntegrationTestSuite
	signer   *Signer
	jobs     *recordingJobs
	svc      *Service
	agent    uuid.UUID
	instance uuid.UUID
}

func (s *RegistrationSuite) SetupTest() {
	s.Require().NoError(s.Migrator.Refresh())
	s.signer = NewSigner(newKey(s.T()), nil)
	s.jobs = &recordingJobs{}
	s.svc = s.newService(agentcfg.Settings{})
	agent, err := s.CreateAgent("platform-notify")
	s.Require().NoError(err)
	s.agent = *agent.ID
	s.instance = uuid.New()
}

func (s *RegistrationSuite) newService(settings agentcfg.Settings) *Service {
	return NewService(s.DB, s.Config, s.signer, s.jobs, agentcfg.NewService(s.DB, settings, nil), nil)
}

func (s *RegistrationSuite) setBaseURL(url, status string) {
	s.Require().NoError(s.DB.Save(&effectors.AgentEffector{AgentID: s.agent, BaseURL: url, Status: status}).Error)
}

func (s *RegistrationSuite) register(reg types.EffectorRegistration) (*types.EffectorRegistrationResult, error) {
	return s.svc.Register(context.Background(), s.agent, nil, s.instance, reg)
}

func (s *RegistrationSuite) TestRegistration() {
	reg := notifyRegistration("https://agent.example:443/")

	// No base URL set: a mismatch, but the actions are stored and the instance row exists.
	_, err := s.register(reg)
	s.ErrorIs(err, ErrBaseURLMismatch)
	var actions []effectors.EffectorAction
	s.Require().NoError(s.DB.Where("agent_id = ?", s.agent).Find(&actions).Error)
	s.Require().Len(actions, 1)
	s.Equal("notify-owner", actions[0].Name)
	s.Equal([]string{"slack-user:*"}, actions[0].Targets.Data().Include)
	var inst relational.AgentInstance
	s.Require().NoError(s.DB.Where("agent_id = ? AND instance_id = ?", s.agent, s.instance).First(&inst).Error)

	// A different base URL: a mismatch.
	s.setBaseURL("https://other.example", effectors.AgentEffectorPendingVerify)
	_, err = s.register(reg)
	s.ErrorIs(err, ErrBaseURLMismatch)
	s.Zero(s.jobs.count())

	// The matching URL (after normalisation): the revision and keys, verification enqueued.
	s.setBaseURL("https://agent.example", effectors.AgentEffectorPendingVerify)
	res, err := s.register(reg)
	s.Require().NoError(err)
	s.Equal(int64(1), res.Revision)
	s.Equal(s.signer.DeliveryKeys(), res.DeliveryKeys)
	s.Equal(1, s.jobs.count())

	// Idempotent; a changed body bumps the revision.
	res, err = s.register(reg)
	s.Require().NoError(err)
	s.Equal(int64(1), res.Revision)
	reg.Actions[0].Description = "changed"
	res, err = s.register(reg)
	s.Require().NoError(err)
	s.Equal(int64(2), res.Revision)

	// Verified with the current key: no more verification.
	kid := s.signer.CurrentKid()
	s.Require().NoError(s.DB.Model(&effectors.AgentEffector{}).Where("agent_id = ?", s.agent).
		Updates(map[string]any{"status": effectors.AgentEffectorReady, "verified_kid": kid}).Error)
	before := s.jobs.count()
	_, err = s.register(reg)
	s.Require().NoError(err)
	s.Equal(before, s.jobs.count())
	// A key rotation (another current key): verified again.
	s.svc.signer = NewSigner(newKey(s.T()), nil)
	_, err = s.register(reg)
	s.Require().NoError(err)
	s.Equal(before+1, s.jobs.count())

	// An invalid body stores nothing.
	bad := notifyRegistration("https://agent.example")
	bad.Actions[0].OnClear = "explode"
	bad.Actions[0].Name = "other"
	_, err = s.register(bad)
	var verr *ValidationError
	s.Require().ErrorAs(err, &verr)
	s.Contains(verr.Fields, "actions[0].on-clear")
	s.Require().NoError(s.DB.Where("agent_id = ?", s.agent).Find(&actions).Error)
	s.Equal("notify-owner", actions[0].Name)

	// A base URL that isn't one.
	_, err = s.register(notifyRegistration("ftp://agent.example"))
	s.Require().ErrorAs(err, &verr)
	s.Contains(verr.Fields, "base-url")
}

// At the agent's instance cap (every counted instance fresh), a new instance can't register.
func (s *RegistrationSuite) TestInstanceCap() {
	s.setBaseURL("https://agent.example", effectors.AgentEffectorReady)
	s.svc = s.newService(agentcfg.Settings{MaxInstancesPerAgent: 1})
	_, err := s.register(notifyRegistration("https://agent.example"))
	s.Require().NoError(err)
	_, err = s.svc.Register(context.Background(), s.agent, nil, uuid.New(), notifyRegistration("https://agent.example"))
	s.ErrorIs(err, agentcfg.ErrInstanceLimit)
	// The registered instance can register again.
	_, err = s.register(notifyRegistration("https://agent.example"))
	s.NoError(err)
}

func (s *RegistrationSuite) TestRegistrationParams() {
	s.setBaseURL("https://agent.example", effectors.AgentEffectorReady)
	reg := notifyRegistration("https://agent.example")
	reg.Actions[0].Params = notifyParams()
	_, err := s.register(reg)
	s.Require().NoError(err)
	var stored effectors.EffectorAction
	s.Require().NoError(s.DB.Where("agent_id = ? AND name = ?", s.agent, "notify-owner").First(&stored).Error)
	s.JSONEq(string(reg.Actions[0].Params.Schema), string(stored.Schema()))
	locked, err := stored.Locked()
	s.Require().NoError(err)
	s.Equal([]string{"layout"}, locked)
	defaults, err := effectors.DecodeParams(stored.ParamsDefaults)
	s.Require().NoError(err)
	s.Equal(map[string]any{"layout": "short"}, defaults)

	// Without params the columns stay null.
	_, err = s.register(notifyRegistration("https://agent.example"))
	s.Require().NoError(err)
	var plain effectors.EffectorAction
	s.Require().NoError(s.DB.Where("agent_id = ? AND name = ?", s.agent, "notify-owner").First(&plain).Error)
	s.Nil(plain.Schema())
	locked, err = plain.Locked()
	s.Require().NoError(err)
	s.Empty(locked)
	s.Nil(plain.ParamsDefaults)
}

func (s *RegistrationSuite) ruleActionStatuses(ruleID uuid.UUID) []string {
	var got []effectors.RuleAction
	s.Require().NoError(s.DB.Where("rule_id = ?", ruleID).Order("target_identity").Find(&got).Error)
	out := make([]string, 0, len(got))
	for _, a := range got {
		out = append(out, a.Status)
	}
	return out
}

// A rule action whose params stop matching the registered schema or locks turns degraded,
// and recovers once they match again.
func (s *RegistrationSuite) TestRegistrationDegradesMismatchedParams() {
	s.setBaseURL("https://agent.example", effectors.AgentEffectorReady)
	ua, ub := "slack-user:UA", "slack-user:UB"
	rule := effectors.Rule{
		Name: "r", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState, WhenExpr: "true", Enabled: true,
		Actions: []effectors.RuleAction{
			{AgentID: s.agent, EffectorAction: "notify-owner", TargetIdentity: &ua, Status: effectors.RuleActionStatusOK,
				Params: datatypes.JSON(`{"on":{"repeated":{"text":"again"}}}`)},
			{AgentID: s.agent, EffectorAction: "notify-owner", TargetIdentity: &ub, Status: effectors.RuleActionStatusOK},
		},
	}
	s.Require().NoError(s.DB.Create(&rule).Error)

	reg := notifyRegistration("https://agent.example")
	reg.Actions[0].Params = notifyParams()
	_, err := s.register(reg)
	s.Require().NoError(err)
	s.Equal([]string{"ok", "ok"}, s.ruleActionStatuses(rule.ID))

	// The schema drops on.repeated: the first action's params no longer match.
	reg.Actions[0].Params.Schema = json.RawMessage(`{"type":"object","properties":{"layout":{"type":"string","enum":["short","detailed"]}}}`)
	_, err = s.register(reg)
	s.Require().NoError(err)
	s.Equal([]string{"degraded", "ok"}, s.ruleActionStatuses(rule.ID))

	// The schema comes back, but the operator locks everything the rule sets.
	reg.Actions[0].Params = notifyParams()
	reg.Actions[0].Params.Locked = []string{"*"}
	_, err = s.register(reg)
	s.Require().NoError(err)
	s.Equal([]string{"degraded", "ok"}, s.ruleActionStatuses(rule.ID))

	reg.Actions[0].Params = notifyParams()
	_, err = s.register(reg)
	s.Require().NoError(err)
	s.Equal([]string{"ok", "ok"}, s.ruleActionStatuses(rule.ID))
}

// Registration re-checks the agent's rule actions: ok when a fresh instance registers the
// action, degraded when none does.
func (s *RegistrationSuite) TestRegistrationRechecksRuleActions() {
	ua := "slack-user:UA"
	rule := effectors.Rule{
		Name: "r", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState, WhenExpr: "true", Enabled: true,
		Actions: []effectors.RuleAction{
			{AgentID: s.agent, EffectorAction: "notify-owner", TargetIdentity: &ua, Status: effectors.RuleActionStatusDegraded},
			{AgentID: s.agent, EffectorAction: "gone", TargetIdentity: &ua, Status: effectors.RuleActionStatusOK},
		},
	}
	s.Require().NoError(s.DB.Create(&rule).Error)
	s.setBaseURL("https://agent.example", effectors.AgentEffectorReady)
	_, err := s.register(notifyRegistration("https://agent.example"))
	s.Require().NoError(err)
	var got []effectors.RuleAction
	s.Require().NoError(s.DB.Where("rule_id = ?", rule.ID).Order("effector_action").Find(&got).Error)
	s.Require().Len(got, 2)
	s.Equal("gone", got[0].EffectorAction)
	s.Equal(effectors.RuleActionStatusDegraded, got[0].Status)
	s.Equal(effectors.RuleActionStatusOK, got[1].Status)

	// The only instance goes stale: the re-check degrades the action.
	s.svc.WithClock(func() time.Time { return time.Now().Add(24 * time.Hour) })
	s.Require().NoError(s.svc.RecheckRuleActions(context.Background(), s.DB, s.agent))
	s.Require().NoError(s.DB.Where("rule_id = ?", rule.ID).Order("effector_action").Find(&got).Error)
	s.Equal(effectors.RuleActionStatusDegraded, got[1].Status)
}
