//go:build integration

package effector

import (
	"context"
	"time"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
)

// seedEffect creates a rule action and an effect for the agent at generation gen.
func (s *RegistrationSuite) seedEffect(agentID uuid.UUID, target, state string, gen int64, held bool) effectors.Effect {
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

func (s *RegistrationSuite) reload(id uuid.UUID) effectors.Effect {
	var e effectors.Effect
	s.Require().NoError(s.DB.First(&e, "id = ?", id).Error)
	return e
}

func (s *RegistrationSuite) TestEffects() {
	ctx := context.Background()
	// Before registering, the agent has no effects to see.
	_, _, err := s.svc.ListEffects(ctx, s.agent, "", "", "", 0)
	s.ErrorIs(err, ErrNoActions)
	_, err = s.svc.GetEffect(ctx, s.agent, uuid.New())
	s.ErrorIs(err, ErrNoActions)
	s.ErrorIs(s.svc.ReportStatus(ctx, s.agent, uuid.New(), types.EffectStatusReport{Generation: 1, Status: types.EffectStatusApplied}), ErrNoActions)

	s.setBaseURL("https://agent.example", effectors.AgentEffectorReady)
	_, err = s.register(notifyRegistration("https://agent.example"))
	s.Require().NoError(err)

	active := s.seedEffect(s.agent, "slack-user:UA", effectors.EffectStateActive, 2, true)
	cleared := s.seedEffect(s.agent, "slack-user:UB", effectors.EffectStateInactive, 3, true)
	s.seedEffect(s.agent, "slack-user:UC", effectors.EffectStateInactive, 1, false)
	other, err := s.CreateAgent("other")
	s.Require().NoError(err)
	foreign := s.seedEffect(*other.ID, "slack-user:UD", effectors.EffectStateActive, 1, true)

	all, next, err := s.svc.ListEffects(ctx, s.agent, "", "", "", 0)
	s.Require().NoError(err)
	s.Empty(next)
	ids := map[string]int64{}
	for _, e := range all {
		ids[e.ID] = e.Generation
	}
	s.Equal(map[string]int64{active.ID.String(): 2, cleared.ID.String(): 3}, ids, "only the agent's held effects")
	onlyActive, _, err := s.svc.ListEffects(ctx, s.agent, "slack", effectors.EffectStateActive, "", 0)
	s.Require().NoError(err)
	s.Len(onlyActive, 1)
	none, _, err := s.svc.ListEffects(ctx, s.agent, "github", "", "", 0)
	s.Require().NoError(err)
	s.Empty(none)

	// Paging.
	first, next, err := s.svc.ListEffects(ctx, s.agent, "", "", "", 1)
	s.Require().NoError(err)
	s.Len(first, 1)
	s.NotEmpty(next)
	second, next, err := s.svc.ListEffects(ctx, s.agent, "", "", next, 1)
	s.Require().NoError(err)
	s.Len(second, 1)
	s.Empty(next)
	s.NotEqual(first[0].ID, second[0].ID)
	_, _, err = s.svc.ListEffects(ctx, s.agent, "", "", "not-a-cursor", 1)
	var verr *ValidationError
	s.ErrorAs(err, &verr)

	got, err := s.svc.GetEffect(ctx, s.agent, active.ID)
	s.Require().NoError(err)
	s.Equal(int64(2), got.Generation)
	s.Equal("UA", got.Target.Value)
	_, err = s.svc.GetEffect(ctx, s.agent, foreign.ID)
	s.ErrorIs(err, ErrEffectNotFound)
}

func (s *RegistrationSuite) TestReportStatus() {
	ctx := context.Background()
	s.setBaseURL("https://agent.example", effectors.AgentEffectorReady)
	_, err := s.register(notifyRegistration("https://agent.example"))
	s.Require().NoError(err)
	active := s.seedEffect(s.agent, "slack-user:UA", effectors.EffectStateActive, 2, true)
	cleared := s.seedEffect(s.agent, "slack-user:UB", effectors.EffectStateInactive, 3, true)
	other, err := s.CreateAgent("other")
	s.Require().NoError(err)
	foreign := s.seedEffect(*other.ID, "slack-user:UD", effectors.EffectStateActive, 1, true)
	report := func(id uuid.UUID, r types.EffectStatusReport) error {
		return s.svc.ReportStatus(ctx, s.agent, id, r)
	}
	message := "https://slack.example/m/1"

	// Refs merged key by key, links replaced only when present.
	observed := time.Date(2026, 11, 30, 9, 12, 4, 0, time.UTC)
	s.Require().NoError(report(active.ID, types.EffectStatusReport{
		Generation: 2, Status: types.EffectStatusInProgress, ObservedAt: observed,
		Refs:  map[string]any{"ts": "1.2", "channel": "D1"},
		Links: []types.EffectLink{{Rel: "message", Href: message, Title: "DM"}},
	}))
	s.True(s.reload(active.ID).AppliedAt.Equal(observed))
	s.Require().NoError(report(active.ID, types.EffectStatusReport{Generation: 2, Status: types.EffectStatusApplied, Refs: map[string]any{"channel": nil, "n": 1}}))
	got, err := s.svc.GetEffect(ctx, s.agent, active.ID)
	s.Require().NoError(err)
	s.Require().NotNil(got.Applied)
	s.Equal(types.EffectStatusApplied, got.Applied.Status)
	s.Equal(map[string]any{"ts": "1.2", "n": float64(1)}, got.Applied.Refs)
	s.Require().Len(got.Applied.Links, 1)
	s.Equal("message", got.Applied.Links[0].Rel)
	s.Empty(got.Applied.Message)

	// One bad link (PoC follow-up 8): dropped, the status and the good links kept, and the
	// message says so.
	s.Require().NoError(report(active.ID, types.EffectStatusReport{
		Generation: 2, Status: types.EffectStatusWaiting, Message: "Pull request opened",
		Links: []types.EffectLink{{Rel: "evidence", Href: "http://ccf.example/evidence/1"}, {Rel: "pull-request", Href: "https://github.com/acme/infra/pull/91"}},
	}))
	got, err = s.svc.GetEffect(ctx, s.agent, active.ID)
	s.Require().NoError(err)
	s.Equal(types.EffectStatusWaiting, got.Applied.Status)
	s.Equal("Pull request opened (dropped 1 invalid link)", got.Applied.Message)
	s.Require().Len(got.Applied.Links, 1)
	s.Equal("pull-request", got.Applied.Links[0].Rel)
	// Every link bad: the stored ones are cleared, the status kept.
	s.Require().NoError(report(active.ID, types.EffectStatusReport{Generation: 2, Status: types.EffectStatusApplied,
		Links: []types.EffectLink{{Rel: "x", Href: "http://x"}, {Href: "https://y"}}}))
	got, err = s.svc.GetEffect(ctx, s.agent, active.ID)
	s.Require().NoError(err)
	s.Equal(types.EffectStatusApplied, got.Applied.Status)
	s.Equal("dropped 2 invalid links", got.Applied.Message)
	s.Empty(got.Applied.Links)

	// Lower generation: stale; unknown generation or status: invalid; not the agent's: not found.
	s.ErrorIs(report(active.ID, types.EffectStatusReport{Generation: 1, Status: types.EffectStatusApplied}), ErrStaleGeneration)
	var verr *ValidationError
	s.ErrorAs(report(active.ID, types.EffectStatusReport{Generation: 3, Status: types.EffectStatusApplied}), &verr)
	s.Contains(verr.Fields, "generation")
	s.ErrorAs(report(active.ID, types.EffectStatusReport{Generation: 2, Status: "done"}), &verr)
	s.Contains(verr.Fields, "status")
	s.ErrorIs(report(foreign.ID, types.EffectStatusReport{Generation: 1, Status: types.EffectStatusApplied}), ErrEffectNotFound)

	// An active effect stays held when applied; a cleared one is dropped once applied.
	s.Require().NoError(report(cleared.ID, types.EffectStatusReport{Generation: 3, Status: types.EffectStatusInProgress}))
	s.True(s.reload(cleared.ID).Held)
	s.Require().NoError(report(cleared.ID, types.EffectStatusReport{Generation: 3, Status: types.EffectStatusApplied}))
	s.False(s.reload(cleared.ID).Held)
	s.True(s.reload(active.ID).Held)
	all, _, err := s.svc.ListEffects(ctx, s.agent, "", "", "", 0)
	s.Require().NoError(err)
	s.Len(all, 1)
}

func (s *RegistrationSuite) TestHeartbeat() {
	ctx := context.Background()
	s.setBaseURL("https://agent.example", effectors.AgentEffectorPendingVerify)
	_, err := s.register(notifyRegistration("https://agent.example"))
	s.Require().NoError(err)
	a := s.seedEffect(s.agent, "slack-user:UA", effectors.EffectStateActive, 2, true)
	b := s.seedEffect(s.agent, "slack-user:UB", effectors.EffectStateActive, 5, true)
	s.seedEffect(s.agent, "slack-user:UC", effectors.EffectStateInactive, 1, false)

	held := HeldDigest([]HeldPair{{ID: b.ID.String(), Generation: 5}, {ID: a.ID.String(), Generation: 2}})
	send := func(digest string) *types.EffectorHeartbeatResponse {
		resp, err := s.svc.Heartbeat(ctx, s.agent, s.instance, types.EffectorHeartbeat{RegistrationRevision: 1, HeldDigest: digest})
		s.Require().NoError(err)
		return resp
	}
	before := s.jobs.count()
	resp := send(held)
	s.False(resp.Resync)
	s.Equal(s.signer.DeliveryKeys(), resp.DeliveryKeys)
	s.Equal(before+1, s.jobs.count(), "pending-verify enqueues verification")

	s.True(send(HeldDigest(nil)).Resync, "a different held set resyncs")

	// An admin's resync is answered once.
	s.Require().NoError(s.DB.Model(&effectors.AgentEffector{}).Where("agent_id = ?", s.agent).Update("resync_requested", true).Error)
	s.True(send(held).Resync)
	s.False(send(held).Resync)

	var inst effectors.AgentEffectorInstance
	s.Require().NoError(s.DB.First(&inst, "agent_id = ? AND instance_id = ?", s.agent, s.instance).Error)
	s.Equal(held, *inst.HeldDigest)
	s.NotNil(inst.HeartbeatAt)

	// A heartbeat keeps the instance fresh: a rule action degraded while it was stale recovers.
	ua := "slack-user:UA"
	rule := effectors.Rule{Name: "stale", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState, WhenExpr: "true",
		Actions: []effectors.RuleAction{{AgentID: s.agent, EffectorAction: "notify-owner", TargetIdentity: &ua, Status: effectors.RuleActionStatusDegraded}}}
	s.Require().NoError(s.DB.Create(&rule).Error)
	send(held)
	s.Equal([]string{effectors.RuleActionStatusOK}, s.ruleActionStatuses(rule.ID))
}

// The state filter matches the state the agent's documents show: a pending effect (shown as
// inactive) is listed under inactive, and a state no document shows is rejected.
func (s *RegistrationSuite) TestListEffectsFiltersByDocumentState() {
	ctx := context.Background()
	s.setBaseURL("https://agent.example", effectors.AgentEffectorReady)
	_, err := s.register(notifyRegistration("https://agent.example"))
	s.Require().NoError(err)
	active := s.seedEffect(s.agent, "slack-user:UA", effectors.EffectStateActive, 1, true)
	cleared := s.seedEffect(s.agent, "slack-user:UB", effectors.EffectStateInactive, 2, true)
	pending := s.seedEffect(s.agent, "slack-user:UC", effectors.EffectStatePending, 2, true)

	list := func(state string) map[string]string {
		docs, _, err := s.svc.ListEffects(ctx, s.agent, "", state, "", 0)
		s.Require().NoError(err, "state %q", state)
		out := map[string]string{}
		for _, d := range docs {
			out[d.ID] = d.State
		}
		return out
	}
	s.Equal(map[string]string{cleared.ID.String(): types.EffectStateInactive, pending.ID.String(): types.EffectStateInactive},
		list(types.EffectStateInactive), "the pending effect's document says inactive")
	s.Equal(map[string]string{active.ID.String(): types.EffectStateActive}, list(types.EffectStateActive))
	s.Empty(list(types.EffectStateFinished))
	s.Empty(list(types.EffectStateOccurred))

	for _, state := range []string{effectors.EffectStatePending, "bogus", "a\x00b", "a\xffb"} {
		_, _, err := s.svc.ListEffects(ctx, s.agent, "", state, "", 0)
		var verr *ValidationError
		s.Require().ErrorAs(err, &verr, "state %q", state)
		s.Contains(verr.Fields, "state")
	}
}
