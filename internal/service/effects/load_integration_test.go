//go:build integration

package effects_test

import (
	"context"
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/tests"
	"github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
	"github.com/stretchr/testify/suite"
	"gorm.io/datatypes"
)

func TestLoadWebhook(t *testing.T) {
	suite.Run(t, new(LoadSuite))
}

type LoadSuite struct {
	tests.IntegrationTestSuite
}

func (s *LoadSuite) SetupTest() {
	s.Require().NoError(s.Migrator.Refresh())
}

func (s *LoadSuite) TestBuildsTheDocumentFromTheDatabase() {
	ctx := context.Background()
	t0 := time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)
	agent, err := s.CreateAgent("platform-notify")
	s.Require().NoError(err)
	instance := uuid.New()
	s.Require().NoError(s.DB.Create(&effectors.AgentEffectorInstance{AgentID: *agent.ID, InstanceID: instance, RegisteredAt: time.Now()}).Error)
	s.Require().NoError(s.DB.Create(&effectors.EffectorAction{AgentID: *agent.ID, InstanceID: instance, Name: "notify-owner", Plugin: "slack", Effect: "notify"}).Error)

	target := "slack-user:UALICE"
	rule := effectors.Rule{
		Name: "failing evidence", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState, WhenExpr: "true", Enabled: true,
		Actions: []effectors.RuleAction{{AgentID: *agent.ID, EffectorAction: "notify-owner", TargetIdentity: &target, MaxRepeats: 3, Params: datatypes.JSON(`{"layout":"short"}`)}},
	}
	s.Require().NoError(s.DB.Create(&rule).Error)
	action := rule.Actions[0]
	effect := effectors.Effect{
		ID: uuid.New(), RuleID: rule.ID, RuleActionID: action.ID, AgentID: *agent.ID, EffectorAction: "notify-owner",
		TargetIdentity: target, State: effectors.EffectStateActive, Generation: 2, Transition: effects.TransitionUpdated, ActiveSince: &t0,
	}
	s.Require().NoError(s.DB.Create(&effect).Error)

	// Two subjects entered (with the documents the rule last saw), one is still pending.
	a, b, pending := uuid.New(), uuid.New(), uuid.New()
	for i, subject := range []uuid.UUID{a, b} {
		entered := t0.Add(time.Duration(i) * time.Minute)
		s.Require().NoError(s.DB.Create(&effectors.EffectSubject{EffectID: effect.ID, SubjectID: subject, MatchedSince: t0, EnteredAt: &entered}).Error)
		s.Require().NoError(s.DB.Create(&effectors.RuleSubjectMatch{RuleID: rule.ID, SubjectID: subject, MatchedSince: t0, Document: datatypes.JSON(`{"title":"stream ` + subject.String() + `","status":"not-satisfied"}`)}).Error)
	}
	s.Require().NoError(s.DB.Create(&effectors.EffectSubject{EffectID: effect.ID, SubjectID: pending, MatchedSince: t0}).Error)
	s.Require().NoError(s.DB.Create(&effectors.EffectHistory{EffectID: effect.ID, Generation: 1, Transition: effects.TransitionActivated, State: effectors.EffectStateActive, Entered: datatypes.NewJSONSlice([]string{a.String()}), At: t0}).Error)
	s.Require().NoError(s.DB.Create(&effectors.EffectHistory{EffectID: effect.ID, Generation: 2, Transition: effects.TransitionUpdated, State: effectors.EffectStateActive, Entered: datatypes.NewJSONSlice([]string{b.String()}), Left: datatypes.NewJSONSlice([]string{}), At: t0.Add(time.Minute)}).Error)

	hook, loaded, err := effects.LoadWebhook(ctx, s.DB, effect.ID, "https://ccf.example/")
	s.Require().NoError(err)
	s.Equal(effect.ID, loaded.ID)
	s.Equal(types.EffectEventApply, hook.Type)
	doc := hook.Effect
	s.Equal(int64(2), doc.Generation)
	s.Equal(effects.TransitionUpdated, doc.Transition)
	s.Equal("notify", doc.Action.Effect, "the registered effect")
	s.Equal(3, doc.Action.MaxRepeats)
	s.Equal(map[string]any{"layout": "short"}, doc.Action.Params)
	s.Equal("failing evidence", doc.Rule.Name)
	s.Require().Len(doc.Trigger.Subjects, 2, "only subjects that entered")
	s.Equal(a.String(), doc.Trigger.Subjects[0].ID, "ordered by entry")
	s.Equal("stream "+a.String(), doc.Trigger.Subjects[0].Title)
	s.JSONEq(`{"title":"stream `+a.String()+`","status":"not-satisfied"}`, string(doc.Trigger.Subjects[0].Document))
	s.Equal("https://ccf.example/evidence/history/"+b.String(), doc.Trigger.Subjects[1].URL, "the UI's stream page: the subject id is a stream UUID")
	s.ElementsMatch([]string{a.String(), b.String()}, doc.Trigger.Changes.Entered, "no report from the agent yet: every change kept")
	s.Equal([]string{}, doc.Trigger.Changes.Left)
	s.Equal("https://ccf.example/admin/rules/"+rule.ID.String()+"/effects/"+effect.ID.String(), doc.Links["ui"])
	s.Nil(doc.Applied)

	// The agent applied generation 1: the changes since then.
	s.Require().NoError(s.DB.Model(&effectors.Effect{}).Where("id = ?", effect.ID).Updates(map[string]any{
		"applied_generation": 1, "applied_status": types.EffectStatusApplied,
	}).Error)
	hook, _, err = effects.LoadWebhook(ctx, s.DB, effect.ID, "")
	s.Require().NoError(err)
	s.Equal([]string{b.String()}, hook.Effect.Trigger.Changes.Entered, "the changes since the generation the agent applied")

	// The rule is deleted and the effect removed: the document still builds, as effect.clear.
	s.Require().NoError(s.DB.Delete(&effectors.RuleAction{}, "id = ?", action.ID).Error)
	s.Require().NoError(s.DB.Delete(&effectors.Rule{}, "id = ?", rule.ID).Error)
	s.Require().NoError(s.DB.Model(&effectors.Effect{}).Where("id = ?", effect.ID).Updates(map[string]any{
		"state": effectors.EffectStateInactive, "transition": effects.TransitionRemoved, "generation": 3,
	}).Error)
	s.Require().NoError(s.DB.Where("effect_id = ?", effect.ID).Delete(&effectors.EffectSubject{}).Error)
	s.Require().NoError(s.DB.Create(&effectors.EffectHistory{EffectID: effect.ID, Generation: 3, Transition: effects.TransitionRemoved, State: effectors.EffectStateInactive, Left: datatypes.NewJSONSlice([]string{a.String(), b.String()}), At: t0.Add(2 * time.Minute)}).Error)
	hook, _, err = effects.LoadWebhook(ctx, s.DB, effect.ID, "")
	s.Require().NoError(err)
	s.Equal(types.EffectEventClear, hook.Type)
	s.Equal("failing evidence", hook.Effect.Rule.Name)
	s.Equal(map[string]any{"layout": "short"}, hook.Effect.Action.Params, "a soft-deleted action keeps its params")
	s.Empty(hook.Effect.Trigger.Subjects)
	s.ElementsMatch([]string{a.String(), b.String()}, hook.Effect.Trigger.Changes.Left)
	s.Nil(hook.Effect.Links, "no UI base URL, no link")

	_, _, err = effects.LoadWebhook(ctx, s.DB, uuid.New(), "")
	s.ErrorIs(err, effects.ErrEffectNotFound)
}

// A document's changes cover every generation since the one the agent last acted on, so a
// plugin acting on changes misses nothing when deliveries skip generations (updates coalesced
// or superseded). entered lists only current subjects and left none of them.
func (s *LoadSuite) TestChangesSinceTheGenerationTheAgentActedOn() {
	ctx := context.Background()
	t0 := time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)
	agent, err := s.CreateAgent("platform-notify")
	s.Require().NoError(err)
	target := "slack-user:UALICE"
	rule := effectors.Rule{
		Name: "failing evidence", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState, WhenExpr: "true", Enabled: true,
		Actions: []effectors.RuleAction{{AgentID: *agent.ID, EffectorAction: "notify-owner", TargetIdentity: &target}},
	}
	s.Require().NoError(s.DB.Create(&rule).Error)
	effect := effectors.Effect{
		ID: uuid.New(), RuleID: rule.ID, RuleActionID: rule.Actions[0].ID, AgentID: *agent.ID, EffectorAction: "notify-owner",
		TargetIdentity: target, State: effectors.EffectStateActive, Generation: 4, Transition: effects.TransitionUpdated, ActiveSince: &t0,
	}
	s.Require().NoError(s.DB.Create(&effect).Error)
	a, b, c := uuid.New().String(), uuid.New().String(), uuid.New().String()
	generation := func(g int64, entered, left []string) {
		s.Require().NoError(s.DB.Create(&effectors.EffectHistory{
			EffectID: effect.ID, Generation: g, Transition: effects.TransitionUpdated, State: effectors.EffectStateActive,
			Entered: datatypes.NewJSONSlice(entered), Left: datatypes.NewJSONSlice(left), At: t0.Add(time.Duration(g) * time.Minute),
		}).Error)
	}
	generation(1, []string{a}, nil)
	generation(2, []string{b}, nil)
	generation(3, []string{c}, []string{a})
	generation(4, nil, []string{c})
	enter := func(id string) {
		at := t0
		s.Require().NoError(s.DB.Create(&effectors.EffectSubject{EffectID: effect.ID, SubjectID: uuid.MustParse(id), MatchedSince: t0, EnteredAt: &at}).Error)
	}
	enter(b)
	// from sets where the changes start, as the activation and the agent's reports do
	// (Machine.Settle, effector.ReportStatus).
	from := func(g int64) {
		s.Require().NoError(s.DB.Model(&effectors.Effect{}).Where("id = ?", effect.ID).Update("changes_from", g).Error)
	}
	changes := func() *types.EffectChanges {
		hook, _, err := effects.LoadWebhook(ctx, s.DB, effect.ID, "")
		s.Require().NoError(err)
		return hook.Effect.Trigger.Changes
	}

	from(1)
	got := changes()
	s.Equal([]string{b}, got.Entered, "c entered and left since: not entered")
	s.ElementsMatch([]string{a, c}, got.Left, "a left, and c, which the plugin may never have seen")

	from(2)
	got = changes()
	s.Equal([]string{}, got.Entered, "b entered with generation 2, which the agent acted on")
	s.ElementsMatch([]string{a, c}, got.Left)

	from(4)
	got = changes()
	s.Equal([]string{}, got.Entered, "a generation the agent acted on carries its own changes")
	s.Equal([]string{c}, got.Left)

	// A comes back with generation 5: since generation 2, it left and entered again.
	generation(5, []string{a}, nil)
	enter(a)
	s.Require().NoError(s.DB.Model(&effectors.Effect{}).Where("id = ?", effect.ID).Update("generation", 5).Error)
	from(2)
	got = changes()
	s.Equal([]string{a}, got.Entered, "left and entered again: entered")
	s.Equal([]string{c}, got.Left)

	// An effect from before changes_from counts from its latest report if it acted on it,
	// else from the oldest history kept.
	s.Require().NoError(s.DB.Model(&effectors.Effect{}).Where("id = ?", effect.ID).Updates(map[string]any{
		"changes_from": nil, "applied_generation": 4, "applied_status": types.EffectStatusApplied,
	}).Error)
	got = changes()
	s.Equal([]string{a}, got.Entered)
	s.Equal([]string{}, got.Left, "c left with generation 4, which the agent applied")
	s.Require().NoError(s.DB.Model(&effectors.Effect{}).Where("id = ?", effect.ID).Update("applied_status", types.EffectStatusFailed).Error)
	got = changes()
	s.ElementsMatch([]string{a, b}, got.Entered, "the latest report failed: from the oldest history kept")
	s.ElementsMatch([]string{c}, got.Left)
}
