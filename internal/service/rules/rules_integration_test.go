//go:build integration

package rules_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	riskrel "github.com/compliance-framework/api/internal/service/relational/risks"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/compliance-framework/api/internal/tests"
	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/suite"
	"gorm.io/datatypes"
)

func TestRulesIntegration(t *testing.T) {
	suite.Run(t, new(RulesSuite))
}

type RulesSuite struct {
	tests.IntegrationTestSuite
}

func (s *RulesSuite) SetupTest() {
	s.Require().NoError(s.Migrator.Refresh())
}

func (s *RulesSuite) TestBuildsFromLatestEvidence() {
	stream := uuid.New()
	defined := uuid.New()
	base := time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)
	expires := base.Add(24 * time.Hour)

	s.Require().NoError(s.DB.Create(&riskrel.ComponentDefinitionLabel{DefinedComponentID: defined, ComponentDefinitionID: uuid.New(), Key: "repository", Value: "repo-1"}).Error)

	older := relational.Evidence{
		UUID: stream, Title: "old", Start: base.Add(-2 * time.Hour), End: base.Add(-time.Hour),
		Status: datatypes.NewJSONType(oscalTypes_1_1_3.ObjectiveStatus{State: "satisfied"}),
		Labels: []relational.Labels{{Name: "team", Value: "core"}},
	}
	s.Require().NoError(s.DB.Create(&older).Error)
	latest := relational.Evidence{
		UUID: stream, Title: "Branch protection", Start: base.Add(-time.Minute), End: base, Expires: &expires,
		Status: datatypes.NewJSONType(oscalTypes_1_1_3.ObjectiveStatus{State: "not-satisfied"}),
		Labels: []relational.Labels{{Name: "team", Value: "payments"}, {Name: "owner", Value: "U1"}},
		SubjectReferences: []relational.EvidenceSubjectReference{{
			SubjectUUID: defined, Type: "component", Title: "repo-1", Source: relational.EvidenceSubjectSourceTemplate,
			Props: datatypes.NewJSONSlice([]relational.Prop{{Name: "kind", Value: "repo"}}),
			Links: datatypes.NewJSONSlice([]relational.Link{{Href: "https://github.com/acme/repo-1", Rel: "source"}}),
		}},
	}
	s.Require().NoError(s.DB.Create(&latest).Error)

	doc, err := rules.EvidenceSubjectFor(context.Background(), s.DB, stream, base)
	s.Require().NoError(err)
	s.Require().NotNil(doc)
	s.Equal(stream.String(), doc.ID)
	s.Equal("Branch protection", doc.Title)
	s.Equal("not-satisfied", doc.Status)
	s.Equal("not-satisfied", doc.ReportedStatus)
	s.Equal(map[string]string{"team": "payments", "owner": "U1"}, doc.Labels)
	s.True(doc.End.Equal(base))
	s.True(doc.Expires.Equal(expires))
	s.Require().Len(doc.Subjects, 1)
	s.Equal(defined.String(), doc.Subjects[0].ID)
	s.Equal("repo", doc.Subjects[0].Props[0].Value)
	s.Equal("source", doc.Subjects[0].Links[0].Rel)
	s.Require().Len(doc.Components, 1)
	s.Equal(map[string]string{"repository": "repo-1"}, doc.Components[0].Labels)

	// The document evaluates.
	env, err := rules.NewEvidenceEnv(0)
	s.Require().NoError(err)
	c, err := env.Compile(rules.ExprTarget, `subject.components.filter(c, "repository" in c.labels).map(c, "github-repo:github.com/acme/" + c.labels["repository"])`)
	s.Require().NoError(err)
	targets, err := c.EvalTargets(rules.Activation{Subject: doc})
	s.Require().NoError(err)
	s.Equal([]string{"github-repo:github.com/acme/repo-1"}, targets)
}

func (s *RulesSuite) TestMissingStreamAndPaging() {
	doc, err := rules.EvidenceSubjectFor(context.Background(), s.DB, uuid.New(), time.Now())
	s.Require().NoError(err)
	s.Nil(doc)

	var streams []uuid.UUID
	for range 3 {
		id := uuid.New()
		streams = append(streams, id)
		s.Require().NoError(s.DB.Create(&relational.Evidence{UUID: id, Title: "t", Start: time.Now(), End: time.Now()}).Error)
	}
	page, err := rules.EvidenceStreamPage(context.Background(), s.DB, uuid.Nil, 2)
	s.Require().NoError(err)
	s.Len(page, 2)
	rest, err := rules.EvidenceStreamPage(context.Background(), s.DB, page[1], 2)
	s.Require().NoError(err)
	s.Len(rest, 1)
	s.ElementsMatch(streams, append(page, rest...))

	docs, err := rules.EvidenceSubjects(context.Background(), s.DB, streams, time.Now())
	s.Require().NoError(err)
	s.Len(docs, 3)
}

func (s *RulesSuite) TestLookupEffectorAction() {
	ctx := context.Background()
	now := time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)
	agent, err := s.CreateAgent("platform-notify")
	s.Require().NoError(err)

	found, err := rules.LookupEffectorAction(ctx, s.DB, *agent.ID, "notify", 10*time.Minute, now)
	s.Require().NoError(err)
	s.Nil(found, "no instance registered it")

	// An old instance (stale) and a newer one that heartbeats (fresh), with different effects.
	register := func(seen time.Time, heartbeat bool, effect string) {
		inst := effectors.AgentEffectorInstance{AgentID: *agent.ID, InstanceID: uuid.New(), RegisteredAt: seen}
		if heartbeat {
			inst.RegisteredAt = seen.Add(-time.Hour)
			inst.HeartbeatAt = &seen
		}
		s.Require().NoError(s.DB.Create(&inst).Error)
		s.Require().NoError(s.DB.Create(&effectors.EffectorAction{AgentID: *agent.ID, InstanceID: inst.InstanceID, Name: "notify", Plugin: "slack", Effect: effect}).Error)
	}
	register(now.Add(-time.Hour), false, "stale-notify")
	found, err = rules.LookupEffectorAction(ctx, s.DB, *agent.ID, "notify", 10*time.Minute, now)
	s.Require().NoError(err)
	s.Require().NotNil(found)
	s.False(found.Fresh)
	s.Equal("stale-notify", found.Action.Effect, "a stale registration is still returned")

	register(now.Add(-time.Minute), true, "notify")
	found, err = rules.LookupEffectorAction(ctx, s.DB, *agent.ID, "notify", 10*time.Minute, now)
	s.Require().NoError(err)
	s.Require().NotNil(found)
	s.True(found.Fresh)
	s.Equal("notify", found.Action.Effect, "the freshest instance wins")

	other, err := rules.LookupEffectorAction(ctx, s.DB, *agent.ID, "other", 10*time.Minute, now)
	s.Require().NoError(err)
	s.Nil(other)
}

func (s *RulesSuite) TestRecordError() {
	rule := effectors.Rule{Name: "r", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState, WhenExpr: "true"}
	s.Require().NoError(s.DB.Create(&rule).Error)
	subject := uuid.New()
	action := uuid.New()
	t0 := time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)

	s.Require().NoError(rules.RecordError(s.DB, rule.ID, nil, subject, "a", errors.New("first"), t0))
	s.Require().NoError(rules.RecordError(s.DB, rule.ID, nil, subject, "b", errors.New(strings.Repeat("x", 3000)), t0.Add(time.Minute)))
	s.Require().NoError(rules.RecordError(s.DB, rule.ID, &action, subject, "t", errors.New("target"), t0))

	var rows []effectors.RuleError
	s.Require().NoError(s.DB.Order("rule_action_id NULLS FIRST").Find(&rows).Error)
	s.Require().Len(rows, 2, "one row per (rule, action, subject); a nil action is one key")
	when := rows[0]
	s.Nil(when.RuleActionID)
	s.Equal(int64(2), when.Count)
	s.Equal("b", when.Expression, "the latest expression and error are kept")
	s.Len(when.Error, 2000, "long errors are truncated")
	s.True(when.FirstSeen.Equal(t0))
	s.True(when.LastSeen.Equal(t0.Add(time.Minute)))
	s.Equal(action, *rows[1].RuleActionID)
	s.Equal(int64(1), rows[1].Count)
}

func (s *RulesSuite) TestClearErrors() {
	rule := effectors.Rule{Name: "r", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState, WhenExpr: "true"}
	s.Require().NoError(s.DB.Create(&rule).Error)
	other := effectors.Rule{Name: "o", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState, WhenExpr: "true"}
	s.Require().NoError(s.DB.Create(&other).Error)
	subject, a1, a2 := uuid.New(), uuid.New(), uuid.New()
	now := time.Now()
	for _, r := range []struct {
		rule   uuid.UUID
		action *uuid.UUID
	}{{rule.ID, nil}, {rule.ID, &a1}, {rule.ID, &a2}, {other.ID, nil}} {
		s.Require().NoError(rules.RecordError(s.DB, r.rule, r.action, subject, "x", errors.New("e"), now))
	}
	count := func(q string, args ...any) int64 {
		var n int64
		s.Require().NoError(s.DB.Model(&effectors.RuleError{}).Where(q, args...).Count(&n).Error)
		return n
	}

	s.Require().NoError(rules.ClearErrors(s.DB, rule.ID, &a1))
	s.Equal(int64(0), count("rule_action_id = ?", a1))
	s.Equal(int64(2), count("rule_id = ?", rule.ID), "the when and the other action keep theirs")

	s.Require().NoError(rules.ClearErrors(s.DB, rule.ID, nil))
	s.Equal(int64(0), count("rule_id = ? AND rule_action_id IS NULL", rule.ID))
	s.Equal(int64(1), count("rule_action_id = ?", a2))
	s.Equal(int64(1), count("rule_id = ?", other.ID), "other rules keep theirs")
}

func (s *RulesSuite) TestResolveAgent() {
	ctx := context.Background()
	one, err := s.CreateAgent("platform-notify")
	s.Require().NoError(err)
	_, err = s.CreateAgent("twin")
	s.Require().NoError(err)
	_, err = s.CreateAgent("twin")
	s.Require().NoError(err)

	byID, err := rules.ResolveAgent(ctx, s.DB, one.ID.String())
	s.Require().NoError(err)
	s.Equal(*one.ID, *byID.ID)
	byName, err := rules.ResolveAgent(ctx, s.DB, " platform-notify ")
	s.Require().NoError(err)
	s.Equal(*one.ID, *byName.ID)

	_, err = rules.ResolveAgent(ctx, s.DB, "twin")
	s.ErrorIs(err, rules.ErrAgentAmbiguous)
	for _, missing := range []string{"", "nobody", uuid.NewString()} {
		_, err = rules.ResolveAgent(ctx, s.DB, missing)
		s.ErrorIs(err, rules.ErrAgentNotFound, missing)
	}
}

func (s *RulesSuite) TestSystemComponentsCarryTheirDefinedComponentLabels() {
	defined := uuid.New()
	s.Require().NoError(s.DB.Create(&riskrel.ComponentDefinitionLabel{DefinedComponentID: defined, ComponentDefinitionID: uuid.New(), Key: "service", Value: "billing"}).Error)
	withDefinition := relational.SystemComponent{Title: "billing", SystemImplementationId: uuid.New(), DefinedComponentID: &defined}
	plain := relational.SystemComponent{Title: "tool", SystemImplementationId: uuid.New()}
	s.Require().NoError(s.DB.Create(&withDefinition).Error)
	s.Require().NoError(s.DB.Create(&plain).Error)
	stream := uuid.New()
	s.Require().NoError(s.DB.Create(&relational.Evidence{
		UUID: stream, Title: "t", Start: time.Now(), End: time.Now(),
		Components: []relational.SystemComponent{withDefinition, plain},
	}).Error)

	doc, err := rules.EvidenceSubjectFor(context.Background(), s.DB, stream, time.Now())
	s.Require().NoError(err)
	s.Require().Len(doc.Components, 2)
	byTitle := map[string]rules.EvidenceComponent{}
	for _, c := range doc.Components {
		byTitle[c.Title] = c
	}
	s.Equal(map[string]string{"service": "billing"}, byTitle["billing"].Labels)
	s.Equal(withDefinition.ID.String(), byTitle["billing"].ID)
	s.Equal(map[string]string{}, byTitle["tool"].Labels, "a component without a definition has no identity labels")
}
