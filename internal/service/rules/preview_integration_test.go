//go:build integration

package rules_test

import (
	"context"
	"time"

	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/compliance-framework/api/sdk/types"
	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"gorm.io/datatypes"
)

func (s *RulesSuite) collect(owner, status string) uuid.UUID {
	stream := uuid.New()
	labels := []relational.Labels{}
	if owner != "" {
		labels = append(labels, relational.Labels{Name: "owner", Value: owner})
	}
	s.Require().NoError(s.DB.Create(&relational.Evidence{
		UUID: stream, Title: "stream " + owner, Start: time.Now().Add(-time.Minute), End: time.Now(),
		Status: datatypes.NewJSONType(oscalTypes_1_1_3.ObjectiveStatus{State: status}),
		Labels: labels,
	}).Error)
	return stream
}

func (s *RulesSuite) compile(kind, expr string) *rules.Compiled {
	env, err := rules.NewEvidenceEnv(0)
	s.Require().NoError(err)
	c, err := env.Compile(kind, expr)
	s.Require().NoError(err)
	return c
}

func (s *RulesSuite) TestPreview() {
	alice1 := s.collect("UALICE", "not-satisfied")
	alice2 := s.collect("UALICE", "not-satisfied")
	bob := s.collect("bob", "not-satisfied")  // rejected by the value pattern
	noOwner := s.collect("", "not-satisfied") // the target fails
	s.collect("UCAROL", "satisfied")          // doesn't match
	broken := s.collect("UDAVE", "error")     // when fails on it

	registered := &effectors.EffectorAction{
		Name:          "notify-owner",
		Targets:       datatypes.NewJSONType(types.EffectorActionTargets{Include: []string{"slack-user:*"}}),
		TargetSchemes: datatypes.NewJSONSlice([]types.EffectorTargetScheme{{Name: "slack-user", ValuePattern: "U[A-Z0-9]+"}}),
	}
	fixed := "slack-channel:#platform"
	plans := []rules.ActionPlan{
		{Target: s.compile(rules.ExprTarget, `"slack-user:" + subject.labels["owner"]`), Registered: registered},
		{Action: effectors.RuleAction{TargetIdentity: &fixed}},
	}
	when := s.compile(rules.ExprWhen, `subject.status == "error" ? subject.labels["missing"] == "x" : subject.status == "not-satisfied"`)

	res, err := rules.Preview(context.Background(), s.DB, when, plans, time.Now(), rules.PreviewOptions{})
	s.Require().NoError(err)
	s.Equal(6, res.Evaluated)
	s.Equal(4, res.Matched)
	s.False(res.Truncated)
	s.Len(res.Subjects, 4)
	s.Len(res.Documents, 4)
	s.Contains(res.Documents, alice1.String())

	owner := res.Actions[0]
	s.Require().Len(owner.Targets, 2)
	s.Equal("slack-user:UALICE", owner.Targets[0].Identity)
	s.True(owner.Targets[0].Allowed())
	s.ElementsMatch([]string{alice1.String(), alice2.String()}, owner.Targets[0].Subjects)
	s.Equal("slack-user:bob", owner.Targets[1].Identity)
	s.False(owner.Targets[1].Allowed())
	s.Contains(owner.Targets[1].Reason, "must match")
	s.Equal([]string{bob.String()}, owner.Targets[1].Subjects)
	s.Equal(1, owner.NoTarget, "the stream without an owner")

	channel := res.Actions[1]
	s.Require().Len(channel.Targets, 1)
	s.Equal(fixed, channel.Targets[0].Identity)
	s.Len(channel.Targets[0].Subjects, 4)
	s.Zero(channel.NoTarget)

	s.Require().Len(res.Errors, 2)
	s.Equal(2, res.ErrorCount)
	s.False(res.ErrorsTruncated)
	bySubject := map[string]rules.PreviewError{}
	for _, e := range res.Errors {
		bySubject[e.SubjectID] = e
	}
	whenErr := bySubject[broken.String()]
	s.Nil(whenErr.ActionIndex)
	s.Equal(when.Expr, whenErr.Expression)
	s.Contains(whenErr.Error, "no such key")
	targetErr := bySubject[noOwner.String()]
	s.Require().NotNil(targetErr.ActionIndex)
	s.Equal(0, *targetErr.ActionIndex)
	s.Equal(plans[0].Target.Expr, targetErr.Expression)

	// Nothing is written.
	var matches, ruleErrors int64
	s.Require().NoError(s.DB.Model(&effectors.RuleSubjectMatch{}).Count(&matches).Error)
	s.Require().NoError(s.DB.Model(&effectors.RuleError{}).Count(&ruleErrors).Error)
	s.Zero(matches)
	s.Zero(ruleErrors)
}

func (s *RulesSuite) TestPreviewLimits() {
	for range 5 {
		s.collect("UALICE", "not-satisfied")
	}
	s.collect("UBOB", "not-satisfied")
	plans := []rules.ActionPlan{{Target: s.compile(rules.ExprTarget, `["slack-user:" + subject.labels["owner"], "slack-user:" + subject.id.upperAscii().replace("-", "")]`)}}
	when := s.compile(rules.ExprWhen, `subject.labels["nope"] == "x" || true`)

	res, err := rules.Preview(context.Background(), s.DB, when, plans, time.Now(), rules.PreviewOptions{MaxSubjects: 4, MaxListed: 2, MaxErrors: 1, MaxTargets: 3})
	s.Require().NoError(err)
	s.Equal(4, res.Evaluated)
	s.True(res.Truncated)
	s.Len(res.Subjects, 2)
	s.Len(res.Documents, 4, "every matching subject's document is kept")
	s.Len(res.Actions[0].Targets, 3)
	s.True(res.Actions[0].TargetsTruncated)
	s.Empty(res.Errors)
	s.Zero(res.ErrorCount)
	s.False(res.ErrorsTruncated)

	// The error limit.
	res, err = rules.Preview(context.Background(), s.DB, s.compile(rules.ExprWhen, `subject.labels["nope"] == "x"`), nil, time.Now(), rules.PreviewOptions{MaxErrors: 1})
	s.Require().NoError(err)
	s.Equal(6, res.Evaluated)
	s.Zero(res.Matched)
	s.Len(res.Errors, 1)
	s.Equal(6, res.ErrorCount, "every error is counted, listed or not")
	s.True(res.ErrorsTruncated)

	// Exactly as many errors as listed: nothing is left out.
	res, err = rules.Preview(context.Background(), s.DB, s.compile(rules.ExprWhen, `subject.labels["nope"] == "x"`), nil, time.Now(), rules.PreviewOptions{MaxErrors: 6})
	s.Require().NoError(err)
	s.Len(res.Errors, 6)
	s.Equal(6, res.ErrorCount)
	s.False(res.ErrorsTruncated)

	// No subjects at all.
	s.Require().NoError(s.Migrator.Refresh())
	res, err = rules.Preview(context.Background(), s.DB, when, plans, time.Now(), rules.PreviewOptions{})
	s.Require().NoError(err)
	s.Zero(res.Evaluated)
	s.Empty(res.Actions[0].Targets)
	s.NotNil(res.Actions[0].Targets)
}
