//go:build integration

package effects_test

import (
	"context"
	"strings"
	"time"

	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"gorm.io/datatypes"
)

// longValue is n characters a slack-user value accepts.
func longValue(n int) string {
	return strings.Repeat("A", n)
}

// collectTitled stores failing evidence owned by UALICE for a stream, with a title.
func (s *EngineSuite) collectTitled(stream uuid.UUID, title string) {
	s.Require().NoError(s.DB.Create(&relational.Evidence{
		UUID: stream, Title: title, Start: s.clock.Add(-time.Second), End: s.clock,
		Status: datatypes.NewJSONType(oscalTypes_1_1_3.ObjectiveStatus{State: "not-satisfied"}),
		Labels: []relational.Labels{{Name: "owner", Value: "UALICE"}},
	}).Error)
}

func (s *EngineSuite) ruleWithTarget(name, when string, action effectors.RuleAction) effectors.Rule {
	action.AgentID, action.EffectorAction, action.Status = *s.agent.ID, "notify-owner", effectors.RuleActionStatusOK
	rule := effectors.Rule{Name: name, Source: effectors.SourceEvidence, Kind: effectors.RuleKindState, WhenExpr: when, Enabled: true, Actions: []effectors.RuleAction{action}}
	s.Require().NoError(s.DB.Create(&rule).Error)
	return rule
}

func (s *EngineSuite) matches(ruleID, subjectID uuid.UUID) int64 {
	var n int64
	s.Require().NoError(s.DB.Model(&effectors.RuleSubjectMatch{}).Where("rule_id = ? AND subject_id = ?", ruleID, subjectID).Count(&n).Error)
	return n
}

func (s *EngineSuite) ruleErrors(ruleID uuid.UUID) []effectors.RuleError {
	var rows []effectors.RuleError
	s.Require().NoError(s.DB.Where("rule_id = ?", ruleID).Find(&rows).Error)
	return rows
}

// A target expression that produces an identity longer than the index can hold is an
// invalid target, recorded as the action's error: the subject's other rules still match, and
// the rule's backfill completes.
func (s *EngineSuite) TestOverLongIdentityIsAnInvalidTarget() {
	target := `"slack-user:U" + subject.title`
	byTitle := s.ruleWithTarget("by title", `true`, effectors.RuleAction{TargetExpr: &target})
	stream := uuid.New()
	s.collectTitled(stream, longValue(3000))

	s.evaluate(stream)
	s.Equal(int64(1), s.matches(s.rule.ID, stream), "the other rule still matches the subject")
	s.Equal(int64(1), s.matches(byTitle.ID, stream), "the rule matches; only its target is invalid")
	errs := s.ruleErrors(byTitle.ID)
	s.Require().Len(errs, 1)
	s.Require().NotNil(errs[0].RuleActionID)
	s.Equal(byTitle.Actions[0].ID, *errs[0].RuleActionID)
	s.Contains(errs[0].Error, "at most 1024")
	var n int64
	s.Require().NoError(s.DB.Model(&effectors.Effect{}).Where("rule_id = ?", byTitle.ID).Count(&n).Error)
	s.Zero(n, "no effect for an invalid target")

	s.NoError(s.engine.Backfill(context.Background(), byTitle.ID, nil))
}

// A data error in one rule's evaluation of a subject (here a trigger rejecting one effect's
// insert) rolls back only that rule and is recorded as its error: the subject's other rules
// are evaluated and the evaluation commits.
func (s *EngineSuite) TestDataErrorInOneRuleSparesTheOthers() {
	s.Require().NoError(s.DB.Exec(`
		CREATE FUNCTION reject_poison() RETURNS trigger AS $$
		BEGIN
			IF NEW.target_identity = 'slack-user:UPOISON' THEN
				RAISE EXCEPTION 'poisoned value' USING ERRCODE = '22023';
			END IF;
			RETURN NEW;
		END $$ LANGUAGE plpgsql`).Error)
	s.Require().NoError(s.DB.Exec(`CREATE TRIGGER reject_poison BEFORE INSERT ON ccf_effects FOR EACH ROW EXECUTE FUNCTION reject_poison()`).Error)
	defer func() {
		s.Require().NoError(s.DB.Exec(`DROP TRIGGER reject_poison ON ccf_effects`).Error)
		s.Require().NoError(s.DB.Exec(`DROP FUNCTION reject_poison()`).Error)
	}()
	poison := "slack-user:UPOISON"
	poisoned := s.ruleWithTarget("poisoned", `true`, effectors.RuleAction{TargetIdentity: &poison})
	stream := uuid.New()
	s.collect(stream, "UALICE", "not-satisfied")

	s.evaluate(stream)
	s.Equal(int64(1), s.matches(s.rule.ID, stream), "the other rule's evaluation committed")
	s.Equal(int64(0), s.matches(poisoned.ID, stream), "the failing rule's changes were rolled back")
	errs := s.ruleErrors(poisoned.ID)
	s.Require().Len(errs, 1)
	s.Require().NotNil(errs[0].RuleActionID)
	s.Equal(poisoned.Actions[0].ID, *errs[0].RuleActionID)
	s.Equal(poison, errs[0].Expression)
	s.Contains(errs[0].Error, "SQLSTATE 22023")
	s.NotContains(errs[0].Error, "poisoned value", "the database's message stays in the log")
	s.Empty(s.ruleErrors(s.rule.ID))

	// Evaluating again counts the error again; a backfill of the rule completes.
	s.evaluate(stream)
	s.Require().Len(s.ruleErrors(poisoned.ID), 1)
	s.Equal(int64(2), s.ruleErrors(poisoned.ID)[0].Count)
	s.NoError(s.engine.Backfill(context.Background(), poisoned.ID, nil))
}
