//go:build integration

package effects_test

import (
	"context"
	"fmt"
	"time"

	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"gorm.io/datatypes"
)

// streamWithSubjects stores failing evidence about n subjects titled U<i>, as one stream.
func (s *EngineSuite) streamWithSubjects(n int) uuid.UUID {
	stream := uuid.New()
	ev := relational.Evidence{
		UUID: stream, Title: "inventory", Start: s.clock.Add(-time.Second), End: s.clock,
		Status: datatypes.NewJSONType(oscalTypes_1_1_3.ObjectiveStatus{State: "not-satisfied"}),
	}
	s.Require().NoError(s.DB.Create(&ev).Error)
	refs := make([]relational.EvidenceSubjectReference, 0, n)
	for i := range n {
		refs = append(refs, relational.EvidenceSubjectReference{
			EvidenceID: *ev.ID, SubjectUUID: uuid.New(), Type: "component", Title: fmt.Sprintf("U%07d", i),
			Source: relational.EvidenceSubjectSourceDeclared,
		})
	}
	s.Require().NoError(s.DB.CreateInBatches(&refs, 1000).Error)
	return stream
}

// lockTableFree is how many advisory locks one transaction can take now: Postgres's lock
// table is shared by every connection and sized at startup (max_locks_per_transaction ×
// connections; about 13,000 with the test container's defaults).
func (s *EngineSuite) lockTableFree() int {
	s.Require().NoError(s.DB.Exec(`
		CREATE OR REPLACE FUNCTION ccf_test_lock_table_free() RETURNS integer AS $$
		DECLARE n integer := 0;
		BEGIN
			BEGIN
				LOOP
					PERFORM pg_advisory_xact_lock(7700000000 + n);
					n := n + 1;
				END LOOP;
			EXCEPTION WHEN out_of_memory THEN
				RETURN n;
			END;
		END $$ LANGUAGE plpgsql`).Error)
	defer func() { s.Require().NoError(s.DB.Exec(`DROP FUNCTION ccf_test_lock_table_free()`).Error) }()
	var n int
	s.Require().NoError(s.DB.Raw(`SELECT ccf_test_lock_table_free()`).Scan(&n).Error)
	return n
}

// An evaluation holds at most EffectKeyStripes advisory locks for its effect keys, however
// many keys it touches: with room left in the lock table for far fewer locks than its keys
// (two actions over 1000 subjects each: 2000 keys), it still succeeds.
func (s *EngineSuite) TestEvaluationLocksAreBoundedByStripes() {
	target := `subject.subjects.map(x, "slack-user:" + x.title)`
	rule := effectors.Rule{
		Name: "two fan-out actions", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState, WhenExpr: `true`, Enabled: true,
		Actions: []effectors.RuleAction{
			{AgentID: *s.agent.ID, EffectorAction: "notify-owner", TargetExpr: &target, Status: effectors.RuleActionStatusOK},
			{AgentID: *s.agent.ID, EffectorAction: "notify-owner", TargetExpr: &target, Status: effectors.RuleActionStatusOK},
		},
	}
	s.Require().NoError(s.DB.Create(&rule).Error)
	stream := s.streamWithSubjects(rules.MaxTargetsPerAction)

	// Fill the lock table but for 1000 entries, from another transaction.
	const room = 1000
	free := s.lockTableFree()
	s.Require().Greater(free, 2*room)
	hold := s.DB.Begin()
	defer hold.Rollback()
	s.Require().NoError(hold.Exec(`SELECT count(pg_advisory_xact_lock(g)) FROM generate_series(7800000000::bigint, 7800000000::bigint + ? - 1) g`, free-room).Error)

	s.Require().NoError(s.engine.EvaluateSubject(context.Background(), effectors.SourceEvidence, stream))
	s.Require().NoError(hold.Rollback().Error)
	var effects int64
	s.Require().NoError(s.DB.Model(&effectors.Effect{}).Where("rule_id = ?", rule.ID).Count(&effects).Error)
	s.Equal(int64(2*rules.MaxTargetsPerAction), effects)
	s.Empty(s.ruleErrors(rule.ID))
}

// A target over MaxTargetsPerAction identities is the action's error for the subject: no
// effects for it, while the rule's other action still acts.
func (s *EngineSuite) TestTargetsOverTheCapAreAnError() {
	target := `subject.subjects.map(x, "slack-user:" + x.title)`
	fixed := "slack-user:UOPS"
	rule := effectors.Rule{
		Name: "fan-out", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState, WhenExpr: `true`, Enabled: true,
		Actions: []effectors.RuleAction{
			{AgentID: *s.agent.ID, EffectorAction: "notify-owner", TargetExpr: &target, Status: effectors.RuleActionStatusOK},
			{AgentID: *s.agent.ID, EffectorAction: "notify-owner", TargetIdentity: &fixed, Status: effectors.RuleActionStatusOK},
		},
	}
	s.Require().NoError(s.DB.Create(&rule).Error)
	stream := s.streamWithSubjects(rules.MaxTargetsPerAction + 1)

	s.evaluate(stream)
	var byAction []struct {
		RuleActionID uuid.UUID
		N            int64
	}
	s.Require().NoError(s.DB.Model(&effectors.Effect{}).Select("rule_action_id, count(*) AS n").Where("rule_id = ?", rule.ID).Group("rule_action_id").Scan(&byAction).Error)
	s.Require().Len(byAction, 1)
	s.Equal(rule.Actions[1].ID, byAction[0].RuleActionID)
	errs := s.ruleErrors(rule.ID)
	s.Require().Len(errs, 1)
	s.Require().NotNil(errs[0].RuleActionID)
	s.Equal(rule.Actions[0].ID, *errs[0].RuleActionID)
	s.Contains(errs[0].Error, fmt.Sprintf("at most %d are allowed", rules.MaxTargetsPerAction))
}
