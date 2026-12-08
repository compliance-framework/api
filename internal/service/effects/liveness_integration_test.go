//go:build integration

package effects_test

import (
	"bytes"
	"context"
	"sort"
	"time"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/google/uuid"
)

// failEvaluationsOf makes every evaluation of the subject fail with an error that isn't a
// data error (so the whole evaluation fails, not just one rule's), until the returned
// function removes it.
func (s *EngineSuite) failEvaluationsOf(subject uuid.UUID) func() {
	s.Require().NoError(s.DB.Exec(`
		CREATE FUNCTION fail_subject() RETURNS trigger AS $$
		BEGIN
			IF NEW.subject_id = '` + subject.String() + `' THEN
				RAISE EXCEPTION 'subject unavailable';
			END IF;
			RETURN NEW;
		END $$ LANGUAGE plpgsql`).Error)
	for _, table := range []string{"ccf_rule_subject_matches", "ccf_rule_subject_watches"} {
		s.Require().NoError(s.DB.Exec(`CREATE TRIGGER fail_subject BEFORE INSERT OR UPDATE ON ` + table + ` FOR EACH ROW EXECUTE FUNCTION fail_subject()`).Error)
	}
	return func() {
		for _, table := range []string{"ccf_rule_subject_matches", "ccf_rule_subject_watches"} {
			s.Require().NoError(s.DB.Exec(`DROP TRIGGER fail_subject ON ` + table).Error)
		}
		s.Require().NoError(s.DB.Exec(`DROP FUNCTION fail_subject()`).Error)
	}
}

// threeStreams stores failing evidence for three streams, in subject ID order.
func (s *EngineSuite) threeStreams() []uuid.UUID {
	ids := []uuid.UUID{uuid.New(), uuid.New(), uuid.New()}
	sort.Slice(ids, func(i, j int) bool { return bytes.Compare(ids[i][:], ids[j][:]) < 0 })
	for _, id := range ids {
		s.collect(id, "UALICE", "satisfied")
	}
	return ids
}

// A subject whose evaluation fails doesn't stop the sweep: the subjects after it are swept,
// and the failure is recorded as an error of the rule.
func (s *EngineSuite) TestSweepGoesPastAFailingSubject() {
	stale := s.ruleWithTarget("stale evidence", `now - subject.end > duration("1h")`, effectors.RuleAction{TargetIdentity: ptr("slack-user:UOPS")})
	ids := s.threeStreams()
	for _, id := range ids {
		s.evaluate(id) // fresh: no match, watched
	}
	defer s.failEvaluationsOf(ids[1])()

	s.at(2 * time.Hour)
	for run := 1; run <= 2; run++ {
		res, err := s.engine.Sweep(context.Background(), nil)
		s.Require().NoError(err, "run %d", run)
		s.Equal(3, res.Subjects, "run %d", run)
		s.Equal(1, res.Failed, "run %d", run)
		s.Equal(int64(1), s.matches(stale.ID, ids[0]), "run %d: the subject before the failing one", run)
		s.Equal(int64(0), s.matches(stale.ID, ids[1]), "run %d", run)
		s.Equal(int64(1), s.matches(stale.ID, ids[2]), "run %d: the subject after the failing one", run)
	}
	errs := s.ruleErrors(stale.ID)
	s.Require().Len(errs, 1)
	s.Equal(ids[1], errs[0].SubjectID)
	s.Nil(errs[0].RuleActionID)
	s.Equal(int64(2), errs[0].Count)
	s.Contains(errs[0].Error, "SQLSTATE P0001")
}

// A subject whose evaluation fails doesn't stop a backfill: it completes, every other subject
// evaluated, and the failure is recorded as an error of the rule.
func (s *EngineSuite) TestBackfillGoesPastAFailingSubject() {
	ids := s.threeStreams()
	stale := s.ruleWithTarget("stale evidence", `now - subject.end > duration("1h")`, effectors.RuleAction{TargetIdentity: ptr("slack-user:UOPS")})
	defer s.failEvaluationsOf(ids[1])()
	s.at(2 * time.Hour)

	s.Require().NoError(s.engine.Backfill(context.Background(), stale.ID, nil))
	s.Equal(int64(1), s.matches(stale.ID, ids[0]))
	s.Equal(int64(0), s.matches(stale.ID, ids[1]))
	s.Equal(int64(1), s.matches(stale.ID, ids[2]))
	errs := s.ruleErrors(stale.ID)
	s.Require().Len(errs, 1)
	s.Equal(ids[1], errs[0].SubjectID)
}

func ptr[T any](v T) *T { return &v }
