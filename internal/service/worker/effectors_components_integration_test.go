//go:build integration

package worker

import (
	"context"
	"encoding/json"
	"time"

	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/compliance-framework/api/internal/service/outbox"
	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"github.com/riverqueue/river"
	"gorm.io/datatypes"
)

// collectLinking stores evidence for a stream, ending at end, linking the system components.
func (s *DomainEventsDispatchSuite) collectLinking(stream uuid.UUID, end time.Time, components ...uuid.UUID) {
	ev := relational.Evidence{
		UUID: stream, Title: "evidence", Start: end.Add(-time.Minute), End: end,
		Status: datatypes.NewJSONType(oscalTypes_1_1_3.ObjectiveStatus{State: "not-satisfied"}),
	}
	s.Require().NoError(s.DB.Create(&ev).Error)
	for _, c := range components {
		s.Require().NoError(s.DB.Table("evidence_components").Create(map[string]any{"evidence_id": *ev.ID, "system_component_id": c}).Error)
	}
}

// A components.changed outbox row becomes a rules.components-changed job, which asks the
// dispatcher to evaluate every stream whose latest evidence links one of the components, and
// only those: not a stream whose older evidence did. Without an enabled evidence rule it asks
// for nothing.
func (s *DomainEventsDispatchSuite) TestComponentsChangedReEvaluatesLinkedStreams() {
	ctx := context.Background()
	w := s.newWorker()
	env, err := rules.NewEvidenceEnv(0)
	s.Require().NoError(err)
	engine := effects.NewEngine(s.DB, env, nil, time.Hour, nil)
	changed, other := uuid.New(), uuid.New()
	linked, linkedBefore, unrelated, both := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	now := time.Now()
	s.collectLinking(linked, now, changed)
	s.collectLinking(linkedBefore, now.Add(-time.Hour), changed)
	s.collectLinking(linkedBefore, now, other)
	s.collectLinking(unrelated, now, other)
	s.collectLinking(both, now, other, changed)

	rule := effectors.Rule{Name: "r", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState, WhenExpr: "true", Enabled: false}
	s.Require().NoError(s.DB.Create(&rule).Error)
	work := func(args rules.ComponentsChangedArgs) {
		s.Require().NoError((&RulesComponentsChangedWorker{engine: engine}).Work(ctx, &river.Job[rules.ComponentsChangedArgs]{Args: args}))
	}
	work(rules.ComponentsChangedArgs{ComponentIDs: []uuid.UUID{changed}})
	s.Zero(s.unprocessed(), "no enabled rule: nothing to re-evaluate")
	s.Require().NoError(s.DB.Model(&rule).Update("enabled", true).Error)

	ssp := uuid.New()
	s.Require().NoError(outbox.ComponentsChanged(s.DB, ssp, []uuid.UUID{changed}))
	s.Require().NoError(w.Work(ctx, &river.Job[DomainEventsDispatchArgs]{}))
	jobs := s.jobs()
	s.Require().Len(jobs, 1)
	s.Equal(rules.JobKindComponentsChanged, jobs[0].Kind)
	s.Equal(RulesBackfillQueue, jobs[0].Queue, "it walks every stream, on the backfill queue")
	var args rules.ComponentsChangedArgs
	s.Require().NoError(json.Unmarshal(jobs[0].Args, &args))
	s.Equal([]uuid.UUID{changed}, args.ComponentIDs)
	s.NotZero(args.EventID)
	s.Zero(s.unprocessed())

	work(args)
	var streams []uuid.UUID
	s.Require().NoError(s.DB.Model(&effectors.DomainEvent{}).
		Where("processed_at IS NULL AND source = ? AND kind = ?", effectors.SourceEvidence, effectors.DomainEventSubjectChanged).
		Pluck("subject_id", &streams).Error)
	s.ElementsMatch([]uuid.UUID{linked, both}, streams, "the streams whose latest evidence links it")

	s.Require().NoError(s.DB.Exec(`DELETE FROM river_job`).Error)
	s.Require().NoError(w.Work(ctx, &river.Job[DomainEventsDispatchArgs]{}))
	evaluated := []uuid.UUID{}
	for _, j := range s.evaluateJobs() {
		evaluated = append(evaluated, j.SubjectID)
	}
	s.ElementsMatch([]uuid.UUID{linked, both}, evaluated, "the dispatcher evaluates them")
}
