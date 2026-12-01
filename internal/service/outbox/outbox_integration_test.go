//go:build integration

package outbox_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/service/outbox"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/tests"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/suite"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func TestOutboxIntegration(t *testing.T) {
	suite.Run(t, new(OutboxSuite))
}

type OutboxSuite struct {
	tests.IntegrationTestSuite
	pool *pgxpool.Pool
}

func (s *OutboxSuite) SetupTest() {
	s.Require().NoError(s.Migrator.Refresh())
	if s.pool == nil {
		dialector, ok := s.DB.Dialector.(*postgres.Dialector)
		s.Require().True(ok)
		pool, err := pgxpool.New(context.Background(), dialector.DSN)
		s.Require().NoError(err)
		s.pool = pool
	}
}

func (s *OutboxSuite) TearDownSuite() {
	if s.pool != nil {
		s.pool.Close()
	}
	s.IntegrationTestSuite.TearDownSuite()
}

func (s *OutboxSuite) events() []effectors.DomainEvent {
	var rows []effectors.DomainEvent
	s.Require().NoError(s.DB.Order("id").Find(&rows).Error)
	return rows
}

func (s *OutboxSuite) subjectChanged(subject uuid.UUID) int64 {
	s.Require().NoError(outbox.SubjectChanged(s.DB, effectors.SourceEvidence, subject))
	rows := s.events()
	return rows[len(rows)-1].ID
}

func (s *OutboxSuite) enableEvidenceRule(enabled bool) {
	rule := effectors.Rule{Name: "r", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState, WhenExpr: "true"}
	s.Require().NoError(s.DB.Create(&rule).Error)
	s.Require().NoError(s.DB.Model(&rule).Update("enabled", enabled).Error)
}

// dispatch runs one Dispatch in its own transaction, committing unless it fails.
func (s *OutboxSuite) dispatch(limit int, enqueue outbox.EnqueueFunc) (int, error) {
	ctx := context.Background()
	tx, err := s.pool.Begin(ctx)
	s.Require().NoError(err)
	n, err := outbox.Dispatch(ctx, tx, limit, time.Now(), enqueue)
	if err != nil {
		s.Require().NoError(tx.Rollback(ctx))
		return n, err
	}
	s.Require().NoError(tx.Commit(ctx))
	return n, nil
}

// recorder is an EnqueueFunc that records each batch and keeps the given rows.
type recorder struct {
	batches []outbox.Batch
	keep    []int64
}

func (r *recorder) enqueue(_ context.Context, _ pgx.Tx, b outbox.Batch) ([]int64, error) {
	r.batches = append(r.batches, b)
	return r.keep, nil
}

func (s *OutboxSuite) unprocessed() []int64 {
	var ids []int64
	for _, e := range s.events() {
		if e.ProcessedAt == nil {
			ids = append(ids, e.ID)
		}
	}
	return ids
}

func (s *OutboxSuite) TestDispatchEmpty() {
	rec := &recorder{}
	n, err := s.dispatch(0, rec.enqueue)
	s.Require().NoError(err)
	s.Equal(0, n)
	s.Empty(rec.batches)
}

func (s *OutboxSuite) TestDispatchFoldsSubjectsAndMarksProcessed() {
	s.enableEvidenceRule(true)
	a, b := uuid.New(), uuid.New()
	s.subjectChanged(a)
	s.subjectChanged(b)
	lastA := s.subjectChanged(a)

	rec := &recorder{}
	n, err := s.dispatch(0, rec.enqueue)
	s.Require().NoError(err)
	s.Equal(3, n)
	s.Require().Len(rec.batches, 1)
	s.Equal([]outbox.Subject{
		{Source: effectors.SourceEvidence, SubjectID: a, LastEventID: lastA},
		{Source: effectors.SourceEvidence, SubjectID: b, LastEventID: lastA - 1},
	}, rec.batches[0].Subjects)
	s.Empty(rec.batches[0].Jobs)
	s.Empty(s.unprocessed())

	// Processed rows are not claimed again.
	n, err = s.dispatch(0, rec.enqueue)
	s.Require().NoError(err)
	s.Equal(0, n)
	s.Len(rec.batches, 1)
}

func (s *OutboxSuite) TestDispatchSkipsSourcesWithoutEnabledRules() {
	s.enableEvidenceRule(false)
	s.subjectChanged(uuid.New())

	rec := &recorder{}
	n, err := s.dispatch(0, rec.enqueue)
	s.Require().NoError(err)
	s.Equal(1, n)
	s.Empty(rec.batches, "nothing to enqueue")
	s.Empty(s.unprocessed(), "the row is still marked processed")
}

func (s *OutboxSuite) TestDispatchEngineJobsAndKeep() {
	effectID := uuid.New()
	at := time.Now().Add(time.Minute).UTC().Truncate(time.Second)
	jobID, err := outbox.WriteJob(s.DB, effectors.DomainEventEffectTick, effectID, map[string]any{"at": at}, time.Now())
	s.Require().NoError(err)
	s.enableEvidenceRule(true)
	kept := s.subjectChanged(uuid.New())

	rec := &recorder{keep: []int64{kept}}
	n, err := s.dispatch(0, rec.enqueue)
	s.Require().NoError(err)
	s.Equal(2, n)
	s.Require().Len(rec.batches, 1)
	s.Require().Len(rec.batches[0].Jobs, 1)
	job := rec.batches[0].Jobs[0]
	s.Equal(jobID, job.EventID)
	s.Equal(effectors.DomainEventEffectTick, job.Kind)
	s.Equal(effectID, job.SubjectID)
	var payload struct {
		At time.Time `json:"at"`
	}
	s.Require().NoError(json.Unmarshal(job.Payload, &payload))
	s.True(at.Equal(payload.At))
	s.Equal([]int64{kept}, s.unprocessed(), "a kept row is left for the next dispatch")
}

func (s *OutboxSuite) TestDispatchLimit() {
	s.enableEvidenceRule(true)
	for range 3 {
		s.subjectChanged(uuid.New())
	}
	rec := &recorder{}
	n, err := s.dispatch(2, rec.enqueue)
	s.Require().NoError(err)
	s.Equal(2, n)
	s.Require().Len(rec.batches, 1)
	s.Len(rec.batches[0].Subjects, 2)
	s.Len(s.unprocessed(), 1)
}

func (s *OutboxSuite) TestDispatchEnqueueErrorRollsBack() {
	s.enableEvidenceRule(true)
	s.subjectChanged(uuid.New())
	_, err := s.dispatch(0, func(context.Context, pgx.Tx, outbox.Batch) ([]int64, error) {
		return nil, errors.New("boom")
	})
	s.Require().Error(err)
	s.Len(s.unprocessed(), 1)
}

func (s *OutboxSuite) TestDispatchSkipsLockedRows() {
	s.enableEvidenceRule(true)
	s.subjectChanged(uuid.New())

	// A first dispatcher holds the row in an open transaction.
	ctx := context.Background()
	tx, err := s.pool.Begin(ctx)
	s.Require().NoError(err)
	defer func() { _ = tx.Rollback(ctx) }()
	held := &recorder{}
	n, err := outbox.Dispatch(ctx, tx, 0, time.Now(), held.enqueue)
	s.Require().NoError(err)
	s.Equal(1, n)

	// A concurrent one doesn't block on it and claims nothing.
	rec := &recorder{}
	n, err = s.dispatch(0, rec.enqueue)
	s.Require().NoError(err)
	s.Equal(0, n)
	s.Empty(rec.batches)
}

func (s *OutboxSuite) TestWriteInRolledBackTransactionLeavesNothing() {
	err := s.DB.Transaction(func(tx *gorm.DB) error {
		s.Require().NoError(outbox.SubjectChanged(tx, effectors.SourceEvidence, uuid.New()))
		return errors.New("rollback")
	})
	s.Require().Error(err)
	s.Empty(s.events())
}

func (s *OutboxSuite) TestMarkProcessedAndPrune() {
	ctx := context.Background()
	s.Require().NoError(outbox.MarkProcessed(ctx, s.DB, nil, time.Now()))

	old := s.subjectChanged(uuid.New())
	recent := s.subjectChanged(uuid.New())
	open := s.subjectChanged(uuid.New())
	now := time.Now()
	s.Require().NoError(outbox.MarkProcessed(ctx, s.DB, []int64{old}, now.Add(-48*time.Hour)))
	s.Require().NoError(outbox.MarkProcessed(ctx, s.DB, []int64{recent}, now))
	// Marking again doesn't move processed_at.
	s.Require().NoError(outbox.MarkProcessed(ctx, s.DB, []int64{old}, now))

	deleted, err := outbox.Prune(ctx, s.DB, now.Add(-outbox.Retention))
	s.Require().NoError(err)
	s.Equal(int64(1), deleted)
	var left []int64
	for _, e := range s.events() {
		left = append(left, e.ID)
	}
	s.Equal([]int64{recent, open}, left)
}
