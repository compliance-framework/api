//go:build integration

package effects_test

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/compliance-framework/api/internal/tests"
	"github.com/google/uuid"
	"github.com/stretchr/testify/suite"
	"gorm.io/gorm"
)

// fakeScheduler records the jobs the engine enqueues.
type fakeScheduler struct {
	mu         sync.Mutex
	ticks      []effects.TickArgs
	deliveries []effects.DeliverArgs
	backfills  []effects.BackfillRequest
	// backfillEvents are the outbox rows the backfills were enqueued for.
	backfillEvents []int64
	expiries       []rules.EvaluateExpiryArgs
	// later answers EnqueueExpiry with ErrEnqueueLater (the subject's job is running).
	later bool
}

func (f *fakeScheduler) EnqueueTick(_ context.Context, id uuid.UUID, at time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ticks = append(f.ticks, effects.TickArgs{EffectID: id, At: at})
	return nil
}

func (f *fakeScheduler) EnqueueDeliver(_ context.Context, d effects.DeliverArgs) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deliveries = append(f.deliveries, d)
	return nil
}

// EnqueueUpdate records an updated generation's delivery as any other (not coalesced).
func (f *fakeScheduler) EnqueueUpdate(ctx context.Context, d effects.DeliverArgs) error {
	return f.EnqueueDeliver(ctx, d)
}

func (f *fakeScheduler) EnqueueBackfill(_ context.Context, ruleID uuid.UUID, actionID *uuid.UUID, eventID int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.backfills = append(f.backfills, effects.BackfillRequest{RuleID: ruleID, ActionID: actionID})
	f.backfillEvents = append(f.backfillEvents, eventID)
	return nil
}

func (f *fakeScheduler) EnqueueExpiry(_ context.Context, source string, subjectID uuid.UUID, at time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.later {
		return effects.ErrEnqueueLater
	}
	f.expiries = append(f.expiries, rules.EvaluateExpiryArgs{Source: source, SubjectID: subjectID, At: at})
	return nil
}

// failingScheduler fails every enqueue.
type failingScheduler struct{}

func (failingScheduler) EnqueueTick(context.Context, uuid.UUID, time.Time) error {
	return errors.New("queue down")
}

func (failingScheduler) EnqueueDeliver(context.Context, effects.DeliverArgs) error {
	return errors.New("queue down")
}

func (failingScheduler) EnqueueUpdate(context.Context, effects.DeliverArgs) error {
	return errors.New("queue down")
}

func (failingScheduler) EnqueueBackfill(context.Context, uuid.UUID, *uuid.UUID, int64) error {
	return errors.New("queue down")
}

func (failingScheduler) EnqueueExpiry(context.Context, string, uuid.UUID, time.Time) error {
	return errors.New("queue down")
}

func engineJobs(db *gorm.DB, processed bool) ([]effectors.DomainEvent, error) {
	var rows []effectors.DomainEvent
	q := db.Where("source = ?", effectors.SourceEngine).Order("id")
	if processed {
		q = q.Where("processed_at IS NOT NULL")
	} else {
		q = q.Where("processed_at IS NULL")
	}
	return rows, q.Find(&rows).Error
}

func TestEngineJobs(t *testing.T) {
	suite.Run(t, new(JobsSuite))
}

type JobsSuite struct {
	tests.IntegrationTestSuite
}

func (s *JobsSuite) SetupTest() {
	s.Require().NoError(s.Migrator.Refresh())
}

func (s *JobsSuite) jobs(processed bool) []effectors.DomainEvent {
	rows, err := engineJobs(s.DB, processed)
	s.Require().NoError(err)
	return rows
}

// outcome is two ticks of one effect (the earliest wins), a delivery, a backfill of one
// action and a subject's expiry.
func (s *JobsSuite) outcome(effect uuid.UUID, at time.Time) *effects.Outcome {
	return &effects.Outcome{
		Ticks:      []effects.TickArgs{{EffectID: effect, At: at.Add(time.Hour)}, {EffectID: effect, At: at}},
		Deliveries: []effects.DeliverArgs{{EffectID: effect, Generation: 4}},
		Backfills:  []effects.BackfillRequest{{RuleID: backfillRule, ActionID: &backfillAction}},
		Expiries:   []rules.EvaluateExpiryArgs{{Source: effectors.SourceEvidence, SubjectID: expiringStream, At: at}},
	}
}

var backfillRule, backfillAction, expiringStream = uuid.New(), uuid.New(), uuid.New()

func (s *JobsSuite) persist(out *effects.Outcome) {
	s.Require().NoError(s.DB.Transaction(func(tx *gorm.DB) error { return out.Persist(tx, time.Now()) }))
}

func (s *JobsSuite) TestPersistThenFlush() {
	ctx := context.Background()
	effect := uuid.New()
	at := time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)
	out := s.outcome(effect, at)
	s.persist(out)

	rows := s.jobs(false)
	s.Require().Len(rows, 4, "one tick (the earliest), one delivery, one backfill and one expiry")
	s.Equal(effectors.DomainEventEffectTick, rows[0].Kind)
	s.Equal(effect, rows[0].SubjectID)
	var tp effects.TickPayload
	s.Require().NoError(json.Unmarshal(rows[0].Payload, &tp))
	s.True(tp.At.Equal(at))
	s.Equal(effectors.DomainEventEffectDeliver, rows[1].Kind)
	var dp effects.DeliverPayload
	s.Require().NoError(json.Unmarshal(rows[1].Payload, &dp))
	s.Equal(int64(4), dp.Generation)
	s.Equal(effectors.DomainEventRuleBackfill, rows[2].Kind)
	s.Equal(backfillRule, rows[2].SubjectID)
	var bp effects.BackfillPayload
	s.Require().NoError(json.Unmarshal(rows[2].Payload, &bp))
	s.Equal(backfillAction, *bp.RuleActionID)
	s.Equal(effectors.DomainEventSubjectExpiry, rows[3].Kind)
	s.Equal(expiringStream, rows[3].SubjectID)
	var ep effects.ExpiryPayload
	s.Require().NoError(json.Unmarshal(rows[3].Payload, &ep))
	s.Equal(effectors.SourceEvidence, ep.Source)
	s.True(ep.At.Equal(at))

	sched := &fakeScheduler{}
	s.Require().NoError(out.Flush(ctx, s.DB, sched))
	s.Equal([]effects.TickArgs{{EffectID: effect, At: at}}, sched.ticks)
	s.Equal([]effects.DeliverArgs{{EffectID: effect, Generation: 4}}, sched.deliveries)
	s.Equal([]effects.BackfillRequest{{RuleID: backfillRule, ActionID: &backfillAction}}, sched.backfills)
	s.Equal([]rules.EvaluateExpiryArgs{{Source: effectors.SourceEvidence, SubjectID: expiringStream, At: at}}, sched.expiries)
	s.Empty(s.jobs(false), "enqueued: the rows are processed")
	s.Len(s.jobs(true), 4)
}

func (s *JobsSuite) TestFailedFlushLeavesTheRowsForTheDispatcher() {
	out := s.outcome(uuid.New(), time.Now())
	s.persist(out)
	err := out.Flush(context.Background(), s.DB, failingScheduler{})
	s.Require().Error(err)
	s.Contains(err.Error(), "queue down")
	s.Len(s.jobs(false), 4)

	// No scheduler: nothing is enqueued and the rows stay too.
	s.Require().NoError(out.Flush(context.Background(), s.DB, nil))
	s.Len(s.jobs(false), 4)
}

// An expiry whose subject's job is running is left for the dispatcher alone: the other rows
// are marked processed and Flush doesn't fail.
func (s *JobsSuite) TestFlushLeavesAnExpiryToEnqueueLater() {
	out := s.outcome(uuid.New(), time.Now())
	s.persist(out)
	s.Require().NoError(out.Flush(context.Background(), s.DB, &fakeScheduler{later: true}))
	rows := s.jobs(false)
	s.Require().Len(rows, 1)
	s.Equal(effectors.DomainEventSubjectExpiry, rows[0].Kind)
	s.Len(s.jobs(true), 3)
}

func (s *JobsSuite) TestRolledBackPersistWritesNothing() {
	out := s.outcome(uuid.New(), time.Now())
	err := s.DB.Transaction(func(tx *gorm.DB) error {
		s.Require().NoError(out.Persist(tx, time.Now()))
		return errors.New("rollback")
	})
	s.Require().Error(err)
	s.Empty(s.jobs(false))

	var empty effects.Outcome
	s.Require().NoError(s.DB.Transaction(func(tx *gorm.DB) error { return empty.Persist(tx, time.Now()) }))
	s.Require().NoError(empty.Flush(context.Background(), s.DB, failingScheduler{}), "nothing to enqueue")
	s.Empty(s.jobs(false))
}
