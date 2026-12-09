package worker

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/config"
	"github.com/compliance-framework/api/internal/service/effector"
	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/compliance-framework/api/internal/service/outbox"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/google/uuid"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The rule engine's queues are sized by the effector settings (defaults when unset), and the
// rules queue fetches more often than River's default so its workers don't idle between
// fetches.
func TestAddEffectorQueues(t *testing.T) {
	cfg := river.Config{Queues: map[string]river.QueueConfig{"email": {MaxWorkers: 3}}}
	addEffectorQueues(&cfg, nil)
	assert.Equal(t, river.QueueConfig{MaxWorkers: config.DefaultEffectorRulesWorkers, FetchCooldown: rulesFetchCooldown}, cfg.Queues[RulesQueue])
	assert.Equal(t, config.DefaultEffectorBackfillWorkers, cfg.Queues[RulesBackfillQueue].MaxWorkers)
	assert.Equal(t, config.DefaultEffectorDeliveryWorkers, cfg.Queues[EffectsQueue].MaxWorkers)
	assert.Equal(t, 1, cfg.Queues[RulesSweepQueue].MaxWorkers)
	assert.Equal(t, 3, cfg.Queues["email"].MaxWorkers, "other queues are kept")
	assert.Less(t, rulesFetchCooldown, river.FetchCooldownDefault)

	addEffectorQueues(&cfg, &config.EffectorConfig{RulesWorkers: 40, BackfillWorkers: 1, DeliveryWorkers: 4})
	assert.Equal(t, 40, cfg.Queues[RulesQueue].MaxWorkers)
	assert.Equal(t, 1, cfg.Queues[RulesBackfillQueue].MaxWorkers)
	assert.Equal(t, 4, cfg.Queues[EffectsQueue].MaxWorkers)
}

func TestTickWait(t *testing.T) {
	now := time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)
	assert.Equal(t, 1500*time.Millisecond, tickWait(now.Add(1500*time.Millisecond), now))
	assert.Zero(t, tickWait(now, now))
	assert.Zero(t, tickWait(now.Add(-time.Second), now))
}

// A tick that runs before its time snoozes instead of running the state machine (which
// would find nothing due and re-schedule an identical, deduplicated tick).
func TestEffectsTickWorkerSnoozesWhenEarly(t *testing.T) {
	w := &EffectsTickWorker{} // no engine: an early tick must not reach it
	err := w.Work(context.Background(), &river.Job[effects.TickArgs]{Args: effects.TickArgs{EffectID: uuid.New(), At: time.Now().Add(time.Minute)}})
	var snooze *river.JobSnoozeError
	require.True(t, errors.As(err, &snooze), "got %v", err)
	assert.InDelta(t, time.Minute, snooze.Duration, float64(5*time.Second))
}

func TestDeliveryBackoff(t *testing.T) {
	for attempt := -1; attempt <= 60; attempt++ {
		d := deliveryBackoff(attempt)
		assert.Positive(t, d, "attempt %d", attempt)
		assert.LessOrEqual(t, d, effector.MaxRetryDelay, "attempt %d", attempt)
	}
	// 2^3 s ±10%.
	d := deliveryBackoff(3)
	assert.InDelta(t, float64(8*time.Second), float64(d), float64(800*time.Millisecond)+1)
	capped := deliveryBackoff(40)
	assert.LessOrEqual(t, capped, effector.MaxRetryDelay, "capped")
	assert.GreaterOrEqual(t, capped, effector.MaxRetryDelay*9/10, "within the jitter below the cap")
}

func jobAt[T river.JobArgs](attempt int) *river.Job[T] {
	return &river.Job[T]{JobRow: &rivertype.JobRow{Attempt: attempt}}
}

func TestVerifyNextRetry(t *testing.T) {
	w := &EffectorVerifyWorker{}
	at := w.NextRetry(jobAt[effector.VerifyArgs](1))
	assert.WithinDuration(t, time.Now().Add(2*time.Second), at, time.Second)
	for _, attempt := range []int{9, 30} {
		at := w.NextRetry(jobAt[effector.VerifyArgs](attempt))
		assert.WithinDuration(t, time.Now().Add(5*time.Minute), at, time.Second, "capped at 5 minutes")
	}
}

func TestEngineJobParams(t *testing.T) {
	effectID := uuid.New()
	_, err := engineJobParams(outbox.Job{Kind: effectors.DomainEventEffectTick, SubjectID: effectID, Payload: []byte(`nope`)}, 0)
	assert.Error(t, err)
	_, err = engineJobParams(outbox.Job{Kind: effectors.DomainEventEffectDeliver, SubjectID: effectID, Payload: []byte(`[]`)}, 0)
	assert.Error(t, err)
	_, err = engineJobParams(outbox.Job{Kind: "nope", SubjectID: effectID}, 0)
	assert.ErrorContains(t, err, "unknown engine job")
	update := outbox.Job{Kind: effectors.DomainEventEffectDeliver, SubjectID: effectID, Payload: []byte(`{"generation":4,"update":true}`)}
	p, err := engineJobParams(update, 0)
	require.NoError(t, err)
	assert.Equal(t, effects.DeliverArgs{EffectID: effectID, Generation: 4}, p.Args, "no debounce: an update is delivered at once")
	before := time.Now()
	p, err = engineJobParams(update, 2*time.Second)
	require.NoError(t, err)
	assert.Equal(t, effects.DeliverLatestArgs{EffectID: effectID}, p.Args)
	assert.Equal(t, EffectsQueue, p.InsertOpts.Queue)
	assert.False(t, p.InsertOpts.ScheduledAt.Before(before.Add(2*time.Second)), "at the end of the window")
	assert.Equal(t, activeJobStates, p.InsertOpts.UniqueOpts.ByState, "one per effect while it waits or runs")

	p, err = engineJobParams(outbox.Job{Kind: effectors.DomainEventRuleBackfill, SubjectID: effectID}, 0)
	require.NoError(t, err, "a backfill of the whole rule has no payload")
	assert.Equal(t, RulesBackfillQueue, p.InsertOpts.Queue, "backfills don't hold up live evaluations")
	p, err = engineJobParams(outbox.Job{EventID: 42, Kind: effectors.DomainEventRuleBackfill, SubjectID: effectID}, 0)
	require.NoError(t, err)
	assert.Equal(t, rules.BackfillArgs{RuleID: effectID, EventID: 42}, p.Args, "the outbox row's ID")
	assert.True(t, p.InsertOpts.UniqueOpts.ByArgs, "one backfill per outbox row")
	assert.False(t, backfillInsertOpts(0).UniqueOpts.ByArgs, "without a row, nothing to be unique by")

	_, err = engineJobParams(outbox.Job{Kind: effectors.DomainEventSubjectExpiry, SubjectID: effectID, Payload: []byte(`nope`)}, 0)
	assert.Error(t, err)
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	p, err = engineJobParams(outbox.Job{Kind: effectors.DomainEventSubjectExpiry, SubjectID: effectID, Payload: []byte(`{"source":"evidence","at":"2026-12-01T10:00:00Z"}`)}, 0)
	require.NoError(t, err)
	assert.Equal(t, rules.EvaluateExpiryArgs{Source: effectors.SourceEvidence, SubjectID: effectID, At: at}, p.Args)
	assert.Equal(t, RulesQueue, p.InsertOpts.Queue)
	assert.True(t, p.InsertOpts.ScheduledAt.Equal(at), "scheduled for the expiry")

	component := uuid.New()
	_, err = engineJobParams(outbox.Job{Kind: effectors.DomainEventComponentsChanged, SubjectID: effectID, Payload: []byte(`nope`)}, 0)
	assert.Error(t, err)
	p, err = engineJobParams(outbox.Job{EventID: 7, Kind: effectors.DomainEventComponentsChanged, SubjectID: effectID, Payload: []byte(`{"component_ids":["` + component.String() + `"]}`)}, 0)
	require.NoError(t, err)
	assert.Equal(t, rules.ComponentsChangedArgs{ComponentIDs: []uuid.UUID{component}, EventID: 7}, p.Args)
	assert.Equal(t, RulesBackfillQueue, p.InsertOpts.Queue, "it walks every stream as a backfill does")
	assert.True(t, p.InsertOpts.UniqueOpts.ByArgs, "one run per outbox row")
}

func TestExpiryDuplicate(t *testing.T) {
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	dup := func(state rivertype.JobState, scheduled time.Time) *rivertype.JobInsertResult {
		return &rivertype.JobInsertResult{UniqueSkippedAsDuplicate: true, Job: &rivertype.JobRow{State: state, ScheduledAt: scheduled}}
	}
	for name, tc := range map[string]struct {
		res          *rivertype.JobInsertResult
		retry, later bool
	}{
		"inserted":                   {res: &rivertype.JobInsertResult{Job: &rivertype.JobRow{State: rivertype.JobStateScheduled}}},
		"no result":                  {},
		"scheduled later":            {res: dup(rivertype.JobStateScheduled, at.Add(time.Hour)), retry: true},
		"scheduled earlier":          {res: dup(rivertype.JobStateScheduled, at.Add(-time.Hour))},
		"scheduled at the same time": {res: dup(rivertype.JobStateScheduled, at)},
		// A job that snoozed until this expiry lands just after it, on River's clock.
		"snoozed for this expiry":  {res: dup(rivertype.JobStateScheduled, at.Add(40*time.Microsecond))},
		"a second after":           {res: dup(rivertype.JobStateScheduled, at.Add(time.Second))},
		"more than a second after": {res: dup(rivertype.JobStateScheduled, at.Add(time.Second+time.Millisecond)), retry: true},
		"available":                {res: dup(rivertype.JobStateAvailable, at.Add(time.Hour))},
		"running":                  {res: dup(rivertype.JobStateRunning, at.Add(-time.Hour)), later: true},
	} {
		retry, later := expiryDuplicate(tc.res, at)
		assert.Equal(t, tc.retry, retry, name)
		assert.Equal(t, tc.later, later, name)
	}
}

// The API gets nil effector jobs, not a nil scheduler in an interface, when the rule engine
// doesn't run: its handlers check for nil.
func TestEffectorJobsAccessor(t *testing.T) {
	var disabled *Service
	assert.True(t, disabled.EffectorJobs() == nil)
	assert.True(t, (&Service{}).EffectorJobs() == nil)
	scheduler := &riverEffectScheduler{}
	jobs := (&Service{effectorRT: &effectorRuntime{scheduler: scheduler}}).EffectorJobs()
	assert.Same(t, scheduler, jobs)
}

// Likewise the rule lifecycle.
func TestEffectsEngineAccessor(t *testing.T) {
	assert.True(t, (*Service)(nil).EffectsEngine() == nil && (&Service{}).EffectsEngine() == nil)
	engine := &effects.Engine{}
	assert.Same(t, engine, (&Service{effectorRT: &effectorRuntime{engine: engine}}).EffectsEngine())
}
