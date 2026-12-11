package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"time"

	"github.com/compliance-framework/api/internal/service/effector"
	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/compliance-framework/api/internal/service/outbox"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	"go.uber.org/zap"
	"gorm.io/gorm"
)

// Queues of the effector rule engine. The now sweep, and backfills and component changes
// (which walk every evidence stream), have their own queues, so they don't hold up
// evaluations of changed subjects.
const (
	RulesQueue         = "rules"
	EffectsQueue       = "effects"
	RulesSweepQueue    = "rules-sweep"
	RulesBackfillQueue = "rules-backfill"
)

// Job kinds of the outbox.
const (
	JobKindDomainEventsDispatch = "domain-events.dispatch"
)

// maxDispatchBatches bounds how many full batches one dispatch run claims.
const maxDispatchBatches = 20

// DomainEventsDispatchArgs are the (empty) args of the periodic dispatch job.
type DomainEventsDispatchArgs struct{}

// Kind implements river.JobArgs.
func (DomainEventsDispatchArgs) Kind() string { return JobKindDomainEventsDispatch }

// evaluateSubjectMaxAttempts gives a subject's evaluation about a day of River's default
// backoff before it's discarded.
const evaluateSubjectMaxAttempts = 20

// evaluateSubjectInsertOpts are the insert options of a rules.evaluate-subject job: unique
// by (source, subject) while queued, so a burst of changes to one subject is one
// evaluation. River requires running in the unique states; a change that arrives while the
// evaluation runs stays in the outbox until it can be enqueued (see dispatch).
func evaluateSubjectInsertOpts() *river.InsertOpts {
	return &river.InsertOpts{Queue: RulesQueue, MaxAttempts: evaluateSubjectMaxAttempts,
		UniqueOpts: river.UniqueOpts{ByArgs: true, ByState: activeJobStates}}
}

// activeJobStates are the states a unique job is deduplicated in while it waits or runs.
var activeJobStates = []rivertype.JobState{
	rivertype.JobStateAvailable, rivertype.JobStatePending, rivertype.JobStateRunning,
	rivertype.JobStateRetryable, rivertype.JobStateScheduled,
}

// expiryInsertOpts schedule rules.evaluate-expiry at `at`: one per subject while it waits or
// runs, so a stream evaluated on every collection has one job, not one per expiry.
func expiryInsertOpts(at time.Time) *river.InsertOpts {
	return &river.InsertOpts{Queue: RulesQueue, MaxAttempts: evaluateSubjectMaxAttempts, ScheduledAt: at,
		UniqueOpts: river.UniqueOpts{ByArgs: true, ByState: activeJobStates}}
}

// expiryTolerance is how far after an expiry its job may be scheduled and still count as
// scheduled for it. A job waiting for an expiry snoozes for a wait computed while it ran, and
// River schedules it with its own clock after Work returns, so the job lands slightly after
// the expiry it waits for.
const expiryTolerance = time.Second

// expiryDuplicate decides what an expiry insert does when the subject's job already exists.
// One scheduled more than expiryTolerance after at is made available now (retry): it runs,
// finds the expiry ahead and waits for it. A running one may have read the subject before
// this change, so the insert is tried again later (later). Any other runs by at (or within
// expiryTolerance of it) and waits for the latest expiry itself.
func expiryDuplicate(r *rivertype.JobInsertResult, at time.Time) (retry, later bool) {
	if r == nil || !r.UniqueSkippedAsDuplicate || r.Job == nil {
		return false, false
	}
	switch r.Job.State {
	case rivertype.JobStateRunning:
		return false, true
	case rivertype.JobStateScheduled:
		return r.Job.ScheduledAt.After(at.Add(expiryTolerance)), false
	}
	return false, false
}

// tickInsertOpts schedules effects.tick at `at`; one per (effect, time).
func tickInsertOpts(at time.Time) *river.InsertOpts {
	return &river.InsertOpts{Queue: EffectsQueue, MaxAttempts: 10, ScheduledAt: at,
		UniqueOpts: river.UniqueOpts{ByArgs: true}}
}

// deliverLatestInsertOpts schedule effects.deliver-latest at `at`, the end of the effect's
// update debounce window: one per effect while it waits or runs, so updates meanwhile join it.
func deliverLatestInsertOpts(at time.Time) *river.InsertOpts {
	return &river.InsertOpts{Queue: EffectsQueue, MaxAttempts: 10, ScheduledAt: at,
		UniqueOpts: river.UniqueOpts{ByArgs: true, ByState: activeJobStates}}
}

// runningDuplicate reports whether an insert was skipped for a job that is running: it may
// have read its subject or effect before the change that asked for the job, so the change's
// outbox row is kept and enqueued again later.
func runningDuplicate(r *rivertype.JobInsertResult) bool {
	return r != nil && r.UniqueSkippedAsDuplicate && r.Job != nil && r.Job.State == rivertype.JobStateRunning
}

// deliverMaxAttempts is above the attempts 24h of capped backoff takes (about 35); the 24h
// limit is what gives up.
const deliverMaxAttempts = 50

// deliverInsertOpts: one effects.deliver per (effect, generation), and per re-send of it
// (DeliverArgs.Resend).
func deliverInsertOpts() *river.InsertOpts {
	return &river.InsertOpts{Queue: EffectsQueue, MaxAttempts: deliverMaxAttempts,
		UniqueOpts: river.UniqueOpts{ByArgs: true}}
}

// backfillInsertOpts are the insert options of a rules.backfill job (and of a
// rules.components-changed one, which pages through the streams as a backfill does), on the
// backfill queue: unique by its args when an outbox row asked for it (eventID set), so the
// row's job enqueued after commit and again by the dispatcher is one backfill. River's default
// unique states include completed, so a quick backfill that already finished isn't run again
// either. Uniqueness isn't by queue, so a job an older API enqueued on the rules queue (where
// it still runs: workers are registered by kind) is that backfill too.
func backfillInsertOpts(eventID int64) *river.InsertOpts {
	opts := &river.InsertOpts{Queue: RulesBackfillQueue, MaxAttempts: 5}
	if eventID != 0 {
		opts.UniqueOpts = river.UniqueOpts{ByArgs: true}
	}
	return opts
}

// engineJobParams turns an outbox job row into its River job. An updated generation's
// delivery is coalesced per effect when updateDebounce is set (effects.deliver-latest at the
// end of the window), else delivered at once like any other.
func engineJobParams(j outbox.Job, updateDebounce time.Duration) (river.InsertManyParams, error) {
	switch j.Kind {
	case effectors.DomainEventEffectTick:
		var p effects.TickPayload
		if err := json.Unmarshal(j.Payload, &p); err != nil {
			return river.InsertManyParams{}, fmt.Errorf("tick payload: %w", err)
		}
		return river.InsertManyParams{Args: effects.TickArgs{EffectID: j.SubjectID, At: p.At}, InsertOpts: tickInsertOpts(p.At)}, nil
	case effectors.DomainEventEffectDeliver:
		var p effects.DeliverPayload
		if err := json.Unmarshal(j.Payload, &p); err != nil {
			return river.InsertManyParams{}, fmt.Errorf("deliver payload: %w", err)
		}
		if p.Update && updateDebounce > 0 {
			return river.InsertManyParams{Args: effects.DeliverLatestArgs{EffectID: j.SubjectID}, InsertOpts: deliverLatestInsertOpts(time.Now().Add(updateDebounce))}, nil
		}
		return river.InsertManyParams{Args: effects.DeliverArgs{EffectID: j.SubjectID, Generation: p.Generation, Resend: p.Resend}, InsertOpts: deliverInsertOpts()}, nil
	case effectors.DomainEventRuleBackfill:
		var p effects.BackfillPayload
		if len(j.Payload) > 0 {
			if err := json.Unmarshal(j.Payload, &p); err != nil {
				return river.InsertManyParams{}, fmt.Errorf("backfill payload: %w", err)
			}
		}
		return river.InsertManyParams{Args: rules.BackfillArgs{RuleID: j.SubjectID, RuleActionID: p.RuleActionID, EventID: j.EventID}, InsertOpts: backfillInsertOpts(j.EventID)}, nil
	case effectors.DomainEventSubjectExpiry:
		var p effects.ExpiryPayload
		if err := json.Unmarshal(j.Payload, &p); err != nil {
			return river.InsertManyParams{}, fmt.Errorf("expiry payload: %w", err)
		}
		return river.InsertManyParams{Args: rules.EvaluateExpiryArgs{Source: p.Source, SubjectID: j.SubjectID, At: p.At}, InsertOpts: expiryInsertOpts(p.At)}, nil
	case effectors.DomainEventComponentsChanged:
		var p outbox.ComponentsChangedPayload
		if err := json.Unmarshal(j.Payload, &p); err != nil {
			return river.InsertManyParams{}, fmt.Errorf("components payload: %w", err)
		}
		return river.InsertManyParams{Args: rules.ComponentsChangedArgs{ComponentIDs: p.ComponentIDs, EventID: j.EventID}, InsertOpts: backfillInsertOpts(j.EventID)}, nil
	}
	return river.InsertManyParams{}, fmt.Errorf("unknown engine job %q", j.Kind)
}

// txInserter inserts and retries jobs inside a pgx transaction (river.Client).
type txInserter interface {
	InsertManyTx(ctx context.Context, tx pgx.Tx, params []river.InsertManyParams) ([]*rivertype.JobInsertResult, error)
	JobRetryTx(ctx context.Context, tx pgx.Tx, id int64) (*rivertype.JobRow, error)
}

// DomainEventsDispatchWorker turns outbox rows into rules.evaluate-subject jobs.
type DomainEventsDispatchWorker struct {
	river.WorkerDefaults[DomainEventsDispatchArgs]
	pool   *pgxpool.Pool
	logger *zap.SugaredLogger
	// updateDebounce coalesces updated generations' deliveries (engineJobParams).
	updateDebounce time.Duration
	// inserter overrides the River client from the job context (tests).
	inserter txInserter
}

// NewDomainEventsDispatchWorker builds the worker over the River pgx pool.
func NewDomainEventsDispatchWorker(pool *pgxpool.Pool, logger *zap.SugaredLogger) *DomainEventsDispatchWorker {
	if logger == nil {
		logger = zap.NewNop().Sugar()
	}
	return &DomainEventsDispatchWorker{pool: pool, logger: logger}
}

// Timeout bounds one dispatch run.
func (w *DomainEventsDispatchWorker) Timeout(*river.Job[DomainEventsDispatchArgs]) time.Duration {
	return time.Minute
}

// Work claims batches until one isn't full, each in its own transaction with the jobs it
// enqueues.
func (w *DomainEventsDispatchWorker) Work(ctx context.Context, _ *river.Job[DomainEventsDispatchArgs]) error {
	client := w.inserter
	if client == nil {
		fromCtx, err := river.ClientFromContextSafely[pgx.Tx](ctx)
		if err != nil {
			return fmt.Errorf("domain events dispatch: %w", err)
		}
		client = fromCtx
	}
	enqueue := func(ctx context.Context, tx pgx.Tx, batch outbox.Batch) ([]int64, error) {
		return dispatchBatch(ctx, client, tx, batch, w.updateDebounce, w.logger)
	}
	for range maxDispatchBatches {
		n, err := w.dispatchOnce(ctx, enqueue)
		if err != nil {
			return err
		}
		if n < outbox.DefaultBatchSize {
			return nil
		}
	}
	return nil
}

// dispatchBatch inserts the batch's jobs in the dispatch transaction. A subject whose
// evaluation is already running keeps its newest outbox row, since that evaluation may have
// read the subject before the change; queued duplicates are fine (they read it later). An
// engine job row with a bad payload is logged and dropped.
//
// Engine job rows with the same unique key are folded into one job: River's unique insert
// fails the whole statement when two of its rows share a key (SQLSTATE 21000), which would
// fail every later dispatch the same way. Identical tick rows are the normal case: every
// transaction that settles an effect writes its next tick. Expiries are folded per subject,
// the others by their args (River's unique key); a folded row is marked processed with the
// batch. A coalesced delivery that is running keeps its row too, as a running evaluation does.
func dispatchBatch(ctx context.Context, client txInserter, tx pgx.Tx, batch outbox.Batch, updateDebounce time.Duration, logger *zap.SugaredLogger) ([]int64, error) {
	params := make([]river.InsertManyParams, 0, len(batch.Subjects)+len(batch.Jobs))
	jobAt := map[int]outbox.Job{}                  // param index -> its engine job row
	expiryAt := map[rules.EvaluateExpiryArgs]int{} // (source, subject) -> param index of its earliest expiry
	seen := map[string]struct{}{}                  // kind and args of the other engine jobs in params
	for _, s := range batch.Subjects {
		params = append(params, river.InsertManyParams{
			Args:       rules.EvaluateSubjectArgs{Source: s.Source, SubjectID: s.SubjectID},
			InsertOpts: evaluateSubjectInsertOpts(),
		})
	}
	for _, j := range batch.Jobs {
		p, err := engineJobParams(j, updateDebounce)
		if err != nil {
			if logger != nil {
				logger.Errorw("Dropping an engine job with a bad outbox row", "event_id", j.EventID, "kind", j.Kind, "error", err)
			}
			continue
		}
		if x, ok := p.Args.(rules.EvaluateExpiryArgs); ok {
			// One job per subject: the batch's earliest expiry stands for the others.
			key := rules.EvaluateExpiryArgs{Source: x.Source, SubjectID: x.SubjectID}
			if i, seen := expiryAt[key]; seen {
				if x.At.Before(params[i].Args.(rules.EvaluateExpiryArgs).At) {
					params[i], jobAt[i] = p, j
				}
				continue
			}
			expiryAt[key] = len(params)
		} else if key, ok := uniqueKey(p.Args); ok {
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
		}
		jobAt[len(params)] = j
		params = append(params, p)
	}
	if len(params) == 0 {
		return nil, nil
	}
	results, err := client.InsertManyTx(ctx, tx, params)
	if err != nil {
		return nil, err
	}
	var keep []int64
	for i, s := range batch.Subjects {
		if i >= len(results) || results[i] == nil {
			continue
		}
		if runningDuplicate(results[i]) {
			keep = append(keep, s.LastEventID)
		}
	}
	for i, j := range jobAt {
		if i >= len(results) {
			continue
		}
		if _, ok := params[i].Args.(effects.DeliverLatestArgs); ok && runningDuplicate(results[i]) {
			keep = append(keep, j.EventID)
			continue
		}
		args, ok := params[i].Args.(rules.EvaluateExpiryArgs)
		if !ok {
			continue
		}
		retry, later := expiryDuplicate(results[i], args.At)
		if later {
			keep = append(keep, j.EventID)
		}
		if retry {
			if _, err := client.JobRetryTx(ctx, tx, results[i].Job.ID); err != nil {
				return nil, fmt.Errorf("bring an expiry evaluation forward: %w", err)
			}
		}
	}
	return keep, nil
}

// uniqueKey is a job's kind and encoded args, what River's ByArgs uniqueness compares.
func uniqueKey(args river.JobArgs) (string, bool) {
	raw, err := json.Marshal(args)
	if err != nil {
		return "", false
	}
	return args.Kind() + " " + string(raw), true
}

func (w *DomainEventsDispatchWorker) dispatchOnce(ctx context.Context, enqueue outbox.EnqueueFunc) (int, error) {
	tx, err := w.pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("domain events dispatch: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	n, err := outbox.Dispatch(ctx, tx, outbox.DefaultBatchSize, time.Now(), enqueue)
	if err != nil {
		return 0, fmt.Errorf("domain events dispatch: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("domain events dispatch: commit: %w", err)
	}
	return n, nil
}

// Job kinds of retention and the now sweep.
const (
	JobKindEffectsPrune = "effects.prune"
	JobKindRulesSweep   = "rules.sweep"
)

// EffectsPruneArgs are the (empty) args of the hourly retention job.
type EffectsPruneArgs struct{}

// Kind implements river.JobArgs.
func (EffectsPruneArgs) Kind() string { return JobKindEffectsPrune }

// EffectsPruneWorker deletes what's past effects.Retention: effect history and deliveries,
// processed outbox rows, and soft-deleted rules and rule actions with their effects.
type EffectsPruneWorker struct {
	river.WorkerDefaults[EffectsPruneArgs]
	db     *gorm.DB
	logger *zap.SugaredLogger
	now    func() time.Time
}

// NewEffectsPruneWorker builds the worker.
func NewEffectsPruneWorker(db *gorm.DB, logger *zap.SugaredLogger) *EffectsPruneWorker {
	if logger == nil {
		logger = zap.NewNop().Sugar()
	}
	return &EffectsPruneWorker{db: db, logger: logger, now: time.Now}
}

// Work implements river.Worker.
func (w *EffectsPruneWorker) Work(ctx context.Context, _ *river.Job[EffectsPruneArgs]) error {
	res, err := effects.Prune(ctx, w.db, w.now().Add(-effects.Retention))
	if err != nil {
		return err
	}
	if res != (effects.PruneResult{}) {
		w.logger.Infow("Pruned effector data", "history", res.History, "deliveries", res.Deliveries,
			"domain_events", res.DomainEvents, "rules", res.Rules, "rule_actions", res.RuleActions, "effects", res.Effects)
	}
	return nil
}

// RulesSweepArgs are the (empty) args of the periodic now sweep.
type RulesSweepArgs struct{}

// Kind implements river.JobArgs.
func (RulesSweepArgs) Kind() string { return JobKindRulesSweep }

// RulesSweepWorker re-evaluates, on its own queue, the subjects whose result depends on now
// (now-dependent matches and watched subjects of rules whose `when` references now),
// skipping rules a backfill is about to evaluate or is evaluating.
type RulesSweepWorker struct {
	river.WorkerDefaults[RulesSweepArgs]
	engine *effects.Engine
	db     *gorm.DB
	logger *zap.SugaredLogger
}

// Timeout bounds one sweep.
func (w *RulesSweepWorker) Timeout(*river.Job[RulesSweepArgs]) time.Duration {
	return 10 * time.Minute
}

// Work implements river.Worker.
func (w *RulesSweepWorker) Work(ctx context.Context, _ *river.Job[RulesSweepArgs]) error {
	skip, err := activeBackfillRules(ctx, w.db)
	if err != nil {
		return err
	}
	res, err := w.engine.Sweep(ctx, skip)
	if err != nil {
		return err
	}
	if res.Subjects > 0 && w.logger != nil {
		w.logger.Debugw("Swept now-dependent subjects", "rules", res.Rules, "subjects", res.Subjects, "failed", res.Failed)
	}
	return nil
}

// activeBackfillRules returns the rules with a rules.backfill job queued or running.
func activeBackfillRules(ctx context.Context, db *gorm.DB) (map[uuid.UUID]struct{}, error) {
	var ids []string
	if err := db.WithContext(ctx).Raw(`
		SELECT DISTINCT args->>'rule_id' FROM river_job
		WHERE kind = ? AND state IN ('available', 'pending', 'running', 'retryable', 'scheduled')`,
		rules.JobKindBackfill).Scan(&ids).Error; err != nil {
		return nil, fmt.Errorf("list running backfills: %w", err)
	}
	out := map[uuid.UUID]struct{}{}
	for _, s := range ids {
		if id, err := uuid.Parse(s); err == nil {
			out[id] = struct{}{}
		}
	}
	return out, nil
}

// RulesEvaluateSubjectWorker evaluates a source's enabled rules against one subject.
type RulesEvaluateSubjectWorker struct {
	river.WorkerDefaults[rules.EvaluateSubjectArgs]
	engine *effects.Engine
}

// Work implements river.Worker.
func (w *RulesEvaluateSubjectWorker) Work(ctx context.Context, job *river.Job[rules.EvaluateSubjectArgs]) error {
	return w.engine.EvaluateSubject(ctx, job.Args.Source, job.Args.SubjectID)
}

// RulesEvaluateExpiryWorker evaluates a subject when its latest evidence expires, or waits
// (snoozes) for a later expiry.
type RulesEvaluateExpiryWorker struct {
	river.WorkerDefaults[rules.EvaluateExpiryArgs]
	engine *effects.Engine
}

// Work implements river.Worker.
func (w *RulesEvaluateExpiryWorker) Work(ctx context.Context, job *river.Job[rules.EvaluateExpiryArgs]) error {
	wait, err := w.engine.EvaluateExpiry(ctx, job.Args.Source, job.Args.SubjectID)
	if err != nil {
		return err
	}
	if wait > 0 {
		return river.JobSnooze(wait)
	}
	return nil
}

// RulesBackfillWorker evaluates a rule, or one of its actions, against every subject.
type RulesBackfillWorker struct {
	river.WorkerDefaults[rules.BackfillArgs]
	engine *effects.Engine
}

// Timeout bounds one backfill.
func (w *RulesBackfillWorker) Timeout(*river.Job[rules.BackfillArgs]) time.Duration {
	return 30 * time.Minute
}

// Work implements river.Worker.
func (w *RulesBackfillWorker) Work(ctx context.Context, job *river.Job[rules.BackfillArgs]) error {
	return w.engine.Backfill(ctx, job.Args.RuleID, job.Args.RuleActionID)
}

// RulesComponentsChangedWorker re-evaluates the evidence streams linked to changed system
// components (Engine.ComponentsChanged).
type RulesComponentsChangedWorker struct {
	river.WorkerDefaults[rules.ComponentsChangedArgs]
	engine *effects.Engine
	logger *zap.SugaredLogger
}

// Timeout bounds one run, which pages through every stream as a backfill does.
func (w *RulesComponentsChangedWorker) Timeout(*river.Job[rules.ComponentsChangedArgs]) time.Duration {
	return 30 * time.Minute
}

// Work implements river.Worker.
func (w *RulesComponentsChangedWorker) Work(ctx context.Context, job *river.Job[rules.ComponentsChangedArgs]) error {
	n, err := w.engine.ComponentsChanged(ctx, job.Args.ComponentIDs)
	if err != nil {
		return err
	}
	if n > 0 && w.logger != nil {
		w.logger.Debugw("Re-evaluating the evidence streams of changed components", "components", len(job.Args.ComponentIDs), "streams", n)
	}
	return nil
}

// EffectsTickWorker re-runs the state machine for one effect at its scheduled time.
type EffectsTickWorker struct {
	river.WorkerDefaults[effects.TickArgs]
	engine *effects.Engine
}

// Work implements river.Worker. A tick that runs before its time (River's scheduler or a
// clock ahead of ours) snoozes until then: run early, it would find nothing due and
// re-schedule itself with the same args, which uniqueness drops while this job exists.
func (w *EffectsTickWorker) Work(ctx context.Context, job *river.Job[effects.TickArgs]) error {
	if wait := tickWait(job.Args.At, time.Now()); wait > 0 {
		return river.JobSnooze(wait)
	}
	return w.engine.Tick(ctx, job.Args.EffectID)
}

// tickWait is how long a tick due at `at` has to wait at now (0 when due).
func tickWait(at, now time.Time) time.Duration {
	if d := at.Sub(now); d > 0 {
		return d
	}
	return 0
}

// EffectsDeliverWorker delivers one generation of an effect to its agent
// (wire-interface.md "Responses and retries"): skipped once superseded, snoozed while the
// agent's effector isn't ready, retried with capped exponential backoff on 429, 5xx and
// timeouts, and given up after 24h (applied status unknown).
type EffectsDeliverWorker struct {
	river.WorkerDefaults[effects.DeliverArgs]
	deliverer *effector.Deliverer
}

// Timeout bounds one attempt; the HTTP client has its own (shorter) delivery timeout.
func (w *EffectsDeliverWorker) Timeout(*river.Job[effects.DeliverArgs]) time.Duration {
	return time.Minute
}

// NextRetry is exponential with jitter, capped at effector.MaxRetryDelay.
func (w *EffectsDeliverWorker) NextRetry(job *river.Job[effects.DeliverArgs]) time.Time {
	return time.Now().Add(deliveryBackoff(job.Attempt))
}

// Work implements river.Worker.
func (w *EffectsDeliverWorker) Work(ctx context.Context, job *river.Job[effects.DeliverArgs]) error {
	out := w.deliverer.Deliver(ctx, job.Args.EffectID, job.Args.Generation, job.Attempt, job.CreatedAt, job.Attempt >= job.MaxAttempts)
	switch out.Next {
	case effector.Snooze:
		return river.JobSnooze(effector.NotReadySnooze)
	case effector.Retry:
		return out.Err
	default:
		return nil
	}
}

// EffectsDeliverLatestWorker ends an effect's update debounce window: when the effect's latest
// generation is an updated one, it enqueues that generation's delivery (effects.deliver, with
// its own retries; one per generation, so one already delivered isn't sent again). The
// updated generations before it are skipped, as a superseded delivery is: the document carries
// every change since the generation the agent last acted on. Any other latest generation has
// its own delivery job.
type EffectsDeliverLatestWorker struct {
	river.WorkerDefaults[effects.DeliverLatestArgs]
	db        *gorm.DB
	scheduler effects.Scheduler
}

// Work implements river.Worker.
func (w *EffectsDeliverLatestWorker) Work(ctx context.Context, job *river.Job[effects.DeliverLatestArgs]) error {
	var e effectors.Effect
	err := w.db.WithContext(ctx).Select("id", "generation", "transition").First(&e, "id = ?", job.Args.EffectID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("load effect: %w", err)
	}
	if e.Transition != effects.TransitionUpdated {
		return nil
	}
	return w.scheduler.EnqueueDeliver(ctx, effects.DeliverArgs{EffectID: e.ID, Generation: e.Generation})
}

// deliveryBackoff is 2^attempt seconds with ±10% jitter, capped at effector.MaxRetryDelay.
func deliveryBackoff(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	d := effector.MaxRetryDelay
	if attempt < 12 {
		d = min(time.Duration(1<<attempt)*time.Second, effector.MaxRetryDelay)
	}
	jitter := time.Duration(rand.Int64N(int64(d)/5+1)) - d/10
	return min(d+jitter, effector.MaxRetryDelay)
}

// EffectorVerifyWorker sends effector.verify to an agent's base URL until it answers.
type EffectorVerifyWorker struct {
	river.WorkerDefaults[effector.VerifyArgs]
	deliverer *effector.Deliverer
}

// NextRetry backs off exponentially up to 5 minutes; registrations and heartbeats enqueue
// verification again while the agent is pending-verify.
func (w *EffectorVerifyWorker) NextRetry(job *river.Job[effector.VerifyArgs]) time.Time {
	d := 5 * time.Minute
	if job.Attempt < 9 {
		d = min(time.Duration(1<<job.Attempt)*time.Second, d)
	}
	return time.Now().Add(d)
}

// Work implements river.Worker.
func (w *EffectorVerifyWorker) Work(ctx context.Context, job *river.Job[effector.VerifyArgs]) error {
	return w.deliverer.Verify(ctx, job.Args.AgentID)
}

// riverEffectScheduler enqueues the engine's jobs with the River client, once it exists.
type riverEffectScheduler struct {
	client *river.Client[pgx.Tx]
	// updateDebounce coalesces updated generations' deliveries per effect (0: off).
	updateDebounce time.Duration
}

func (s *riverEffectScheduler) insert(ctx context.Context, args river.JobArgs, opts *river.InsertOpts) error {
	if s.client == nil {
		return fmt.Errorf("river client not initialized")
	}
	_, err := s.client.Insert(ctx, args, opts)
	return err
}

// EnqueueTick schedules effects.tick at `at`; one per (effect, time).
func (s *riverEffectScheduler) EnqueueTick(ctx context.Context, effectID uuid.UUID, at time.Time) error {
	return s.insert(ctx, effects.TickArgs{EffectID: effectID, At: at}, tickInsertOpts(at))
}

// EnqueueDeliver enqueues effects.deliver for one generation; one per (effect, generation),
// and one per re-send of it.
func (s *riverEffectScheduler) EnqueueDeliver(ctx context.Context, d effects.DeliverArgs) error {
	return s.insert(ctx, d, deliverInsertOpts())
}

// EnqueueUpdate enqueues the delivery of an updated generation: with an update debounce, the
// effect's effects.deliver-latest at the end of the window, which updates meanwhile join
// (ErrEnqueueLater when it is running, so the outbox row stays for the dispatcher); without
// one, at once (EnqueueDeliver).
func (s *riverEffectScheduler) EnqueueUpdate(ctx context.Context, d effects.DeliverArgs) error {
	if s.updateDebounce <= 0 {
		return s.EnqueueDeliver(ctx, d)
	}
	if s.client == nil {
		return fmt.Errorf("river client not initialized")
	}
	res, err := s.client.Insert(ctx, effects.DeliverLatestArgs{EffectID: d.EffectID}, deliverLatestInsertOpts(time.Now().Add(s.updateDebounce)))
	if err != nil {
		return err
	}
	if runningDuplicate(res) {
		return effects.ErrEnqueueLater
	}
	return nil
}

// EnqueueEffectorVerify enqueues effector.verify for an agent; at most one per agent per
// minute.
func (s *riverEffectScheduler) EnqueueEffectorVerify(ctx context.Context, agentID uuid.UUID) error {
	return s.insert(ctx, effector.VerifyArgs{AgentID: agentID}, &river.InsertOpts{
		Queue: EffectsQueue, MaxAttempts: 10,
		UniqueOpts: river.UniqueOpts{ByArgs: true, ByPeriod: time.Minute},
	})
}

// EnqueueEffectDeliver is EnqueueDeliver, for the API's redeliver route (effector.Jobs).
func (s *riverEffectScheduler) EnqueueEffectDeliver(ctx context.Context, d effects.DeliverArgs) error {
	return s.EnqueueDeliver(ctx, d)
}

// EnqueueBackfill enqueues rules.backfill for a rule or one action, once per outbox row.
func (s *riverEffectScheduler) EnqueueBackfill(ctx context.Context, ruleID uuid.UUID, actionID *uuid.UUID, eventID int64) error {
	return s.insert(ctx, rules.BackfillArgs{RuleID: ruleID, RuleActionID: actionID, EventID: eventID}, backfillInsertOpts(eventID))
}

// EnqueueExpiry schedules rules.evaluate-expiry for one subject at `at`, bringing the
// subject's job forward when it's scheduled later.
func (s *riverEffectScheduler) EnqueueExpiry(ctx context.Context, source string, subjectID uuid.UUID, at time.Time) error {
	if s.client == nil {
		return fmt.Errorf("river client not initialized")
	}
	res, err := s.client.Insert(ctx, rules.EvaluateExpiryArgs{Source: source, SubjectID: subjectID, At: at}, expiryInsertOpts(at))
	if err != nil {
		return err
	}
	retry, later := expiryDuplicate(res, at)
	if later {
		return effects.ErrEnqueueLater
	}
	if retry {
		_, err = s.client.JobRetry(ctx, res.Job.ID)
	}
	return err
}

// The scheduler enqueues the engine's jobs and registration's verifications.
var (
	_ effects.Scheduler = (*riverEffectScheduler)(nil)
	_ effector.Jobs     = (*riverEffectScheduler)(nil)
)
