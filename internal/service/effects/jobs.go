package effects

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/compliance-framework/api/internal/service/outbox"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

// Job kinds of the effect engine. Their args are stable: the delivery job's are
// {effect_id, generation}, plus resend for a person's re-send of an undelivered generation.
const (
	JobKindTick          = "effects.tick"
	JobKindDeliver       = "effects.deliver"
	JobKindDeliverLatest = "effects.deliver-latest"
)

// TickArgs re-runs the state machine for one effect at a scheduled time (a subject's
// for + delay elapsing, or a repeat).
type TickArgs struct {
	EffectID uuid.UUID `json:"effect_id"`
	At       time.Time `json:"at"`
}

// Kind implements river.JobArgs.
func (TickArgs) Kind() string { return JobKindTick }

// DeliverArgs delivers one generation of an effect to its agent.
type DeliverArgs struct {
	EffectID   uuid.UUID `json:"effect_id"`
	Generation int64     `json:"generation"`
	// Resend is set on a person's re-send of an undelivered generation (Machine.Redeliver),
	// to the time of the re-send in Unix nanoseconds. Deliveries are unique by their args,
	// and River keeps the generation's first job, completed, for a while: without it the
	// re-send would be that job and never run. 0 (omitted) on every other delivery.
	Resend int64 `json:"resend,omitempty"`
}

// Kind implements river.JobArgs.
func (DeliverArgs) Kind() string { return JobKindDeliver }

// DeliverLatestArgs delivers an effect's latest generation, when it's an updated one: updated
// generations are coalesced per effect (Scheduler.EnqueueUpdate), so a burst of subjects
// entering or leaving is one delivery of the newest generation rather than one per change.
type DeliverLatestArgs struct {
	EffectID uuid.UUID `json:"effect_id"`
}

// Kind implements river.JobArgs.
func (DeliverLatestArgs) Kind() string { return JobKindDeliverLatest }

// Scheduler enqueues the engine's jobs. It's called after the transaction that decided them
// commits; that transaction also wrote them to the outbox (Outcome.Persist), so a failure
// here only delays them until the dispatcher runs.
type Scheduler interface {
	EnqueueTick(ctx context.Context, effectID uuid.UUID, at time.Time) error
	EnqueueDeliver(ctx context.Context, d DeliverArgs) error
	// EnqueueUpdate enqueues the delivery of an updated generation. Updates may be coalesced
	// per effect (a delivery of its latest generation a short window later, which later
	// updates join); otherwise it's EnqueueDeliver. It returns ErrEnqueueLater when the
	// effect's coalesced delivery is running and may have read the effect before this change:
	// the outbox row stays for the dispatcher.
	EnqueueUpdate(ctx context.Context, d DeliverArgs) error
	// EnqueueBackfill enqueues rules.backfill; eventID is the outbox row that asked for it
	// (one job per row).
	EnqueueBackfill(ctx context.Context, ruleID uuid.UUID, actionID *uuid.UUID, eventID int64) error
	// EnqueueExpiry schedules rules.evaluate-expiry for one subject at `at`; one per subject.
	// It returns ErrEnqueueLater when the subject's job is running and may have read the
	// subject before this change: the outbox row stays for the dispatcher.
	EnqueueExpiry(ctx context.Context, source string, subjectID uuid.UUID, at time.Time) error
}

// ErrEnqueueLater: the job can't be enqueued now; its outbox row stays for the dispatcher.
var ErrEnqueueLater = errors.New("enqueue later")

// Outcome collects the jobs a transaction decided on. Persist writes them to the outbox in
// that transaction; Flush enqueues them once it commits.
type Outcome struct {
	Ticks      []TickArgs
	Deliveries []DeliverArgs
	// Updates are deliveries of updated generations (Scheduler.EnqueueUpdate).
	Updates   []DeliverArgs
	Backfills []BackfillRequest
	Expiries  []rules.EvaluateExpiryArgs

	// persisted are the outbox rows Persist wrote.
	persisted []int64
}

// outcomeMark is how many jobs of each kind an Outcome held at a point (mark), so the jobs
// decided after it can be dropped (rewind) with the changes a savepoint rollback undid.
type outcomeMark struct{ ticks, deliveries, updates, backfills, expiries int }

func (o *Outcome) mark() outcomeMark {
	return outcomeMark{len(o.Ticks), len(o.Deliveries), len(o.Updates), len(o.Backfills), len(o.Expiries)}
}

func (o *Outcome) rewind(m outcomeMark) {
	o.Ticks, o.Deliveries, o.Updates = o.Ticks[:m.ticks], o.Deliveries[:m.deliveries], o.Updates[:m.updates]
	o.Backfills, o.Expiries = o.Backfills[:m.backfills], o.Expiries[:m.expiries]
}

// BackfillRequest asks for a rule (or one action) to be evaluated against every subject.
type BackfillRequest struct {
	RuleID   uuid.UUID
	ActionID *uuid.UUID
}

// Outbox payloads of the engine's job rows.
type (
	// TickPayload is the payload of an effect.tick row.
	TickPayload struct {
		At time.Time `json:"at"`
	}
	// DeliverPayload is the payload of an effect.deliver row. Update marks an updated
	// generation, which may be coalesced (Scheduler.EnqueueUpdate); an API that doesn't know
	// the field delivers it at once, as before.
	DeliverPayload struct {
		Generation int64 `json:"generation"`
		Resend     int64 `json:"resend,omitempty"`
		Update     bool  `json:"update,omitempty"`
	}
	// BackfillPayload is the payload of a rule.backfill row.
	BackfillPayload struct {
		RuleActionID *uuid.UUID `json:"rule_action_id,omitempty"`
	}
	// ExpiryPayload is the payload of a subject.expiry row.
	ExpiryPayload struct {
		Source string    `json:"source"`
		At     time.Time `json:"at"`
	}
)

// tickAt rounds a tick time up to the next whole second: ticks are unique by (effect, at),
// and a coarser time keeps a re-scheduled tick from differing from the one it replaces by
// sub-second noise.
func tickAt(at time.Time) time.Time {
	at = at.UTC()
	if r := at.Truncate(time.Second); r.Before(at) {
		return r.Add(time.Second)
	}
	return at
}

func (o *Outcome) tick(effectID uuid.UUID, at time.Time) {
	o.Ticks = append(o.Ticks, TickArgs{EffectID: effectID, At: tickAt(at)})
}

// expireAt schedules an evaluation of a subject when its latest evidence expires at `at`.
func (o *Outcome) expireAt(source string, subjectID uuid.UUID, at time.Time) {
	o.Expiries = append(o.Expiries, rules.EvaluateExpiryArgs{Source: source, SubjectID: subjectID, At: at.UTC()})
}

func (o *Outcome) deliver(effectID uuid.UUID, generation int64) {
	o.Deliveries = append(o.Deliveries, DeliverArgs{EffectID: effectID, Generation: generation})
}

// update delivers an updated generation, possibly coalesced with the effect's next ones.
func (o *Outcome) update(effectID uuid.UUID, generation int64) {
	o.Updates = append(o.Updates, DeliverArgs{EffectID: effectID, Generation: generation})
}

// resend delivers a generation again at a person's request (DeliverArgs.Resend).
func (o *Outcome) resend(effectID uuid.UUID, generation int64, at time.Time) {
	o.Deliveries = append(o.Deliveries, DeliverArgs{EffectID: effectID, Generation: generation, Resend: at.UnixNano()})
}

// earliestTicks deduplicates ticks per effect: the earliest wins (a tick re-schedules the
// next one).
func (o *Outcome) earliestTicks() []TickArgs {
	earliest := map[uuid.UUID]time.Time{}
	var order []uuid.UUID
	for _, t := range o.Ticks {
		at, ok := earliest[t.EffectID]
		if !ok {
			order = append(order, t.EffectID)
		}
		if !ok || t.At.Before(at) {
			earliest[t.EffectID] = t.At
		}
	}
	out := make([]TickArgs, 0, len(order))
	for _, id := range order {
		out = append(out, TickArgs{EffectID: id, At: earliest[id]})
	}
	return out
}

// Empty reports whether there is nothing to enqueue.
func (o *Outcome) Empty() bool {
	return o == nil || len(o.Ticks)+len(o.Deliveries)+len(o.Updates)+len(o.Backfills)+len(o.Expiries) == 0
}

// Persist writes every job to the outbox inside tx (the transaction that decided them), so
// none is lost if the process dies or the enqueue fails after commit: the dispatcher turns
// what Flush didn't enqueue into jobs.
func (o *Outcome) Persist(tx *gorm.DB, now time.Time) error {
	if o.Empty() {
		return nil
	}
	o.persisted = o.persisted[:0]
	write := func(kind string, subjectID uuid.UUID, payload any) error {
		id, err := outbox.WriteJob(tx, kind, subjectID, payload, now)
		if err != nil {
			return err
		}
		o.persisted = append(o.persisted, id)
		return nil
	}
	for _, t := range o.earliestTicks() {
		if err := write(effectors.DomainEventEffectTick, t.EffectID, TickPayload{At: t.At}); err != nil {
			return err
		}
	}
	for _, d := range o.Deliveries {
		if err := write(effectors.DomainEventEffectDeliver, d.EffectID, DeliverPayload{Generation: d.Generation, Resend: d.Resend}); err != nil {
			return err
		}
	}
	for _, d := range o.Updates {
		if err := write(effectors.DomainEventEffectDeliver, d.EffectID, DeliverPayload{Generation: d.Generation, Update: true}); err != nil {
			return err
		}
	}
	for _, b := range o.Backfills {
		if err := write(effectors.DomainEventRuleBackfill, b.RuleID, BackfillPayload{RuleActionID: b.ActionID}); err != nil {
			return err
		}
	}
	for _, x := range o.Expiries {
		if err := write(effectors.DomainEventSubjectExpiry, x.SubjectID, ExpiryPayload{Source: x.Source, At: x.At}); err != nil {
			return err
		}
	}
	return nil
}

// Flush enqueues everything collected, after the transaction that persisted it committed,
// and marks the outbox rows of the jobs it enqueued processed. The others stay for the
// dispatcher, so an error is only worth logging.
func (o *Outcome) Flush(ctx context.Context, db *gorm.DB, s Scheduler) error {
	if o.Empty() || s == nil {
		return nil
	}
	// Enqueued in Persist's order, so the i-th job is the i-th persisted row.
	var enqueues []func() error
	for _, t := range o.earliestTicks() {
		enqueues = append(enqueues, func() error { return s.EnqueueTick(ctx, t.EffectID, t.At) })
	}
	for _, d := range o.Deliveries {
		enqueues = append(enqueues, func() error { return s.EnqueueDeliver(ctx, d) })
	}
	for _, d := range o.Updates {
		enqueues = append(enqueues, func() error { return s.EnqueueUpdate(ctx, d) })
	}
	for _, b := range o.Backfills {
		eventID := o.persistedAt(len(enqueues))
		enqueues = append(enqueues, func() error { return s.EnqueueBackfill(ctx, b.RuleID, b.ActionID, eventID) })
	}
	for _, x := range o.Expiries {
		enqueues = append(enqueues, func() error { return s.EnqueueExpiry(ctx, x.Source, x.SubjectID, x.At) })
	}
	var errs []error
	var done []int64
	for i, enqueue := range enqueues {
		err := enqueue()
		switch {
		case err == nil:
			if i < len(o.persisted) {
				done = append(done, o.persisted[i])
			}
		case !errors.Is(err, ErrEnqueueLater):
			errs = append(errs, err)
		}
	}
	if db != nil {
		if err := outbox.MarkProcessed(ctx, db, done, time.Now()); err != nil {
			errs = append(errs, fmt.Errorf("mark effect jobs enqueued: %w", err))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("enqueue effect jobs (the dispatcher will): %w", errors.Join(errs...))
	}
	return nil
}

// persistedAt is the outbox row of the i-th job Persist wrote (0 when it wasn't persisted).
func (o *Outcome) persistedAt(i int) int64 {
	if i < len(o.persisted) {
		return o.persisted[i]
	}
	return 0
}

// Enqueued marks the outbox rows Persist wrote processed, once every job was enqueued
// another way (Flush, or a caller enqueuing them itself).
func (o *Outcome) Enqueued(ctx context.Context, db *gorm.DB) error {
	if o == nil || db == nil {
		return nil
	}
	if err := outbox.MarkProcessed(ctx, db, o.persisted, time.Now()); err != nil {
		return fmt.Errorf("mark effect jobs enqueued: %w", err)
	}
	return nil
}
