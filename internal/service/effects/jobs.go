package effects

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/compliance-framework/api/internal/service/outbox"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

// Job kinds of the effect engine. Their args are stable: the delivery job's are
// {effect_id, generation}.
const (
	JobKindTick    = "effects.tick"
	JobKindDeliver = "effects.deliver"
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
}

// Kind implements river.JobArgs.
func (DeliverArgs) Kind() string { return JobKindDeliver }

// Scheduler enqueues the engine's jobs. It's called after the transaction that decided them
// commits; that transaction also wrote them to the outbox (Outcome.Persist), so a failure
// here only delays them until the dispatcher runs.
type Scheduler interface {
	EnqueueTick(ctx context.Context, effectID uuid.UUID, at time.Time) error
	EnqueueDeliver(ctx context.Context, effectID uuid.UUID, generation int64) error
	EnqueueBackfill(ctx context.Context, ruleID uuid.UUID, actionID *uuid.UUID) error
}

// Outcome collects the jobs a transaction decided on. Persist writes them to the outbox in
// that transaction; Flush enqueues them once it commits.
type Outcome struct {
	Ticks      []TickArgs
	Deliveries []DeliverArgs
	Backfills  []BackfillRequest

	// persisted are the outbox rows Persist wrote.
	persisted []int64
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
	// DeliverPayload is the payload of an effect.deliver row.
	DeliverPayload struct {
		Generation int64 `json:"generation"`
	}
	// BackfillPayload is the payload of a rule.backfill row.
	BackfillPayload struct {
		RuleActionID *uuid.UUID `json:"rule_action_id,omitempty"`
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

func (o *Outcome) deliver(effectID uuid.UUID, generation int64) {
	o.Deliveries = append(o.Deliveries, DeliverArgs{EffectID: effectID, Generation: generation})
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
	return o == nil || len(o.Ticks)+len(o.Deliveries)+len(o.Backfills) == 0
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
		if err := write(effectors.DomainEventEffectDeliver, d.EffectID, DeliverPayload{Generation: d.Generation}); err != nil {
			return err
		}
	}
	for _, b := range o.Backfills {
		if err := write(effectors.DomainEventRuleBackfill, b.RuleID, BackfillPayload{RuleActionID: b.ActionID}); err != nil {
			return err
		}
	}
	return nil
}

// Flush enqueues everything collected, after the transaction that persisted it committed,
// and marks the outbox rows processed when every job was enqueued. On failure the rows stay
// for the dispatcher, so the error is only worth logging.
func (o *Outcome) Flush(ctx context.Context, db *gorm.DB, s Scheduler) error {
	if o.Empty() || s == nil {
		return nil
	}
	var errs []error
	for _, t := range o.earliestTicks() {
		if err := s.EnqueueTick(ctx, t.EffectID, t.At); err != nil {
			errs = append(errs, err)
		}
	}
	for _, d := range o.Deliveries {
		if err := s.EnqueueDeliver(ctx, d.EffectID, d.Generation); err != nil {
			errs = append(errs, err)
		}
	}
	for _, b := range o.Backfills {
		if err := s.EnqueueBackfill(ctx, b.RuleID, b.ActionID); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("enqueue effect jobs (the dispatcher will): %w", errors.Join(errs...))
	}
	return o.Enqueued(ctx, db)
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
