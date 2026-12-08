// Package outbox writes and dispatches domain events (docs/effectors/triggers.md, Pipeline).
//
// Producers record that a subject changed in the same transaction as the change, so a
// crash can't lose an event or report one for a rolled-back change. A periodic dispatcher
// claims unprocessed rows, turns each distinct subject into one rule evaluation, and marks
// the rows processed, all in one transaction.
package outbox

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"gorm.io/gorm"
)

// DefaultBatchSize is how many rows one dispatch claims.
const DefaultBatchSize = 500

// Retention is how long processed rows are kept.
const Retention = 24 * time.Hour

// Write records that a subject of source changed. Call it inside the producer's transaction.
func Write(tx *gorm.DB, source, kind string, subjectID uuid.UUID, at time.Time) error {
	event := effectors.DomainEvent{Source: source, Kind: kind, SubjectID: subjectID, OccurredAt: at.UTC()}
	if err := tx.Create(&event).Error; err != nil {
		return fmt.Errorf("write domain event: %w", err)
	}
	return nil
}

// SubjectChanged records that an evidence stream (or another source's subject) changed.
func SubjectChanged(tx *gorm.DB, source string, subjectID uuid.UUID) error {
	return Write(tx, source, effectors.DomainEventSubjectChanged, subjectID, time.Now())
}

// SubjectsChanged records that subjects of source changed, one row each, in one statement.
func SubjectsChanged(tx *gorm.DB, source string, subjectIDs []uuid.UUID, at time.Time) error {
	if len(subjectIDs) == 0 {
		return nil
	}
	rows := make([]effectors.DomainEvent, 0, len(subjectIDs))
	for _, id := range subjectIDs {
		rows = append(rows, effectors.DomainEvent{Source: source, Kind: effectors.DomainEventSubjectChanged, SubjectID: id, OccurredAt: at.UTC()})
	}
	if err := tx.Create(&rows).Error; err != nil {
		return fmt.Errorf("write domain events: %w", err)
	}
	return nil
}

// WriteJob records one of the rule engine's jobs (effectors.SourceEngine) in the
// transaction that decided it. The dispatcher turns it into a River job, unless whoever
// wrote it enqueued the job after commit and marked it processed (MarkProcessed) first.
func WriteJob(tx *gorm.DB, kind string, subjectID uuid.UUID, payload any, at time.Time) (int64, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return 0, fmt.Errorf("encode job payload: %w", err)
	}
	event := effectors.DomainEvent{Source: effectors.SourceEngine, Kind: kind, SubjectID: subjectID, OccurredAt: at.UTC(), Payload: raw}
	if err := tx.Create(&event).Error; err != nil {
		return 0, fmt.Errorf("write job event: %w", err)
	}
	return event.ID, nil
}

// MarkProcessed marks rows processed (their jobs were enqueued another way).
func MarkProcessed(ctx context.Context, db *gorm.DB, ids []int64, now time.Time) error {
	if len(ids) == 0 {
		return nil
	}
	return db.WithContext(ctx).Model(&effectors.DomainEvent{}).
		Where("id IN ? AND processed_at IS NULL", ids).
		Update("processed_at", now.UTC()).Error
}

// Subject is one distinct (source, subject) a dispatch found. LastEventID is its newest row.
type Subject struct {
	Source      string
	SubjectID   uuid.UUID
	LastEventID int64
}

// Job is one engine job row (effectors.SourceEngine).
type Job struct {
	EventID   int64
	Kind      string
	SubjectID uuid.UUID
	Payload   json.RawMessage
}

// Batch is what one dispatch claimed: subjects to evaluate and engine jobs to enqueue.
type Batch struct {
	Subjects []Subject
	Jobs     []Job
}

// EnqueueFunc enqueues one evaluation per subject and the engine's jobs inside the dispatch
// transaction (River's InsertManyTx), so the jobs commit with the rows being marked
// processed. It returns rows to leave unprocessed, for the next dispatch to try again (a
// subject whose evaluation is already running, which may have read it before the change).
type EnqueueFunc func(ctx context.Context, tx pgx.Tx, batch Batch) (keep []int64, err error)

// Dispatch claims up to limit unprocessed rows (FOR UPDATE SKIP LOCKED, so concurrent
// dispatchers don't block each other), enqueues one evaluation per distinct subject of a
// source with enabled rules and one job per engine job row, and marks the rows processed
// (except those enqueue asks to keep). Rows of sources without enabled rules are marked
// processed without enqueuing anything. It returns how many rows it claimed; a full batch
// means there may be more.
func Dispatch(ctx context.Context, tx pgx.Tx, limit int, now time.Time, enqueue EnqueueFunc) (int, error) {
	if limit <= 0 {
		limit = DefaultBatchSize
	}
	rows, err := tx.Query(ctx, `
		SELECT id, source, kind, subject_id, payload FROM ccf_domain_events
		WHERE processed_at IS NULL
		ORDER BY id
		LIMIT $1
		FOR UPDATE SKIP LOCKED`, limit)
	if err != nil {
		return 0, fmt.Errorf("claim domain events: %w", err)
	}
	var ids []int64
	var batch Batch
	type key struct {
		source  string
		subject uuid.UUID
	}
	index := map[key]int{}
	for rows.Next() {
		var id int64
		var source, kind string
		var subjectID uuid.UUID
		var payload []byte
		if err := rows.Scan(&id, &source, &kind, &subjectID, &payload); err != nil {
			rows.Close()
			return 0, fmt.Errorf("scan domain event: %w", err)
		}
		ids = append(ids, id)
		if source == effectors.SourceEngine {
			batch.Jobs = append(batch.Jobs, Job{EventID: id, Kind: kind, SubjectID: subjectID, Payload: payload})
			continue
		}
		k := key{source, subjectID}
		if i, ok := index[k]; ok {
			batch.Subjects[i].LastEventID = id
			continue
		}
		index[k] = len(batch.Subjects)
		batch.Subjects = append(batch.Subjects, Subject{Source: source, SubjectID: subjectID, LastEventID: id})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("read domain events: %w", err)
	}
	if len(ids) == 0 {
		return 0, nil
	}

	if len(batch.Subjects) > 0 {
		active, err := sourcesWithEnabledRules(ctx, tx)
		if err != nil {
			return 0, err
		}
		toEvaluate := batch.Subjects[:0:0]
		for _, s := range batch.Subjects {
			if _, ok := active[s.Source]; ok {
				toEvaluate = append(toEvaluate, s)
			}
		}
		batch.Subjects = toEvaluate
	}
	keep := map[int64]struct{}{}
	if len(batch.Subjects) > 0 || len(batch.Jobs) > 0 {
		kept, err := enqueue(ctx, tx, batch)
		if err != nil {
			return 0, fmt.Errorf("enqueue jobs: %w", err)
		}
		for _, id := range kept {
			keep[id] = struct{}{}
		}
	}
	processed := ids[:0:0]
	for _, id := range ids {
		if _, ok := keep[id]; !ok {
			processed = append(processed, id)
		}
	}

	if _, err := tx.Exec(ctx, `UPDATE ccf_domain_events SET processed_at = $1 WHERE id = ANY($2)`, now.UTC(), processed); err != nil {
		return 0, fmt.Errorf("mark domain events processed: %w", err)
	}
	return len(ids), nil
}

func sourcesWithEnabledRules(ctx context.Context, tx pgx.Tx) (map[string]struct{}, error) {
	rows, err := tx.Query(ctx, `SELECT DISTINCT source FROM ccf_rules WHERE enabled AND deleted_at IS NULL`)
	if err != nil {
		return nil, fmt.Errorf("list rule sources: %w", err)
	}
	defer rows.Close()
	out := map[string]struct{}{}
	for rows.Next() {
		var source string
		if err := rows.Scan(&source); err != nil {
			return nil, err
		}
		out[source] = struct{}{}
	}
	return out, rows.Err()
}

// Prune deletes rows processed before olderThan.
func Prune(ctx context.Context, db *gorm.DB, olderThan time.Time) (int64, error) {
	res := db.WithContext(ctx).Where("processed_at IS NOT NULL AND processed_at < ?", olderThan.UTC()).Delete(&effectors.DomainEvent{})
	if res.Error != nil {
		return 0, fmt.Errorf("prune domain events: %w", res.Error)
	}
	return res.RowsAffected, nil
}

// ComponentsChangedPayload is the payload of a components.changed row: the system
// components whose evidence streams are re-evaluated.
type ComponentsChangedPayload struct {
	ComponentIDs []uuid.UUID `json:"component_ids"`
}

// ComponentsChanged records that system components changed in a way subject documents show
// (their title or defined component, a delete, an import), inside the writer's
// transaction: one row, which the rule engine expands into re-evaluations of the evidence
// streams that link them (effectors.DomainEventComponentsChanged). subjectID is the
// component, or the SSP when there are several. Nothing is written without components.
func ComponentsChanged(tx *gorm.DB, subjectID uuid.UUID, componentIDs []uuid.UUID) error {
	if len(componentIDs) == 0 {
		return nil
	}
	_, err := WriteJob(tx, effectors.DomainEventComponentsChanged, subjectID, ComponentsChangedPayload{ComponentIDs: componentIDs}, time.Now())
	return err
}
