package effects

import (
	"context"
	"fmt"
	"time"

	"github.com/compliance-framework/api/internal/service/outbox"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

// Retention is how long effect history, deliveries, processed outbox rows and soft-deleted
// rules and rule actions are kept (docs/effectors/operations.md "Retention").
const Retention = 24 * time.Hour

// PruneResult counts what Prune deleted.
type PruneResult struct {
	History, Deliveries, DomainEvents, Rules, RuleActions, Effects int64
}

// Prune deletes effect history and deliveries recorded before olderThan, processed outbox
// rows processed before it, inactive effects the agent no longer holds that last changed
// before it (they're created again when they match again), and rules and rule actions
// soft-deleted before it with the effects they left behind. An effect still held (its
// removed or cleared delivery not applied yet) is never deleted: it keeps its rule action
// and rule until the agent applies it or the agent is deleted. Prune never waits for an
// effect row someone has locked: it skips it, and the row (with its rule action and rule) is
// pruned by a later run.
func Prune(ctx context.Context, db *gorm.DB, olderThan time.Time) (PruneResult, error) {
	var res PruneResult
	db = db.WithContext(ctx)
	r := db.Where("at < ?", olderThan).Delete(&effectors.EffectHistory{})
	if r.Error != nil {
		return res, fmt.Errorf("prune effect history: %w", r.Error)
	}
	res.History = r.RowsAffected
	r = db.Where("at < ?", olderThan).Delete(&effectors.EffectDelivery{})
	if r.Error != nil {
		return res, fmt.Errorf("prune effect deliveries: %w", r.Error)
	}
	res.Deliveries = r.RowsAffected
	n, err := outbox.Prune(ctx, db, olderThan)
	if err != nil {
		return res, fmt.Errorf("prune domain events: %w", err)
	}
	res.DomainEvents = n

	// Inactive, not held, no subjects. Effects someone has locked are skipped (a concurrent
	// evaluation joining one locks it, see ReconcileSubject): waiting for them while holding
	// the rows already deleted could deadlock with a transaction locking several effects. A
	// skipped effect is pruned by a later run if it still qualifies.
	r = db.Exec(`
		DELETE FROM ccf_effects WHERE id IN (
			SELECT e.id FROM ccf_effects e
			WHERE e.state = ? AND NOT e.held AND e.updated_at < ?
			AND NOT EXISTS (SELECT 1 FROM ccf_effect_subjects s WHERE s.effect_id = e.id)
			FOR UPDATE SKIP LOCKED)`,
		effectors.EffectStateInactive, olderThan)
	if r.Error != nil {
		return res, fmt.Errorf("prune inactive effects: %w", r.Error)
	}
	res.Effects = r.RowsAffected

	err = db.Transaction(func(tx *gorm.DB) error {
		var ruleIDs, actionIDs []uuid.UUID
		if err := tx.Unscoped().Model(&effectors.Rule{}).Where("deleted_at IS NOT NULL AND deleted_at < ?", olderThan).Pluck("id", &ruleIDs).Error; err != nil {
			return err
		}
		q := tx.Unscoped().Model(&effectors.RuleAction{}).Where("deleted_at IS NOT NULL AND deleted_at < ?", olderThan)
		if len(ruleIDs) > 0 {
			q = tx.Unscoped().Model(&effectors.RuleAction{}).Where("(deleted_at IS NOT NULL AND deleted_at < ?) OR rule_id IN ?", olderThan, ruleIDs)
		}
		if err := q.Pluck("id", &actionIDs).Error; err != nil {
			return err
		}
		if len(actionIDs) == 0 && len(ruleIDs) == 0 {
			return nil
		}
		// Their effects the agent no longer holds, skipping rows someone has locked, as above:
		// a rule change (Clear) locks a rule's effects in id order, and deleting in scan order
		// while waiting for one could deadlock with it.
		if err := tx.Exec(`
			DELETE FROM ccf_effects WHERE id IN (
				SELECT id FROM ccf_effects
				WHERE (rule_action_id IN ? OR rule_id IN ?) AND NOT held
				FOR UPDATE SKIP LOCKED)`,
			nonEmpty(actionIDs), nonEmpty(ruleIDs)).Error; err != nil {
			return err
		}
		// An action or rule with effects left (still held, or skipped) keeps its row for a
		// later run.
		if len(actionIDs) > 0 {
			var left []uuid.UUID
			if err := tx.Model(&effectors.Effect{}).Where("rule_action_id IN ?", actionIDs).Distinct().Pluck("rule_action_id", &left).Error; err != nil {
				return err
			}
			actionIDs = without(actionIDs, left)
		}
		if len(ruleIDs) > 0 {
			var left []uuid.UUID
			if err := tx.Model(&effectors.Effect{}).Where("rule_id IN ?", ruleIDs).Distinct().Pluck("rule_id", &left).Error; err != nil {
				return err
			}
			ruleIDs = without(ruleIDs, left)
		}
		if len(actionIDs) > 0 {
			r := tx.Unscoped().Where("id IN ?", actionIDs).Delete(&effectors.RuleAction{})
			if r.Error != nil {
				return r.Error
			}
			res.RuleActions = r.RowsAffected
		}
		if len(ruleIDs) > 0 {
			if err := tx.Where("rule_id IN ?", ruleIDs).Delete(&effectors.RuleSubjectMatch{}).Error; err != nil {
				return err
			}
			if err := tx.Where("rule_id IN ?", ruleIDs).Delete(&effectors.RuleSubjectWatch{}).Error; err != nil {
				return err
			}
			if err := tx.Where("rule_id IN ?", ruleIDs).Delete(&effectors.RuleError{}).Error; err != nil {
				return err
			}
			r := tx.Unscoped().Where("id IN ?", ruleIDs).Delete(&effectors.Rule{})
			if r.Error != nil {
				return r.Error
			}
			res.Rules = r.RowsAffected
		}
		return nil
	})
	if err != nil {
		return res, fmt.Errorf("prune deleted rules: %w", err)
	}
	return res, nil
}

// nonEmpty is ids, or a nil UUID for an empty list (IN () isn't valid SQL).
func nonEmpty(ids []uuid.UUID) []uuid.UUID {
	if len(ids) == 0 {
		return []uuid.UUID{uuid.Nil}
	}
	return ids
}

func without(ids, drop []uuid.UUID) []uuid.UUID {
	if len(drop) == 0 {
		return ids
	}
	skip := map[uuid.UUID]struct{}{}
	for _, id := range drop {
		skip[id] = struct{}{}
	}
	out := ids[:0:0]
	for _, id := range ids {
		if _, ok := skip[id]; !ok {
			out = append(out, id)
		}
	}
	return out
}
