package rules

import (
	"fmt"
	"time"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

// maxRecordedErrorLength bounds a stored evaluation error message.
const maxRecordedErrorLength = 2000

// RecordError upserts an evaluation failure for (rule, rule action, subject): the latest
// expression and error, a count, and when it was first and last seen. actionID is nil for
// the rule's `when`.
func RecordError(tx *gorm.DB, ruleID uuid.UUID, actionID *uuid.UUID, subjectID uuid.UUID, expr string, evalErr error, at time.Time) error {
	msg := effectors.StorableText(evalErr.Error(), maxRecordedErrorLength)
	at = at.UTC()
	err := tx.Exec(`
		INSERT INTO ccf_rule_errors (id, rule_id, rule_action_id, subject_id, expression, error, count, first_seen, last_seen)
		VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)
		ON CONFLICT (rule_id, COALESCE(rule_action_id, '00000000-0000-0000-0000-000000000000'::uuid), subject_id)
		DO UPDATE SET expression = EXCLUDED.expression, error = EXCLUDED.error,
			count = ccf_rule_errors.count + 1, last_seen = EXCLUDED.last_seen`,
		uuid.New(), ruleID, actionID, subjectID, expr, msg, at, at).Error
	if err != nil {
		return fmt.Errorf("record rule error: %w", err)
	}
	return nil
}

// ClearErrors deletes a rule's recorded errors for its `when` (actionID nil) or for one
// action, after that expression changed.
func ClearErrors(tx *gorm.DB, ruleID uuid.UUID, actionID *uuid.UUID) error {
	q := tx.Where("rule_id = ?", ruleID)
	if actionID == nil {
		q = q.Where("rule_action_id IS NULL")
	} else {
		q = q.Where("rule_action_id = ?", *actionID)
	}
	return q.Delete(&effectors.RuleError{}).Error
}
