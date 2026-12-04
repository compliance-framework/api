package effects

import (
	"context"
	"fmt"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/google/uuid"
)

// SweepResult counts what Sweep re-evaluated.
type SweepResult struct {
	Rules, Subjects int
}

// Sweep re-evaluates the subjects whose result depends on now (rules.sweep): matches
// flagged now_dependent and watched subjects that don't match yet, of the enabled rules
// whose `when` references now, except rules in skip (a backfill of the rule is running or
// queued, and evaluates every subject anyway). Each subject is evaluated against only
// those rules.
func (e *Engine) Sweep(ctx context.Context, skip map[uuid.UUID]struct{}) (SweepResult, error) {
	var res SweepResult
	var list []effectors.Rule
	if err := e.db.WithContext(ctx).Select("id", "source", "when_expr").Where("enabled").Order("id").Find(&list).Error; err != nil {
		return res, err
	}
	bySource := map[string][]uuid.UUID{}
	for _, r := range list {
		if _, ok := skip[r.ID]; ok {
			continue
		}
		compiled, err := e.env.Compile(rules.ExprWhen, r.WhenExpr)
		if err != nil || !compiled.UsesNow {
			continue
		}
		bySource[r.Source] = append(bySource[r.Source], r.ID)
		res.Rules++
	}
	for source, ruleIDs := range bySource {
		var subjects []struct {
			SubjectID uuid.UUID
			RuleID    uuid.UUID
		}
		if err := e.db.WithContext(ctx).Raw(`
			SELECT subject_id, rule_id FROM ccf_rule_subject_matches WHERE now_dependent AND rule_id IN ?
			UNION
			SELECT subject_id, rule_id FROM ccf_rule_subject_watches WHERE rule_id IN ?
			ORDER BY subject_id, rule_id`, ruleIDs, ruleIDs).Scan(&subjects).Error; err != nil {
			return res, fmt.Errorf("list now-dependent subjects: %w", err)
		}
		for i := 0; i < len(subjects); {
			subjectID := subjects[i].SubjectID
			var only []uuid.UUID
			for ; i < len(subjects) && subjects[i].SubjectID == subjectID; i++ {
				only = append(only, subjects[i].RuleID)
			}
			if err := ctx.Err(); err != nil {
				return res, err
			}
			if err := e.evaluateRules(ctx, source, subjectID, only); err != nil {
				return res, fmt.Errorf("sweep subject %s: %w", subjectID, err)
			}
			res.Subjects++
		}
	}
	return res, nil
}
