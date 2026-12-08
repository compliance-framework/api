package effects

import (
	"context"
	"errors"
	"fmt"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/google/uuid"
)

// SweepResult counts what Sweep re-evaluated: Failed of the subjects failed (each recorded
// as an error of its rules).
type SweepResult struct {
	Rules, Subjects, Failed int
}

// Sweep re-evaluates the subjects whose result depends on now (rules.sweep): matches
// flagged now_dependent and watched subjects that don't match yet, of the enabled rules
// whose `when` references now, except rules in skip (a backfill of the rule is running or
// queued, and evaluates every subject anyway). Each subject is evaluated against only
// those rules. A subject whose evaluation fails is recorded as an error of each of those
// rules (subjectFailed) and the sweep goes on with the next one.
func (e *Engine) Sweep(ctx context.Context, skip map[uuid.UUID]struct{}) (SweepResult, error) {
	var res SweepResult
	var list []effectors.Rule
	if err := e.db.WithContext(ctx).Select("id", "source", "when_expr").Where("enabled").Order("id").Find(&list).Error; err != nil {
		return res, err
	}
	whenOf := map[uuid.UUID]string{}
	bySource := map[string][]uuid.UUID{}
	for _, r := range list {
		whenOf[r.ID] = r.WhenExpr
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
			res.Subjects++
			if err := e.evaluateRules(ctx, source, subjectID, only); err != nil {
				if err := e.subjectFailed(ctx, "sweep", subjectID, only, whenOf, err); err != nil {
					return res, fmt.Errorf("sweep subject %s: %w", subjectID, err)
				}
				res.Failed++
			}
		}
	}
	if res.Failed > 0 {
		e.logger.Warnw("Sweep: some subjects failed to evaluate; recorded as errors of their rules", "subjects", res.Subjects, "failed", res.Failed)
	}
	return res, nil
}

// subjectFailed handles a subject whose evaluation failed in a run over many subjects (a
// sweep or a backfill), so that one subject never stops the others: it logs the failure
// with the subject and the rules, and records it as an error of each rule (whenOf: the
// rules and their when). It returns an error, which stops the run, only when the run's
// context is done or the error can't be recorded.
func (e *Engine) subjectFailed(ctx context.Context, run string, subjectID uuid.UUID, ruleIDs []uuid.UUID, whenOf map[uuid.UUID]string, evalErr error) error {
	if ctx.Err() != nil {
		return evalErr
	}
	e.logger.Warnw("Evaluating a subject failed; recorded as an error of its rules", "run", run, "subject_id", subjectID, "rules", ruleIDs, "error", evalErr)
	now := e.now()
	for _, id := range ruleIDs {
		if err := rules.RecordError(e.db.WithContext(ctx), id, nil, subjectID, whenOf[id], evaluationFailure(evalErr), now); err != nil {
			return errors.Join(evalErr, err)
		}
	}
	return nil
}
