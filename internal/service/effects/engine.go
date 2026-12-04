package effects

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/google/uuid"
	"go.uber.org/zap"
	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// Engine evaluates rules against subjects and drives their effects.
type Engine struct {
	db         *gorm.DB
	env        *rules.Env
	scheduler  Scheduler
	logger     *zap.SugaredLogger
	staleAfter time.Duration
	now        func() time.Time
}

// NewEngine builds the engine. scheduler enqueues its jobs (River in production).
func NewEngine(db *gorm.DB, env *rules.Env, scheduler Scheduler, staleAfter time.Duration, logger *zap.SugaredLogger) *Engine {
	if logger == nil {
		logger = zap.NewNop().Sugar()
	}
	return &Engine{db: db, env: env, scheduler: scheduler, logger: logger, staleAfter: staleAfter, now: time.Now}
}

// WithClock sets the engine's clock (tests).
func (e *Engine) WithClock(now func() time.Time) *Engine {
	e.now = now
	return e
}

// subjectLock serializes evaluations of one subject across rules, jobs and replicas, for
// the rest of the transaction.
func subjectLock(tx *gorm.DB, source string, subjectID uuid.UUID) error {
	return tx.Exec(`SELECT pg_advisory_xact_lock(hashtextextended(?, 0))`, "rules-subject:"+source+":"+subjectID.String()).Error
}

// EvaluateSubject evaluates every enabled rule of the source against one subject (the
// rules.evaluate-subject job), in one transaction.
func (e *Engine) EvaluateSubject(ctx context.Context, source string, subjectID uuid.UUID) error {
	return e.evaluateRules(ctx, source, subjectID)
}

// lockEnabledRules loads the source's enabled rules with their actions, holding a share lock on each rule row for the rest of the transaction.
// Disabling or deleting a rule updates its row, so it waits for evaluations that locked it
// and they, in turn, see it disabled or deleted (the WHERE is re-checked on the updated row):
// an evaluation can't write matches or effect subjects for a rule that was just disabled.
func lockEnabledRules(tx *gorm.DB, source string) ([]effectors.Rule, error) {
	q := tx.Model(&effectors.Rule{}).Clauses(clause.Locking{Strength: "SHARE"}).
		Where("source = ? AND enabled", source).Order("id")
	var ids []uuid.UUID
	if err := q.Pluck("id", &ids).Error; err != nil {
		return nil, fmt.Errorf("lock rules: %w", err)
	}
	if len(ids) == 0 {
		return nil, nil
	}
	var list []effectors.Rule
	if err := tx.Preload("Actions", func(db *gorm.DB) *gorm.DB { return db.Order("id") }).
		Where("id IN ?", ids).Order("id").Find(&list).Error; err != nil {
		return nil, fmt.Errorf("load rules: %w", err)
	}
	return list, nil
}

// evaluateRules evaluates the source's enabled rules against one subject, in one
// transaction.
func (e *Engine) evaluateRules(ctx context.Context, source string, subjectID uuid.UUID) error {
	out := &Outcome{}
	err := e.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		list, err := lockEnabledRules(tx, source)
		if err != nil || len(list) == 0 {
			return err
		}
		if err := subjectLock(tx, source, subjectID); err != nil {
			return err
		}
		doc, err := rules.EvidenceSubjectFor(ctx, tx, subjectID)
		if err != nil {
			return err
		}
		ev := newEvaluator(ctx, e, tx, out)
		for i := range list {
			if err := ev.ruleSubject(&list[i], list[i].Actions, subjectID, doc); err != nil {
				return err
			}
		}
		return out.Persist(tx, ev.now)
	})
	if err != nil {
		return err
	}
	e.flush(ctx, out)
	return nil
}

// flush enqueues an outcome after commit; a failure is logged, since the outbox rows the
// transaction wrote get the jobs enqueued by the dispatcher instead.
func (e *Engine) flush(ctx context.Context, out *Outcome) {
	if err := out.Flush(ctx, e.db, e.scheduler); err != nil {
		e.logger.Warnw("Enqueuing effect jobs after commit failed; the outbox dispatcher will", "error", err)
	}
}

// Tick re-runs the state machine for one effect at its scheduled time (effects.tick).
func (e *Engine) Tick(ctx context.Context, effectID uuid.UUID) error {
	out := &Outcome{}
	err := e.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		m := NewMachine(tx, e.now(), out)
		effect, err := m.LockEffect(effectID)
		if err != nil || effect == nil {
			return err
		}
		var action effectors.RuleAction
		if err := tx.First(&action, "id = ?", effect.RuleActionID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil // deleted: its effects were cleared
			}
			return err
		}
		if action.AgentID != effect.AgentID || action.EffectorAction != effect.EffectorAction {
			return nil // repointed: this effect was cleared as removed
		}
		var rule effectors.Rule
		if err := tx.First(&rule, "id = ?", effect.RuleID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil
			}
			return err
		}
		if !rule.Enabled {
			return nil
		}
		if err := m.Settle(effect, &rule, &action, nil); err != nil {
			return err
		}
		return out.Persist(tx, m.now)
	})
	if err != nil {
		return err
	}
	e.flush(ctx, out)
	return nil
}

// evaluator evaluates rules against subjects inside one transaction, caching compiled
// expressions and registered effector actions.
type evaluator struct {
	ctx        context.Context
	e          *Engine
	tx         *gorm.DB
	m          *Machine
	now        time.Time
	registered map[string]*effectors.EffectorAction
}

func newEvaluator(ctx context.Context, e *Engine, tx *gorm.DB, out *Outcome) *evaluator {
	now := e.now()
	return &evaluator{ctx: ctx, e: e, tx: tx, m: NewMachine(tx, now, out), now: now.UTC(), registered: map[string]*effectors.EffectorAction{}}
}

func (ev *evaluator) registeredAction(a *effectors.RuleAction) (*effectors.EffectorAction, error) {
	key := a.AgentID.String() + "/" + a.EffectorAction
	if r, ok := ev.registered[key]; ok {
		return r, nil
	}
	found, err := rules.LookupEffectorAction(ev.ctx, ev.tx, a.AgentID, a.EffectorAction, ev.e.staleAfter, ev.now)
	if err != nil {
		return nil, err
	}
	var r *effectors.EffectorAction
	if found != nil {
		r = &found.Action
	}
	ev.registered[key] = r
	return r, nil
}

// ruleSubject evaluates one rule (restricted to actions) against one subject (doc nil: the
// subject is gone) and reconciles each action's effects.
func (ev *evaluator) ruleSubject(rule *effectors.Rule, actions []effectors.RuleAction, subjectID uuid.UUID, doc *rules.EvidenceSubject) error {
	var plans []rules.ActionPlan
	for i := range actions {
		a := &actions[i]
		plan := rules.ActionPlan{Action: *a}
		if a.TargetExpr != nil {
			// A target that no longer compiles resolves nothing (plan.Target stays nil).
			compiled, err := ev.e.env.Compile(rules.ExprTarget, *a.TargetExpr)
			if err != nil {
				if err := rules.RecordError(ev.tx, rule.ID, &a.ID, subjectID, *a.TargetExpr, err, ev.now); err != nil {
					return err
				}
			}
			plan.Target = compiled
		}
		// When the agent doesn't register the action (any more), identities are only
		// checked against the grammar: the action is degraded, and its effects stay put
		// rather than clearing because of a registration change.
		registered, err := ev.registeredAction(a)
		if err != nil {
			return err
		}
		plan.Registered = registered
		plans = append(plans, plan)
	}

	var res rules.SubjectResult
	watch := false
	if doc != nil {
		when, err := ev.e.env.Compile(rules.ExprWhen, rule.WhenExpr)
		if err != nil {
			res.WhenErr = err
		} else {
			res = rules.EvaluateSubject(when, plans, doc, ev.now)
			nowDependent := res.WhenErr == nil && when.DependsOnNow(doc)
			if res.Matched {
				if err := ev.saveMatch(rule, subjectID, doc, nowDependent); err != nil {
					return err
				}
			} else {
				watch = nowDependent
			}
		}
	}
	if err := ev.saveWatch(rule.ID, subjectID, watch); err != nil {
		return err
	}
	if res.WhenErr != nil {
		if err := rules.RecordError(ev.tx, rule.ID, nil, subjectID, rule.WhenExpr, res.WhenErr, ev.now); err != nil {
			return err
		}
	}
	var matchedSince time.Time
	if res.Matched {
		var match effectors.RuleSubjectMatch
		if err := ev.tx.First(&match, "rule_id = ? AND subject_id = ?", rule.ID, subjectID).Error; err != nil {
			return fmt.Errorf("load match: %w", err)
		}
		matchedSince = match.MatchedSince
	} else if err := ev.tx.Where("rule_id = ? AND subject_id = ?", rule.ID, subjectID).Delete(&effectors.RuleSubjectMatch{}).Error; err != nil {
		return fmt.Errorf("delete match: %w", err)
	}

	for i, plan := range plans {
		var targets []string
		if res.Matched {
			ar := res.Actions[i]
			if ar.Err != nil {
				if err := rules.RecordError(ev.tx, rule.ID, &plan.Action.ID, subjectID, strValue(plan.Action.TargetExpr), ar.Err, ev.now); err != nil {
					return err
				}
			}
			for _, inv := range ar.Invalid {
				if err := rules.RecordError(ev.tx, rule.ID, &plan.Action.ID, subjectID, targetExprOrIdentity(plan.Action), errors.New(inv.Reason), ev.now); err != nil {
					return err
				}
			}
			targets = ar.Targets
		}
		action := plan.Action
		if err := ev.m.ReconcileSubject(rule, &action, subjectID, targets, matchedSince); err != nil {
			return err
		}
	}
	return nil
}

// saveMatch records that the subject matches: matched_since is kept from the first match.
func (ev *evaluator) saveMatch(rule *effectors.Rule, subjectID uuid.UUID, doc *rules.EvidenceSubject, nowDependent bool) error {
	raw, err := doc.Document()
	if err != nil {
		return err
	}
	return ev.tx.Exec(`
		INSERT INTO ccf_rule_subject_matches (rule_id, subject_id, matched_since, document, now_dependent, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (rule_id, subject_id) DO UPDATE SET
			document = EXCLUDED.document, now_dependent = EXCLUDED.now_dependent, updated_at = EXCLUDED.updated_at`,
		rule.ID, subjectID, ev.now, datatypes.JSON(raw), nowDependent, ev.now).Error
}

// saveWatch records (or forgets) that a subject which doesn't match could start matching as
// time passes, so it can be re-evaluated without a write (the LLD's rules.sweep).
func (ev *evaluator) saveWatch(ruleID, subjectID uuid.UUID, watch bool) error {
	if !watch {
		if err := ev.tx.Where("rule_id = ? AND subject_id = ?", ruleID, subjectID).Delete(&effectors.RuleSubjectWatch{}).Error; err != nil {
			return fmt.Errorf("delete watch: %w", err)
		}
		return nil
	}
	row := effectors.RuleSubjectWatch{RuleID: ruleID, SubjectID: subjectID, UpdatedAt: ev.now}
	if err := ev.tx.Clauses(clause.OnConflict{UpdateAll: true}).Create(&row).Error; err != nil {
		return fmt.Errorf("save watch: %w", err)
	}
	return nil
}

func strValue(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func targetExprOrIdentity(a effectors.RuleAction) string {
	if a.TargetExpr != nil {
		return *a.TargetExpr
	}
	return strValue(a.TargetIdentity)
}
