package effects

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"go.uber.org/zap"
	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// backfillPageSize is how many subjects a backfill loads at a time.
const backfillPageSize = 500

// Engine evaluates rules against subjects and drives their effects. It implements
// rules.Lifecycle for rule and rule action changes.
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
	return e.evaluateRules(ctx, source, subjectID, nil)
}

// lockEnabledRules loads the source's enabled rules (only those in onlyIDs, when set) with
// their actions, holding a share lock on each rule row for the rest of the transaction.
// Disabling or deleting a rule updates its row, so it waits for evaluations that locked it
// and they, in turn, see it disabled or deleted (the WHERE is re-checked on the updated row):
// an evaluation can't write matches or effect subjects for a rule that was just disabled.
func lockEnabledRules(tx *gorm.DB, source string, onlyIDs []uuid.UUID) ([]effectors.Rule, error) {
	q := tx.Model(&effectors.Rule{}).Clauses(clause.Locking{Strength: "SHARE"}).
		Where("source = ? AND enabled", source).Order("id")
	if onlyIDs != nil {
		q = q.Where("id IN ?", onlyIDs)
	}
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

// evaluateRules evaluates the source's enabled rules (only onlyIDs, when not nil) against
// one subject, in one transaction.
func (e *Engine) evaluateRules(ctx context.Context, source string, subjectID uuid.UUID, onlyIDs []uuid.UUID) error {
	out := &Outcome{}
	err := e.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		list, err := lockEnabledRules(tx, source, onlyIDs)
		if err != nil || len(list) == 0 {
			return err
		}
		if err := subjectLock(tx, source, subjectID); err != nil {
			return err
		}
		ev := newEvaluator(ctx, e, tx, out)
		doc, err := ev.subject(source, subjectID)
		if err != nil {
			return err
		}
		evals := make([]*ruleEval, len(list))
		for i := range list {
			if evals[i], err = ev.evaluate(&list[i], list[i].Actions, doc); err != nil {
				return err
			}
		}
		if err := ev.lockEffectKeys(evals, subjectID); err != nil {
			return err
		}
		for _, re := range evals {
			if err := ev.applyIsolated(re, subjectID, doc); err != nil {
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

// EvaluateExpiry evaluates a subject whose latest evidence has expired, so rules see it
// expired (the rules.evaluate-expiry job). When that evidence expires later than now (newer
// evidence replaced the one the job was scheduled for, or the job runs early), it evaluates
// nothing and returns how long to wait. A subject without evidence or expiry needs nothing.
func (e *Engine) EvaluateExpiry(ctx context.Context, source string, subjectID uuid.UUID) (time.Duration, error) {
	expires, err := rules.LatestExpiry(ctx, e.db, subjectID)
	if err != nil || expires == nil {
		return 0, err
	}
	if wait := expires.Sub(e.now()); wait > 0 {
		return wait, nil
	}
	return 0, e.EvaluateSubject(ctx, source, subjectID)
}

// flush enqueues an outcome after commit; a failure is logged, since the outbox rows the
// transaction wrote get the jobs enqueued by the dispatcher instead.
func (e *Engine) flush(ctx context.Context, out *Outcome) {
	if err := out.Flush(ctx, e.db, e.scheduler); err != nil {
		e.logger.Warnw("Enqueuing effect jobs after commit failed; the outbox dispatcher will", "error", err)
	}
}

// Backfill evaluates one rule, or one of its actions, against every subject of its source
// (the rules.backfill job). Each subject gets its own transaction. A subject whose
// evaluation fails is recorded as the rule's error (subjectFailed) and the backfill goes on,
// so it completes rather than failing at the same subject on every retry.
func (e *Engine) Backfill(ctx context.Context, ruleID uuid.UUID, actionID *uuid.UUID) error {
	var rule effectors.Rule
	err := e.db.WithContext(ctx).Preload("Actions", func(db *gorm.DB) *gorm.DB { return db.Order("id") }).
		First(&rule, "id = ?", ruleID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil // deleted since
	}
	if err != nil {
		return fmt.Errorf("load rule: %w", err)
	}
	if !rule.Enabled || rule.Source != effectors.SourceEvidence {
		return nil
	}

	whenOf := map[uuid.UUID]string{rule.ID: rule.WhenExpr}
	failed := 0
	defer func() {
		if failed > 0 {
			e.logger.Warnw("Backfill: some subjects failed to evaluate; recorded as errors of the rule", "rule_id", rule.ID, "failed", failed)
		}
	}()
	after := uuid.Nil
	for {
		page, err := rules.EvidenceStreamPage(ctx, e.db, after, backfillPageSize)
		if err != nil {
			return err
		}
		for _, subjectID := range page {
			done, err := e.backfillSubject(ctx, rule.ID, actionID, subjectID)
			if err != nil {
				if err := e.subjectFailed(ctx, "backfill", subjectID, []uuid.UUID{rule.ID}, whenOf, err); err != nil {
					return err
				}
				failed++
				continue
			}
			if done {
				return nil // the rule was disabled or deleted while the backfill ran
			}
		}
		if len(page) < backfillPageSize {
			return nil
		}
		after = page[len(page)-1]
	}
}

// backfillSubject evaluates the rule (or one action) against one subject. It reports done
// when the rule is no longer enabled (or its action is gone), so the backfill stops.
func (e *Engine) backfillSubject(ctx context.Context, ruleID uuid.UUID, actionID *uuid.UUID, subjectID uuid.UUID) (bool, error) {
	out := &Outcome{}
	done := false
	err := e.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		// Lock the rule as evaluations do (rule, then subject), and re-check it: it may have
		// been disabled, deleted or changed while the backfill ran.
		list, err := lockEnabledRules(tx, effectors.SourceEvidence, []uuid.UUID{ruleID})
		if err != nil {
			return err
		}
		if len(list) == 0 {
			done = true
			return nil
		}
		rule := &list[0]
		actions := rule.Actions
		if actionID != nil {
			actions = nil
			for _, a := range rule.Actions {
				if a.ID == *actionID {
					actions = append(actions, a)
				}
			}
			if len(actions) == 0 {
				done = true
				return nil
			}
		}
		if err := subjectLock(tx, rule.Source, subjectID); err != nil {
			return err
		}
		ev := newEvaluator(ctx, e, tx, out)
		doc, err := ev.subject(rule.Source, subjectID)
		if err != nil {
			return err
		}
		re, err := ev.evaluate(rule, actions, doc)
		if err != nil {
			return err
		}
		if err := ev.lockEffectKeys([]*ruleEval{re}, subjectID); err != nil {
			return err
		}
		if err := ev.applyIsolated(re, subjectID, doc); err != nil {
			return err
		}
		return out.Persist(tx, ev.now)
	})
	if err != nil {
		return false, err
	}
	e.flush(ctx, out)
	return done, nil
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

// Apply implements rules.Lifecycle: it applies a rule or rule action change to effects
// inside the transaction that saved it, and returns the jobs to enqueue once it commits.
func (e *Engine) Apply(_ context.Context, tx *gorm.DB, change rules.Change) (rules.AfterCommit, error) {
	out := &Outcome{}
	m := NewMachine(tx, e.now(), out)
	rule := change.Rule
	switch change.Kind {
	case rules.RuleCreated, rules.RuleTriggerChanged, rules.RuleEnabled:
		if change.Kind == rules.RuleTriggerChanged {
			if err := m.DropPending(rule.ID, nil); err != nil {
				return nil, err
			}
		}
		out.Backfills = append(out.Backfills, BackfillRequest{RuleID: rule.ID})
	case rules.RuleDisabled, rules.RuleDeleted:
		transition := TransitionDisabled
		if change.Kind == rules.RuleDeleted {
			transition = TransitionRemoved
		}
		var ids []uuid.UUID
		if err := tx.Model(&effectors.Effect{}).Where("rule_id = ?", rule.ID).Order("rule_action_id, id").Pluck("id", &ids).Error; err != nil {
			return nil, err
		}
		if err := m.Clear(ids, transition); err != nil {
			return nil, err
		}
		if err := tx.Where("rule_id = ?", rule.ID).Delete(&effectors.RuleSubjectMatch{}).Error; err != nil {
			return nil, err
		}
		if err := tx.Where("rule_id = ?", rule.ID).Delete(&effectors.RuleSubjectWatch{}).Error; err != nil {
			return nil, err
		}
	case rules.ActionCreated, rules.ActionChanged:
		id := change.Action.ID
		if change.Kind == rules.ActionChanged && change.TargetChanged {
			if err := m.DropPending(rule.ID, &id); err != nil {
				return nil, err
			}
		}
		out.Backfills = append(out.Backfills, BackfillRequest{RuleID: rule.ID, ActionID: &id})
		if change.Kind == rules.ActionChanged && change.ParamsChanged {
			if err := m.RedeliverAction(change.Action); err != nil {
				return nil, err
			}
		}
		if change.Kind == rules.ActionChanged && change.RepeatsChanged {
			if err := m.ResumeAction(change.Action); err != nil {
				return nil, err
			}
		}
	case rules.ActionParamsChanged:
		if err := m.RedeliverAction(change.Action); err != nil {
			return nil, err
		}
	case rules.ActionRepointed:
		// The old agent's effects are removed; the action starts from scratch on the new one.
		var ids []uuid.UUID
		if err := tx.Model(&effectors.Effect{}).
			Where("rule_action_id = ? AND (agent_id <> ? OR effector_action <> ?)", change.Action.ID, change.Action.AgentID, change.Action.EffectorAction).
			Order("id").Pluck("id", &ids).Error; err != nil {
			return nil, err
		}
		if err := m.Clear(ids, TransitionRemoved); err != nil {
			return nil, err
		}
		if rule.Enabled {
			id := change.Action.ID
			out.Backfills = append(out.Backfills, BackfillRequest{RuleID: rule.ID, ActionID: &id})
		}
	case rules.ActionDeleted:
		var ids []uuid.UUID
		if err := tx.Model(&effectors.Effect{}).Where("rule_action_id = ?", change.Action.ID).Order("id").Pluck("id", &ids).Error; err != nil {
			return nil, err
		}
		if err := m.Clear(ids, TransitionRemoved); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unknown rule change %q", change.Kind)
	}
	// The jobs are written with the change, so none is lost if enqueuing after commit fails.
	if err := out.Persist(tx, m.now); err != nil {
		return nil, err
	}
	return func(ctx context.Context) error { return out.Flush(ctx, e.db, e.scheduler) }, nil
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

// subject builds a subject's document as of the evaluation. While its latest evidence has an
// expiry still ahead, an evaluation is scheduled for then: from that time the stream is
// expired, which changes what rules see without any write.
func (ev *evaluator) subject(source string, subjectID uuid.UUID) (*rules.EvidenceSubject, error) {
	doc, err := rules.EvidenceSubjectFor(ev.ctx, ev.tx, subjectID, ev.now)
	if err != nil {
		return nil, err
	}
	if doc != nil && !doc.Expires.IsZero() && !doc.Expired(ev.now) {
		ev.m.out.expireAt(source, subjectID, doc.Expires)
	}
	return doc, nil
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

// ruleSavepoint is the savepoint each rule's evaluation of a subject runs in.
const ruleSavepoint = "rule_subject"

// applyIsolated is apply in a savepoint. A data error in one rule's evaluation of the
// subject (a value Postgres can't store, a constraint, a size limit: isDataError) rolls back
// that rule's changes and drops the jobs it decided, and is recorded as the rule's error for
// the subject, so the subject's other rules are still evaluated and the evaluation commits.
// Any other error (a lock, the connection, a cancellation) fails the evaluation as before.
// The effect key locks were taken before the savepoint, so a rollback keeps them.
func (ev *evaluator) applyIsolated(re *ruleEval, subjectID uuid.UUID, doc *rules.EvidenceSubject) error {
	rule := re.rule
	if err := ev.tx.SavePoint(ruleSavepoint).Error; err != nil {
		return fmt.Errorf("savepoint: %w", err)
	}
	mark := ev.m.out.mark()
	err := ev.apply(re, subjectID, doc)
	if err != nil {
		if !isDataError(err) {
			return err
		}
		if rbErr := ev.tx.RollbackTo(ruleSavepoint).Error; rbErr != nil {
			return err
		}
		ev.m.out.rewind(mark)
		ev.e.logger.Warnw("A rule's evaluation of a subject failed; recorded as the rule's error", "rule_id", rule.ID, "subject_id", subjectID, "error", err)
		var actionID *uuid.UUID
		expr := rule.WhenExpr
		var af *actionFailure
		if errors.As(err, &af) {
			actionID, expr = &af.actionID, af.expr
		}
		if err := rules.RecordError(ev.tx, rule.ID, actionID, subjectID, expr, evaluationFailure(err), ev.now); err != nil {
			return err
		}
	}
	if err := ev.tx.Exec("RELEASE SAVEPOINT " + ruleSavepoint).Error; err != nil {
		return fmt.Errorf("release savepoint: %w", err)
	}
	return nil
}

// isDataError reports whether err is Postgres rejecting the data a statement wrote (data
// exceptions, integrity constraints, program limits such as an index entry's size): the same
// evaluation would fail the same way again.
func isDataError(err error) bool {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || len(pgErr.Code) < 2 {
		return false
	}
	switch pgErr.Code[:2] {
	case "22", "23", "54":
		return true
	}
	return false
}

// evaluationFailure is the rule error recorded for an evaluation that failed: users see it,
// so it names the SQLSTATE and leaves the database's message to the API log.
func evaluationFailure(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return fmt.Errorf("evaluating the rule for this subject failed: the database rejected it (SQLSTATE %s); the API log has the details", pgErr.Code)
	}
	return errors.New("evaluating the rule for this subject failed; the API log has the details")
}

// actionFailure is an error reconciling one rule action's effects, so it's recorded against
// that action.
type actionFailure struct {
	actionID uuid.UUID
	expr     string
	err      error
}

func (f *actionFailure) Error() string { return f.err.Error() }
func (f *actionFailure) Unwrap() error { return f.err }

// ruleEval is one rule's evaluation of a subject before anything is written: each action's
// plan and its target's compile error, and the result.
type ruleEval struct {
	rule        *effectors.Rule
	plans       []rules.ActionPlan
	compileErrs []error // by plan
	res         rules.SubjectResult
	// evaluated: the when compiled and the subject exists, so res is its result.
	evaluated    bool
	nowDependent bool
}

// evaluate evaluates one rule (restricted to actions) against one subject (doc nil: the
// subject is gone), writing nothing.
func (ev *evaluator) evaluate(rule *effectors.Rule, actions []effectors.RuleAction, doc *rules.EvidenceSubject) (*ruleEval, error) {
	re := &ruleEval{rule: rule, compileErrs: make([]error, len(actions))}
	for i := range actions {
		a := &actions[i]
		plan := rules.ActionPlan{Action: *a}
		if a.TargetExpr != nil {
			// A target that no longer compiles resolves nothing (plan.Target stays nil).
			plan.Target, re.compileErrs[i] = ev.e.env.Compile(rules.ExprTarget, *a.TargetExpr)
		}
		// When the agent doesn't register the action (any more), identities are only
		// checked against the grammar: the action is degraded, and its effects stay put
		// rather than clearing because of a registration change.
		registered, err := ev.registeredAction(a)
		if err != nil {
			return nil, err
		}
		plan.Registered = registered
		re.plans = append(re.plans, plan)
	}
	if doc == nil {
		return re, nil
	}
	when, err := ev.e.env.Compile(rules.ExprWhen, rule.WhenExpr)
	if err != nil {
		re.res.WhenErr = err
		return re, nil
	}
	re.res = rules.EvaluateSubject(when, re.plans, doc, ev.now)
	re.evaluated = true
	// An error counts as no match, but a `when` that reads now may stop erroring as time
	// passes (`now > subject.end + duration("24h") || subject.labels["x"] == "y"` without
	// the label), so it's watched like any other now-dependent non-match. DependsOnNow is
	// false for a `when` that doesn't read now.
	re.nowDependent = when.DependsOnNow(doc)
	return re, nil
}

// lockEffectKeys locks the keys of every effect the evaluations can touch, before any is
// applied (Machine.LockEffectKeys): the effects the subject is in now and the targets'.
func (ev *evaluator) lockEffectKeys(evals []*ruleEval, subjectID uuid.UUID) error {
	var actionIDs []uuid.UUID
	var keys []string
	for _, re := range evals {
		for i, plan := range re.plans {
			a := plan.Action
			actionIDs = append(actionIDs, a.ID)
			if re.res.Matched {
				for _, t := range re.res.Actions[i].Targets {
					keys = append(keys, effectKey(a.ID, a.AgentID, a.EffectorAction, t))
				}
			}
		}
	}
	current, err := ev.m.SubjectEffectKeys(actionIDs, subjectID)
	if err != nil {
		return err
	}
	return ev.m.LockEffectKeys(append(keys, current...))
}

// apply writes one rule's evaluation of a subject: the match or watch, the errors, and each
// action's effects (ReconcileSubject, whose keys are locked already).
func (ev *evaluator) apply(re *ruleEval, subjectID uuid.UUID, doc *rules.EvidenceSubject) error {
	rule, res := re.rule, re.res
	for i, err := range re.compileErrs {
		if err == nil {
			continue
		}
		a := re.plans[i].Action
		if err := rules.RecordError(ev.tx, rule.ID, &a.ID, subjectID, *a.TargetExpr, err, ev.now); err != nil {
			return err
		}
	}
	watch := false
	if re.evaluated {
		if res.Matched {
			if err := ev.saveMatch(rule, subjectID, doc, re.nowDependent); err != nil {
				return err
			}
		} else {
			watch = re.nowDependent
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

	for i, plan := range re.plans {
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
			return &actionFailure{actionID: action.ID, expr: targetExprOrIdentity(action), err: err}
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
// time passes, for Sweep.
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
