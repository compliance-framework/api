package handler

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/compliance-framework/api/internal/api"
	"github.com/compliance-framework/api/internal/api/middleware"
	"github.com/compliance-framework/api/internal/authn"
	"github.com/compliance-framework/api/internal/authz"
	"github.com/compliance-framework/api/internal/config"
	"github.com/compliance-framework/api/internal/service"
	"github.com/compliance-framework/api/internal/service/effector"
	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/labstack/echo/v5"
	"go.uber.org/zap"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// RulesHandler serves effector rules and their actions (docs/effectors/user-interface.md,
// Routes).
type RulesHandler struct {
	sugar      *zap.SugaredLogger
	db         *gorm.DB
	config     *config.Config
	env        *rules.Env
	pdp        authz.PDP
	lifecycle  rules.Lifecycle
	staleAfter time.Duration
	now        func() time.Time
}

// NewRulesHandler builds the handler with the evidence source's CEL environment. pdp checks
// the source read a save needs; lifecycle (nil: none) applies rule changes to effects.
func NewRulesHandler(sugar *zap.SugaredLogger, db *gorm.DB, cfg *config.Config, pdp authz.PDP, lifecycle rules.Lifecycle) (*RulesHandler, error) {
	var effectorCfg *config.EffectorConfig
	staleAfter := config.DefaultAgentsConfig().InstanceStaleAfter
	if cfg != nil {
		effectorCfg = cfg.Effector
		if cfg.Agents != nil && cfg.Agents.InstanceStaleAfter > 0 {
			staleAfter = cfg.Agents.InstanceStaleAfter
		}
	}
	env, err := rules.NewEvidenceEnv(effectorCfg.CostLimit())
	if err != nil {
		return nil, err
	}
	return &RulesHandler{sugar: sugar, db: db, config: cfg, env: env, pdp: pdp, lifecycle: lifecycle, staleAfter: staleAfter, now: time.Now}, nil
}

// Register mounts the rule routes on /rules.
func (h *RulesHandler) Register(g *echo.Group, guard middleware.ResourceGuard) {
	g.GET("/sources", h.Sources, guard.Read())
	g.POST("/preview", h.Preview, guard.Read())
	g.GET("", h.List, guard.Read())
	g.POST("", h.Create, guard.Create(), h.requireEngine)
	g.GET("/:id", h.Get, guard.Read())
	g.PUT("/:id", h.Update, guard.Update(), h.requireEngine)
	g.DELETE("/:id", h.Delete, guard.Delete(), h.requireEngine)
	g.PUT("/:id/enabled", h.SetEnabled, guard.Update(), h.requireEngine)
	g.POST("/:id/actions", h.CreateAction, guard.Update(), h.requireEngine)
	g.GET("/:id/actions/:actionId", h.GetAction, guard.Read())
	g.PUT("/:id/actions/:actionId", h.UpdateAction, guard.Update(), h.requireEngine)
	g.DELETE("/:id/actions/:actionId", h.DeleteAction, guard.Update(), h.requireEngine)
}

// errRuleEngineOff is a rule change on a server whose rule engine isn't running: effectors
// off (no signing key) or CCF_WORKER_ENABLED=false. Saved there, the change would never be
// applied to effects (a created rule never backfilled, a disabled or deleted rule's effects
// left active), so it's refused with a 503.
var errRuleEngineOff = errors.New("the rule engine isn't running on this server (it needs effectors on and the worker service enabled), so rule changes can't be applied")

// requireEngine answers 503 to a rule or rule action write where the rule engine isn't
// running (errRuleEngineOff). Reads and previews don't need it.
func (h *RulesHandler) requireEngine(next echo.HandlerFunc) echo.HandlerFunc {
	return func(ctx *echo.Context) error {
		if h.lifecycle == nil {
			return ctx.JSON(http.StatusServiceUnavailable, api.NewError(errRuleEngineOff))
		}
		return next(ctx)
	}
}

// ── Request and response shapes ─────────────────────────────────────────────────────────

// ruleRequest is a rule as written (kebab-case JSON). Actions are only read on create and
// preview; afterwards they're resources of their own.
type ruleRequest struct {
	Name        string              `json:"name"`
	Description string              `json:"description"`
	Enabled     *bool               `json:"enabled,omitempty"`
	Trigger     ruleTrigger         `json:"trigger"`
	Actions     []ruleActionRequest `json:"actions,omitempty"`
}

// ruleTrigger is a rule's trigger. Phase 1 supports state rules (`when`) only.
type ruleTrigger struct {
	Source string `json:"source"`
	// Kind is set on responses: state.
	Kind string `json:"kind,omitempty"`
	// When is CEL returning bool, over `subject` and `now`.
	When string `json:"when"`
	// On and If are event rules, not in phase 1.
	On []string `json:"on,omitempty"`
	If string   `json:"if,omitempty"`
	// For is how long when must hold for a subject before it counts (30m, 7d).
	For string `json:"for,omitempty"`
}

// ruleActionRequest is one rule action as written.
type ruleActionRequest struct {
	Effector   ruleActionEffector `json:"effector"`
	Target     ruleActionTarget   `json:"target"`
	Delay      string             `json:"delay,omitempty"`
	Repeat     string             `json:"repeat,omitempty"`
	MaxRepeats int                `json:"max-repeats,omitempty"`
	// Params are values for the effector action's parameters: only fields its plugin's schema
	// declares and its operator doesn't lock (docs/effectors/action-parameters.md).
	Params map[string]any `json:"params,omitempty"`
}

// ruleActionEffector names the agent (an ID, or a name exactly one active agent has) and the
// effector action it registered.
type ruleActionEffector struct {
	Agent string `json:"agent"`
	// AgentName is set on responses.
	AgentName string `json:"agent-name,omitempty"`
	Action    string `json:"action"`
}

// ruleActionTarget has exactly one of a fixed identity and a CEL expression.
type ruleActionTarget struct {
	Identity string `json:"identity,omitempty"`
	Expr     string `json:"expr,omitempty"`
}

type ruleActionResponse struct {
	ID         uuid.UUID          `json:"id"`
	Effector   ruleActionEffector `json:"effector"`
	Target     ruleActionTarget   `json:"target"`
	Delay      string             `json:"delay,omitempty"`
	Repeat     string             `json:"repeat,omitempty"`
	MaxRepeats int                `json:"max-repeats,omitempty"`
	// Params are the values the rule set for the action's parameters ({} when none).
	Params map[string]any `json:"params"`
	// Status is ok, or degraded when no fresh instance of the agent registers the action or
	// its params no longer match the registered parameter schema and locks.
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created-at"`
	UpdatedAt time.Time `json:"updated-at"`
	Warnings  []string  `json:"warnings,omitempty"`
}

type ruleErrorResponse struct {
	RuleActionID *uuid.UUID `json:"rule-action-id,omitempty"`
	SubjectID    uuid.UUID  `json:"subject-id"`
	Expression   string     `json:"expression"`
	Error        string     `json:"error"`
	Count        int64      `json:"count"`
	FirstSeen    time.Time  `json:"first-seen"`
	LastSeen     time.Time  `json:"last-seen"`
}

type ruleResponse struct {
	ID          uuid.UUID            `json:"id"`
	Name        string               `json:"name"`
	Description string               `json:"description"`
	Enabled     bool                 `json:"enabled"`
	Trigger     ruleTrigger          `json:"trigger"`
	Actions     []ruleActionResponse `json:"actions"`
	CreatedBy   *uuid.UUID           `json:"created-by,omitempty"`
	CreatedAt   time.Time            `json:"created-at"`
	UpdatedBy   *uuid.UUID           `json:"updated-by,omitempty"`
	UpdatedAt   time.Time            `json:"updated-at"`
	// Errors are recent evaluation failures (GET one rule only).
	Errors []ruleErrorResponse `json:"errors,omitempty"`
	// Warnings from validation (save responses only), such as unguarded map lookups.
	Warnings []string `json:"warnings,omitempty"`
}

// fieldErrors collects validation errors by field path; they're returned as a 422.
type fieldErrors map[string]any

func (fe fieldErrors) add(field, msg string) {
	if existing, ok := fe[field]; ok {
		fe[field] = fmt.Sprintf("%v; %s", existing, msg)
		return
	}
	fe[field] = msg
}

// addNUL adds a field error for each NUL character in v, a string or JSON such as params
// (effector.NULFieldErrors): Postgres rejects one in text and jsonb, so saving it would fail.
// It reports whether it added any.
func (fe fieldErrors) addNUL(field string, v any) bool {
	errs := effector.NULFieldErrors(field, v)
	for k, msg := range errs {
		fe.add(k, fmt.Sprint(msg))
	}
	return len(errs) > 0
}

func unprocessable(ctx *echo.Context, fe fieldErrors) error {
	return ctx.JSON(http.StatusUnprocessableEntity, api.Error{Errors: fe})
}

// ── Validation ──────────────────────────────────────────────────────────────────────────

// validatedTrigger is a trigger that passed validation.
type validatedTrigger struct {
	source     rules.Source
	kind       string
	when       string
	forSeconds int64
	compiled   *rules.Compiled
	warnings   []string
}

// condition is the trigger's compiled condition, or nil when it didn't validate.
func (t *validatedTrigger) condition() *rules.Compiled {
	if t == nil {
		return nil
	}
	return t.compiled
}

// ruleCondition compiles a saved rule's condition, whose guards count for its target
// expressions (its when: only state rules are accepted today; an event rule's would be its
// if). nil when it doesn't compile.
func (h *RulesHandler) ruleCondition(rule *effectors.Rule) *rules.Compiled {
	c, err := h.env.Compile(rules.ExprWhen, rule.WhenExpr)
	if err != nil {
		return nil
	}
	return c
}

func (h *RulesHandler) validateTrigger(t ruleTrigger, fe fieldErrors) (*validatedTrigger, bool) {
	out := &validatedTrigger{kind: effectors.RuleKindState}
	src, ok := rules.SourceByName(strings.TrimSpace(t.Source))
	if !ok {
		fe.add("trigger.source", fmt.Sprintf("unknown source %q; see GET /api/rules/sources", t.Source))
		return nil, false
	}
	out.source = src
	if len(t.On) > 0 || t.If != "" {
		fe.add("trigger.on", fmt.Sprintf("%s has no event rules (on, if); use when", src.Name))
	}
	out.when = t.When
	fe.addNUL("trigger.when", t.When)
	compiled, err := h.env.Compile(rules.ExprWhen, t.When)
	if err != nil {
		fe.add("trigger.when", err.Error())
	} else {
		out.compiled = compiled
		for _, w := range compiled.Warnings {
			out.warnings = append(out.warnings, "trigger.when: "+w.String())
		}
	}
	seconds, err := rules.ParseDuration(t.For)
	if err != nil {
		fe.add("trigger.for", err.Error())
	}
	out.forSeconds = seconds
	return out, true
}

// validatedAction is a rule action that passed validation, with what it resolved to.
type validatedAction struct {
	action     effectors.RuleAction
	agent      *relational.Agent
	registered *rules.RegisteredAction
	target     *rules.Compiled
	warnings   []string
}

// validateAction validates one action of a rule of the given kind. condition is the rule's
// compiled condition (nil when it doesn't compile): the target expression only runs for
// subjects it holds for, so the map keys it guards don't warn in the target.
func (h *RulesHandler) validateAction(ctx context.Context, prefix string, req ruleActionRequest, kind string, condition *rules.Compiled, fe fieldErrors) *validatedAction {
	out := &validatedAction{}
	failed := false
	fail := func(field, msg string) {
		failed = true
		fe.add(prefix+field, msg)
	}

	agent, err := rules.ResolveAgent(ctx, h.db, req.Effector.Agent)
	switch {
	case errors.Is(err, rules.ErrAgentNotFound) || errors.Is(err, rules.ErrAgentAmbiguous):
		fail("effector.agent", err.Error())
	case err != nil:
		h.sugar.Errorw("Failed to resolve agent", "error", err)
		fail("effector.agent", "could not resolve the agent")
	default:
		out.agent = agent
		out.action.AgentID = *agent.ID
	}

	name := strings.TrimSpace(req.Effector.Action)
	out.action.EffectorAction = name
	if name == "" {
		fail("effector.action", "required")
	} else if out.agent != nil {
		registered, err := rules.LookupEffectorAction(ctx, h.db, *out.agent.ID, name, h.staleAfter, h.now())
		switch {
		case err != nil:
			h.sugar.Errorw("Failed to look up effector action", "error", err)
			fail("effector.action", "could not look up the effector action")
		case registered == nil:
			fail("effector.action", fmt.Sprintf("%s has no effector action %q", out.agent.Name, name))
		case !rules.SupportsKind(&registered.Action, kind):
			fail("effector.action", fmt.Sprintf("%s only registered %s rules", name, strings.Join(registered.Action.RuleKinds, ", ")))
		default:
			out.registered = registered
		}
	}

	identity := strings.TrimSpace(req.Target.Identity)
	expr := strings.TrimSpace(req.Target.Expr)
	nulIdentity := fe.addNUL(prefix+"target.identity", identity)
	nulExpr := fe.addNUL(prefix+"target.expr", expr)
	if nulIdentity || nulExpr {
		failed = true
	}
	switch {
	case identity == "" && expr == "":
		fail("target", "one of identity and expr is required")
	case identity != "" && expr != "":
		fail("target", "give either identity or expr, not both")
	case identity != "":
		out.action.TargetIdentity = &identity
		var check *effectors.EffectorAction
		if out.registered != nil {
			check = &out.registered.Action
		}
		if _, err := rules.CheckTarget(identity, check); err != nil {
			fail("target.identity", err.Error())
		}
	default:
		out.action.TargetExpr = &req.Target.Expr
		compiled, err := h.env.Compile(rules.ExprTarget, req.Target.Expr)
		if err != nil {
			fail("target.expr", err.Error())
		} else {
			out.target = compiled
			for _, w := range compiled.WarningsGiven(condition) {
				out.warnings = append(out.warnings, prefix+"target.expr: "+w.String())
			}
			// A constant target is the same for every subject: one the action can't accept
			// would silently drop every effect, so it's refused now.
			if out.registered != nil {
				for _, msg := range rules.ConstantTargetErrors(compiled, &out.registered.Action) {
					fail("target.expr", msg)
				}
			}
		}
	}

	if out.action.DelaySeconds, err = rules.ParseDuration(req.Delay); err != nil {
		fail("delay", err.Error())
	}
	if out.action.RepeatSeconds, err = rules.ParseDuration(req.Repeat); err != nil {
		fail("repeat", err.Error())
	}
	switch {
	case req.MaxRepeats < 0:
		fail("max-repeats", "must not be negative")
	case req.MaxRepeats > 0 && out.action.RepeatSeconds == 0:
		fail("max-repeats", "max-repeats needs repeat")
	}
	out.action.MaxRepeats = req.MaxRepeats

	if out.registered != nil {
		reg := &out.registered.Action
		if reg.Schema() == nil && len(req.Params) > 0 {
			fail("params", fmt.Sprintf("%s declares no parameters", name))
		} else {
			for _, e := range rules.CheckParams(reg, req.Params) {
				field := "params"
				if e.Path != "" {
					field += "." + e.Path
				}
				fail(field, e.Message)
			}
		}
	}
	if fe.addNUL(prefix+"params", req.Params) {
		failed = true
	}
	if out.action.Params, err = effectors.EncodeParams(req.Params); err != nil {
		fail("params", "must be a JSON object")
	}

	out.action.Status = effectors.RuleActionStatusOK
	if out.registered != nil && !out.registered.Fresh {
		out.action.Status = effectors.RuleActionStatusDegraded
		out.warnings = append(out.warnings, fmt.Sprintf("%seffector: no fresh instance of %s registers %s; the action is degraded until one does", prefix, out.agent.Name, name))
	}
	if failed {
		return nil
	}
	return out
}

// canReadSource checks the caller's type-level read on the source's authz resource, which
// every create and update needs. It fails closed.
func (h *RulesHandler) canReadSource(ctx *echo.Context, src rules.Source) bool {
	if h.pdp == nil {
		return false
	}
	subject := middleware.SubjectFromContext(ctx)
	reqCtx := map[string]any{"method": ctx.Request().Method, "path": ctx.Path()}
	decision, err := h.pdp.Evaluate(ctx.Request().Context(), subject, authz.ActionRead, authz.Resource{Type: src.AuthzResource}, reqCtx)
	if err != nil {
		h.sugar.Warnw("Source read check failed", "source", src.Name, "error", err)
		return false
	}
	return decision.Allow
}

// agentsGoneError fails a rule or rule action save whose agent was deleted after
// validation.
type agentsGoneError struct{ ids map[uuid.UUID]bool }

func (e *agentsGoneError) Error() string { return "agent deleted" }

// message is the field error for a deleted agent, as for an unknown one (rules.ResolveAgent).
func (e *agentsGoneError) message(id uuid.UUID) string {
	return fmt.Errorf("%w: no agent with ID %s", rules.ErrAgentNotFound, id).Error()
}

// lockAgents share-locks, in id order and for the rest of the save transaction, the agents
// the save sets (set) and the ones it moves an action away from (others, for the lock
// order only). Deleting an agent locks its row first, then lists the rules using it, so a
// save either commits before that list is read or waits and finds the agent gone. A save
// takes these locks before any rule or rule action row. It fails with *agentsGoneError when
// an agent of set is deleted. A deactivated agent is kept, as rules.ResolveAgent accepts it
// by ID.
func lockAgents(tx *gorm.DB, set, others []uuid.UUID) error {
	all := append(append([]uuid.UUID{}, set...), others...)
	if len(all) == 0 {
		return nil
	}
	var live []uuid.UUID
	if err := tx.Model(&relational.Agent{}).Clauses(clause.Locking{Strength: "SHARE"}).
		Where("id IN ?", all).Order("id").Pluck("id", &live).Error; err != nil {
		return fmt.Errorf("lock agents: %w", err)
	}
	gone := map[uuid.UUID]bool{}
	for _, id := range set {
		if !slices.Contains(live, id) {
			gone[id] = true
		}
	}
	if len(gone) > 0 {
		return &agentsGoneError{ids: gone}
	}
	return nil
}

// errRuleGone fails a save whose rule was deleted after the route loaded it (404).
var errRuleGone = errors.New("rule deleted")

// lockRule locks the rule's row for the rest of a save transaction, as an update of the row
// does, and returns the rule as it is now (without its actions). A route loads the rule
// before its transaction: deciding from that copy would miss an enable, a disable or a
// trigger change that committed meanwhile, such as a trigger change on a rule just enabled
// skipping its DropPending and backfill. A save takes it after the agents (lockAgents) and
// before the rule's actions, the order DeleteAgent locks them. It fails with errRuleGone when
// the rule was deleted.
func lockRule(tx *gorm.DB, id uuid.UUID) (*effectors.Rule, error) {
	var rule effectors.Rule
	err := tx.Clauses(clause.Locking{Strength: "NO KEY UPDATE"}).First(&rule, "id = ?", id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, errRuleGone
	}
	if err != nil {
		return nil, fmt.Errorf("lock rule: %w", err)
	}
	return &rule, nil
}

// duplicateNameError fails a rule save whose name another live rule already has (trimmed,
// case-insensitively; effectors.RuleNameIndex): a 422 on name.
type duplicateNameError struct{ name string }

func (e *duplicateNameError) Error() string {
	return fmt.Sprintf("a rule named %q already exists", e.name)
}

// checkRuleName fails with *duplicateNameError when a live rule other than except (nil on
// create) has the name. It runs in the save's transaction; two saves racing past it are
// caught by effectors.RuleNameIndex (asDuplicateName).
func checkRuleName(tx *gorm.DB, name string, except *uuid.UUID) error {
	q := tx.Model(&effectors.Rule{}).Where("lower(btrim(name)) = lower(btrim(?))", name)
	if except != nil {
		q = q.Where("id <> ?", *except)
	}
	var n int64
	if err := q.Count(&n).Error; err != nil {
		return fmt.Errorf("check rule name: %w", err)
	}
	if n > 0 {
		return &duplicateNameError{name: name}
	}
	return nil
}

// asDuplicateName turns a unique violation of effectors.RuleNameIndex (a save that raced
// checkRuleName) into the *duplicateNameError for name; other errors are returned unchanged.
func asDuplicateName(err error, name string) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == effectors.RuleNameIndex {
		return &duplicateNameError{name: name}
	}
	return err
}

// precheckRuleName reports a taken name in fe, so a save gets it in the same 422 as its other
// field errors instead of only once they are fixed. It skips an empty name or one fe already
// rejects, and returns only errors other than the duplicate. It is advisory: the save's
// transaction runs checkRuleName again and effectors.RuleNameIndex settles races.
func (h *RulesHandler) precheckRuleName(ctx context.Context, fe fieldErrors, name string, except *uuid.UUID) error {
	if _, bad := fe["name"]; bad || name == "" {
		return nil
	}
	err := checkRuleName(h.db.WithContext(ctx), name, except)
	if dup := (*duplicateNameError)(nil); errors.As(err, &dup) {
		fe.add("name", dup.Error())
		return nil
	}
	return err
}

func forbiddenSource(ctx *echo.Context, src rules.Source) error {
	return ctx.JSON(http.StatusForbidden, api.Error{Errors: map[string]any{
		"body": fmt.Sprintf("saving a rule over %s needs read on every %s (type-level %s:read)", src.Name, src.AuthzResource, src.AuthzResource),
	}})
}

func currentUserUUID(ctx *echo.Context) *uuid.UUID {
	claims, ok := ctx.Get("user").(*authn.UserClaims)
	if !ok || claims == nil || claims.UserUUID == "" {
		return nil
	}
	id, err := uuid.Parse(claims.UserUUID)
	if err != nil {
		return nil
	}
	return &id
}

// ── Loading and rendering ───────────────────────────────────────────────────────────────

func (h *RulesHandler) loadRule(ctx *echo.Context) (*effectors.Rule, error) {
	id, err := uuid.Parse(ctx.Param("id"))
	if err != nil {
		return nil, ctx.JSON(http.StatusBadRequest, api.InvalidUUID())
	}
	var rule effectors.Rule
	err = h.db.WithContext(ctx.Request().Context()).
		Preload("Actions", func(db *gorm.DB) *gorm.DB { return db.Order("created_at, id") }).
		First(&rule, "id = ?", id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ctx.JSON(http.StatusNotFound, api.NotFoundCustomMsg("rule not found"))
	}
	if err != nil {
		return nil, h.internalError(ctx, "load rule", err)
	}
	return &rule, nil
}

func (h *RulesHandler) internalError(ctx *echo.Context, what string, err error) error {
	h.sugar.Errorw("Rules: "+what, "error", err)
	return ctx.JSON(http.StatusInternalServerError, api.InternalServerError())
}

// agentNames maps agent IDs to names, deleted agents included.
func (h *RulesHandler) agentNames(ctx context.Context, list []effectors.Rule) map[uuid.UUID]string {
	var ids []uuid.UUID
	for _, r := range list {
		for _, a := range r.Actions {
			ids = append(ids, a.AgentID)
		}
	}
	out := map[uuid.UUID]string{}
	if len(ids) == 0 {
		return out
	}
	var agents []relational.Agent
	if err := h.db.WithContext(ctx).Unscoped().Select("id", "name").Where("id IN ?", ids).Find(&agents).Error; err != nil {
		h.sugar.Warnw("Failed to load agent names", "error", err)
		return out
	}
	for _, a := range agents {
		out[*a.ID] = a.Name
	}
	return out
}

func renderAction(a effectors.RuleAction, names map[uuid.UUID]string) ruleActionResponse {
	out := ruleActionResponse{
		ID:         a.ID,
		Effector:   ruleActionEffector{Agent: a.AgentID.String(), AgentName: names[a.AgentID], Action: a.EffectorAction},
		Delay:      rules.FormatDuration(a.DelaySeconds),
		Repeat:     rules.FormatDuration(a.RepeatSeconds),
		MaxRepeats: a.MaxRepeats,
		Status:     a.Status,
		CreatedAt:  a.CreatedAt,
		UpdatedAt:  a.UpdatedAt,
	}
	// Params are stored by the API after validation; a value that doesn't decode (never
	// written by this code) renders as {} rather than failing the whole rule.
	out.Params, _ = effectors.DecodeParams(a.Params)
	if out.Params == nil {
		out.Params = map[string]any{}
	}
	if a.TargetIdentity != nil {
		out.Target.Identity = *a.TargetIdentity
	}
	if a.TargetExpr != nil {
		out.Target.Expr = *a.TargetExpr
	}
	return out
}

func renderRule(r effectors.Rule, names map[uuid.UUID]string) ruleResponse {
	out := ruleResponse{
		ID:          r.ID,
		Name:        r.Name,
		Description: r.Description,
		Enabled:     r.Enabled,
		Trigger:     ruleTrigger{Source: r.Source, Kind: r.Kind, When: r.WhenExpr, For: rules.FormatDuration(r.ForSeconds)},
		Actions:     []ruleActionResponse{},
		CreatedBy:   r.CreatedBy,
		CreatedAt:   r.CreatedAt,
		UpdatedBy:   r.UpdatedBy,
		UpdatedAt:   r.UpdatedAt,
	}
	for _, a := range r.Actions {
		out.Actions = append(out.Actions, renderAction(a, names))
	}
	return out
}

// applyChange runs the lifecycle for a change inside tx, returning the after-commit work.
// Without one (requireEngine answers 503 first) the change fails rather than being saved
// unapplied.
func (h *RulesHandler) applyChange(ctx context.Context, tx *gorm.DB, change rules.Change) (rules.AfterCommit, error) {
	if h.lifecycle == nil {
		return nil, errRuleEngineOff
	}
	return h.lifecycle.Apply(ctx, tx, change)
}

func (h *RulesHandler) runAfter(ctx context.Context, after rules.AfterCommit) {
	if after == nil {
		return
	}
	// The jobs were written to the outbox with the change; if enqueuing them now fails, the
	// dispatcher enqueues them.
	if err := after(ctx); err != nil {
		h.sugar.Warnw("Rules: enqueuing after commit failed; the outbox dispatcher will", "error", err)
	}
}

// ── Rules ───────────────────────────────────────────────────────────────────────────────

// List godoc
//
//	@Summary		List rules
//	@Description	Lists rules with their actions, newest first, paginated.
//	@Tags			Rules
//	@Produce		json
//	@Param			source	query		string	false	"Only rules over this source (an unknown source is a 400)"
//	@Param			enabled	query		bool	false	"Only enabled (true) or disabled (false) rules"
//	@Param			page	query		int		false	"Page number (from 1)"
//	@Param			limit	query		int		false	"Page size (default 50, max 100)"
//	@Success		200		{object}	service.ListResponse[handler.ruleResponse]
//	@Failure		400		{object}	api.Error
//	@Failure		401		{object}	api.Error
//	@Failure		403		{object}	api.Error
//	@Failure		500		{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/rules [get]
func (h *RulesHandler) List(ctx *echo.Context) error {
	page, err := service.NewPaginationConfig().ParseParams(ctx)
	if err != nil {
		return ctx.JSON(http.StatusBadRequest, api.NewError(err))
	}
	q := h.db.WithContext(ctx.Request().Context()).Model(&effectors.Rule{})
	if source := ctx.QueryParam("source"); source != "" {
		if _, ok := rules.SourceByName(source); !ok {
			return ctx.JSON(http.StatusBadRequest, api.NewError(fmt.Errorf("unknown source %q; see GET /api/rules/sources", source)))
		}
		q = q.Where("source = ?", source)
	}
	switch ctx.QueryParam("enabled") {
	case "true":
		q = q.Where("enabled")
	case "false":
		q = q.Where("NOT enabled")
	case "":
	default:
		return ctx.JSON(http.StatusBadRequest, api.NewError(fmt.Errorf("enabled must be true or false, not %q", ctx.QueryParam("enabled"))))
	}
	var total int64
	if err := q.Count(&total).Error; err != nil {
		return h.internalError(ctx, "count rules", err)
	}
	var list []effectors.Rule
	if err := q.Preload("Actions", func(db *gorm.DB) *gorm.DB { return db.Order("created_at, id") }).
		Order("created_at DESC, id").Limit(page.Limit).Offset(page.Offset).Find(&list).Error; err != nil {
		return h.internalError(ctx, "list rules", err)
	}
	names := h.agentNames(ctx.Request().Context(), list)
	out := make([]ruleResponse, 0, len(list))
	for _, r := range list {
		out = append(out, renderRule(r, names))
	}
	return ctx.JSON(http.StatusOK, service.NewListResponse(out, total, page.Page, page.Limit))
}

// Sources godoc
//
//	@Summary		List rule sources
//	@Description	The trigger catalogue: per source, the CEL declarations of its subject (types and fields with descriptions), the variables and functions expressions can use, and the rule kinds it supports.
//	@Tags			Rules
//	@Produce		json
//	@Success		200	{object}	handler.GenericDataListResponse[rules.Source]
//	@Failure		401	{object}	api.Error
//	@Failure		403	{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/rules/sources [get]
func (h *RulesHandler) Sources(ctx *echo.Context) error {
	return ctx.JSON(http.StatusOK, GenericDataListResponse[rules.Source]{Data: rules.Sources()})
}

// Get godoc
//
//	@Summary		Get a rule
//	@Description	A rule with its actions and its recent evaluation errors.
//	@Tags			Rules
//	@Produce		json
//	@Param			id	path		string	true	"Rule ID"
//	@Success		200	{object}	handler.GenericDataResponse[handler.ruleResponse]
//	@Failure		400	{object}	api.Error
//	@Failure		401	{object}	api.Error
//	@Failure		403	{object}	api.Error
//	@Failure		404	{object}	api.Error
//	@Failure		500	{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/rules/{id} [get]
func (h *RulesHandler) Get(ctx *echo.Context) error {
	rule, err := h.loadRule(ctx)
	if rule == nil {
		return err
	}
	out := renderRule(*rule, h.agentNames(ctx.Request().Context(), []effectors.Rule{*rule}))
	var errs []effectors.RuleError
	if err := h.db.WithContext(ctx.Request().Context()).
		Where("rule_id = ?", rule.ID).Order("last_seen DESC").Limit(100).Find(&errs).Error; err != nil {
		return h.internalError(ctx, "load rule errors", err)
	}
	for _, e := range errs {
		out.Errors = append(out.Errors, ruleErrorResponse{
			RuleActionID: e.RuleActionID, SubjectID: e.SubjectID, Expression: e.Expression,
			Error: e.Error, Count: e.Count, FirstSeen: e.FirstSeen, LastSeen: e.LastSeen,
		})
	}
	return ctx.JSON(http.StatusOK, GenericDataResponse[ruleResponse]{Data: out})
}

// Create godoc
//
//	@Summary		Create a rule
//	@Description	Creates a rule and its actions (at least one). The name must be unique among rules (trimmed, ignoring case). Expressions are compiled and type-checked against the source and costed, and every action's agent, effector action, fixed or constant target and params (against the registered parameter schema and the operator's locks; template fields must parse and use only their declared variables) are checked; failures are a 422 with field errors. Saving needs type-level read on the source's resource (403 otherwise). An enabled rule (the default) is evaluated against every current subject in the background.
//	@Tags			Rules
//	@Accept			json
//	@Produce		json
//	@Param			rule	body		handler.ruleRequest	true	"Rule"
//	@Success		201		{object}	handler.GenericDataResponse[handler.ruleResponse]
//	@Failure		400		{object}	api.Error
//	@Failure		401		{object}	api.Error
//	@Failure		403		{object}	api.Error
//	@Failure		422		{object}	api.Error
//	@Failure		500		{object}	api.Error
//	@Failure		503		{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/rules [post]
func (h *RulesHandler) Create(ctx *echo.Context) error {
	var req ruleRequest
	if err := ctx.Bind(&req); err != nil {
		return ctx.JSON(http.StatusBadRequest, api.NewError(err))
	}
	fe := fieldErrors{}
	if strings.TrimSpace(req.Name) == "" {
		fe.add("name", "required")
	}
	fe.addNUL("name", req.Name)
	fe.addNUL("description", req.Description)
	trigger, ok := h.validateTrigger(req.Trigger, fe)
	if ok && !h.canReadSource(ctx, trigger.source) {
		return forbiddenSource(ctx, trigger.source)
	}
	kind := effectors.RuleKindState
	if len(req.Actions) == 0 {
		fe.add("actions", "at least one action is required")
	}
	var actions []*validatedAction
	for i, a := range req.Actions {
		if v := h.validateAction(ctx.Request().Context(), fmt.Sprintf("actions[%d].", i), a, kind, trigger.condition(), fe); v != nil {
			actions = append(actions, v)
		}
	}
	if err := h.precheckRuleName(ctx.Request().Context(), fe, strings.TrimSpace(req.Name), nil); err != nil {
		return h.internalError(ctx, "create rule", err)
	}
	if len(fe) > 0 {
		return unprocessable(ctx, fe)
	}

	user := currentUserUUID(ctx)
	rule := effectors.Rule{
		Name:        strings.TrimSpace(req.Name),
		Description: req.Description,
		Source:      trigger.source.Name,
		Kind:        kind,
		WhenExpr:    trigger.when,
		ForSeconds:  trigger.forSeconds,
		Enabled:     req.Enabled == nil || *req.Enabled,
		CreatedBy:   user,
		UpdatedBy:   user,
	}
	warnings := append([]string{}, trigger.warnings...)
	for _, a := range actions {
		rule.Actions = append(rule.Actions, a.action)
		warnings = append(warnings, a.warnings...)
	}

	agentIDs := make([]uuid.UUID, 0, len(rule.Actions))
	for _, a := range rule.Actions {
		agentIDs = append(agentIDs, a.AgentID)
	}
	var after rules.AfterCommit
	err := h.db.WithContext(ctx.Request().Context()).Transaction(func(tx *gorm.DB) error {
		if err := lockAgents(tx, agentIDs, nil); err != nil {
			return err
		}
		if err := checkRuleName(tx, rule.Name, nil); err != nil {
			return err
		}
		if err := tx.Create(&rule).Error; err != nil {
			return asDuplicateName(err, rule.Name)
		}
		if !rule.Enabled {
			return nil
		}
		var err error
		after, err = h.applyChange(ctx.Request().Context(), tx, rules.Change{Kind: rules.RuleCreated, Rule: rule})
		return err
	})
	if gone := (*agentsGoneError)(nil); errors.As(err, &gone) {
		for i, a := range rule.Actions {
			if gone.ids[a.AgentID] {
				fe.add(fmt.Sprintf("actions[%d].effector.agent", i), gone.message(a.AgentID))
			}
		}
		return unprocessable(ctx, fe)
	}
	if dup := (*duplicateNameError)(nil); errors.As(err, &dup) {
		return unprocessable(ctx, fieldErrors{"name": dup.Error()})
	}
	if err != nil {
		return h.internalError(ctx, "create rule", err)
	}
	h.runAfter(ctx.Request().Context(), after)

	out := renderRule(rule, h.agentNames(ctx.Request().Context(), []effectors.Rule{rule}))
	out.Warnings = warnings
	return ctx.JSON(http.StatusCreated, GenericDataResponse[ruleResponse]{Data: out})
}
