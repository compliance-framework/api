package handler

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/compliance-framework/api/internal/api"
	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
	"github.com/labstack/echo/v5"
	"gorm.io/gorm"
)

type previewCost struct {
	Min uint64 `json:"min"`
	Max uint64 `json:"max"`
}

type previewSubject struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Document any    `json:"document" swaggertype:"object"`
}

type previewTarget struct {
	Identity string `json:"identity"`
	// Subjects are the matching subjects (IDs) that resolve to this target.
	Subjects []string `json:"subjects"`
	// Allowed is false when the effector action's schemes or targets reject the identity.
	Allowed bool   `json:"allowed"`
	Error   string `json:"error,omitempty"`
	// Effect is the effect document the effector would get when it activates (subjects
	// entering now, ignoring for and delay; at most 20 subjects).
	Effect *types.Effect `json:"effect,omitempty"`
}

type previewAction struct {
	Index    int                `json:"index"`
	Effector ruleActionEffector `json:"effector"`
	// EffectorStatus is the agent's webhook status: not-set, pending-verify, ready, failing.
	EffectorStatus string `json:"effector-status"`
	// Status is the rule action's status: ok, or degraded when no fresh instance registers it.
	Status  string          `json:"status"`
	Cost    *previewCost    `json:"cost,omitempty"`
	Targets []previewTarget `json:"targets"`
	// TargetsTruncated: more targets than listed.
	TargetsTruncated bool `json:"targets-truncated,omitempty"`
	// NoTarget counts matching subjects whose target expression returned nothing.
	NoTarget int `json:"no-target"`
}

type previewError struct {
	SubjectID string `json:"subject-id"`
	// ActionIndex is the action whose target failed; absent for when.
	ActionIndex *int   `json:"action-index,omitempty"`
	Expression  string `json:"expression"`
	Error       string `json:"error"`
}

type rulePreviewResponse struct {
	// Evaluated is how many subjects were evaluated; Matched how many match now.
	Evaluated int `json:"evaluated"`
	Matched   int `json:"matched"`
	// Truncated: the source has more subjects than a preview evaluates (10000).
	Truncated  bool             `json:"truncated,omitempty"`
	DurationMs int64            `json:"duration-ms"`
	WhenCost   previewCost      `json:"when-cost"`
	Subjects   []previewSubject `json:"subjects"`
	Actions    []previewAction  `json:"actions"`
	Errors     []previewError   `json:"errors"`
	// ErrorCount counts every evaluation error; Errors lists the first 100.
	ErrorCount int `json:"error-count"`
	// ErrorsTruncated: more errors than Errors lists.
	ErrorsTruncated bool     `json:"errors-truncated"`
	Warnings        []string `json:"warnings"`
}

// Preview godoc
//
//	@Summary		Preview a rule
//	@Description	Evaluates a rule without saving it: the subjects that match now, the targets each action resolves them to (with the format and allowlist checks applied, and the effect document each target would get), expression costs, each effector's status, evaluation errors and warnings. Validated like a create (422 with field errors); needs type-level read on the source's resource. Evaluates at most 10000 subjects; lists the first 100 matching subjects, 100 errors and 100 targets per action. error-count counts every evaluation error and errors-truncated says some aren't listed.
//	@Tags			Rules
//	@Accept			json
//	@Produce		json
//	@Param			rule	body		handler.ruleRequest	true	"Rule"
//	@Success		200		{object}	handler.GenericDataResponse[handler.rulePreviewResponse]
//	@Failure		400		{object}	api.Error
//	@Failure		401		{object}	api.Error
//	@Failure		403		{object}	api.Error
//	@Failure		422		{object}	api.Error
//	@Failure		500		{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/rules/preview [post]
func (h *RulesHandler) Preview(ctx *echo.Context) error {
	// A preview's expressions aren't saved: they're compiled without adding to the program
	// cache, so previews never evict the programs of saved rules (rule:read is enough).
	uncached := *h
	uncached.env = h.env.Uncached()
	h = &uncached
	var req ruleRequest
	if err := ctx.Bind(&req); err != nil {
		return ctx.JSON(http.StatusBadRequest, api.NewError(err))
	}
	fe := fieldErrors{}
	trigger, ok := h.validateTrigger(req.Trigger, fe)
	if ok && !h.canReadSource(ctx, trigger.source) {
		return forbiddenSource(ctx, trigger.source)
	}
	var validated []*validatedAction
	for i, a := range req.Actions {
		if v := h.validateAction(ctx.Request().Context(), fmt.Sprintf("actions[%d].", i), a, effectors.RuleKindState, trigger.condition(), fe); v != nil {
			validated = append(validated, v)
		}
	}
	if len(fe) > 0 {
		return unprocessable(ctx, fe)
	}

	reqCtx := ctx.Request().Context()
	start := time.Now()
	now := h.now()
	rule := effectors.Rule{ID: uuid.Nil, Name: req.Name, Source: trigger.source.Name, Kind: effectors.RuleKindState, WhenExpr: trigger.when, ForSeconds: trigger.forSeconds}

	plans := make([]rules.ActionPlan, len(validated))
	resp := rulePreviewResponse{
		WhenCost: previewCost{Min: trigger.compiled.Cost.Min, Max: trigger.compiled.Cost.Max},
		Subjects: []previewSubject{},
		Actions:  make([]previewAction, len(validated)),
		Errors:   []previewError{},
		Warnings: append([]string{}, trigger.warnings...),
	}
	for i, v := range validated {
		plans[i] = rules.ActionPlan{Action: v.action, Target: v.target}
		if v.registered != nil {
			plans[i].Registered = &v.registered.Action
		}
		resp.Warnings = append(resp.Warnings, v.warnings...)
		status, err := h.effectorStatus(reqCtx, *v.agent.ID)
		if err != nil {
			return h.internalError(ctx, "preview: effector status", err)
		}
		pa := previewAction{
			Index:          i,
			Effector:       ruleActionEffector{Agent: v.agent.ID.String(), AgentName: v.agent.Name, Action: v.action.EffectorAction},
			EffectorStatus: status,
			Status:         v.action.Status,
			Targets:        []previewTarget{},
		}
		if v.target != nil {
			pa.Cost = &previewCost{Min: v.target.Cost.Min, Max: v.target.Cost.Max}
		}
		if pa.EffectorStatus != effectors.AgentEffectorReady {
			resp.Warnings = append(resp.Warnings, fmt.Sprintf("actions[%d].effector: %s's webhook is %s; effects wait until it's ready", i, v.agent.Name, pa.EffectorStatus))
		}
		resp.Actions[i] = pa
	}

	res, err := rules.Preview(reqCtx, h.db, trigger.compiled, plans, now, rules.PreviewOptions{})
	if err != nil {
		return h.internalError(ctx, "preview", err)
	}
	resp.Evaluated, resp.Matched, resp.Truncated = res.Evaluated, res.Matched, res.Truncated
	resp.ErrorCount, resp.ErrorsTruncated = res.ErrorCount, res.ErrorsTruncated
	for _, doc := range res.Subjects {
		resp.Subjects = append(resp.Subjects, previewSubject{ID: doc.ID, Title: doc.Title, Document: doc})
	}
	for _, e := range res.Errors {
		resp.Errors = append(resp.Errors, previewError{SubjectID: e.SubjectID, ActionIndex: e.ActionIndex, Expression: e.Expression, Error: e.Error})
	}
	for i, pa := range res.Actions {
		plan := plans[i]
		effectType := ""
		if plan.Registered != nil {
			effectType = plan.Registered.Effect
		}
		resp.Actions[i].TargetsTruncated = pa.TargetsTruncated
		resp.Actions[i].NoTarget = pa.NoTarget
		for _, pt := range pa.Targets {
			t := previewTarget{Identity: pt.Identity, Subjects: pt.Subjects, Allowed: pt.Allowed(), Error: pt.Reason}
			if t.Allowed {
				doc, err := previewEffect(rule, plan.Action, pt.Identity, effectType, pt.Subjects, res.Documents, now, h.webBaseURL())
				if err != nil {
					return h.internalError(ctx, "preview: effect document", err)
				}
				t.Effect = &doc
			}
			resp.Actions[i].Targets = append(resp.Actions[i].Targets, t)
		}
		if pa.NoTarget > 0 {
			resp.Warnings = append(resp.Warnings, fmt.Sprintf("actions[%d].target: returned nothing for %d matching subjects", i, pa.NoTarget))
		}
	}
	resp.DurationMs = time.Since(start).Milliseconds()
	return ctx.JSON(http.StatusOK, GenericDataResponse[rulePreviewResponse]{Data: resp})
}

// previewMaxDocSubjects bounds the subjects in a previewed effect document.
const previewMaxDocSubjects = 20

// previewEffect is the document a new effect for the target would carry on activation.
func previewEffect(rule effectors.Rule, action effectors.RuleAction, identity, effectType string, subjectIDs []string, docs map[string]*rules.EvidenceSubject, now time.Time, webBaseURL string) (types.Effect, error) {
	in := effects.DocumentInput{
		Effect: effectors.Effect{
			RuleID: rule.ID, RuleActionID: action.ID, AgentID: action.AgentID, EffectorAction: action.EffectorAction,
			TargetIdentity: identity, State: effectors.EffectStateActive, Generation: 1,
			Transition: effects.TransitionActivated, ActiveSince: &now,
		},
		Rule:       rule,
		EffectType: effectType,
		MaxRepeats: action.MaxRepeats,
		WebBaseURL: webBaseURL,
	}
	params, err := effectors.DecodeParams(action.Params)
	if err != nil {
		return types.Effect{}, err
	}
	in.Params = params
	for i, id := range subjectIDs {
		if i >= previewMaxDocSubjects {
			break
		}
		doc := docs[id]
		if doc == nil {
			continue
		}
		raw, err := doc.Document()
		if err != nil {
			return types.Effect{}, err
		}
		in.Subjects = append(in.Subjects, effects.SubjectEntry{ID: id, Title: doc.Title, MatchedSince: &now, EnteredAt: &now, Document: raw})
		in.Entered = append(in.Entered, id)
	}
	return effects.Document(in), nil
}

func (h *RulesHandler) webBaseURL() string {
	if h.config == nil {
		return ""
	}
	return strings.TrimRight(h.config.WebBaseURL, "/")
}

// effectorStatus is an agent's webhook status, not-set when it has none.
func (h *RulesHandler) effectorStatus(ctx context.Context, agentID uuid.UUID) (string, error) {
	var row effectors.AgentEffector
	err := h.db.WithContext(ctx).First(&row, "agent_id = ?", agentID).Error
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound):
		return effectors.AgentEffectorNotSet, nil
	case err != nil:
		return "", err
	}
	return row.Status, nil
}
