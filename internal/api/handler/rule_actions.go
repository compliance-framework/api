package handler

import (
	"bytes"
	"errors"
	"net/http"
	"reflect"

	"github.com/compliance-framework/api/internal/api"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/google/uuid"
	"github.com/labstack/echo/v5"
	"gorm.io/gorm"
)

func (h *RulesHandler) loadAction(ctx *echo.Context, rule *effectors.Rule) (*effectors.RuleAction, error) {
	id, err := uuid.Parse(ctx.Param("actionId"))
	if err != nil {
		return nil, ctx.JSON(http.StatusBadRequest, api.InvalidUUID())
	}
	for i := range rule.Actions {
		if rule.Actions[i].ID == id {
			return &rule.Actions[i], nil
		}
	}
	return nil, ctx.JSON(http.StatusNotFound, api.NotFoundCustomMsg("rule action not found"))
}

// errActionGone fails a save whose rule action was deleted after the route loaded it (404).
var errActionGone = errors.New("rule action deleted")

// touchRule locks the rule's row and returns the rule as it is now (lockRule), and records
// who changed it through one of its actions.
func (h *RulesHandler) touchRule(ctx *echo.Context, tx *gorm.DB, ruleID uuid.UUID) (*effectors.Rule, error) {
	rule, err := lockRule(tx, ruleID)
	if err != nil {
		return nil, err
	}
	if err := tx.Model(&effectors.Rule{}).Where("id = ?", ruleID).Updates(map[string]any{
		"updated_by": currentUserUUID(ctx), "updated_at": h.now(),
	}).Error; err != nil {
		return nil, err
	}
	return rule, nil
}

// lockedAction re-reads one of the rule's actions under the rule's lock (touchRule): every
// action save takes that lock first, so the action can't change until commit. It fails with
// errActionGone when the action was deleted.
func lockedAction(tx *gorm.DB, ruleID, actionID uuid.UUID) (*effectors.RuleAction, error) {
	var action effectors.RuleAction
	err := tx.First(&action, "id = ? AND rule_id = ?", actionID, ruleID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, errActionGone
	}
	if err != nil {
		return nil, err
	}
	return &action, nil
}

// errLastAction refuses to delete a rule's last action: a rule needs at least one.
var errLastAction = errors.New("a rule needs at least one action: disable or delete the rule instead")

// goneMessage is the 404 message of a save whose rule or rule action was deleted meanwhile,
// or "".
func goneMessage(err error) string {
	switch {
	case errors.Is(err, errRuleGone):
		return "rule not found"
	case errors.Is(err, errActionGone):
		return "rule action not found"
	}
	return ""
}

// paramsDiffer compares two stored params objects by value (jsonb doesn't keep key order).
func paramsDiffer(a, b []byte) bool {
	am, errA := effectors.DecodeParams(a)
	bm, errB := effectors.DecodeParams(b)
	if errA != nil || errB != nil {
		return !bytes.Equal(a, b)
	}
	return !reflect.DeepEqual(am, bm)
}

func strPtrValue(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// CreateAction godoc
//
//	@Summary		Add a rule action
//	@Description	Adds an action to a rule; the API assigns its ID, which never changes. Validated like the actions of a new rule, params included (checked against the registered parameter schema and the operator's locks: 422 with params.<path> fields). Needs type-level read on the source's resource.
//	@Tags			Rules
//	@Accept			json
//	@Produce		json
//	@Param			id		path		string						true	"Rule ID"
//	@Param			action	body		handler.ruleActionRequest	true	"Rule action"
//	@Success		201		{object}	handler.GenericDataResponse[handler.ruleActionResponse]
//	@Failure		400		{object}	api.Error
//	@Failure		401		{object}	api.Error
//	@Failure		403		{object}	api.Error
//	@Failure		404		{object}	api.Error
//	@Failure		422		{object}	api.Error
//	@Failure		500		{object}	api.Error
//	@Failure		503		{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/rules/{id}/actions [post]
func (h *RulesHandler) CreateAction(ctx *echo.Context) error {
	rule, err := h.loadRule(ctx)
	if rule == nil {
		return err
	}
	var req ruleActionRequest
	if err := ctx.Bind(&req); err != nil {
		return ctx.JSON(http.StatusBadRequest, api.NewError(err))
	}
	if src, ok := rules.SourceByName(rule.Source); ok && !h.canReadSource(ctx, src) {
		return forbiddenSource(ctx, src)
	}
	fe := fieldErrors{}
	v := h.validateAction(ctx.Request().Context(), "", req, rule.Kind, h.ruleCondition(rule), fe)
	if v == nil {
		return unprocessable(ctx, fe)
	}
	action := v.action
	action.RuleID = rule.ID
	var after rules.AfterCommit
	err = h.db.WithContext(ctx.Request().Context()).Transaction(func(tx *gorm.DB) error {
		// The agent, then the rule's row, then its actions: the order DeleteAgent locks them.
		if err := lockAgents(tx, []uuid.UUID{action.AgentID}, nil); err != nil {
			return err
		}
		locked, err := h.touchRule(ctx, tx, rule.ID)
		if err != nil {
			return err
		}
		if err := tx.Create(&action).Error; err != nil {
			return err
		}
		if !locked.Enabled {
			return nil
		}
		after, err = h.applyChange(ctx.Request().Context(), tx, rules.Change{Kind: rules.ActionCreated, Rule: *locked, Action: &action})
		return err
	})
	if gone := (*agentsGoneError)(nil); errors.As(err, &gone) {
		return unprocessable(ctx, fieldErrors{"effector.agent": gone.message(action.AgentID)})
	}
	if msg := goneMessage(err); msg != "" {
		return ctx.JSON(http.StatusNotFound, api.NotFoundCustomMsg(msg))
	}
	if err != nil {
		return h.internalError(ctx, "create rule action", err)
	}
	h.runAfter(ctx.Request().Context(), after)
	out := renderAction(action, map[uuid.UUID]string{action.AgentID: v.agent.Name})
	out.Warnings = v.warnings
	return ctx.JSON(http.StatusCreated, GenericDataResponse[ruleActionResponse]{Data: out})
}

// GetAction godoc
//
//	@Summary	Get a rule action
//	@Tags		Rules
//	@Produce	json
//	@Param		id			path		string	true	"Rule ID"
//	@Param		actionId	path		string	true	"Rule action ID"
//	@Success	200			{object}	handler.GenericDataResponse[handler.ruleActionResponse]
//	@Failure	400			{object}	api.Error
//	@Failure	401			{object}	api.Error
//	@Failure	403			{object}	api.Error
//	@Failure	404			{object}	api.Error
//	@Failure	500			{object}	api.Error
//	@Security	OAuth2Password
//	@Router		/rules/{id}/actions/{actionId} [get]
func (h *RulesHandler) GetAction(ctx *echo.Context) error {
	rule, err := h.loadRule(ctx)
	if rule == nil {
		return err
	}
	action, err := h.loadAction(ctx, rule)
	if action == nil {
		return err
	}
	names := h.agentNames(ctx.Request().Context(), []effectors.Rule{*rule})
	return ctx.JSON(http.StatusOK, GenericDataResponse[ruleActionResponse]{Data: renderAction(*action, names)})
}

// UpdateAction godoc
//
//	@Summary		Change a rule action
//	@Description	Replaces an action's effector, target, delay, repeat, max repeats and params. A changed agent or effector action clears the action's effects on the old agent (transition removed) and evaluates it from scratch; other changes re-evaluate it, diffing effects by target. A changed repeat or max repeats resumes the action's finished effects that have repeats left: each stays finished until its next repeat, one interval after the last, which is delivered as repeated (active again, repeat count kept), or finished if it reaches the new max repeats. Changed params are checked against the registered parameter schema and the operator's locks (422 with params.<path> fields) and redeliver every active or finished effect of the action (transition redelivered). Needs type-level read on the source's resource.
//	@Tags			Rules
//	@Accept			json
//	@Produce		json
//	@Param			id			path		string						true	"Rule ID"
//	@Param			actionId	path		string						true	"Rule action ID"
//	@Param			action		body		handler.ruleActionRequest	true	"Rule action"
//	@Success		200			{object}	handler.GenericDataResponse[handler.ruleActionResponse]
//	@Failure		400			{object}	api.Error
//	@Failure		401			{object}	api.Error
//	@Failure		403			{object}	api.Error
//	@Failure		404			{object}	api.Error
//	@Failure		422			{object}	api.Error
//	@Failure		500			{object}	api.Error
//	@Failure		503			{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/rules/{id}/actions/{actionId} [put]
func (h *RulesHandler) UpdateAction(ctx *echo.Context) error {
	rule, err := h.loadRule(ctx)
	if rule == nil {
		return err
	}
	current, err := h.loadAction(ctx, rule)
	if current == nil {
		return err
	}
	var req ruleActionRequest
	if err := ctx.Bind(&req); err != nil {
		return ctx.JSON(http.StatusBadRequest, api.NewError(err))
	}
	if src, ok := rules.SourceByName(rule.Source); ok && !h.canReadSource(ctx, src) {
		return forbiddenSource(ctx, src)
	}
	fe := fieldErrors{}
	v := h.validateAction(ctx.Request().Context(), "", req, rule.Kind, h.ruleCondition(rule), fe)
	if v == nil {
		return unprocessable(ctx, fe)
	}
	next := v.action
	next.ID, next.RuleID, next.CreatedAt = current.ID, current.RuleID, current.CreatedAt

	var after rules.AfterCommit
	err = h.db.WithContext(ctx.Request().Context()).Transaction(func(tx *gorm.DB) error {
		// The agents (the one set, and the one a repoint leaves), then the rule's row, then the
		// action: the order DeleteAgent locks them.
		if err := lockAgents(tx, []uuid.UUID{next.AgentID}, []uuid.UUID{current.AgentID}); err != nil {
			return err
		}
		locked, err := h.touchRule(ctx, tx, rule.ID)
		if err != nil {
			return err
		}
		// The change is judged against the rule and the action as they are now.
		stored, err := lockedAction(tx, rule.ID, current.ID)
		if err != nil {
			return err
		}
		repointed := next.AgentID != stored.AgentID || next.EffectorAction != stored.EffectorAction
		targetChanged := strPtrValue(next.TargetIdentity) != strPtrValue(stored.TargetIdentity) || strPtrValue(next.TargetExpr) != strPtrValue(stored.TargetExpr)
		repeatsChanged := next.RepeatSeconds != stored.RepeatSeconds || next.MaxRepeats != stored.MaxRepeats
		timingChanged := next.DelaySeconds != stored.DelaySeconds || repeatsChanged
		paramsChanged := paramsDiffer(stored.Params, next.Params)
		if err := tx.Model(&effectors.RuleAction{}).Where("id = ?", current.ID).Updates(map[string]any{
			"agent_id": next.AgentID, "effector_action": next.EffectorAction,
			"target_identity": next.TargetIdentity, "target_expr": next.TargetExpr,
			"delay_seconds": next.DelaySeconds, "repeat_seconds": next.RepeatSeconds,
			"max_repeats": next.MaxRepeats, "params": next.Params, "status": next.Status, "updated_at": h.now(),
		}).Error; err != nil {
			return err
		}
		if targetChanged || repointed {
			if err := rules.ClearErrors(tx, rule.ID, &current.ID); err != nil {
				return err
			}
		}
		var kind rules.ChangeKind
		switch {
		case repointed:
			kind = rules.ActionRepointed
		case (targetChanged || timingChanged) && locked.Enabled:
			kind = rules.ActionChanged
		case paramsChanged && locked.Enabled:
			kind = rules.ActionParamsChanged
		default:
			return nil
		}
		after, err = h.applyChange(ctx.Request().Context(), tx, rules.Change{Kind: kind, Rule: *locked, Action: &next, ParamsChanged: paramsChanged, RepeatsChanged: repeatsChanged, TargetChanged: targetChanged})
		return err
	})
	if gone := (*agentsGoneError)(nil); errors.As(err, &gone) {
		return unprocessable(ctx, fieldErrors{"effector.agent": gone.message(next.AgentID)})
	}
	if msg := goneMessage(err); msg != "" {
		return ctx.JSON(http.StatusNotFound, api.NotFoundCustomMsg(msg))
	}
	if err != nil {
		return h.internalError(ctx, "update rule action", err)
	}
	h.runAfter(ctx.Request().Context(), after)

	var saved effectors.RuleAction
	if err := h.db.WithContext(ctx.Request().Context()).First(&saved, "id = ?", current.ID).Error; err != nil {
		return h.internalError(ctx, "reload rule action", err)
	}
	out := renderAction(saved, map[uuid.UUID]string{saved.AgentID: v.agent.Name})
	out.Warnings = v.warnings
	return ctx.JSON(http.StatusOK, GenericDataResponse[ruleActionResponse]{Data: out})
}

// DeleteAction godoc
//
//	@Summary		Remove a rule action
//	@Description	Removes an action; its effects are cleared (transition removed). A rule's last action can't be removed (422): disable or delete the rule instead.
//	@Tags			Rules
//	@Param			id			path	string	true	"Rule ID"
//	@Param			actionId	path	string	true	"Rule action ID"
//	@Success		204
//	@Failure		400	{object}	api.Error
//	@Failure		401	{object}	api.Error
//	@Failure		403	{object}	api.Error
//	@Failure		404	{object}	api.Error
//	@Failure		422	{object}	api.Error
//	@Failure		500	{object}	api.Error
//	@Failure		503	{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/rules/{id}/actions/{actionId} [delete]
func (h *RulesHandler) DeleteAction(ctx *echo.Context) error {
	rule, err := h.loadRule(ctx)
	if rule == nil {
		return err
	}
	action, err := h.loadAction(ctx, rule)
	if action == nil {
		return err
	}
	var after rules.AfterCommit
	err = h.db.WithContext(ctx.Request().Context()).Transaction(func(tx *gorm.DB) error {
		// The action's agent, then the rule's row, then the action: the order DeleteAgent
		// locks them, so the agent's delete either sees the action gone or deletes the rule
		// after this commits. The agent may already be deleted (its rule then is too).
		if err := lockAgents(tx, nil, []uuid.UUID{action.AgentID}); err != nil {
			return err
		}
		locked, err := h.touchRule(ctx, tx, rule.ID)
		if err != nil {
			return err
		}
		stored, err := lockedAction(tx, rule.ID, action.ID)
		if err != nil {
			return err
		}
		// Every action save holds the rule's lock (touchRule), so the count holds until commit.
		var live int64
		if err := tx.Model(&effectors.RuleAction{}).Where("rule_id = ?", rule.ID).Count(&live).Error; err != nil {
			return err
		}
		if live <= 1 {
			return errLastAction
		}
		if err := tx.Delete(&effectors.RuleAction{}, "id = ?", stored.ID).Error; err != nil {
			return err
		}
		after, err = h.applyChange(ctx.Request().Context(), tx, rules.Change{Kind: rules.ActionDeleted, Rule: *locked, Action: stored})
		return err
	})
	if msg := goneMessage(err); msg != "" {
		return ctx.JSON(http.StatusNotFound, api.NotFoundCustomMsg(msg))
	}
	if errors.Is(err, errLastAction) {
		return ctx.JSON(http.StatusUnprocessableEntity, api.Error{Errors: map[string]any{"body": errLastAction.Error()}})
	}
	if err != nil {
		return h.internalError(ctx, "delete rule action", err)
	}
	h.runAfter(ctx.Request().Context(), after)
	return ctx.NoContent(http.StatusNoContent)
}
