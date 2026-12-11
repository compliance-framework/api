package handler

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/compliance-framework/api/internal/api"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/labstack/echo/v5"
	"gorm.io/gorm"
)

// ruleEnabledRequest is the body of PUT /rules/{id}/enabled. Enabled is required: a body
// without it (or with null) is a 422, never a disable.
type ruleEnabledRequest struct {
	Enabled *bool `json:"enabled" validate:"required"`
}

// Update godoc
//
//	@Summary		Update a rule
//	@Description	Changes the rule's own fields: name (unique among rules, trimmed, ignoring case), description and trigger (its source can't change). Actions change through their own routes. A trigger change re-evaluates the rule; effects are diffed by (action, target), so unchanged effects keep their state and generation. Needs type-level read on the source's resource.
//	@Tags			Rules
//	@Accept			json
//	@Produce		json
//	@Param			id		path		string				true	"Rule ID"
//	@Param			rule	body		handler.ruleRequest	true	"Rule (actions are ignored)"
//	@Success		200		{object}	handler.GenericDataResponse[handler.ruleResponse]
//	@Failure		400		{object}	api.Error
//	@Failure		401		{object}	api.Error
//	@Failure		403		{object}	api.Error
//	@Failure		404		{object}	api.Error
//	@Failure		422		{object}	api.Error
//	@Failure		500		{object}	api.Error
//	@Failure		503		{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/rules/{id} [put]
func (h *RulesHandler) Update(ctx *echo.Context) error {
	rule, err := h.loadRule(ctx)
	if rule == nil {
		return err
	}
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
	if req.Trigger.Source == "" {
		req.Trigger.Source = rule.Source
	}
	trigger, ok := h.validateTrigger(req.Trigger, fe)
	if ok && trigger.source.Name != rule.Source {
		fe.add("trigger.source", "a rule's source can't change; create a new rule")
	}
	if ok && !h.canReadSource(ctx, trigger.source) {
		return forbiddenSource(ctx, trigger.source)
	}
	if err := h.precheckRuleName(ctx.Request().Context(), fe, strings.TrimSpace(req.Name), &rule.ID); err != nil {
		return h.internalError(ctx, "update rule", err)
	}
	if len(fe) > 0 {
		return unprocessable(ctx, fe)
	}

	var after rules.AfterCommit
	err = h.db.WithContext(ctx.Request().Context()).Transaction(func(tx *gorm.DB) error {
		// The change is judged against the rule as it is now.
		locked, err := lockRule(tx, rule.ID)
		if err != nil {
			return err
		}
		name := strings.TrimSpace(req.Name)
		if err := checkRuleName(tx, name, &locked.ID); err != nil {
			return err
		}
		whenChanged := trigger.when != locked.WhenExpr
		triggerChanged := whenChanged || trigger.forSeconds != locked.ForSeconds
		locked.Name = name
		locked.Description = req.Description
		locked.WhenExpr = trigger.when
		locked.ForSeconds = trigger.forSeconds
		locked.UpdatedBy = currentUserUUID(ctx)
		if err := tx.Model(&effectors.Rule{}).Where("id = ?", locked.ID).Updates(map[string]any{
			"name": locked.Name, "description": locked.Description, "when_expr": locked.WhenExpr,
			"for_seconds": locked.ForSeconds, "updated_by": locked.UpdatedBy, "updated_at": h.now(),
		}).Error; err != nil {
			return asDuplicateName(err, name)
		}
		if whenChanged {
			if err := rules.ClearErrors(tx, locked.ID, nil); err != nil {
				return err
			}
		}
		if !triggerChanged || !locked.Enabled {
			return nil
		}
		after, err = h.applyChange(ctx.Request().Context(), tx, rules.Change{Kind: rules.RuleTriggerChanged, Rule: *locked})
		return err
	})
	if msg := goneMessage(err); msg != "" {
		return ctx.JSON(http.StatusNotFound, api.NotFoundCustomMsg(msg))
	}
	if dup := (*duplicateNameError)(nil); errors.As(err, &dup) {
		return unprocessable(ctx, fieldErrors{"name": dup.Error()})
	}
	if err != nil {
		return h.internalError(ctx, "update rule", err)
	}
	h.runAfter(ctx.Request().Context(), after)

	updated, err := h.loadRule(ctx)
	if updated == nil {
		return err
	}
	out := renderRule(*updated, h.agentNames(ctx.Request().Context(), []effectors.Rule{*updated}))
	out.Warnings = append(append([]string{}, trigger.warnings...), h.targetWarnings(updated, trigger.compiled)...)
	return ctx.JSON(http.StatusOK, GenericDataResponse[ruleResponse]{Data: out})
}

// targetWarnings are the warnings of the rule's target expressions under its condition, so a
// changed when that no longer guards a key its targets look up shows here.
func (h *RulesHandler) targetWarnings(rule *effectors.Rule, condition *rules.Compiled) []string {
	var out []string
	for i, a := range rule.Actions {
		if a.TargetExpr == nil {
			continue
		}
		c, err := h.env.Compile(rules.ExprTarget, *a.TargetExpr)
		if err != nil {
			continue
		}
		for _, w := range c.WarningsGiven(condition) {
			out = append(out, fmt.Sprintf("actions[%d].target.expr: %s", i, w))
		}
	}
	return out
}

// Delete godoc
//
//	@Summary		Delete a rule
//	@Description	Deletes a rule and its actions. Its effects are cleared on their agents (transition removed).
//	@Tags			Rules
//	@Param			id	path	string	true	"Rule ID"
//	@Success		204
//	@Failure		400	{object}	api.Error
//	@Failure		401	{object}	api.Error
//	@Failure		403	{object}	api.Error
//	@Failure		404	{object}	api.Error
//	@Failure		500	{object}	api.Error
//	@Failure		503	{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/rules/{id} [delete]
func (h *RulesHandler) Delete(ctx *echo.Context) error {
	rule, err := h.loadRule(ctx)
	if rule == nil {
		return err
	}
	var after rules.AfterCommit
	err = h.db.WithContext(ctx.Request().Context()).Transaction(func(tx *gorm.DB) error {
		// The rule's row before its actions, as DeleteAgent locks them.
		locked, err := lockRule(tx, rule.ID)
		if err != nil {
			return err
		}
		if err := tx.Model(&effectors.Rule{}).Where("id = ?", locked.ID).Update("enabled", false).Error; err != nil {
			return err
		}
		if err := tx.Where("rule_id = ?", locked.ID).Delete(&effectors.RuleAction{}).Error; err != nil {
			return err
		}
		if err := tx.Delete(&effectors.Rule{}, "id = ?", locked.ID).Error; err != nil {
			return err
		}
		after, err = h.applyChange(ctx.Request().Context(), tx, rules.Change{Kind: rules.RuleDeleted, Rule: *locked})
		return err
	})
	if msg := goneMessage(err); msg != "" {
		return ctx.JSON(http.StatusNotFound, api.NotFoundCustomMsg(msg))
	}
	if err != nil {
		return h.internalError(ctx, "delete rule", err)
	}
	h.runAfter(ctx.Request().Context(), after)
	return ctx.NoContent(http.StatusNoContent)
}

// SetEnabled godoc
//
//	@Summary		Enable or disable a rule
//	@Description	Disabling clears every effect of the rule (transition disabled) and stops evaluating it. Enabling evaluates it again from scratch. `enabled` is required: a body without it, or with null, is a 422. Needs type-level read on the source's resource.
//	@Tags			Rules
//	@Accept			json
//	@Produce		json
//	@Param			id		path		string						true	"Rule ID"
//	@Param			body	body		handler.ruleEnabledRequest	true	"Enabled"
//	@Success		200		{object}	handler.GenericDataResponse[handler.ruleResponse]
//	@Failure		400		{object}	api.Error
//	@Failure		401		{object}	api.Error
//	@Failure		403		{object}	api.Error
//	@Failure		404		{object}	api.Error
//	@Failure		422		{object}	api.Error
//	@Failure		500		{object}	api.Error
//	@Failure		503		{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/rules/{id}/enabled [put]
func (h *RulesHandler) SetEnabled(ctx *echo.Context) error {
	rule, err := h.loadRule(ctx)
	if rule == nil {
		return err
	}
	var req ruleEnabledRequest
	if err := ctx.Bind(&req); err != nil {
		return ctx.JSON(http.StatusBadRequest, api.NewError(err))
	}
	if req.Enabled == nil {
		return unprocessable(ctx, fieldErrors{"enabled": "required (true or false)"})
	}
	enabled := *req.Enabled
	if src, ok := rules.SourceByName(rule.Source); ok && !h.canReadSource(ctx, src) {
		return forbiddenSource(ctx, src)
	}
	var after rules.AfterCommit
	err = h.db.WithContext(ctx.Request().Context()).Transaction(func(tx *gorm.DB) error {
		// Whether this is a change is judged against the rule as it is now.
		locked, err := lockRule(tx, rule.ID)
		if err != nil || enabled == locked.Enabled {
			return err
		}
		locked.Enabled = enabled
		locked.UpdatedBy = currentUserUUID(ctx)
		kind := rules.RuleDisabled
		if enabled {
			kind = rules.RuleEnabled
		}
		if err := tx.Model(&effectors.Rule{}).Where("id = ?", locked.ID).Updates(map[string]any{
			"enabled": locked.Enabled, "updated_by": locked.UpdatedBy, "updated_at": h.now(),
		}).Error; err != nil {
			return err
		}
		after, err = h.applyChange(ctx.Request().Context(), tx, rules.Change{Kind: kind, Rule: *locked})
		return err
	})
	if msg := goneMessage(err); msg != "" {
		return ctx.JSON(http.StatusNotFound, api.NotFoundCustomMsg(msg))
	}
	if err != nil {
		return h.internalError(ctx, "enable rule", err)
	}
	h.runAfter(ctx.Request().Context(), after)
	updated, err := h.loadRule(ctx)
	if updated == nil {
		return err
	}
	return ctx.JSON(http.StatusOK, GenericDataResponse[ruleResponse]{Data: renderRule(*updated, h.agentNames(ctx.Request().Context(), []effectors.Rule{*updated}))})
}
