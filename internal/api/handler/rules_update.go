package handler

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/compliance-framework/api/internal/api"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/labstack/echo/v5"
	"gorm.io/gorm"
)

type ruleEnabledRequest struct {
	Enabled bool `json:"enabled"`
}

// Update godoc
//
//	@Summary		Update a rule
//	@Description	Changes the rule's own fields: name, description and trigger (its source can't change). Actions change through their own routes. A trigger change re-evaluates the rule; effects are diffed by (action, target), so unchanged effects keep their state and generation. Needs type-level read on the source's resource.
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
	if len(fe) > 0 {
		return unprocessable(ctx, fe)
	}

	whenChanged := trigger.when != rule.WhenExpr
	triggerChanged := whenChanged || trigger.forSeconds != rule.ForSeconds
	rule.Name = strings.TrimSpace(req.Name)
	rule.Description = req.Description
	rule.WhenExpr = trigger.when
	rule.ForSeconds = trigger.forSeconds
	rule.UpdatedBy = currentUserUUID(ctx)

	var after rules.AfterCommit
	err = h.db.WithContext(ctx.Request().Context()).Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&effectors.Rule{}).Where("id = ?", rule.ID).Updates(map[string]any{
			"name": rule.Name, "description": rule.Description, "when_expr": rule.WhenExpr,
			"for_seconds": rule.ForSeconds, "updated_by": rule.UpdatedBy, "updated_at": h.now(),
		}).Error; err != nil {
			return err
		}
		if whenChanged {
			if err := rules.ClearErrors(tx, rule.ID, nil); err != nil {
				return err
			}
		}
		if !triggerChanged || !rule.Enabled {
			return nil
		}
		var err error
		after, err = h.applyChange(ctx.Request().Context(), tx, rules.Change{Kind: rules.RuleTriggerChanged, Rule: *rule})
		return err
	})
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
		if err := tx.Model(&effectors.Rule{}).Where("id = ?", rule.ID).Update("enabled", false).Error; err != nil {
			return err
		}
		if err := tx.Where("rule_id = ?", rule.ID).Delete(&effectors.RuleAction{}).Error; err != nil {
			return err
		}
		if err := tx.Delete(&effectors.Rule{}, "id = ?", rule.ID).Error; err != nil {
			return err
		}
		var err error
		after, err = h.applyChange(ctx.Request().Context(), tx, rules.Change{Kind: rules.RuleDeleted, Rule: *rule})
		return err
	})
	if err != nil {
		return h.internalError(ctx, "delete rule", err)
	}
	h.runAfter(ctx.Request().Context(), after)
	return ctx.NoContent(http.StatusNoContent)
}

// SetEnabled godoc
//
//	@Summary		Enable or disable a rule
//	@Description	Disabling clears every effect of the rule (transition disabled) and stops evaluating it. Enabling evaluates it again from scratch. Needs type-level read on the source's resource.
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
//	@Failure		500		{object}	api.Error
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
	if src, ok := rules.SourceByName(rule.Source); ok && !h.canReadSource(ctx, src) {
		return forbiddenSource(ctx, src)
	}
	if req.Enabled != rule.Enabled {
		rule.Enabled = req.Enabled
		rule.UpdatedBy = currentUserUUID(ctx)
		kind := rules.RuleDisabled
		if req.Enabled {
			kind = rules.RuleEnabled
		}
		var after rules.AfterCommit
		err := h.db.WithContext(ctx.Request().Context()).Transaction(func(tx *gorm.DB) error {
			if err := tx.Model(&effectors.Rule{}).Where("id = ?", rule.ID).Updates(map[string]any{
				"enabled": rule.Enabled, "updated_by": rule.UpdatedBy, "updated_at": h.now(),
			}).Error; err != nil {
				return err
			}
			var err error
			after, err = h.applyChange(ctx.Request().Context(), tx, rules.Change{Kind: kind, Rule: *rule})
			return err
		})
		if err != nil {
			return h.internalError(ctx, "enable rule", err)
		}
		h.runAfter(ctx.Request().Context(), after)
	}
	updated, err := h.loadRule(ctx)
	if updated == nil {
		return err
	}
	return ctx.JSON(http.StatusOK, GenericDataResponse[ruleResponse]{Data: renderRule(*updated, h.agentNames(ctx.Request().Context(), []effectors.Rule{*updated}))})
}
