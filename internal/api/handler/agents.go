package handler

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/compliance-framework/api/internal/api"
	"github.com/compliance-framework/api/internal/service/effector"
	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/agentcfg"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/google/uuid"
	"github.com/labstack/echo/v5"
	"go.uber.org/zap"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type AgentHandler struct {
	sugar *zap.SugaredLogger
	db    *gorm.DB
	// rules applies the deletion of the rules using a deleted agent to their effects.
	rules rules.Lifecycle
}

type agentResponse struct {
	ID                  string     `json:"id"`
	CreatedAt           time.Time  `json:"created-at"`
	UpdatedAt           time.Time  `json:"updated-at"`
	Name                string     `json:"name"`
	Description         *string    `json:"description,omitempty"`
	IsActive            bool       `json:"is-active"`
	LastAuthenticatedAt *time.Time `json:"last-authenticated-at,omitempty"`
	ServiceAccountKeys  int64      `json:"service-account-key-count"`
}

type agentKeyResponse struct {
	ID           string     `json:"id"`
	CreatedAt    time.Time  `json:"created-at"`
	UpdatedAt    time.Time  `json:"updated-at"`
	Name         *string    `json:"name,omitempty"`
	ClientID     string     `json:"client-id"`
	LastUsedAt   *time.Time `json:"last-used-at,omitempty"`
	ExpiresAt    *time.Time `json:"expires-at,omitempty"`
	NeverExpires bool       `json:"never-expires"`
	RevokedAt    *time.Time `json:"revoked-at,omitempty"`
}

type agentKeyCreateResponse struct {
	agentKeyResponse
	ClientSecret string `json:"client-secret"`
}

type createAgentRequest struct {
	Name        string  `json:"name" validate:"required"`
	Description *string `json:"description"`
	IsActive    *bool   `json:"is-active"`
}

type updateAgentRequest struct {
	Name        *string `json:"name"`
	Description *string `json:"description"`
	IsActive    *bool   `json:"is-active"`
}

type createAgentKeyRequest struct {
	Name         *string    `json:"name"`
	ExpiresAt    *time.Time `json:"expires-at,omitempty"`
	NeverExpires bool       `json:"never-expires,omitempty"`
}

func NewAgentHandler(sugar *zap.SugaredLogger, db *gorm.DB) *AgentHandler {
	return &AgentHandler{sugar: sugar, db: db}
}

// WithRulesLifecycle makes deleting an agent clear the effects of the rules deleted with it.
func (h *AgentHandler) WithRulesLifecycle(l rules.Lifecycle) *AgentHandler {
	h.rules = l
	return h
}

// Register mounts the agent routes with per-route guards (R40): the list and get reads use
// readGuard (agent:read), while writes and every key route use adminGuard (admin:manage).
func (h *AgentHandler) Register(api *echo.Group, readGuard, adminGuard echo.MiddlewareFunc) {
	api.GET("", h.ListAgents, readGuard)
	api.GET("/:id", h.GetAgent, readGuard)
	api.POST("", h.CreateAgent, adminGuard)
	api.PUT("/:id", h.UpdateAgent, adminGuard)
	api.DELETE("/:id", h.DeleteAgent, adminGuard)
	api.POST("/:id/keys", h.CreateAgentKey, adminGuard)
	api.GET("/:id/keys", h.ListAgentKeys, adminGuard)
	api.GET("/:id/keys/:keyId", h.GetAgentKey, adminGuard)
	api.DELETE("/:id/keys/:keyId", h.DeleteAgentKey, adminGuard)
}

func (h *AgentHandler) ListAgents(ctx *echo.Context) error {
	var agents []relational.Agent
	if err := h.db.Order("created_at asc").Find(&agents).Error; err != nil {
		return ctx.JSON(http.StatusInternalServerError, api.NewError(err))
	}

	keyCounts, err := h.listAgentKeyCounts(agents)
	if err != nil {
		return ctx.JSON(http.StatusInternalServerError, api.NewError(err))
	}

	resp := make([]agentResponse, 0, len(agents))
	for _, agent := range agents {
		item := buildAgentResponse(&agent, keyCounts[agent.ID.String()])
		resp = append(resp, item)
	}

	return ctx.JSON(http.StatusOK, GenericDataListResponse[agentResponse]{Data: resp})
}

func (h *AgentHandler) GetAgent(ctx *echo.Context) error {
	agent, err := h.getAgentByParam(ctx.Param("id"))
	if err != nil {
		return ctx.JSON(http.StatusBadRequest, api.NewError(err))
	}
	if agent == nil {
		return ctx.JSON(http.StatusNotFound, api.NewError(gorm.ErrRecordNotFound))
	}

	resp, err := h.buildAgentResponse(agent)
	if err != nil {
		return ctx.JSON(http.StatusInternalServerError, api.NewError(err))
	}
	return ctx.JSON(http.StatusOK, GenericDataResponse[agentResponse]{Data: resp})
}

func (h *AgentHandler) CreateAgent(ctx *echo.Context) error {
	var req createAgentRequest
	if err := ctx.Bind(&req); err != nil {
		return ctx.JSON(http.StatusBadRequest, api.NewError(err))
	}
	if err := ctx.Validate(&req); err != nil {
		return ctx.JSON(http.StatusBadRequest, api.Validator(err))
	}

	agent := &relational.Agent{
		Name:        req.Name,
		Description: req.Description,
		IsActive:    true,
	}
	if req.IsActive != nil {
		agent.IsActive = *req.IsActive
	}

	if err := h.db.Create(agent).Error; err != nil {
		return ctx.JSON(http.StatusInternalServerError, api.NewError(err))
	}

	resp, err := h.buildAgentResponse(agent)
	if err != nil {
		return ctx.JSON(http.StatusInternalServerError, api.NewError(err))
	}
	return ctx.JSON(http.StatusCreated, GenericDataResponse[agentResponse]{Data: resp})
}

func (h *AgentHandler) UpdateAgent(ctx *echo.Context) error {
	agent, err := h.getAgentByParam(ctx.Param("id"))
	if err != nil {
		return ctx.JSON(http.StatusBadRequest, api.NewError(err))
	}
	if agent == nil {
		return ctx.JSON(http.StatusNotFound, api.NewError(gorm.ErrRecordNotFound))
	}

	var req updateAgentRequest
	if err := ctx.Bind(&req); err != nil {
		return ctx.JSON(http.StatusBadRequest, api.NewError(err))
	}

	if req.Name != nil {
		agent.Name = *req.Name
	}
	if req.Description != nil {
		agent.Description = req.Description
	}
	if req.IsActive != nil {
		agent.IsActive = *req.IsActive
	}

	if err := h.db.Save(agent).Error; err != nil {
		return ctx.JSON(http.StatusInternalServerError, api.NewError(err))
	}

	resp, err := h.buildAgentResponse(agent)
	if err != nil {
		return ctx.JSON(http.StatusInternalServerError, api.NewError(err))
	}
	return ctx.JSON(http.StatusOK, GenericDataResponse[agentResponse]{Data: resp})
}

// agentDeleteConfirm is the confirm value that deletes an agent's rules with it.
const agentDeleteConfirm = "delete-rules"

// errRulesUseAgent rolls back an agent delete that rules use, without confirm.
var errRulesUseAgent = errors.New("rules use the agent")

// DeleteAgent godoc
//
//	@Summary		Delete an agent
//	@Description	Deletes (deactivates) an agent, revokes its keys and drops its instances, configuration revisions and effector side. Deleting an agent deletes every rule that uses it: while rules use it the answer is 409 with those rules (errors.rules), unless confirm=delete-rules. A deleted rule's effects on other agents are cleared (transition removed); the agent's own effects are dropped. While rules use it, a server whose rule engine isn't running (effectors off or the worker service disabled) answers 503 with those rules.
//	@Tags			Agents
//	@Param			id		path	string	true	"Agent ID"
//	@Param			confirm	query	string	false	"delete-rules to delete the rules using the agent too"
//	@Success		204		"No Content"
//	@Failure		400		{object}	api.Error
//	@Failure		401		{object}	api.Error
//	@Failure		403		{object}	api.Error
//	@Failure		404		{object}	api.Error
//	@Failure		409		{object}	api.Error
//	@Failure		500		{object}	api.Error
//	@Failure		503		{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/admin/agents/{id} [delete]
func (h *AgentHandler) DeleteAgent(ctx *echo.Context) error {
	agent, err := h.getAgentByParam(ctx.Param("id"))
	if err != nil {
		return ctx.JSON(http.StatusBadRequest, api.NewError(err))
	}
	if agent == nil {
		return ctx.JSON(http.StatusNotFound, api.NewError(gorm.ErrRecordNotFound))
	}
	reqCtx := ctx.Request().Context()
	var afters []rules.AfterCommit
	var used []effector.RuleRef
	if err := h.db.WithContext(reqCtx).Transaction(func(tx *gorm.DB) error {
		now := time.Now().UTC()

		// Lock the agent first: a rule or rule action save that sets it share-locks its row
		// in the save transaction, so the rules listed below include every save that
		// committed, and a later save finds the agent gone.
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(agent, "id = ?", *agent.ID).Error; err != nil {
			return err
		}
		var err error
		if used, err = effector.RulesUsingAgent(reqCtx, tx, *agent.ID); err != nil {
			return err
		}
		// Deleting its rules needs the rule engine to clear their effects on other agents.
		if len(used) > 0 && h.rules == nil {
			return errRuleEngineOff
		}
		if len(used) > 0 && ctx.QueryParam("confirm") != agentDeleteConfirm {
			return errRulesUseAgent
		}

		// Lock the rules next, in id order as evaluations share-lock them, so an evaluation
		// running meanwhile can't deadlock with this delete over the rules and their effects.
		if len(used) > 0 {
			ids := make([]uuid.UUID, 0, len(used))
			for _, ref := range used {
				ids = append(ids, ref.ID)
			}
			var locked []uuid.UUID
			if err := tx.Model(&effectors.Rule{}).Clauses(clause.Locking{Strength: "UPDATE"}).
				Where("id IN ?", ids).Order("id").Pluck("id", &locked).Error; err != nil {
				return err
			}
			// List them again under their locks: an action save that committed while this
			// delete waited for a rule (an action deleted, or repointed to another agent) can
			// have left a rule that no longer uses the agent, and that rule is kept. No rule
			// can start using the agent meanwhile: its saves wait for the agent's row.
			if used, err = effector.RulesUsingAgent(reqCtx, tx, *agent.ID); err != nil {
				return err
			}
			// Then their actions, in id order before any is deleted (rule by rule below): a
			// registration of another agent with actions on these rules updates its rule
			// actions in id order too (RecheckRuleActions), so the two can't deadlock.
			stillUsed := make([]uuid.UUID, 0, len(used))
			for _, ref := range used {
				stillUsed = append(stillUsed, ref.ID)
			}
			var actions []uuid.UUID
			if len(stillUsed) > 0 {
				if err := tx.Model(&effectors.RuleAction{}).Clauses(clause.Locking{Strength: "UPDATE"}).
					Where("rule_id IN ?", stillUsed).Order("id").Pluck("id", &actions).Error; err != nil {
					return err
				}
			}
		}

		// The agent's own effects are dropped first, so deleting its rules clears only their
		// effects on other agents.
		if err := effector.DeleteAgentEffector(tx, *agent.ID); err != nil {
			return err
		}
		for _, ref := range used {
			after, err := h.deleteRule(reqCtx, tx, ref.ID)
			if err != nil {
				return err
			}
			if after != nil {
				afters = append(afters, after)
			}
		}

		if err := tx.Model(agent).
			Update("is_active", false).Error; err != nil {
			return err
		}

		if err := tx.Model(&relational.AgentServiceAccountKey{}).
			Where("agent_id = ? AND revoked_at IS NULL", *agent.ID).
			Update("revoked_at", now).Error; err != nil {
			return err
		}

		if err := agentcfg.DeleteInstancesForAgent(tx, *agent.ID); err != nil {
			return err
		}

		if err := agentcfg.DeleteRevisionsForAgent(tx, *agent.ID); err != nil {
			return err
		}

		if err := tx.Delete(agent).Error; err != nil {
			return err
		}

		return nil
	}); err != nil {
		switch {
		case errors.Is(err, errRuleEngineOff):
			return ctx.JSON(http.StatusServiceUnavailable, api.Error{Errors: map[string]any{
				"body":  fmt.Sprintf("%d rule(s) use this agent and would be deleted with it, but %s", len(used), errRuleEngineOff),
				"rules": used,
			}})
		case errors.Is(err, errRulesUseAgent):
			return ctx.JSON(http.StatusConflict, api.Error{Errors: map[string]any{
				"body":  fmt.Sprintf("%d rule(s) use this agent and would be deleted with it; repeat with ?confirm=%s", len(used), agentDeleteConfirm),
				"rules": used,
			}})
		case errors.Is(err, gorm.ErrRecordNotFound):
			return ctx.JSON(http.StatusNotFound, api.NewError(gorm.ErrRecordNotFound)) // deleted meanwhile
		}
		h.sugar.Errorw("Failed to delete an agent", "agentID", *agent.ID, "error", err)
		return ctx.JSON(http.StatusInternalServerError, api.InternalServerError())
	}
	for _, after := range afters {
		if err := after(reqCtx); err != nil {
			// Written to the outbox with the deletion; the dispatcher enqueues them.
			h.sugar.Warnw("Enqueuing the effects of deleted rules failed; the outbox dispatcher will", "agentID", *agent.ID, "error", err)
		}
	}
	return ctx.NoContent(http.StatusNoContent)
}

// deleteRule deletes a rule as DELETE /api/rules/{id} does: its actions and the rule are
// soft-deleted and its effects cleared as removed.
func (h *AgentHandler) deleteRule(ctx context.Context, tx *gorm.DB, ruleID uuid.UUID) (rules.AfterCommit, error) {
	var rule effectors.Rule
	if err := tx.First(&rule, "id = ?", ruleID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		return nil, err
	}
	if err := tx.Where("rule_id = ?", rule.ID).Delete(&effectors.RuleAction{}).Error; err != nil {
		return nil, err
	}
	if err := tx.Model(&effectors.Rule{}).Where("id = ?", rule.ID).Update("enabled", false).Error; err != nil {
		return nil, err
	}
	if err := tx.Delete(&effectors.Rule{}, "id = ?", rule.ID).Error; err != nil {
		return nil, err
	}
	if h.rules == nil {
		return nil, errRuleEngineOff // DeleteAgent answers 503 first
	}
	return h.rules.Apply(ctx, tx, rules.Change{Kind: rules.RuleDeleted, Rule: rule})
}

func (h *AgentHandler) CreateAgentKey(ctx *echo.Context) error {
	agent, err := h.getAgentByParam(ctx.Param("id"))
	if err != nil {
		return ctx.JSON(http.StatusBadRequest, api.NewError(err))
	}
	if agent == nil {
		return ctx.JSON(http.StatusNotFound, api.NewError(gorm.ErrRecordNotFound))
	}

	var req createAgentKeyRequest
	if err := ctx.Bind(&req); err != nil {
		return ctx.JSON(http.StatusBadRequest, api.NewError(err))
	}

	expiresAt, err := normalizeAgentKeyExpiry(req.ExpiresAt, req.NeverExpires)
	if err != nil {
		return ctx.JSON(http.StatusBadRequest, api.NewError(err))
	}

	clientSecret, err := generateAgentSecret()
	if err != nil {
		return ctx.JSON(http.StatusInternalServerError, api.NewError(err))
	}

	key := &relational.AgentServiceAccountKey{
		AgentID:   agent.ID,
		Name:      normalizeOptionalString(req.Name),
		ClientID:  uuid.NewString(),
		ExpiresAt: expiresAt,
	}
	if err := key.SetSecret(clientSecret); err != nil {
		return ctx.JSON(http.StatusInternalServerError, api.NewError(err))
	}
	if err := h.db.Create(key).Error; err != nil {
		return ctx.JSON(http.StatusInternalServerError, api.NewError(err))
	}

	return ctx.JSON(http.StatusCreated, GenericDataResponse[agentKeyCreateResponse]{
		Data: agentKeyCreateResponse{
			agentKeyResponse: buildAgentKeyResponse(key),
			ClientSecret:     clientSecret,
		},
	})
}

func (h *AgentHandler) ListAgentKeys(ctx *echo.Context) error {
	agent, err := h.getAgentByParam(ctx.Param("id"))
	if err != nil {
		return ctx.JSON(http.StatusBadRequest, api.NewError(err))
	}
	if agent == nil {
		return ctx.JSON(http.StatusNotFound, api.NewError(gorm.ErrRecordNotFound))
	}

	var keys []relational.AgentServiceAccountKey
	if err := h.db.Where("agent_id = ?", *agent.ID).Order("created_at asc").Find(&keys).Error; err != nil {
		return ctx.JSON(http.StatusInternalServerError, api.NewError(err))
	}

	resp := make([]agentKeyResponse, 0, len(keys))
	for _, key := range keys {
		resp = append(resp, buildAgentKeyResponse(&key))
	}
	return ctx.JSON(http.StatusOK, GenericDataListResponse[agentKeyResponse]{Data: resp})
}

func (h *AgentHandler) GetAgentKey(ctx *echo.Context) error {
	key, status, err := h.getAgentKey(ctx.Param("id"), ctx.Param("keyId"))
	if err != nil {
		return ctx.JSON(status, api.NewError(err))
	}
	return ctx.JSON(http.StatusOK, GenericDataResponse[agentKeyResponse]{Data: buildAgentKeyResponse(key)})
}

func (h *AgentHandler) DeleteAgentKey(ctx *echo.Context) error {
	key, status, err := h.getAgentKey(ctx.Param("id"), ctx.Param("keyId"))
	if err != nil {
		return ctx.JSON(status, api.NewError(err))
	}
	now := time.Now().UTC()
	key.RevokedAt = &now
	if err := h.db.Save(key).Error; err != nil {
		return ctx.JSON(http.StatusInternalServerError, api.NewError(err))
	}
	return ctx.NoContent(http.StatusNoContent)
}

func (h *AgentHandler) getAgentByParam(agentID string) (*relational.Agent, error) {
	agentUUID, err := uuid.Parse(agentID)
	if err != nil {
		return nil, err
	}
	var agent relational.Agent
	if err := h.db.First(&agent, agentUUID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return &agent, nil
}

func (h *AgentHandler) getAgentKey(agentID, keyID string) (*relational.AgentServiceAccountKey, int, error) {
	agent, err := h.getAgentByParam(agentID)
	if err != nil {
		return nil, http.StatusBadRequest, err
	}
	if agent == nil {
		return nil, http.StatusNotFound, gorm.ErrRecordNotFound
	}
	keyUUID, err := uuid.Parse(keyID)
	if err != nil {
		return nil, http.StatusBadRequest, err
	}
	var key relational.AgentServiceAccountKey
	if err := h.db.Where("agent_id = ?", *agent.ID).First(&key, keyUUID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, http.StatusNotFound, err
		}
		return nil, http.StatusInternalServerError, err
	}
	return &key, http.StatusOK, nil
}

func (h *AgentHandler) buildAgentResponse(agent *relational.Agent) (agentResponse, error) {
	keyCounts, err := h.listAgentKeyCounts([]relational.Agent{*agent})
	if err != nil {
		return agentResponse{}, err
	}

	return buildAgentResponse(agent, keyCounts[agent.ID.String()]), nil
}

func buildAgentResponse(agent *relational.Agent, keyCount int64) agentResponse {
	return agentResponse{
		ID:                  agent.ID.String(),
		CreatedAt:           agent.CreatedAt,
		UpdatedAt:           agent.UpdatedAt,
		Name:                agent.Name,
		Description:         agent.Description,
		IsActive:            agent.IsActive,
		LastAuthenticatedAt: agent.LastAuthenticatedAt,
		ServiceAccountKeys:  keyCount,
	}
}

func (h *AgentHandler) listAgentKeyCounts(agents []relational.Agent) (map[string]int64, error) {
	counts := make(map[string]int64, len(agents))
	if len(agents) == 0 {
		return counts, nil
	}

	agentIDs := make([]uuid.UUID, 0, len(agents))
	for _, agent := range agents {
		if agent.ID == nil {
			continue
		}
		agentIDs = append(agentIDs, *agent.ID)
		counts[agent.ID.String()] = 0
	}
	if len(agentIDs) == 0 {
		return counts, nil
	}

	type keyCountResult struct {
		AgentID  uuid.UUID
		KeyCount int64
	}

	var results []keyCountResult
	if err := h.db.Model(&relational.AgentServiceAccountKey{}).
		Select("agent_id, COUNT(*) AS key_count").
		Where("agent_id IN ? AND revoked_at IS NULL", agentIDs).
		Group("agent_id").
		Scan(&results).Error; err != nil {
		return nil, err
	}

	for _, result := range results {
		counts[result.AgentID.String()] = result.KeyCount
	}

	return counts, nil
}

func buildAgentKeyResponse(key *relational.AgentServiceAccountKey) agentKeyResponse {
	return agentKeyResponse{
		ID:           key.ID.String(),
		CreatedAt:    key.CreatedAt,
		UpdatedAt:    key.UpdatedAt,
		Name:         key.Name,
		ClientID:     key.ClientID,
		LastUsedAt:   key.LastUsedAt,
		ExpiresAt:    key.ExpiresAt,
		NeverExpires: key.ExpiresAt == nil,
		RevokedAt:    key.RevokedAt,
	}
}

func generateAgentSecret() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func normalizeOptionalString(value *string) *string {
	if value == nil {
		return nil
	}

	trimmed := strings.TrimSpace(*value)
	if trimmed == "" {
		return nil
	}

	return &trimmed
}

func normalizeAgentKeyExpiry(expiresAt *time.Time, neverExpires bool) (*time.Time, error) {
	if neverExpires && expiresAt != nil {
		return nil, errors.New("expires-at cannot be combined with never-expires")
	}
	if expiresAt == nil {
		if neverExpires {
			return nil, nil
		}
		return nil, errors.New("expires-at is required unless never-expires is true")
	}

	normalized := expiresAt.UTC()
	if !normalized.After(time.Now().UTC()) {
		return nil, errors.New("expires-at must be in the future")
	}

	return &normalized, nil
}
