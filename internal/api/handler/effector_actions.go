package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/compliance-framework/api/internal/api"
	"github.com/compliance-framework/api/internal/api/middleware"
	"github.com/compliance-framework/api/internal/config"
	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/pkg/agentconfig"
	"github.com/compliance-framework/api/pkg/effector/params"
	"github.com/compliance-framework/api/pkg/effector/targets"
	"github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
	"github.com/labstack/echo/v5"
	"go.uber.org/zap"
	"gorm.io/gorm"
)

// EffectorActionsHandler lists the effector actions agents registered, for the rule builder.
type EffectorActionsHandler struct {
	sugar      *zap.SugaredLogger
	db         *gorm.DB
	staleAfter time.Duration
	now        func() time.Time
}

// NewEffectorActionsHandler builds the handler.
func NewEffectorActionsHandler(sugar *zap.SugaredLogger, db *gorm.DB, cfg *config.Config) *EffectorActionsHandler {
	staleAfter := config.DefaultAgentsConfig().InstanceStaleAfter
	if cfg != nil && cfg.Agents != nil && cfg.Agents.InstanceStaleAfter > 0 {
		staleAfter = cfg.Agents.InstanceStaleAfter
	}
	return &EffectorActionsHandler{sugar: sugar, db: db, staleAfter: staleAfter, now: time.Now}
}

// Register mounts the routes on /effector-actions, guarded by rule:read.
func (h *EffectorActionsHandler) Register(g *echo.Group, ruleGuard middleware.ResourceGuard) {
	g.GET("", h.List, ruleGuard.Read())
}

type effectorActionResponse struct {
	Agent         string                       `json:"agent"`
	AgentName     string                       `json:"agent-name"`
	Name          string                       `json:"name"`
	Description   string                       `json:"description,omitempty"`
	Plugin        string                       `json:"plugin"`
	Effect        string                       `json:"effect"`
	RuleKinds     []string                     `json:"rule-kinds"`
	Targets       types.EffectorActionTargets  `json:"targets"`
	TargetSchemes []types.EffectorTargetScheme `json:"target-schemes"`
	// AcceptedSchemes are the target schemes a rule can pick for this action: the declared
	// schemes that appear in a targets.include pattern, in target-schemes order.
	AcceptedSchemes []types.EffectorTargetScheme `json:"accepted-schemes"`
	// Params is what a rule action can set: the plugin's parameter schema, the operator's
	// defaults and locked paths.
	Params             effectorActionParamsResponse    `json:"params"`
	OnClear            string                          `json:"on-clear,omitempty"`
	PublishTargets     bool                            `json:"publish-targets"`
	SupportsExceptions bool                            `json:"supports-exceptions"`
	Observations       []types.EffectorObservationType `json:"observations"`
	// Fresh: an instance seen within the stale-after window registers it.
	Fresh bool `json:"fresh"`
	// Instances is how many registered instances carry it.
	Instances int `json:"instances"`
}

// effectorActionParamsResponse is an action's registered params, for the rule builder's form.
type effectorActionParamsResponse struct {
	// Schema is the plugin's parameter schema (the pkg/effector/params subset); null when the
	// action takes no parameters.
	Schema json.RawMessage `json:"schema" swaggertype:"object"`
	// Defaults are the operator's defaults ({} when none).
	Defaults map[string]any `json:"defaults"`
	// Locked are the dotted paths rules can't set; "*" locks every parameter.
	Locked []string `json:"locked"`
	// EffectiveDefaults are what a rule that sets nothing gets: the schema's defaults merged
	// with the operator's. Locked fields always take these values.
	EffectiveDefaults map[string]any `json:"effective-defaults"`
}

// renderActionParams renders an action's registered params. Stored values that don't decode
// fail closed, as the rule-save check does: every parameter is shown locked, no operator
// defaults; the error says which value didn't decode.
func renderActionParams(a effectors.EffectorAction) (effectorActionParamsResponse, error) {
	locked, lockErr := a.Locked()
	if lockErr != nil {
		locked = []string{params.LockAll}
	}
	out := effectorActionParamsResponse{Schema: a.Schema(), Locked: locked}
	if out.Locked == nil {
		out.Locked = []string{}
	}
	defaults, defaultsErr := effectors.DecodeParams(a.ParamsDefaults)
	if defaultsErr != nil || defaults == nil {
		defaults = map[string]any{}
	}
	out.Defaults = defaults
	schemaDefaults := map[string]any{}
	if s, err := params.Parse(a.Schema()); err == nil {
		schemaDefaults = s.Defaults()
	}
	out.EffectiveDefaults = params.Merge(schemaDefaults, defaults, nil, nil)
	return out, errors.Join(lockErr, defaultsErr)
}

// acceptedSchemes are the declared target schemes some include pattern uses.
func acceptedSchemes(a effectors.EffectorAction) []types.EffectorTargetScheme {
	included := map[string]bool{}
	for _, raw := range a.Targets.Data().Include {
		if p, err := targets.ParsePattern(raw); err == nil {
			included[p.Scheme] = true
		}
	}
	out := []types.EffectorTargetScheme{}
	for _, s := range a.TargetSchemes {
		if included[s.Name] {
			out = append(out, s)
		}
	}
	return out
}

// List godoc
//
//	@Summary		List effector actions
//	@Description	The effector actions agents registered, one per (agent, action), as the most recently seen instance registered it, with what the rule builder needs: the target schemes a rule can pick (accepted-schemes: declared schemes used by a targets.include pattern) and the action's params (the plugin's parameter schema, the operator's defaults and locks, and the effective defaults). Filter by agent (ID), rule kind, effect type and target scheme.
//	@Tags			Rules
//	@Produce		json
//	@Param			agent			query		string	false	"Agent ID"
//	@Param			kind			query		string	false	"Rule kind the action supports (state, event)"
//	@Param			effect			query		string	false	"Effect type (a lowercase slug; anything else is a 400)"
//	@Param			target-scheme	query		string	false	"A target scheme the action accepts"
//	@Success		200				{object}	handler.GenericDataListResponse[handler.effectorActionResponse]
//	@Failure		400				{object}	api.Error
//	@Failure		401				{object}	api.Error
//	@Failure		403				{object}	api.Error
//	@Failure		500				{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/effector-actions [get]
func (h *EffectorActionsHandler) List(ctx *echo.Context) error {
	q := h.db.WithContext(ctx.Request().Context()).Table("ccf_effector_actions AS ea").
		Select("ea.*, COALESCE(i.heartbeat_at, i.registered_at) AS seen_at").
		Joins("LEFT JOIN ccf_agent_effector_instances i ON i.agent_id = ea.agent_id AND i.instance_id = ea.instance_id").
		Order("ea.agent_id, ea.name, seen_at DESC NULLS LAST")
	if agent := ctx.QueryParam("agent"); agent != "" {
		id, err := uuid.Parse(agent)
		if err != nil {
			return ctx.JSON(http.StatusBadRequest, api.InvalidUUID())
		}
		q = q.Where("ea.agent_id = ?", id)
	}
	if effect := ctx.QueryParam("effect"); effect != "" {
		if !agentconfig.EffectPattern.MatchString(effect) {
			return ctx.JSON(http.StatusBadRequest, api.NewError(fmt.Errorf("effect %q must be a lowercase slug matching %s", effect, agentconfig.EffectPattern.String())))
		}
		q = q.Where("ea.effect = ?", effect)
	}
	var rows []struct {
		effectors.EffectorAction
		SeenAt *time.Time
	}
	if err := q.Scan(&rows).Error; err != nil {
		h.sugar.Errorw("Failed to list effector actions", "error", err)
		return ctx.JSON(http.StatusInternalServerError, api.InternalServerError())
	}

	kind := ctx.QueryParam("kind")
	scheme := ctx.QueryParam("target-scheme")
	freshAfter := h.now().Add(-h.staleAfter)
	type key struct {
		agent uuid.UUID
		name  string
	}
	byKey := map[key]*effectorActionResponse{}
	filtered := map[key]bool{}
	var order []key
	for _, row := range rows {
		k := key{row.AgentID, row.Name}
		if filtered[k] {
			continue
		}
		fresh := row.SeenAt != nil && !row.SeenAt.Before(freshAfter)
		if existing, ok := byKey[k]; ok {
			existing.Instances++
			existing.Fresh = existing.Fresh || fresh
			continue
		}
		// The most recently seen instance's registration decides the filters.
		a := row.EffectorAction
		if kind != "" && !slices.Contains([]string(a.RuleKinds), kind) {
			filtered[k] = true
			continue
		}
		if scheme != "" && !slices.ContainsFunc([]types.EffectorTargetScheme(a.TargetSchemes), func(s types.EffectorTargetScheme) bool { return s.Name == scheme }) {
			filtered[k] = true
			continue
		}
		actionParams, err := renderActionParams(a)
		if err != nil {
			h.sugar.Warnw("Stored effector action params don't decode; shown locked", "agent_id", a.AgentID, "action", a.Name, "error", err)
		}
		byKey[k] = &effectorActionResponse{
			Agent: a.AgentID.String(), Name: a.Name, Description: a.Description, Plugin: a.Plugin, Effect: a.Effect,
			RuleKinds: nonNilStrings(a.RuleKinds), Targets: a.Targets.Data(),
			TargetSchemes: append([]types.EffectorTargetScheme{}, a.TargetSchemes...), OnClear: a.OnClear,
			AcceptedSchemes: acceptedSchemes(a), Params: actionParams,
			PublishTargets: a.PublishTargets, SupportsExceptions: a.SupportsExceptions,
			Observations: append([]types.EffectorObservationType{}, a.Observations...),
			Fresh:        fresh, Instances: 1,
		}
		order = append(order, k)
	}

	var agentIDs []uuid.UUID
	for _, k := range order {
		agentIDs = append(agentIDs, k.agent)
	}
	names := map[uuid.UUID]string{}
	if len(agentIDs) > 0 {
		var agents []relational.Agent
		if err := h.db.WithContext(ctx.Request().Context()).Select("id", "name").Where("id IN ?", agentIDs).Find(&agents).Error; err != nil {
			h.sugar.Errorw("Failed to load agents", "error", err)
			return ctx.JSON(http.StatusInternalServerError, api.InternalServerError())
		}
		for _, a := range agents {
			names[*a.ID] = a.Name
		}
	}
	out := make([]effectorActionResponse, 0, len(order))
	for _, k := range order {
		name, ok := names[k.agent]
		if !ok {
			continue // the agent was deleted
		}
		a := byKey[k]
		a.AgentName = name
		out = append(out, *a)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].AgentName != out[j].AgentName {
			return strings.ToLower(out[i].AgentName) < strings.ToLower(out[j].AgentName)
		}
		return out[i].Name < out[j].Name
	})
	return ctx.JSON(http.StatusOK, GenericDataListResponse[effectorActionResponse]{Data: out})
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
