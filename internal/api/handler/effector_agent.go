package handler

import (
	"errors"
	"net/http"

	"github.com/compliance-framework/api/internal/api"
	"github.com/compliance-framework/api/internal/service/effector"
	"github.com/compliance-framework/api/internal/service/relational/agentcfg"
	"github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
	"github.com/labstack/echo/v5"
	"go.uber.org/zap"
)

// EffectorAgentHandler serves the agent-facing effector routes
// (docs/effectors/wire-interface.md): registration, the held effects and status reports.
// Agent JWT only, agent:sync.
type EffectorAgentHandler struct {
	sugar *zap.SugaredLogger
	svc   *effector.Service
}

// NewEffectorAgentHandler builds the handler.
func NewEffectorAgentHandler(sugar *zap.SugaredLogger, svc *effector.Service) *EffectorAgentHandler {
	return &EffectorAgentHandler{sugar: sugar, svc: svc}
}

// Register mounts the routes on the /agent group.
func (h *EffectorAgentHandler) Register(g *echo.Group, middlewares ...echo.MiddlewareFunc) {
	g.PUT("/instances/:instanceId/effector", h.RegisterInstance, middlewares...)
	g.GET("/effects", h.ListEffects, middlewares...)
	g.GET("/effects/:id", h.GetEffect, middlewares...)
	g.PUT("/effects/:id/status", h.ReportStatus, middlewares...)
}

// effectsListMeta is the meta of GET /api/agent/effects.
type effectsListMeta struct {
	// NextCursor is passed as cursor for the next page; empty on the last page.
	NextCursor string `json:"next-cursor,omitempty"`
}

func setEffectorProtocol(ctx *echo.Context) {
	ctx.Response().Header().Set(types.EffectorProtocolHeader, types.EffectorProtocolVersion)
}

// effectorError maps the effector service's errors to responses.
func (h *EffectorAgentHandler) effectorError(ctx *echo.Context, what string, err error) error {
	var verr *effector.ValidationError
	var merr *effector.MalformedError
	switch {
	case errors.As(err, &merr):
		return ctx.JSON(http.StatusBadRequest, api.Error{Errors: merr.Fields})
	case errors.As(err, &verr):
		return ctx.JSON(http.StatusUnprocessableEntity, api.Error{Errors: verr.Fields})
	case errors.Is(err, effector.ErrBaseURLMismatch), errors.Is(err, effector.ErrStaleGeneration):
		return ctx.JSON(http.StatusConflict, api.NewError(err))
	case errors.Is(err, agentcfg.ErrInstanceLimit):
		return ctx.JSON(http.StatusConflict, api.NewError(errors.New("the agent is at its instance cap: every counted instance is fresh")))
	case errors.Is(err, effector.ErrNoActions):
		return ctx.JSON(http.StatusForbidden, api.NewError(err))
	case errors.Is(err, effector.ErrEffectNotFound):
		return ctx.JSON(http.StatusNotFound, api.NotFoundCustomMsg("effect not found"))
	case errors.Is(err, effector.ErrAgentNotFound):
		// Deleted after the request authenticated: as for any request of a deleted agent.
		return ctx.JSON(http.StatusUnauthorized, api.NewError(err))
	}
	h.sugar.Errorw("Effector: "+what, "error", err)
	return ctx.JSON(http.StatusInternalServerError, api.InternalServerError())
}

// RegisterInstance godoc
//
//	@Summary		Register an instance's effector actions
//	@Description	An agent instance registers its effector actions and its base URL. The actions are stored (and the agent instance upserted) even when the base URL differs from the one the admin set, which answers 409. Idempotent: the same body returns the same revision. The response carries the delivery keys. A NUL character is dropped from the version and descriptions; anywhere else in an action (params schema or defaults included) it is a 400. Invalid UTF-8 or an unpaired surrogate escape in the params schema is stored as U+FFFD. 401 when the agent was deleted meanwhile. Agent JWT only.
//	@Tags			Effectors
//	@Accept			json
//	@Produce		json
//	@Param			instanceId	path		string						true	"Agent instance ID"
//	@Param			body		body		types.EffectorRegistration	true	"Registration"
//	@Success		200			{object}	handler.GenericDataResponse[types.EffectorRegistrationResult]
//	@Failure		400			{object}	api.Error
//	@Failure		401			{object}	api.Error
//	@Failure		403			{object}	api.Error
//	@Failure		409			{object}	api.Error
//	@Failure		422			{object}	api.Error
//	@Failure		500			{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/agent/instances/{instanceId}/effector [put]
func (h *EffectorAgentHandler) RegisterInstance(ctx *echo.Context) error {
	setEffectorProtocol(ctx)
	auth := agentAuthFrom(ctx)
	if auth == nil {
		return ctx.JSON(http.StatusUnauthorized, api.NewError(errors.New("agent authentication required")))
	}
	instanceID, err := uuid.Parse(ctx.Param("instanceId"))
	if err != nil {
		return ctx.JSON(http.StatusBadRequest, api.InvalidUUID())
	}
	var body types.EffectorRegistration
	if err := ctx.Bind(&body); err != nil {
		return ctx.JSON(http.StatusBadRequest, api.NewError(err))
	}
	var credentialID *uuid.UUID
	if auth.Key != nil && auth.Key.ID != nil {
		id := *auth.Key.ID
		credentialID = &id
	}
	res, err := h.svc.Register(ctx.Request().Context(), *auth.Agent.ID, credentialID, instanceID, body)
	if err != nil {
		return h.effectorError(ctx, "register", err)
	}
	return ctx.JSON(http.StatusOK, GenericDataResponse[types.EffectorRegistrationResult]{Data: *res})
}

// ListEffects godoc
//
//	@Summary		List the effects the agent holds
//	@Description	One page of the calling agent's held effects (wire-interface.md "What the agent holds"), ordered by ID, with documents built now. Pass meta.next-cursor as cursor for the next page. Agent JWT only; 403 until the agent registered effector actions.
//	@Tags			Effectors
//	@Produce		json
//	@Param			plugin	query		string	false	"Only effects of this effector plugin's actions (printable UTF-8, otherwise a 422)"
//	@Param			state	query		string	false	"Only effects whose documents show this state: active, finished, inactive (pending included) or occurred; any other value is a 422"
//	@Param			cursor	query		string	false	"Cursor from the previous page"
//	@Success		200		{object}	handler.GenericDataListResponse[types.Effect]
//	@Failure		401		{object}	api.Error
//	@Failure		403		{object}	api.Error
//	@Failure		422		{object}	api.Error
//	@Failure		500		{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/agent/effects [get]
func (h *EffectorAgentHandler) ListEffects(ctx *echo.Context) error {
	setEffectorProtocol(ctx)
	auth := agentAuthFrom(ctx)
	if auth == nil {
		return ctx.JSON(http.StatusUnauthorized, api.NewError(errors.New("agent authentication required")))
	}
	list, next, err := h.svc.ListEffects(ctx.Request().Context(), *auth.Agent.ID, ctx.QueryParam("plugin"), ctx.QueryParam("state"), ctx.QueryParam("cursor"), 0)
	if err != nil {
		return h.effectorError(ctx, "list effects", err)
	}
	resp := GenericDataListResponse[types.Effect]{Data: list}
	if next != "" {
		resp.Meta = effectsListMeta{NextCursor: next}
	}
	return ctx.JSON(http.StatusOK, resp)
}

// GetEffect godoc
//
//	@Summary		Get one of the agent's effects
//	@Description	One effect at its current generation, as delivered. 404 when the agent doesn't own it. Agent JWT only.
//	@Tags			Effectors
//	@Produce		json
//	@Param			id	path		string	true	"Effect ID"
//	@Success		200	{object}	handler.GenericDataResponse[types.Effect]
//	@Failure		400	{object}	api.Error
//	@Failure		401	{object}	api.Error
//	@Failure		403	{object}	api.Error
//	@Failure		404	{object}	api.Error
//	@Failure		500	{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/agent/effects/{id} [get]
func (h *EffectorAgentHandler) GetEffect(ctx *echo.Context) error {
	setEffectorProtocol(ctx)
	auth := agentAuthFrom(ctx)
	if auth == nil {
		return ctx.JSON(http.StatusUnauthorized, api.NewError(errors.New("agent authentication required")))
	}
	id, err := uuid.Parse(ctx.Param("id"))
	if err != nil {
		return ctx.JSON(http.StatusNotFound, api.NotFoundCustomMsg("effect not found"))
	}
	effect, err := h.svc.GetEffect(ctx.Request().Context(), *auth.Agent.ID, id)
	if err != nil {
		return h.effectorError(ctx, "get effect", err)
	}
	return ctx.JSON(http.StatusOK, GenericDataResponse[types.Effect]{Data: *effect})
}

// ReportStatus godoc
//
//	@Summary		Report an effect's applied status
//	@Description	Status and message are replaced, refs merged key by key (null removes a key), links replaced when present. 409 for a generation lower than one already reported; 404 when the agent doesn't own the effect; 422 for an unknown status or a generation that doesn't exist; 400 for a NUL character in refs or an observed-at outside the years 1 to 9999 in UTC. An observed-at more than 5 minutes ahead of the API's clock is ignored (applied-at is the time of the report). A link without a rel or an https href is dropped and the stored message says how many were. A NUL character is dropped from the message and from links' rel and title. Agent JWT only.
//	@Tags			Effectors
//	@Accept			json
//	@Param			id		path	string						true	"Effect ID"
//	@Param			body	body	types.EffectStatusReport	true	"Status report"
//	@Success		204		"No Content"
//	@Failure		400		{object}	api.Error
//	@Failure		401		{object}	api.Error
//	@Failure		403		{object}	api.Error
//	@Failure		404		{object}	api.Error
//	@Failure		409		{object}	api.Error
//	@Failure		422		{object}	api.Error
//	@Failure		500		{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/agent/effects/{id}/status [put]
func (h *EffectorAgentHandler) ReportStatus(ctx *echo.Context) error {
	setEffectorProtocol(ctx)
	auth := agentAuthFrom(ctx)
	if auth == nil {
		return ctx.JSON(http.StatusUnauthorized, api.NewError(errors.New("agent authentication required")))
	}
	id, err := uuid.Parse(ctx.Param("id"))
	if err != nil {
		return ctx.JSON(http.StatusNotFound, api.NotFoundCustomMsg("effect not found"))
	}
	var body types.EffectStatusReport
	if err := ctx.Bind(&body); err != nil {
		return ctx.JSON(http.StatusBadRequest, api.NewError(err))
	}
	if err := h.svc.ReportStatus(ctx.Request().Context(), *auth.Agent.ID, id, body); err != nil {
		return h.effectorError(ctx, "report status", err)
	}
	return ctx.NoContent(http.StatusNoContent)
}
