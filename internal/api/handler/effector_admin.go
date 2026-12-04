package handler

import (
	"errors"
	"net/http"

	"github.com/compliance-framework/api/internal/api"
	"github.com/compliance-framework/api/internal/service/effector"
	"github.com/google/uuid"
	"github.com/labstack/echo/v5"
	"go.uber.org/zap"
)

// EffectorAdminHandler serves an agent's effector side for admins: its base URL, status,
// instances, effector actions and the rule actions using them.
type EffectorAdminHandler struct {
	sugar *zap.SugaredLogger
	svc   *effector.Service
}

// NewEffectorAdminHandler builds the handler.
func NewEffectorAdminHandler(sugar *zap.SugaredLogger, svc *effector.Service) *EffectorAdminHandler {
	return &EffectorAdminHandler{sugar: sugar, svc: svc}
}

// Register mounts the routes on the /admin/agents group: reads with readGuard (agent:read),
// changes with adminGuard (admin:manage).
func (h *EffectorAdminHandler) Register(g *echo.Group, readGuard, adminGuard echo.MiddlewareFunc) {
	g.GET("/:id/effector", h.Get, readGuard)
	g.PUT("/:id/effector", h.Put, adminGuard)
	g.POST("/:id/effector/resync", h.Resync, adminGuard)
}

type agentEffectorRequest struct {
	// BaseURL is the agent's base URL; deliveries go to {base-url}/v1/webhook. https only
	// unless CCF_EFFECTOR_ALLOW_INSECURE_WEBHOOKS.
	BaseURL string `json:"base-url"`
}

func (h *EffectorAdminHandler) fail(ctx *echo.Context, what string, err error) error {
	var verr *effector.ValidationError
	switch {
	case errors.As(err, &verr):
		return ctx.JSON(http.StatusUnprocessableEntity, api.Error{Errors: verr.Fields})
	case errors.Is(err, effector.ErrAgentNotFound):
		return ctx.JSON(http.StatusNotFound, api.NotFoundCustomMsg("agent not found"))
	}
	h.sugar.Errorw("Agent effector: "+what, "error", err)
	return ctx.JSON(http.StatusInternalServerError, api.InternalServerError())
}

// Get godoc
//
//	@Summary		Get an agent's effector side
//	@Description	The agent's base URL and webhook status (not-set, pending-verify, ready, failing), its registered instances, its effector actions (as the most recently seen instance registered them), the rule actions using it, the last 24 hours of deliveries and the delivery keys.
//	@Tags			Agents
//	@Produce		json
//	@Param			id	path		string	true	"Agent ID"
//	@Success		200	{object}	handler.GenericDataResponse[effector.AgentEffectorView]
//	@Failure		400	{object}	api.Error
//	@Failure		401	{object}	api.Error
//	@Failure		403	{object}	api.Error
//	@Failure		404	{object}	api.Error
//	@Failure		500	{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/admin/agents/{id}/effector [get]
func (h *EffectorAdminHandler) Get(ctx *echo.Context) error {
	id, err := uuid.Parse(ctx.Param("id"))
	if err != nil {
		return ctx.JSON(http.StatusBadRequest, api.InvalidUUID())
	}
	view, err := h.svc.View(ctx.Request().Context(), id)
	if err != nil {
		return h.fail(ctx, "view", err)
	}
	return ctx.JSON(http.StatusOK, GenericDataResponse[effector.AgentEffectorView]{Data: *view})
}

// Put godoc
//
//	@Summary		Set an agent's effector base URL
//	@Description	Sets where the API delivers the agent's effects ({base-url}/v1/webhook). https only, unless the API runs with CCF_EFFECTOR_ALLOW_INSECURE_WEBHOOKS. The URL is normalized (scheme and host lowercased, default port and trailing slash removed; no query or fragment). A new or changed URL resets the agent to pending-verify and sends effector.verify.
//	@Tags			Agents
//	@Accept			json
//	@Produce		json
//	@Param			id		path		string							true	"Agent ID"
//	@Param			body	body		handler.agentEffectorRequest	true	"Base URL"
//	@Success		200		{object}	handler.GenericDataResponse[effector.AgentEffectorView]
//	@Failure		400		{object}	api.Error
//	@Failure		401		{object}	api.Error
//	@Failure		403		{object}	api.Error
//	@Failure		404		{object}	api.Error
//	@Failure		422		{object}	api.Error
//	@Failure		500		{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/admin/agents/{id}/effector [put]
func (h *EffectorAdminHandler) Put(ctx *echo.Context) error {
	id, err := uuid.Parse(ctx.Param("id"))
	if err != nil {
		return ctx.JSON(http.StatusBadRequest, api.InvalidUUID())
	}
	var req agentEffectorRequest
	if err := ctx.Bind(&req); err != nil {
		return ctx.JSON(http.StatusBadRequest, api.NewError(err))
	}
	view, err := h.svc.SetBaseURL(ctx.Request().Context(), id, req.BaseURL)
	if err != nil {
		return h.fail(ctx, "set base URL", err)
	}
	return ctx.JSON(http.StatusOK, GenericDataResponse[effector.AgentEffectorView]{Data: *view})
}

// Resync godoc
//
//	@Summary		Resync an agent's effects
//	@Description	Asks the agent to fetch every effect again: its next heartbeat is answered with resync.
//	@Tags			Agents
//	@Param			id	path	string	true	"Agent ID"
//	@Success		202	"Accepted"
//	@Failure		400	{object}	api.Error
//	@Failure		401	{object}	api.Error
//	@Failure		403	{object}	api.Error
//	@Failure		404	{object}	api.Error
//	@Failure		500	{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/admin/agents/{id}/effector/resync [post]
func (h *EffectorAdminHandler) Resync(ctx *echo.Context) error {
	id, err := uuid.Parse(ctx.Param("id"))
	if err != nil {
		return ctx.JSON(http.StatusBadRequest, api.InvalidUUID())
	}
	if err := h.svc.RequestResync(ctx.Request().Context(), id); err != nil {
		return h.fail(ctx, "resync", err)
	}
	return ctx.NoContent(http.StatusAccepted)
}
