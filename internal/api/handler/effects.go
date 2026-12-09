package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/compliance-framework/api/internal/api"
	"github.com/compliance-framework/api/internal/api/middleware"
	"github.com/compliance-framework/api/internal/config"
	"github.com/compliance-framework/api/internal/service"
	"github.com/compliance-framework/api/internal/service/effector"
	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
	"github.com/labstack/echo/v5"
	"go.uber.org/zap"
	"gorm.io/gorm"
)

// EffectsHandler serves effects, their history and deliveries (rule:read).
type EffectsHandler struct {
	sugar      *zap.SugaredLogger
	db         *gorm.DB
	webBaseURL string
	jobs       effector.Jobs
}

// NewEffectsHandler builds the handler.
func NewEffectsHandler(sugar *zap.SugaredLogger, db *gorm.DB, cfg *config.Config) *EffectsHandler {
	h := &EffectsHandler{sugar: sugar, db: db}
	if cfg != nil {
		h.webBaseURL = strings.TrimRight(cfg.WebBaseURL, "/")
	}
	return h
}

// WithJobs lets the handler enqueue redeliveries.
func (h *EffectsHandler) WithJobs(jobs effector.Jobs) *EffectsHandler {
	h.jobs = jobs
	return h
}

// Register mounts /effects/{id}, /subjects, /changes, /history, /deliveries and /redeliver.
func (h *EffectsHandler) Register(g *echo.Group, ruleGuard middleware.ResourceGuard) {
	g.GET("/:id", h.Get, ruleGuard.Read())
	g.GET("/:id/subjects", h.Subjects, ruleGuard.Read())
	g.GET("/:id/changes", h.Changes, ruleGuard.Read())
	g.POST("/:id/redeliver", h.Redeliver, ruleGuard.Update())
	g.GET("/:id/history", h.History, ruleGuard.Read())
	g.GET("/:id/deliveries", h.Deliveries, ruleGuard.Read())
}

// RegisterRuleEffects mounts GET /rules/{id}/effects on the rules group.
func (h *EffectsHandler) RegisterRuleEffects(g *echo.Group, ruleGuard middleware.ResourceGuard) {
	g.GET("/:id/effects", h.ListForRule, ruleGuard.Read())
}

type effectAppliedResponse struct {
	// Generation is the generation the agent last reported (not necessarily applied
	// successfully: see status).
	Generation int64 `json:"generation"`
	// Status is the status the agent last reported for that generation (not necessarily
	// applied successfully): in-progress, waiting, applied, failed, dismissed, or unknown when
	// deliveries gave up.
	Status  string             `json:"status"`
	Message string             `json:"message,omitempty"`
	Links   []types.EffectLink `json:"links,omitempty"`
	Refs    map[string]any     `json:"refs,omitempty"`
	At      *time.Time         `json:"at,omitempty"`
}

type effectDeliveryFailedResponse struct {
	Generation int64     `json:"generation"`
	At         time.Time `json:"at"`
	Reason     string    `json:"reason"`
}

type effectSubjectResponse struct {
	ID           uuid.UUID  `json:"id"`
	MatchedSince time.Time  `json:"matched-since"`
	EnteredAt    *time.Time `json:"entered-at,omitempty"`
}

type effectResponse struct {
	ID             uuid.UUID `json:"id"`
	RuleID         uuid.UUID `json:"rule-id"`
	RuleActionID   uuid.UUID `json:"rule-action-id"`
	Agent          uuid.UUID `json:"agent"`
	EffectorAction string    `json:"effector-action"`
	Target         string    `json:"target"`
	// State is pending (inside for/delay), active, finished or inactive.
	State        string     `json:"state"`
	Generation   int64      `json:"generation"`
	Transition   string     `json:"transition,omitempty"`
	RepeatCount  int        `json:"repeat-count"`
	ActiveSince  *time.Time `json:"active-since,omitempty"`
	LastRepeatAt *time.Time `json:"last-repeat-at,omitempty"`
	// Applied is what the agent last reported: the generation and status it last reported
	// (not necessarily applied successfully).
	Applied *effectAppliedResponse `json:"applied,omitempty"`
	// DeliveryFailed: a generation's delivery failed for good: retries ran out after 24h, or
	// the agent answered without taking it and a retry wouldn't change that (401, 421
	// wrong-recipient, 400, 413, 422, 431, or any other answer but 2xx, 409, 403, 410, 429
	// and 5xx; the reason quotes its answer). The agent applies it when it next fetches its
	// effects (at its next start), or when a person re-sends it.
	DeliveryFailed *effectDeliveryFailedResponse `json:"delivery-failed,omitempty"`
	// Held: the agent still holds this effect: it is in the set `GET /agent/effects` returns,
	// until a final report for the current generation.
	Held bool `json:"held"`
	// Subjects are the effect's first 100 subjects, oldest match first; GET
	// /effects/{id}/subjects pages through them all.
	Subjects []effectSubjectResponse `json:"subjects"`
	// SubjectsTotal counts all the effect's subjects, listed or not.
	SubjectsTotal int64     `json:"subjects-total"`
	CreatedAt     time.Time `json:"created-at"`
	UpdatedAt     time.Time `json:"updated-at"`
	// Document is the effect document as it would be delivered now (GET one only), except
	// that its trigger carries only the entered subjects among those listed in subjects, and
	// the first 100 entered and left subjects of its changes.
	Document *types.EffectorWebhook `json:"document,omitempty"`
	// DocumentSubjectsOmitted counts the entered subjects the document leaves out (GET one only).
	DocumentSubjectsOmitted int64 `json:"document-subjects-omitted,omitempty"`
	// DocumentChangesTotal counts all the entered and left subjects of the document's changes,
	// listed or not (GET one only); GET /effects/{id}/changes pages through them.
	DocumentChangesTotal *effectChangesTotalResponse `json:"document-changes-total,omitempty"`
}

type effectChangesTotalResponse struct {
	Entered int64 `json:"entered"`
	Left    int64 `json:"left"`
}

type effectChangeResponse struct {
	// ID is the subject's ID.
	ID string `json:"id"`
	// Change is entered or left.
	Change string `json:"change"`
}

type effectHistoryResponse struct {
	Generation int64  `json:"generation"`
	Transition string `json:"transition"`
	State      string `json:"state"`
	// Entered and Left are the first 100 subjects (by ID) that entered or left with this
	// generation; GET /effects/{id}/changes?generation= pages through them all.
	Entered []string `json:"entered"`
	Left    []string `json:"left"`
	// EnteredTotal and LeftTotal count them all, listed or not.
	EnteredTotal int64     `json:"entered-total"`
	LeftTotal    int64     `json:"left-total"`
	RepeatCount  int       `json:"repeat-count"`
	At           time.Time `json:"at"`
}

type effectDeliveryResponse struct {
	Generation int64     `json:"generation"`
	WebhookID  string    `json:"webhook-id"`
	Attempt    int       `json:"attempt"`
	StatusCode *int      `json:"status-code,omitempty"`
	Error      *string   `json:"error,omitempty"`
	At         time.Time `json:"at"`
}

func renderEffect(e effectors.Effect, subjects []effectors.EffectSubject) effectResponse {
	out := effectResponse{
		ID: e.ID, RuleID: e.RuleID, RuleActionID: e.RuleActionID, Agent: e.AgentID,
		EffectorAction: e.EffectorAction, Target: e.TargetIdentity, State: e.State,
		Generation: e.Generation, Transition: e.Transition, RepeatCount: e.RepeatCount,
		ActiveSince: e.ActiveSince, LastRepeatAt: e.LastRepeatAt, Held: e.Held,
		Subjects: []effectSubjectResponse{}, SubjectsTotal: int64(len(subjects)), CreatedAt: e.CreatedAt, UpdatedAt: e.UpdatedAt,
	}
	if e.AppliedGeneration != nil {
		applied := &effectAppliedResponse{Generation: *e.AppliedGeneration, At: e.AppliedAt}
		if e.AppliedStatus != nil {
			applied.Status = *e.AppliedStatus
		}
		if e.AppliedMessage != nil {
			applied.Message = *e.AppliedMessage
		}
		// The API stores links and refs itself after validating the report; like the effect
		// document, a stored value that doesn't decode is left out rather than failing the view.
		if len(e.AppliedLinks) > 0 {
			_ = json.Unmarshal(e.AppliedLinks, &applied.Links)
		}
		if len(e.AppliedRefs) > 0 {
			_ = json.Unmarshal(e.AppliedRefs, &applied.Refs)
		}
		out.Applied = applied
	}
	if e.UndeliveredGeneration != nil {
		failed := &effectDeliveryFailedResponse{Generation: *e.UndeliveredGeneration}
		if e.UndeliveredAt != nil {
			failed.At = *e.UndeliveredAt
		}
		if e.UndeliveredReason != nil {
			failed.Reason = *e.UndeliveredReason
		}
		out.DeliveryFailed = failed
	}
	for _, s := range subjects {
		out.Subjects = append(out.Subjects, effectSubjectResponse{ID: s.SubjectID, MatchedSince: s.MatchedSince, EnteredAt: s.EnteredAt})
	}
	return out
}

// firstSubjectsByEffect are the first effectSubjectsInline subjects of each effect (the order
// GET one lists them), and the count of all of each effect's subjects. Each effect's page is
// a top-N scan of idx_ccf_effect_subjects_order, whatever its number of subjects.
func (h *EffectsHandler) firstSubjectsByEffect(ctx *echo.Context, ids []uuid.UUID) (map[uuid.UUID][]effectors.EffectSubject, map[uuid.UUID]int64, error) {
	subjects, totals := map[uuid.UUID][]effectors.EffectSubject{}, map[uuid.UUID]int64{}
	if len(ids) == 0 {
		return subjects, totals, nil
	}
	db := h.db.WithContext(ctx.Request().Context())
	var rows []effectors.EffectSubject
	if err := db.Raw(`
		SELECT s.effect_id, s.subject_id, s.matched_since, s.entered_at
		FROM ccf_effects e
		CROSS JOIN LATERAL (
			SELECT effect_id, subject_id, matched_since, entered_at FROM ccf_effect_subjects
			WHERE effect_id = e.id ORDER BY matched_since, subject_id LIMIT ?
		) s
		WHERE e.id IN ?
		ORDER BY s.effect_id, s.matched_since, s.subject_id`, effectSubjectsInline, ids).Scan(&rows).Error; err != nil {
		return nil, nil, err
	}
	for _, r := range rows {
		subjects[r.EffectID] = append(subjects[r.EffectID], r)
	}
	var counts []struct {
		EffectID uuid.UUID
		N        int64
	}
	if err := db.Model(&effectors.EffectSubject{}).Select("effect_id, COUNT(*) AS n").
		Where("effect_id IN ?", ids).Group("effect_id").Scan(&counts).Error; err != nil {
		return nil, nil, err
	}
	for _, c := range counts {
		totals[c.EffectID] = c.N
	}
	return subjects, totals, nil
}

// effectSubjectsInline is how many subjects GET one effect and redeliver list.
const effectSubjectsInline = 100

// firstSubjects are the subjects GET one effect lists, and the count of all of them.
func (h *EffectsHandler) firstSubjects(ctx *echo.Context, id uuid.UUID) ([]effectors.EffectSubject, int64, error) {
	q := h.db.WithContext(ctx.Request().Context()).Model(&effectors.EffectSubject{}).Where("effect_id = ?", id)
	var total int64
	if err := q.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	var rows []effectors.EffectSubject
	if err := q.Order("matched_since, subject_id").Limit(effectSubjectsInline).Find(&rows).Error; err != nil {
		return nil, 0, err
	}
	return rows, total, nil
}

func (h *EffectsHandler) internalError(ctx *echo.Context, what string, err error) error {
	h.sugar.Errorw("Effects: "+what, "error", err)
	return ctx.JSON(http.StatusInternalServerError, api.InternalServerError())
}

// effectStates are the states a rule's effect can be in (the state filter's values).
var effectStates = []string{effectors.EffectStatePending, effectors.EffectStateActive, effectors.EffectStateFinished, effectors.EffectStateInactive}

// ListForRule godoc
//
//	@Summary		List a rule's effects
//	@Description	The effects of a rule, one per (rule action, target): pending (inside for or delay), active, finished, or inactive, each with its first 100 subjects (subjects-total counts them all; GET /effects/{id}/subjects pages through them). Most recently changed first, paginated.
//	@Tags			Rules
//	@Produce		json
//	@Param			id		path		string	true	"Rule ID"
//	@Param			state	query		string	false	"Only effects in this state: pending, active, finished or inactive (any other value is a 400)"
//	@Param			page	query		int		false	"Page number (from 1)"
//	@Param			limit	query		int		false	"Page size (default 50, max 100)"
//	@Success		200		{object}	service.ListResponse[handler.effectResponse]
//	@Failure		400		{object}	api.Error
//	@Failure		401		{object}	api.Error
//	@Failure		403		{object}	api.Error
//	@Failure		500		{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/rules/{id}/effects [get]
func (h *EffectsHandler) ListForRule(ctx *echo.Context) error {
	ruleID, err := uuid.Parse(ctx.Param("id"))
	if err != nil {
		return ctx.JSON(http.StatusBadRequest, api.InvalidUUID())
	}
	page, err := service.NewPaginationConfig().ParseParams(ctx)
	if err != nil {
		return ctx.JSON(http.StatusBadRequest, api.NewError(err))
	}
	q := h.db.WithContext(ctx.Request().Context()).Model(&effectors.Effect{}).Where("rule_id = ?", ruleID)
	if state := ctx.QueryParam("state"); state != "" {
		if !slices.Contains(effectStates, state) {
			return ctx.JSON(http.StatusBadRequest, api.NewError(fmt.Errorf("state %q must be one of %s", state, strings.Join(effectStates, ", "))))
		}
		q = q.Where("state = ?", state)
	}
	var total int64
	if err := q.Count(&total).Error; err != nil {
		return h.internalError(ctx, "count effects", err)
	}
	var list []effectors.Effect
	if err := q.Order("updated_at DESC, id").Limit(page.Limit).Offset(page.Offset).Find(&list).Error; err != nil {
		return h.internalError(ctx, "list effects", err)
	}
	ids := make([]uuid.UUID, 0, len(list))
	for _, e := range list {
		ids = append(ids, e.ID)
	}
	subjects, totals, err := h.firstSubjectsByEffect(ctx, ids)
	if err != nil {
		return h.internalError(ctx, "list effect subjects", err)
	}
	out := make([]effectResponse, 0, len(list))
	for _, e := range list {
		view := renderEffect(e, subjects[e.ID])
		view.SubjectsTotal = totals[e.ID]
		out = append(out, view)
	}
	return ctx.JSON(http.StatusOK, service.NewListResponse(out, total, page.Page, page.Limit))
}

// Get godoc
//
//	@Summary		Get an effect
//	@Description	One effect, with its first 100 subjects (subjects-total counts them all; GET /effects/{id}/subjects pages through them) and the effect document as it would be delivered now, carrying only the entered subjects among those listed (document-subjects-omitted counts the rest) and the first 100 entered and left subjects of trigger.changes (document-changes-total counts them all; GET /effects/{id}/changes pages through them).
//	@Tags			Rules
//	@Produce		json
//	@Param			id	path		string	true	"Effect ID"
//	@Success		200	{object}	handler.GenericDataResponse[handler.effectResponse]
//	@Failure		400	{object}	api.Error
//	@Failure		401	{object}	api.Error
//	@Failure		403	{object}	api.Error
//	@Failure		404	{object}	api.Error
//	@Failure		500	{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/effects/{id} [get]
func (h *EffectsHandler) Get(ctx *echo.Context) error {
	id, err := uuid.Parse(ctx.Param("id"))
	if err != nil {
		return ctx.JSON(http.StatusBadRequest, api.InvalidUUID())
	}
	subjects, total, err := h.firstSubjects(ctx, id)
	if err != nil {
		return h.internalError(ctx, "load effect subjects", err)
	}
	ids := make([]uuid.UUID, 0, len(subjects))
	for _, s := range subjects {
		ids = append(ids, s.SubjectID)
	}
	view, err := effects.LoadWebhookOf(ctx.Request().Context(), h.db, id, h.webBaseURL, ids)
	if errors.Is(err, effects.ErrEffectNotFound) {
		return ctx.JSON(http.StatusNotFound, api.NotFoundCustomMsg("effect not found"))
	}
	if err != nil {
		return h.internalError(ctx, "load effect", err)
	}
	out := renderEffect(*view.Effect, subjects)
	out.SubjectsTotal = total
	out.Document = view.Hook
	out.DocumentSubjectsOmitted = view.SubjectsOmitted
	if view.Hook.Effect != nil && view.Hook.Effect.Trigger.Changes != nil {
		out.DocumentChangesTotal = &effectChangesTotalResponse{Entered: view.EnteredTotal, Left: view.LeftTotal}
	}
	return ctx.JSON(http.StatusOK, GenericDataResponse[effectResponse]{Data: out})
}

// Subjects godoc
//
//	@Summary		List an effect's subjects
//	@Description	Every subject of an effect, oldest match first, pending ones (inside for or delay: no entered-at) included, each with the title, link and document the rule saw. Paginated.
//	@Tags			Rules
//	@Produce		json
//	@Param			id		path		string	true	"Effect ID"
//	@Param			page	query		int		false	"Page number (from 1)"
//	@Param			limit	query		int		false	"Page size (default 100, max 500)"
//	@Success		200		{object}	service.ListResponse[types.EffectSubject]
//	@Failure		400		{object}	api.Error
//	@Failure		401		{object}	api.Error
//	@Failure		403		{object}	api.Error
//	@Failure		404		{object}	api.Error
//	@Failure		500		{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/effects/{id}/subjects [get]
func (h *EffectsHandler) Subjects(ctx *echo.Context) error {
	id, err := uuid.Parse(ctx.Param("id"))
	if err != nil {
		return ctx.JSON(http.StatusBadRequest, api.InvalidUUID())
	}
	page, err := (&service.PaginationConfig{DefaultLimit: effectSubjectsInline, MaxLimit: 500}).ParseParams(ctx)
	if err != nil {
		return ctx.JSON(http.StatusBadRequest, api.NewError(err))
	}
	subjects, total, err := effects.LoadSubjects(ctx.Request().Context(), h.db, id, h.webBaseURL, page.Limit, page.Offset)
	if errors.Is(err, effects.ErrEffectNotFound) {
		return ctx.JSON(http.StatusNotFound, api.NotFoundCustomMsg("effect not found"))
	}
	if err != nil {
		return h.internalError(ctx, "load effect subjects", err)
	}
	return ctx.JSON(http.StatusOK, service.NewListResponse(subjects, total, page.Page, page.Limit))
}

// Changes godoc
//
//	@Summary		List an effect's changes
//	@Description	The subjects of an effect's changes, entered ones first, each kind by ID. Without generation: the trigger.changes of the effect document as it would be delivered now (GET /effects/{id} lists the first 100 of each kind). With generation: the subjects that entered or left with that generation of the history (kept 24 hours). Paginated.
//	@Tags			Rules
//	@Produce		json
//	@Param			id			path		string	true	"Effect ID"
//	@Param			generation	query		int		false	"A generation of the effect's history"
//	@Param			page		query		int		false	"Page number (from 1)"
//	@Param			limit		query		int		false	"Page size (default 100, max 500)"
//	@Success		200			{object}	service.ListResponse[handler.effectChangeResponse]
//	@Failure		400			{object}	api.Error
//	@Failure		401			{object}	api.Error
//	@Failure		403			{object}	api.Error
//	@Failure		404			{object}	api.Error
//	@Failure		500			{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/effects/{id}/changes [get]
func (h *EffectsHandler) Changes(ctx *echo.Context) error {
	id, err := uuid.Parse(ctx.Param("id"))
	if err != nil {
		return ctx.JSON(http.StatusBadRequest, api.InvalidUUID())
	}
	page, err := (&service.PaginationConfig{DefaultLimit: effects.ViewChangesInline, MaxLimit: 500}).ParseParams(ctx)
	if err != nil {
		return ctx.JSON(http.StatusBadRequest, api.NewError(err))
	}
	var generation *int64
	if raw := ctx.QueryParam("generation"); raw != "" {
		g, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || g < 1 {
			return ctx.JSON(http.StatusBadRequest, api.NewError(fmt.Errorf("generation %q must be a positive integer", raw)))
		}
		generation = &g
	}
	changes, total, err := effects.LoadChanges(ctx.Request().Context(), h.db, id, generation, page.Limit, page.Offset)
	switch {
	case errors.Is(err, effects.ErrEffectNotFound):
		return ctx.JSON(http.StatusNotFound, api.NotFoundCustomMsg("effect not found"))
	case errors.Is(err, effects.ErrGenerationNotFound):
		return ctx.JSON(http.StatusNotFound, api.NotFoundCustomMsg(err.Error()))
	case err != nil:
		return h.internalError(ctx, "load effect changes", err)
	}
	out := make([]effectChangeResponse, 0, len(changes))
	for _, c := range changes {
		change := "entered"
		if c.Left {
			change = "left"
		}
		out = append(out, effectChangeResponse{ID: c.ID, Change: change})
	}
	return ctx.JSON(http.StatusOK, service.NewListResponse(out, total, page.Page, page.Limit))
}

// History godoc
//
//	@Summary		Effect history
//	@Description	The generations of an effect in the last 24 hours, newest first: transition, state, and the first 100 subjects that entered and that left with each (entered-total and left-total count them all; GET /effects/{id}/changes?generation= pages through them). Paginated.
//	@Tags			Rules
//	@Produce		json
//	@Param			id		path		string	true	"Effect ID"
//	@Param			page	query		int		false	"Page number (from 1)"
//	@Param			limit	query		int		false	"Page size (default 50, max 100)"
//	@Success		200		{object}	service.ListResponse[handler.effectHistoryResponse]
//	@Failure		400		{object}	api.Error
//	@Failure		401		{object}	api.Error
//	@Failure		403		{object}	api.Error
//	@Failure		500		{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/effects/{id}/history [get]
func (h *EffectsHandler) History(ctx *echo.Context) error {
	id, err := uuid.Parse(ctx.Param("id"))
	if err != nil {
		return ctx.JSON(http.StatusBadRequest, api.InvalidUUID())
	}
	page, err := service.NewPaginationConfig().ParseParams(ctx)
	if err != nil {
		return ctx.JSON(http.StatusBadRequest, api.NewError(err))
	}
	rows, total, err := effects.LoadHistory(ctx.Request().Context(), h.db, id, page.Limit, page.Offset)
	if err != nil {
		return h.internalError(ctx, "load effect history", err)
	}
	out := make([]effectHistoryResponse, 0, len(rows))
	for _, r := range rows {
		out = append(out, effectHistoryResponse{
			Generation: r.Generation, Transition: r.Transition, State: r.State,
			Entered: nonNilStrings(r.Entered), Left: nonNilStrings(r.Left), EnteredTotal: r.EnteredTotal, LeftTotal: r.LeftTotal,
			RepeatCount: r.RepeatCount, At: r.At,
		})
	}
	return ctx.JSON(http.StatusOK, service.NewListResponse(out, total, page.Page, page.Limit))
}

// Deliveries godoc
//
//	@Summary		Effect deliveries
//	@Description	Every webhook delivery attempt for an effect in the last 24 hours.
//	@Tags			Rules
//	@Produce		json
//	@Param			id	path		string	true	"Effect ID"
//	@Success		200	{object}	handler.GenericDataListResponse[handler.effectDeliveryResponse]
//	@Failure		400	{object}	api.Error
//	@Failure		401	{object}	api.Error
//	@Failure		403	{object}	api.Error
//	@Failure		500	{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/effects/{id}/deliveries [get]
func (h *EffectsHandler) Deliveries(ctx *echo.Context) error {
	id, err := uuid.Parse(ctx.Param("id"))
	if err != nil {
		return ctx.JSON(http.StatusBadRequest, api.InvalidUUID())
	}
	var rows []effectors.EffectDelivery
	if err := h.db.WithContext(ctx.Request().Context()).Where("effect_id = ?", id).Order("at DESC, id DESC").Find(&rows).Error; err != nil {
		return h.internalError(ctx, "load effect deliveries", err)
	}
	out := make([]effectDeliveryResponse, 0, len(rows))
	for _, r := range rows {
		out = append(out, effectDeliveryResponse{Generation: r.Generation, WebhookID: r.WebhookID, Attempt: r.Attempt, StatusCode: r.StatusCode, Error: r.Error, At: r.At})
	}
	return ctx.JSON(http.StatusOK, GenericDataListResponse[effectDeliveryResponse]{Data: out})
}

// Redeliver godoc
//
//	@Summary		Redeliver an effect
//	@Description	Re-sends an effect. When its latest generation is undelivered (delivery-failed shows that generation: retries ran out, or the agent answered without taking it), that same generation is delivered again, in any state, with no new generation: this is how a lost cleared reaches the agent. Otherwise an active or finished effect is applied again: a new generation with transition redelivered and the same content, so the agent doesn't drop it as already applied; any other effect is a 409.
//	@Tags			Rules
//	@Produce		json
//	@Param			id	path		string	true	"Effect ID"
//	@Success		200	{object}	handler.GenericDataResponse[handler.effectResponse]
//	@Failure		400	{object}	api.Error
//	@Failure		401	{object}	api.Error
//	@Failure		403	{object}	api.Error
//	@Failure		404	{object}	api.Error
//	@Failure		409	{object}	api.Error
//	@Failure		500	{object}	api.Error
//	@Failure		503	{object}	api.Error
//	@Security		OAuth2Password
//	@Router			/effects/{id}/redeliver [post]
func (h *EffectsHandler) Redeliver(ctx *echo.Context) error {
	id, err := uuid.Parse(ctx.Param("id"))
	if err != nil {
		return ctx.JSON(http.StatusBadRequest, api.InvalidUUID())
	}
	if h.jobs == nil {
		return ctx.JSON(http.StatusServiceUnavailable, api.NewError(errors.New("effect deliveries are not running (effectors or the worker service are off)")))
	}
	reqCtx := ctx.Request().Context()
	out := &effects.Outcome{}
	var effect *effectors.Effect
	err = h.db.WithContext(reqCtx).Transaction(func(tx *gorm.DB) error {
		now := time.Now()
		var err error
		if effect, err = effects.NewMachine(tx, now, out).Redeliver(id); err != nil {
			return err
		}
		// The delivery is written in the same transaction as the redeliver (a new generation,
		// or the undelivered one re-sent unchanged), so it can't be lost.
		return out.Persist(tx, now)
	})
	switch {
	case errors.Is(err, effects.ErrEffectNotFound):
		return ctx.JSON(http.StatusNotFound, api.NotFoundCustomMsg("effect not found"))
	case errors.Is(err, effects.ErrNotRedeliverable):
		return ctx.JSON(http.StatusConflict, api.NewError(err))
	case err != nil:
		return h.internalError(ctx, "redeliver effect", err)
	}
	enqueued := true
	for _, d := range out.Deliveries {
		if err := h.jobs.EnqueueEffectDeliver(reqCtx, d); err != nil {
			// The outbox row stays; the dispatcher enqueues it.
			h.sugar.Warnw("Enqueuing a redelivery failed; the outbox dispatcher will", "effect_id", d.EffectID, "error", err)
			enqueued = false
		}
	}
	if enqueued {
		if err := out.Enqueued(reqCtx, h.db); err != nil {
			h.sugar.Warnw("Marking a redelivery enqueued failed", "effect_id", id, "error", err)
		}
	}
	subjects, total, err := h.firstSubjects(ctx, id)
	if err != nil {
		return h.internalError(ctx, "load effect subjects", err)
	}
	view := renderEffect(*effect, subjects)
	view.SubjectsTotal = total
	return ctx.JSON(http.StatusOK, GenericDataResponse[effectResponse]{Data: view})
}
