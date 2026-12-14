package oscal

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/google/uuid"
	"github.com/labstack/echo/v5"
	"go.uber.org/zap"
	"gorm.io/gorm"

	"github.com/compliance-framework/api/internal/api"
	"github.com/compliance-framework/api/internal/oscal/export"
	"github.com/compliance-framework/api/internal/oscal/validation"
	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
)

// CatalogDocument is the body of GET /oscal/catalogs/{id}/export: a bare OSCAL catalog
// document, without the data envelope.
type CatalogDocument struct {
	Catalog oscalTypes_1_1_3.Catalog `json:"catalog"`
}

// ProfileDocument is the body of GET /oscal/profiles/{id}/export: a bare OSCAL profile
// document, without the data envelope.
type ProfileDocument struct {
	Profile oscalTypes_1_1_3.Profile `json:"profile"`
}

// ComponentDefinitionDocument is the body of GET /oscal/component-definitions/{id}/export:
// a bare OSCAL component definition document, without the data envelope.
type ComponentDefinitionDocument struct {
	ComponentDefinition oscalTypes_1_1_3.ComponentDefinition `json:"component-definition"`
}

// SystemSecurityPlanDocument is the body of GET /oscal/system-security-plans/{id}/export: a
// bare OSCAL system security plan document, without the data envelope.
type SystemSecurityPlanDocument struct {
	SystemSecurityPlan oscalTypes_1_1_3.SystemSecurityPlan `json:"system-security-plan"`
}

// AssessmentPlanDocument is the body of GET /oscal/assessment-plans/{id}/export: a bare
// OSCAL assessment plan document, without the data envelope.
type AssessmentPlanDocument struct {
	AssessmentPlan oscalTypes_1_1_3.AssessmentPlan `json:"assessment-plan"`
}

// AssessmentResultsDocument is the body of GET /oscal/assessment-results/{id}/export: a
// bare OSCAL assessment results document, without the data envelope.
type AssessmentResultsDocument struct {
	AssessmentResults oscalTypes_1_1_3.AssessmentResults `json:"assessment-results"`
}

// PlanOfActionAndMilestonesDocument is the body of GET
// /oscal/plan-of-action-and-milestones/{id}/export: a bare OSCAL plan of action and
// milestones document, without the data envelope.
type PlanOfActionAndMilestonesDocument struct {
	PlanOfActionAndMilestones oscalTypes_1_1_3.PlanOfActionAndMilestones `json:"plan-of-action-and-milestones"`
}

type exporter func(ctx context.Context, db *gorm.DB, id uuid.UUID) ([]byte, error)

// serveExport answers an /export route. It returns the bare OSCAL document as an
// attachment, not wrapped in GenericDataResponse: the point of the route is a file other
// OSCAL tools accept. A document that fails validation is answered with a 422 that lists
// its problems, so the caller can see which stored fields break it and fix them; the
// problems are logged too. Every other failure is a 500.
func serveExport(ctx *echo.Context, sugar *zap.SugaredLogger, db *gorm.DB, typ string, run exporter) error {
	idParam := ctx.Param("id")
	id, err := uuid.Parse(idParam)
	if err != nil {
		sugar.Warnw("Invalid OSCAL export id", "type", typ, "id", idParam, "error", err)
		return ctx.JSON(http.StatusBadRequest, api.NewError(err))
	}

	doc, err := run(ctx.Request().Context(), db, id)
	if err != nil {
		var invalid *export.InvalidError
		switch {
		case errors.Is(err, export.ErrNotFound):
			return ctx.JSON(http.StatusNotFound, api.NotFound())
		case errors.As(err, &invalid):
			problems := invalid.Problems
			if len(problems) > validation.MaxProblems {
				problems = problems[:validation.MaxProblems]
			}
			logged := make([]string, len(problems))
			body := make([]api.DocumentProblem, len(problems))
			for i, p := range problems {
				logged[i] = p.String()
				body[i] = api.DocumentProblem{Pointer: p.Pointer, Message: p.Message}
			}
			sugar.Errorw("OSCAL export failed schema validation", "type", typ, "id", id, "problems", logged)
			return ctx.JSON(http.StatusUnprocessableEntity, api.InvalidDocument(invalid.Error(), body))
		default:
			sugar.Errorw("OSCAL export failed", "type", typ, "id", id, "error", err)
		}
		return ctx.JSON(http.StatusInternalServerError, api.InternalServerError())
	}

	ctx.Response().Header().Set(echo.HeaderContentDisposition, fmt.Sprintf(`attachment; filename="%s-%s.json"`, typ, id))
	return ctx.Blob(http.StatusOK, echo.MIMEApplicationJSON, doc)
}
