package oscal

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"github.com/labstack/echo/v5"
	"go.uber.org/zap"
	"gorm.io/gorm"

	"github.com/compliance-framework/api/internal/api"
	ccfoscal "github.com/compliance-framework/api/internal/oscal"
)

// exportFormatOSCAL is the only export format so far: the document as OSCAL 1.1.3 JSON,
// under its model key, the shape an import takes.
const exportFormatOSCAL = "oscal"

// defaultDocumentVersion is the metadata.version an export writes when the document has
// none. OSCAL requires one, and not every create form asks for it.
const defaultDocumentVersion = "0.1"

// ExportProblemsResponse is the 422 body for a document that can't be exported as valid
// OSCAL. Problems lists what the schema rejects (at most ccfoscal.MaxProblems), as import
// reports them; ProblemCount is the total, which is more than len(Problems) when capped.
type ExportProblemsResponse struct {
	api.Error
	Problems     []ccfoscal.Problem `json:"problems"`
	ProblemCount int                `json:"problem_count"`
}

// exportDocument answers GET /oscal/<type>/:id/export. It checks the id and the format,
// loads the document with load, and writes it without the data wrapper /full has.
//
// CCF fills in only what it owns: oscal-version is always the version CCF reads and
// writes, and an empty metadata.version gets defaultDocumentVersion. The document is then
// validated against the OSCAL schema, and an invalid one is refused with a 422 listing
// its problems, so an export is always valid OSCAL.
func exportDocument(ctx *echo.Context, sugar *zap.SugaredLogger, load func(uuid.UUID) (*oscalTypes_1_1_3.OscalModels, error)) error {
	idParam := ctx.Param("id")
	id, err := uuid.Parse(idParam)
	if err != nil {
		return ctx.JSON(http.StatusBadRequest, api.InvalidUUID())
	}
	if format := ctx.QueryParam("format"); format != "" && format != exportFormatOSCAL {
		return ctx.JSON(http.StatusBadRequest, api.NewError(
			fmt.Errorf("unsupported export format %q; supported: %s", format, exportFormatOSCAL)))
	}

	document, err := load(id)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ctx.JSON(http.StatusNotFound, api.NotFound())
		}
		sugar.Errorw("Failed to load document for export", "path", ctx.Path(), "id", idParam, "error", err)
		return ctx.JSON(http.StatusInternalServerError, api.InternalServerError())
	}

	if metadata := documentMetadata(document); metadata != nil {
		metadata.OscalVersion = ccfoscal.SchemaVersion
		if metadata.Version == "" {
			metadata.Version = defaultDocumentVersion
		}
	}

	raw, err := json.Marshal(document)
	if err != nil {
		sugar.Errorw("Failed to encode document for export", "path", ctx.Path(), "id", idParam, "error", err)
		return ctx.JSON(http.StatusInternalServerError, api.InternalServerError())
	}

	report, err := ccfoscal.Validate(raw)
	if err != nil {
		sugar.Errorw("Could not validate exported document", "path", ctx.Path(), "id", idParam, "error", err)
		return ctx.JSON(http.StatusInternalServerError, api.InternalServerError())
	}
	if !report.Valid() {
		return ctx.JSON(http.StatusUnprocessableEntity, ExportProblemsResponse{
			Error: api.NewError(fmt.Errorf("the document is not valid OSCAL %s: %d problem(s)",
				ccfoscal.SchemaVersion, report.Total)),
			Problems:     report.Problems,
			ProblemCount: report.Total,
		})
	}
	return ctx.Blob(http.StatusOK, echo.MIMEApplicationJSON, raw)
}

// documentMetadata returns the metadata of the one model document holds, or nil.
func documentMetadata(document *oscalTypes_1_1_3.OscalModels) *oscalTypes_1_1_3.Metadata {
	switch {
	case document.Catalog != nil:
		return &document.Catalog.Metadata
	case document.Profile != nil:
		return &document.Profile.Metadata
	case document.ComponentDefinition != nil:
		return &document.ComponentDefinition.Metadata
	case document.SystemSecurityPlan != nil:
		return &document.SystemSecurityPlan.Metadata
	case document.AssessmentPlan != nil:
		return &document.AssessmentPlan.Metadata
	case document.AssessmentResults != nil:
		return &document.AssessmentResults.Metadata
	case document.PlanOfActionAndMilestones != nil:
		return &document.PlanOfActionAndMilestones.Metadata
	}
	return nil
}
