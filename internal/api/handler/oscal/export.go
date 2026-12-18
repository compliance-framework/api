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

// exportDocument answers GET /oscal/<type>/:id/export. It checks the id and the format,
// loads the document with load, and writes it as it is, without the data wrapper /full has.
//
// The document is validated against the OSCAL schema. An invalid one is still returned
// for now, and its problem pointers are logged.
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

	raw, err := json.Marshal(document)
	if err != nil {
		sugar.Errorw("Failed to encode document for export", "path", ctx.Path(), "id", idParam, "error", err)
		return ctx.JSON(http.StatusInternalServerError, api.InternalServerError())
	}

	report, err := ccfoscal.Validate(raw)
	if err != nil {
		sugar.Errorw("Could not validate exported document", "path", ctx.Path(), "id", idParam, "error", err)
	} else if !report.Valid() {
		pointers := make([]string, len(report.Problems))
		for i, p := range report.Problems {
			pointers[i] = p.Pointer
		}
		sugar.Warnw("Exported document is not valid OSCAL", "path", ctx.Path(), "id", idParam,
			"problemCount", report.Total, "pointers", pointers)
	}
	return ctx.Blob(http.StatusOK, echo.MIMEApplicationJSON, raw)
}
