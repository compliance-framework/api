package oscal

import (
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"strings"

	"github.com/compliance-framework/api/internal/api"
	"github.com/compliance-framework/api/internal/api/handler"
	"github.com/compliance-framework/api/internal/api/middleware"
	"github.com/compliance-framework/api/internal/authz"
	"github.com/compliance-framework/api/internal/oscal/importer"
	"github.com/google/uuid"
	"github.com/labstack/echo/v5"
	"go.uber.org/zap"
	"gorm.io/gorm"
)

type ImportHandler struct {
	sugar    *zap.SugaredLogger
	importer *importer.Importer
}

// NewImportHandler serves POST /api/oscal/import. validationMode is
// CCF_OSCAL_IMPORT_VALIDATION; domainEvents records, with an imported SSP, that its
// components changed (config.EffectorDomainEvents).
func NewImportHandler(l *zap.SugaredLogger, db *gorm.DB, validationMode string, domainEvents bool) *ImportHandler {
	return &ImportHandler{
		sugar: l,
		importer: importer.New(db, importer.Options{
			Validation: validationMode,
			// Re-importing a stored UUID writes nothing, as this route always has.
			Existing:     importer.KeepExisting,
			DomainEvents: domainEvents,
			SyncProfileControls: func(db *gorm.DB, id uuid.UUID) error {
				_, err := SyncProfileControls(db, id)
				return err
			},
			Logger: l,
		}),
	}
}

func (h *ImportHandler) Register(api *echo.Group, guard middleware.ResourceGuard) {
	api.POST("", h.ImportOSCAL, guard.Do(authz.ActionExecute))
}

type ImportFileResult struct {
	Filename string `json:"filename"`
	Success  bool   `json:"success"`
	Message  string `json:"message"`
	Type     string `json:"type,omitempty"`
	Title    string `json:"title,omitempty"`
	// Problems are the ways the file fails OSCAL 1.1.3 schema validation (at most 100),
	// each a JSON pointer into the file and a message. With
	// CCF_OSCAL_IMPORT_VALIDATION=warn a file with problems still imports; with enforce
	// it fails.
	Problems []api.DocumentProblem `json:"problems"`
}

type ImportResponse struct {
	TotalFiles      int                `json:"total_files"`
	SuccessfulCount int                `json:"successful_count"`
	FailedCount     int                `json:"failed_count"`
	Results         []ImportFileResult `json:"results"`
}

// ImportOSCAL godoc
//
//	@Summary		Import OSCAL files
//	@Description	Import multiple OSCAL JSON files (catalogs, profiles, SSPs, etc.). Each file is validated against the OSCAL 1.1.3 schema and its result lists the problems found. With CCF_OSCAL_IMPORT_VALIDATION=warn (the default) a file with problems still imports; with enforce it fails. A UUID that is already stored is left as it is.
//	@Tags			OSCAL
//	@Accept			multipart/form-data
//	@Produce		json
//	@Param			files	formData	file	true	"OSCAL JSON files to import"
//	@Success		200		{object}	handler.GenericDataResponse[ImportResponse]
//	@Failure		400		{object}	api.Error
//	@Failure		500		{object}	api.Error
//	@Router			/oscal/import [post]
func (h *ImportHandler) ImportOSCAL(ctx *echo.Context) error {
	form, err := ctx.MultipartForm()
	if err != nil {
		h.sugar.Errorw("Failed to parse multipart form", "error", err)
		return ctx.JSON(http.StatusBadRequest, api.NewError(fmt.Errorf("failed to parse multipart form: %w", err)))
	}

	files := form.File["files"]
	if len(files) == 0 {
		return ctx.JSON(http.StatusBadRequest, api.NewError(fmt.Errorf("no files provided")))
	}

	response := ImportResponse{
		TotalFiles: len(files),
		Results:    make([]ImportFileResult, 0, len(files)),
	}

	for _, fileHeader := range files {
		result := h.processOSCALFile(fileHeader)
		response.Results = append(response.Results, result)
		if result.Success {
			response.SuccessfulCount++
		} else {
			response.FailedCount++
		}
	}

	statusCode := http.StatusOK
	if response.SuccessfulCount == 0 {
		statusCode = http.StatusBadRequest
	}

	return ctx.JSON(statusCode, handler.GenericDataResponse[ImportResponse]{Data: response})
}

func (h *ImportHandler) processOSCALFile(fileHeader *multipart.FileHeader) ImportFileResult {
	result := ImportFileResult{
		Filename: fileHeader.Filename,
		Problems: []api.DocumentProblem{},
	}

	file, err := fileHeader.Open()
	if err != nil {
		result.Message = fmt.Sprintf("Failed to open file: %v", err)
		return result
	}
	defer func() {
		if err := file.Close(); err != nil {
			h.sugar.Errorw("Failed to close file", "error", err)
		}
	}()

	data, err := io.ReadAll(file)
	if err != nil {
		result.Message = fmt.Sprintf("Failed to read file: %v", err)
		return result
	}

	res, err := h.importer.Import(data)
	result.Type, result.Title = res.Type, res.Title
	for _, p := range res.Problems {
		result.Problems = append(result.Problems, api.DocumentProblem{Pointer: p.Pointer, Message: p.Message})
	}
	if err != nil {
		// Only faults in the document are described to the caller; CCF's own failures are
		// logged.
		var unsupported *importer.UnsupportedError
		switch {
		case errors.As(err, &unsupported):
			result.Message = capitalizeFirst(err.Error())
		case res.Type != "":
			result.Message = fmt.Sprintf("Failed to import %s: %s", strings.ToLower(res.Type), importer.ClientMessage(err))
		default:
			result.Message = "Failed to import: " + importer.ClientMessage(err)
		}
		h.sugar.Warnw("OSCAL import failed", "file", fileHeader.Filename, "type", res.Type, "error", err)
		return result
	}
	result.Success = true
	result.Message = res.Message()
	return result
}

func capitalizeFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
