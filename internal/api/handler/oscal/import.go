package oscal

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"

	"github.com/compliance-framework/api/internal/api"
	"github.com/compliance-framework/api/internal/api/handler"
	"github.com/compliance-framework/api/internal/api/middleware"
	"github.com/compliance-framework/api/internal/authz"
	ccfoscal "github.com/compliance-framework/api/internal/oscal"
	"github.com/compliance-framework/api/internal/service/relational"
	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"github.com/labstack/echo/v5"
	"go.uber.org/zap"
	"gorm.io/gorm"
)

type ImportHandler struct {
	sugar *zap.SugaredLogger
	db    *gorm.DB
}

func NewImportHandler(l *zap.SugaredLogger, db *gorm.DB) *ImportHandler {
	return &ImportHandler{
		sugar: l,
		db:    db,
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
	// Problems lists the document's OSCAL schema violations (at most
	// ccfoscal.MaxProblems), or one problem with an empty pointer when the
	// document could not be validated at all. They do not stop the import yet.
	Problems []ccfoscal.Problem `json:"problems,omitempty"`
	// ProblemCount is the total number of violations, which is more than
	// len(Problems) when the list was capped.
	ProblemCount int `json:"problem_count,omitempty"`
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
//	@Description	Import multiple OSCAL JSON files (catalogs, profiles, SSPs, etc.)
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

// validateSSPByComponentImplementationStatuses runs the same implementation-status validation
// every by-component write path performs over an SSP's whole control-implementation tree, at
// both anchoring levels. Import bypassed it entirely: POST /api/oscal/import unmarshals the
// document and hands it straight to FirstOrCreate, so an invalid state (anything outside
// implemented/partial/planned/alternative/not-applicable) sailed in and poisoned the tree.
func validateSSPByComponentImplementationStatuses(ssp *relational.SystemSecurityPlan) error {
	for i := range ssp.ControlImplementation.ImplementedRequirements {
		requirement := &ssp.ControlImplementation.ImplementedRequirements[i]

		for j := range requirement.ByComponents {
			if err := validateByComponentImplementationStatus(&requirement.ByComponents[j]); err != nil {
				return fmt.Errorf("control %q: %w", requirement.ControlId, err)
			}
		}

		for j := range requirement.Statements {
			statement := &requirement.Statements[j]
			for k := range statement.ByComponents {
				if err := validateByComponentImplementationStatus(&statement.ByComponents[k]); err != nil {
					return fmt.Errorf("control %q statement %q: %w", requirement.ControlId, statement.StatementId, err)
				}
			}
		}
	}
	return nil
}

// validateDocument checks the raw document against the OSCAL schema and
// records any problems on the result. It only reports: the import goes ahead
// either way, so existing imports keep working while content is fixed.
func (h *ImportHandler) validateDocument(result *ImportFileResult, data []byte) {
	report, err := ccfoscal.Validate(data)
	if err != nil {
		// Not every document validation refuses also fails to parse: one with
		// two models (catalog and profile) parses and imports both. Report it,
		// in words for the uploader: err can quote the document or name
		// validator internals, so it goes neither in the response nor the log.
		message := "the document could not be validated"
		for _, known := range []error{ccfoscal.ErrNotOneModel, ccfoscal.ErrDuplicateKey} {
			if errors.Is(err, known) {
				message = known.Error()
			}
		}
		result.Problems = []ccfoscal.Problem{{Pointer: "", Message: message}}
		result.ProblemCount = 1
		h.sugar.Warnw("OSCAL schema validation could not run; importing anyway",
			"file", result.Filename, "reason", message)
		return
	}
	if report.Valid() {
		return
	}
	result.Problems = report.Problems
	result.ProblemCount = report.Total
	// Log where the problems are, not the messages: a message can quote the
	// rejected value, and the logs should not carry uploaded content. The
	// caller gets the full messages in the response.
	pointers := make([]string, len(report.Problems))
	for i, p := range report.Problems {
		pointers[i] = p.Pointer
	}
	h.sugar.Warnw("OSCAL document does not match the schema; importing anyway",
		"file", result.Filename,
		"schemaVersion", ccfoscal.SchemaVersion,
		"problemCount", report.Total,
		"pointers", pointers)
}

func (h *ImportHandler) processOSCALFile(fileHeader *multipart.FileHeader) ImportFileResult {
	result := ImportFileResult{
		Filename: fileHeader.Filename,
		Success:  false,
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

	h.validateDocument(&result, data)

	input := &struct {
		ComponentDefinition       *oscalTypes_1_1_3.ComponentDefinition       `json:"component-definition"`
		Catalog                   *oscalTypes_1_1_3.Catalog                   `json:"catalog"`
		SystemSecurityPlan        *oscalTypes_1_1_3.SystemSecurityPlan        `json:"system-security-plan"`
		AssessmentPlan            *oscalTypes_1_1_3.AssessmentPlan            `json:"assessment-plan"`
		AssessmentResult          *oscalTypes_1_1_3.AssessmentResults         `json:"assessment-results"`
		Profile                   *oscalTypes_1_1_3.Profile                   `json:"profile"`
		PlanOfActionAndMilestones *oscalTypes_1_1_3.PlanOfActionAndMilestones `json:"plan-of-action-and-milestones"`
	}{}

	if err := json.Unmarshal(data, input); err != nil {
		result.Message = fmt.Sprintf("Failed to parse JSON: %v", err)
		return result
	}

	imported := false

	if input.Catalog != nil {
		def := &relational.Catalog{}
		def.UnmarshalOscal(*input.Catalog)
		out := h.db.FirstOrCreate(def)
		if out.Error != nil {
			result.Message = fmt.Sprintf("Failed to import catalog: %v", out.Error)
			return result
		}
		result.Type = "Catalog"
		result.Title = def.Metadata.Title
		result.Success = true
		result.Message = "Successfully imported catalog"
		imported = true
	}

	if input.ComponentDefinition != nil {
		def := &relational.ComponentDefinition{}
		def.UnmarshalOscal(*input.ComponentDefinition)
		out := h.db.FirstOrCreate(def)
		if out.Error != nil {
			result.Message = fmt.Sprintf("Failed to import component definition: %v", out.Error)
			return result
		}
		result.Type = "Component Definition"
		result.Title = def.Metadata.Title
		result.Success = true
		result.Message = "Successfully imported component definition"
		imported = true
	}

	if input.SystemSecurityPlan != nil {
		def := &relational.SystemSecurityPlan{}
		def.UnmarshalOscal(*input.SystemSecurityPlan)

		// Import is the one write path into the SSP tree that never went through
		// validateByComponentImplementationStatus, so a bad implementation-status could be
		// imported straight into the tree and only blow up later, at read time. Reject it
		// here instead.
		if err := validateSSPByComponentImplementationStatuses(def); err != nil {
			result.Message = fmt.Sprintf("Failed to import system security plan: %v", err)
			return result
		}

		out := h.db.FirstOrCreate(def)
		if out.Error != nil {
			result.Message = fmt.Sprintf("Failed to import system security plan: %v", out.Error)
			return result
		}
		result.Type = "System Security Plan"
		result.Title = def.Metadata.Title
		result.Success = true
		// FirstOrCreate is keyed on the OSCAL UUID, so re-importing a changed SSP under an
		// existing UUID matches the stored row and writes nothing at all. Reporting that as
		// "Successfully imported" told the caller their edits had landed when they hadn't.
		// This path still reports Success (the file was processed and no error occurred —
		// flipping it would turn an idempotent re-import into a 400), but says plainly that
		// nothing was written. A real merge/diff import is its own piece of work.
		if out.RowsAffected == 0 {
			result.Message = fmt.Sprintf(
				"System security plan %s already exists; nothing was written (import does not merge into an existing UUID)",
				input.SystemSecurityPlan.UUID)
		} else {
			result.Message = "Successfully imported system security plan"
		}
		imported = true
	}

	if input.AssessmentPlan != nil {
		def := &relational.AssessmentPlan{}
		def.UnmarshalOscal(*input.AssessmentPlan)
		out := h.db.FirstOrCreate(def)
		if out.Error != nil {
			result.Message = fmt.Sprintf("Failed to import assessment plan: %v", out.Error)
			return result
		}
		result.Type = "Assessment Plan"
		result.Title = def.Metadata.Title
		result.Success = true
		result.Message = "Successfully imported assessment plan"
		imported = true
	}

	if input.AssessmentResult != nil {
		def := &relational.AssessmentResult{}
		def.UnmarshalOscal(*input.AssessmentResult)
		out := h.db.FirstOrCreate(def)
		if out.Error != nil {
			result.Message = fmt.Sprintf("Failed to import assessment result: %v", out.Error)
			return result
		}
		result.Type = "Assessment Result"
		result.Title = def.Metadata.Title
		result.Success = true
		result.Message = "Successfully imported assessment result"
		imported = true
	}

	if input.Profile != nil {
		def := &relational.Profile{}
		def.UnmarshalOscal(*input.Profile)
		out := h.db.FirstOrCreate(def)
		if out.Error != nil {
			result.Message = fmt.Sprintf("Failed to import profile: %v", out.Error)
			return result
		}

		// Sync ProfileControl pivot table
		_, err := SyncProfileControls(h.db, uuid.MustParse(input.Profile.UUID))
		if err != nil {
			result.Message = fmt.Sprintf("Failed to sync profile controls: %v", err)
			return result
		}

		result.Type = "Profile"
		result.Title = def.Metadata.Title
		result.Success = true
		result.Message = "Successfully imported profile"
		imported = true
	}

	if input.PlanOfActionAndMilestones != nil {
		def := &relational.PlanOfActionAndMilestones{}
		def.UnmarshalOscal(*input.PlanOfActionAndMilestones)
		out := h.db.FirstOrCreate(def)
		if out.Error != nil {
			result.Message = fmt.Sprintf("Failed to import POA&M: %v", out.Error)
			return result
		}
		result.Type = "Plan of Action and Milestones"
		result.Title = def.Metadata.Title
		result.Success = true
		result.Message = "Successfully imported POA&M"
		imported = true
	}

	if !imported {
		// Try to detect what type of document this is
		var rawDoc map[string]interface{}
		if err := json.Unmarshal(data, &rawDoc); err == nil {
			for key := range rawDoc {
				result.Message = fmt.Sprintf("Unsupported OSCAL document type: %s", key)
				return result
			}
		}
		result.Message = "Failed to detect OSCAL document type"
	}

	return result
}
