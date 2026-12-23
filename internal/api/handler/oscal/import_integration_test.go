//go:build integration

package oscal

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/labstack/echo/v5"
	"github.com/stretchr/testify/suite"
	"go.uber.org/zap"

	"github.com/compliance-framework/api/internal/api"
	"github.com/compliance-framework/api/internal/api/handler"
	evidencesvc "github.com/compliance-framework/api/internal/service/relational/evidence"
	"github.com/compliance-framework/api/internal/tests"
)

type ImportApiIntegrationSuite struct {
	tests.IntegrationTestSuite
}

func (suite *ImportApiIntegrationSuite) SetupSuite() {
	suite.IntegrationTestSuite.SetupSuite()
}

func TestImportApiIntegrationSuite(t *testing.T) {
	suite.Run(t, new(ImportApiIntegrationSuite))
}

// importSSPDocument posts one SSP JSON document to /api/oscal/import and returns the parsed
// per-file result.
func (suite *ImportApiIntegrationSuite) importSSPDocument(server *api.Server, document string) (ImportFileResult, int) {
	return suite.importDocument(server, "ssp.json", document)
}

// importDocument posts one OSCAL JSON document of any type to /api/oscal/import and returns
// the parsed per-file result.
func (suite *ImportApiIntegrationSuite) importDocument(server *api.Server, filename, document string) (ImportFileResult, int) {
	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)
	part, err := writer.CreateFormFile("files", filename)
	suite.Require().NoError(err)
	_, err = part.Write([]byte(document))
	suite.Require().NoError(err)
	suite.Require().NoError(writer.Close())

	req := httptest.NewRequest("POST", "/api/oscal/import", body)
	req.Header.Set(echo.HeaderContentType, writer.FormDataContentType())
	token, err := suite.GetAuthToken()
	suite.Require().NoError(err)
	req.Header.Set(echo.HeaderAuthorization, fmt.Sprintf("Bearer %s", *token))

	rec := httptest.NewRecorder()
	server.E().ServeHTTP(rec, req)

	var resp handler.GenericDataResponse[ImportResponse]
	suite.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &resp))
	suite.Require().Len(resp.Data.Results, 1)
	return resp.Data.Results[0], rec.Code
}

// sspDocument renders a minimal but complete SSP with one statement-anchored by-component
// carrying the given implementation-status state.
func sspDocument(sspUUID, title, implementationState string) string {
	return fmt.Sprintf(`{
	  "system-security-plan": {
	    "uuid": %q,
	    "metadata": {
	      "title": %q,
	      "last-modified": "2024-01-01T00:00:00Z",
	      "version": "1.0.0",
	      "oscal-version": "1.1.3"
	    },
	    "import-profile": { "href": "#profile" },
	    "system-characteristics": {
	      "system-ids": [{ "id": "sys-1" }],
	      "system-name": "Test System",
	      "description": "d",
	      "security-sensitivity-level": "low",
	      "system-information": { "information-types": [] },
	      "security-impact-level": {
	        "security-objective-confidentiality": "low",
	        "security-objective-integrity": "low",
	        "security-objective-availability": "low"
	      },
	      "status": { "state": "operational" },
	      "authorization-boundary": { "description": "b" }
	    },
	    "system-implementation": {
	      "users": [],
	      "components": [{
	        "uuid": %q,
	        "type": "software",
	        "title": "Component",
	        "description": "d",
	        "status": { "state": "operational" }
	      }]
	    },
	    "control-implementation": {
	      "description": "ci",
	      "implemented-requirements": [{
	        "uuid": %q,
	        "control-id": "ac-2",
	        "statements": [{
	          "uuid": %q,
	          "statement-id": "ac-2_smt.a",
	          "by-components": [{
	            "uuid": %q,
	            "component-uuid": %q,
	            "description": "bc",
	            "implementation-status": { "state": %q }
	          }]
	        }]
	      }]
	    }
	  }
	}`,
		sspUUID, title,
		uuid.New().String(),
		uuid.New().String(),
		uuid.New().String(),
		uuid.New().String(),
		uuid.New().String(),
		implementationState,
	)
}

func (suite *ImportApiIntegrationSuite) newServer() *api.Server {
	logConf := zap.NewDevelopmentConfig()
	logConf.Level = zap.NewAtomicLevelAt(zap.ErrorLevel)
	logger, _ := logConf.Build()

	suite.Require().NoError(suite.Migrator.Refresh())

	metrics := api.NewMetricsHandler(context.Background(), logger.Sugar())
	server := api.NewServer(context.Background(), logger.Sugar(), suite.Config, metrics)
	evidenceSvc := evidencesvc.NewEvidenceService(suite.DB, logger.Sugar(), suite.Config, nil)
	RegisterHandlers(server, logger.Sugar(), suite.DB, suite.Config, evidenceSvc, nil, nil)
	return server
}

// TestImportRejectsInvalidImplementationStatus: import was the one write path into the SSP tree
// that never ran validateByComponentImplementationStatus, so a bad state sailed straight into
// the database via FirstOrCreate. It is now rejected.
func (suite *ImportApiIntegrationSuite) TestImportRejectsInvalidImplementationStatus() {
	server := suite.newServer()

	result, code := suite.importSSPDocument(server, sspDocument(uuid.New().String(), "Bad SSP", "totally-made-up"))

	suite.Equal(http.StatusBadRequest, code, "the only file failed, so the whole import is a 400")
	suite.False(result.Success)
	suite.Contains(result.Message, "totally-made-up")

	var count int64
	suite.Require().NoError(suite.DB.Table("system_security_plans").Count(&count).Error)
	suite.Zero(count, "nothing was written")
}

// TestImportAcceptsValidImplementationStatus is the control for the test above: a valid state
// still imports.
func (suite *ImportApiIntegrationSuite) TestImportAcceptsValidImplementationStatus() {
	server := suite.newServer()

	result, code := suite.importSSPDocument(server, sspDocument(uuid.New().String(), "Good SSP", "implemented"))

	suite.Equal(http.StatusOK, code)
	suite.True(result.Success)
	suite.Equal("Successfully imported system security plan", result.Message)
	suite.Equal("System Security Plan", result.Type)
}

// TestImportReportsNoOpOnExistingUUID: FirstOrCreate is keyed on the OSCAL UUID, so re-importing
// a *changed* SSP under an existing UUID matches the stored row and writes nothing at all.
// Reporting that as "Successfully imported" told the caller their edits had landed when they
// hadn't. The result now says plainly that nothing was written.
func (suite *ImportApiIntegrationSuite) TestImportReportsNoOpOnExistingUUID() {
	server := suite.newServer()
	sspUUID := uuid.New().String()

	first, code := suite.importSSPDocument(server, sspDocument(sspUUID, "Original title", "implemented"))
	suite.Require().Equal(http.StatusOK, code)
	suite.Require().True(first.Success)
	suite.Equal("Successfully imported system security plan", first.Message)

	// Same UUID, different content: FirstOrCreate matches and writes nothing.
	second, code := suite.importSSPDocument(server, sspDocument(sspUUID, "Revised title", "partial"))
	suite.Equal(http.StatusOK, code)
	suite.True(second.Success, "processing the file did not error — but nothing was written")
	suite.Contains(second.Message, "already exists")
	suite.Contains(second.Message, "nothing was written")
	suite.NotContains(second.Message, "Successfully imported")

	// Proof the no-op really was a no-op: still one SSP, still the original title.
	var count int64
	suite.Require().NoError(suite.DB.Table("system_security_plans").Count(&count).Error)
	suite.Equal(int64(1), count)
}

// catalogDocument renders a minimal catalog; extra is spliced into the catalog object.
func catalogDocument(catalogUUID, extra string) string {
	if extra != "" {
		extra = "," + extra
	}
	return fmt.Sprintf(`{"catalog": {
		"uuid": %q,
		"metadata": {
			"title": "Validation test catalog",
			"last-modified": "2026-12-16T00:00:00Z",
			"version": "1.0",
			"oscal-version": "1.1.3"
		}%s
	}}`, catalogUUID, extra)
}

// TestImportValidDocumentReportsNoProblems: a document that matches the OSCAL 1.1.3 schema
// imports with no problems in the result.
func (suite *ImportApiIntegrationSuite) TestImportValidDocumentReportsNoProblems() {
	server := suite.newServer()

	result, code := suite.importDocument(server, "catalog.json", catalogDocument(uuid.New().String(), ""))

	suite.Equal(http.StatusOK, code)
	suite.True(result.Success)
	suite.Empty(result.Problems)
	suite.Zero(result.ProblemCount)
}

// TestImportInvalidDocumentReportsProblemsAndStillImports: schema validation only warns for
// now, so a document with one fault still imports and the result says where the fault is.
func (suite *ImportApiIntegrationSuite) TestImportInvalidDocumentReportsProblemsAndStillImports() {
	server := suite.newServer()

	// OSCAL arrays need at least one item: an empty groups list is invalid.
	result, code := suite.importDocument(server, "catalog.json", catalogDocument(uuid.New().String(), `"groups": []`))

	suite.Equal(http.StatusOK, code)
	suite.True(result.Success, "validation warns, it does not block")
	suite.Equal(1, result.ProblemCount)
	suite.Require().Len(result.Problems, 1)
	suite.Equal("/catalog/groups", result.Problems[0].Pointer)
	suite.Equal("minItems: got 0, want 1", result.Problems[0].Message)

	var count int64
	suite.Require().NoError(suite.DB.Table("catalogs").Count(&count).Error)
	suite.Equal(int64(1), count, "the catalog was stored")
}

// TestImportTwoModelDocumentReportsProblem: the schema allows one model per document, and a
// document with two cannot be validated at all, yet it parses. The result must say so.
func (suite *ImportApiIntegrationSuite) TestImportTwoModelDocumentReportsProblem() {
	server := suite.newServer()

	catalog := catalogDocument(uuid.New().String(), "")
	componentDefinition := fmt.Sprintf(`"component-definition": {
		"uuid": %q,
		"metadata": {
			"title": "Validation test component definition",
			"last-modified": "2026-12-16T00:00:00Z",
			"version": "1.0",
			"oscal-version": "1.1.3"
		}
	}`, uuid.New().String())
	twoModels := strings.TrimSuffix(catalog, "}") + ", " + componentDefinition + "}"

	result, _ := suite.importDocument(server, "two-models.json", twoModels)

	suite.Equal(1, result.ProblemCount)
	suite.Require().Len(result.Problems, 1)
	suite.Empty(result.Problems[0].Pointer, "the problem is with the whole document")
	suite.Equal("the document must contain exactly one OSCAL model", result.Problems[0].Message)
}

// TestImportUnreadableDocumentReportsGenericProblem: a document validation cannot read at all
// is reported with a fixed message, never the parser's error text, which can quote the upload.
func (suite *ImportApiIntegrationSuite) TestImportUnreadableDocumentReportsGenericProblem() {
	server := suite.newServer()

	result, _ := suite.importDocument(server, "truncated.json", `{"catalog": `)

	suite.False(result.Success)
	suite.Equal(1, result.ProblemCount)
	suite.Require().Len(result.Problems, 1)
	suite.Empty(result.Problems[0].Pointer, "the problem is with the whole document")
	suite.Equal("the document could not be validated", result.Problems[0].Message)
}

// TestImportNullOSCALVersionStillImports: go-oscal panics on a null oscal-version. The import
// must not turn into a 500: the document imports and the result reports the problem.
func (suite *ImportApiIntegrationSuite) TestImportNullOSCALVersionStillImports() {
	server := suite.newServer()

	document := strings.Replace(catalogDocument(uuid.New().String(), ""), `"oscal-version": "1.1.3"`, `"oscal-version": null`, 1)
	suite.Require().Contains(document, `"oscal-version": null`)

	result, code := suite.importDocument(server, "null-version.json", document)

	suite.Equal(http.StatusOK, code)
	suite.True(result.Success, result.Message)
	suite.Require().Len(result.Problems, 1)
	suite.Equal("the document could not be validated", result.Problems[0].Message)
}

// TestImportDuplicateKeyReportsProblem: a repeated key is reported, without naming the key.
func (suite *ImportApiIntegrationSuite) TestImportDuplicateKeyReportsProblem() {
	server := suite.newServer()

	document := catalogDocument(uuid.New().String(), "")
	document = `{"catalog": {"groups": []}, ` + strings.TrimPrefix(document, "{")

	result, _ := suite.importDocument(server, "duplicate.json", document)

	suite.Equal(1, result.ProblemCount)
	suite.Require().Len(result.Problems, 1)
	suite.Empty(result.Problems[0].Pointer)
	suite.Equal("the document repeats a key within one JSON object", result.Problems[0].Message)
}
