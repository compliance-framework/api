//go:build integration

package oscal

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"

	"github.com/google/uuid"
	"github.com/labstack/echo/v5"

	"github.com/compliance-framework/api/internal/api"
	ccfoscal "github.com/compliance-framework/api/internal/oscal"
)

// export calls GET /api/oscal/<path>/<id>/export with an optional raw query, and returns
// the status and the raw body.
func (suite *ImportApiIntegrationSuite) export(server *api.Server, path, id, query string) (int, []byte) {
	target := fmt.Sprintf("/api/oscal/%s/%s/export", path, id)
	if query != "" {
		target += "?" + query
	}
	req := httptest.NewRequest(http.MethodGet, target, nil)
	token, err := suite.GetAuthToken()
	suite.Require().NoError(err)
	req.Header.Set(echo.HeaderAuthorization, fmt.Sprintf("Bearer %s", *token))
	rec := httptest.NewRecorder()
	server.E().ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

// TestExportReturnsTheDocumentUnderItsModelKey: for one fixture of each model, an imported
// document exports as {"<model>": {...}} with the same UUID, and nothing else at the top.
func (suite *ImportApiIntegrationSuite) TestExportReturnsTheDocumentUnderItsModelKey() {
	server := suite.newServer()

	// The catalog goes first: the profile fixture imports it.
	for _, fixture := range []string{
		"sp800_53_catalog.json",
		"profile_fedramp_low.json",
		"sp800-53-component.json",
		"goodread_ssp.json",
		"goodread_ap.json",
		"goodread_ar.json",
		"goodread_poam.json",
	} {
		suite.Run(fixture, func() {
			raw, err := os.ReadFile("../../../../testdata/" + fixture)
			suite.Require().NoError(err)
			var source map[string]struct {
				UUID string `json:"uuid"`
			}
			suite.Require().NoError(json.Unmarshal(raw, &source))
			suite.Require().Len(source, 1)
			var model, sourceUUID string
			for model = range source {
				sourceUUID = source[model].UUID
			}

			result, code := suite.importDocument(server, fixture, string(raw))
			suite.Require().Equal(http.StatusOK, code)
			suite.Require().True(result.Success, result.Message)

			code, body := suite.export(server, modelPaths[model], sourceUUID, "")
			suite.Require().Equal(http.StatusOK, code, string(body))
			var exported map[string]struct {
				UUID string `json:"uuid"`
			}
			suite.Require().NoError(json.Unmarshal(body, &exported))
			suite.Len(exported, 1, "only the model key at the top")
			suite.Contains(exported, model)
			suite.Equal(sourceUUID, exported[model].UUID)

			code, _ = suite.export(server, modelPaths[model], sourceUUID, "format=oscal")
			suite.Equal(http.StatusOK, code, "format=oscal is the default, said out loud")
		})
	}
}

// TestExportRejectsUnknownFormat: a format other than oscal is a 400 naming the supported one.
func (suite *ImportApiIntegrationSuite) TestExportRejectsUnknownFormat() {
	server := suite.newServer()
	catalogUUID := uuid.New().String()
	result, code := suite.importDocument(server, "catalog.json", catalogDocument(catalogUUID, ""))
	suite.Require().Equal(http.StatusOK, code)
	suite.Require().True(result.Success, result.Message)

	code, body := suite.export(server, "catalogs", catalogUUID, "format=csv")
	suite.Equal(http.StatusBadRequest, code)
	suite.Contains(string(body), `unsupported export format \"csv\"`)
}

// TestExportMissingOrInvalidID: an unknown UUID is a 404, and an id that isn't a UUID a 400, both with
// the generic bodies rather than the database's error text.
func (suite *ImportApiIntegrationSuite) TestExportMissingOrInvalidID() {
	server := suite.newServer()
	for _, path := range modelPaths {
		code, body := suite.export(server, path, uuid.New().String(), "")
		suite.Equal(http.StatusNotFound, code, path)
		suite.JSONEq(`{"errors":{"body":"resource not found"}}`, string(body), path)
		code, body = suite.export(server, path, "not-a-uuid", "")
		suite.Equal(http.StatusBadRequest, code, path)
		suite.JSONEq(`{"errors":{"body":"invalid UUID"}}`, string(body), path)
	}
}

// TestExportRefusesInvalidDocuments: a document that would export invalid is a 422 listing
// what the schema rejects, as import reports it, and not the document. fedramp_ssp.json is
// invalid in its source: a diagram prop's ns is "ccf", which is not a URI.
func (suite *ImportApiIntegrationSuite) TestExportRefusesInvalidDocuments() {
	server := suite.newServer()
	raw, err := os.ReadFile("../../../../testdata/fedramp_ssp.json")
	suite.Require().NoError(err)
	result, code := suite.importDocument(server, "fedramp_ssp.json", string(raw))
	suite.Require().Equal(http.StatusOK, code, result.Message)
	suite.Require().True(result.Success, result.Message)
	suite.Require().NotZero(result.ProblemCount, "the fixture must import with problems for this test to mean anything")

	var source struct {
		SSP struct {
			UUID string `json:"uuid"`
		} `json:"system-security-plan"`
	}
	suite.Require().NoError(json.Unmarshal(raw, &source))

	code, body := suite.export(server, "system-security-plans", source.SSP.UUID, "")
	suite.Require().Equal(http.StatusUnprocessableEntity, code, string(body))
	var refused ExportProblemsResponse
	suite.Require().NoError(json.Unmarshal(body, &refused))
	suite.Contains(refused.Errors["body"], "not valid OSCAL 1.1.3")
	suite.NotZero(refused.ProblemCount)
	suite.Len(refused.Problems, refused.ProblemCount)
	pointers := make([]string, len(refused.Problems))
	for i, p := range refused.Problems {
		pointers[i] = p.Pointer
		suite.NotEmpty(p.Message, p.Pointer)
	}
	suite.Contains(pointers, "/system-security-plan/system-characteristics/authorization-boundary/diagrams/0/props/0/ns")
}

// TestExportFillsInWhatCCFOwns: the export always claims the OSCAL version CCF writes,
// whatever the stored document says, and gives a document with no metadata.version the
// default one. Both are set straight in the database here, as older rows and documents
// created without a version have them.
func (suite *ImportApiIntegrationSuite) TestExportFillsInWhatCCFOwns() {
	server := suite.newServer()
	catalogUUID := uuid.New().String()
	result, code := suite.importDocument(server, "catalog.json", catalogDocument(catalogUUID, ""))
	suite.Require().Equal(http.StatusOK, code, result.Message)
	suite.Require().True(result.Success, result.Message)
	update := suite.DB.Exec(
		`UPDATE metadata SET version = '', oscal_version = '1.2.3' WHERE parent_id = ?`, catalogUUID)
	suite.Require().NoError(update.Error)
	suite.Require().EqualValues(1, update.RowsAffected, "the catalog's metadata row")

	code, body := suite.export(server, "catalogs", catalogUUID, "")
	suite.Require().Equal(http.StatusOK, code, string(body))
	var exported struct {
		Catalog struct {
			Metadata struct {
				Version      string `json:"version"`
				OscalVersion string `json:"oscal-version"`
			} `json:"metadata"`
		} `json:"catalog"`
	}
	suite.Require().NoError(json.Unmarshal(body, &exported))
	suite.Equal(ccfoscal.SchemaVersion, exported.Catalog.Metadata.OscalVersion)
	suite.Equal(defaultDocumentVersion, exported.Catalog.Metadata.Version)
}
