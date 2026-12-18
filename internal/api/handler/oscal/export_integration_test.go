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

// exportPaths maps each OSCAL model key to the route group its export hangs off.
var exportPaths = map[string]string{
	"catalog":                       "catalogs",
	"profile":                       "profiles",
	"component-definition":          "component-definitions",
	"system-security-plan":          "system-security-plans",
	"assessment-plan":               "assessment-plans",
	"assessment-results":            "assessment-results",
	"plan-of-action-and-milestones": "plan-of-action-and-milestones",
}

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

			code, body := suite.export(server, exportPaths[model], sourceUUID, "")
			suite.Require().Equal(http.StatusOK, code, string(body))
			var exported map[string]struct {
				UUID string `json:"uuid"`
			}
			suite.Require().NoError(json.Unmarshal(body, &exported))
			suite.Len(exported, 1, "only the model key at the top")
			suite.Contains(exported, model)
			suite.Equal(sourceUUID, exported[model].UUID)

			code, _ = suite.export(server, exportPaths[model], sourceUUID, "format=oscal")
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
	for _, path := range exportPaths {
		code, body := suite.export(server, path, uuid.New().String(), "")
		suite.Equal(http.StatusNotFound, code, path)
		suite.JSONEq(`{"errors":{"body":"resource not found"}}`, string(body), path)
		code, body = suite.export(server, path, "not-a-uuid", "")
		suite.Equal(http.StatusBadRequest, code, path)
		suite.JSONEq(`{"errors":{"body":"invalid UUID"}}`, string(body), path)
	}
}

// TestExportReturnsInvalidDocuments: until exports are always valid, an invalid one is still a 200
// with the document. The FedRAMP low profile exports invalid today: an import with no excluded
// controls comes back as "exclude-controls": [] (minItems 1).
func (suite *ImportApiIntegrationSuite) TestExportReturnsInvalidDocuments() {
	server := suite.newServer()
	for _, fixture := range []string{"sp800_53_catalog.json", "profile_fedramp_low.json"} {
		raw, err := os.ReadFile("../../../../testdata/" + fixture)
		suite.Require().NoError(err)
		result, code := suite.importDocument(server, fixture, string(raw))
		suite.Require().Equal(http.StatusOK, code)
		suite.Require().True(result.Success, result.Message)
	}

	const profileUUID = "512149a6-7f04-4c01-bb1b-78eafd6a950d" // profile_fedramp_low.json
	code, body := suite.export(server, "profiles", profileUUID, "")
	suite.Require().Equal(http.StatusOK, code, string(body))
	report, err := ccfoscal.Validate(body)
	suite.Require().NoError(err)
	suite.False(report.Valid(), "the fixture must still export invalid for this test to mean anything")
}
