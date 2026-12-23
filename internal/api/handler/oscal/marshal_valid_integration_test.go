//go:build integration

package oscal

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"

	"github.com/labstack/echo/v5"

	"github.com/compliance-framework/api/internal/api"
	ccfoscal "github.com/compliance-framework/api/internal/oscal"
)

// modelPaths maps each OSCAL model key to its route group under /api/oscal.
var modelPaths = map[string]string{
	"catalog":                       "catalogs",
	"profile":                       "profiles",
	"component-definition":          "component-definitions",
	"system-security-plan":          "system-security-plans",
	"assessment-plan":               "assessment-plans",
	"assessment-results":            "assessment-results",
	"plan-of-action-and-milestones": "plan-of-action-and-milestones",
}

// validFixtures are the fixtures in testdata/ that are valid OSCAL 1.1.3, in an order where
// each one's imports are already in: the catalog before the profiles that import it.
// fedramp_ssp.json and sp800_53_component_definition_sample.json are left out because
// they are invalid themselves. profile_fedramp_moderate.json is valid, but its import fails:
// its back-matter points the import at a catalog resource CCF can't resolve, a known
// import bug with its own fix.
var validFixtures = []string{
	"sp800_53_catalog.json",
	"basic-catalog.json",
	"profile_fedramp_low.json",
	"profile_fedramp_low_impact_saas.json",
	"profile_fedramp_high.json",
	"sp800-53-component.json",
	"sp800-53-component-aws.json",
	"aws.json",
	"django.json",
	"goodread_ssp.json",
	"ent_logging_ssp.json",
	"goodread_ap.json",
	"fedramp_ap.json",
	"goodread_ar.json",
	"fedramp_ar.json",
	"goodread_poam.json",
	"fedramp_poam.json",
}

// fullDocument reads GET /api/oscal/<path>/<id>/full and puts the document back under its
// model key, the shape the schema validates.
func (suite *ImportApiIntegrationSuite) fullDocument(server *api.Server, model, id string) []byte {
	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/oscal/%s/%s/full", modelPaths[model], id), nil)
	token, err := suite.GetAuthToken()
	suite.Require().NoError(err)
	req.Header.Set(echo.HeaderAuthorization, fmt.Sprintf("Bearer %s", *token))
	rec := httptest.NewRecorder()
	server.E().ServeHTTP(rec, req)
	suite.Require().Equal(http.StatusOK, rec.Code, rec.Body.String())

	var full struct {
		Data json.RawMessage `json:"data"`
	}
	suite.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &full))
	document, err := json.Marshal(map[string]json.RawMessage{model: full.Data})
	suite.Require().NoError(err)
	return document
}

// TestValidImportsMarshalValid: every valid fixture, once imported, marshals back as valid
// OSCAL 1.1.3. This is what an export writes, so CCF must not add schema problems of its own.
func (suite *ImportApiIntegrationSuite) TestValidImportsMarshalValid() {
	server := suite.newServer()
	for _, fixture := range validFixtures {
		suite.Run(fixture, func() {
			raw, err := os.ReadFile("../../../../testdata/" + fixture)
			suite.Require().NoError(err)
			var source map[string]struct {
				UUID string `json:"uuid"`
			}
			suite.Require().NoError(json.Unmarshal(raw, &source))
			suite.Require().Len(source, 1)
			var model string
			for model = range source {
			}

			result, code := suite.importDocument(server, fixture, string(raw))
			suite.Require().Equal(http.StatusOK, code, result.Message)
			suite.Require().True(result.Success, result.Message)

			report, err := ccfoscal.Validate(suite.fullDocument(server, model, source[model].UUID))
			suite.Require().NoError(err)
			for _, p := range report.Problems {
				suite.Failf("CCF made the document invalid", "%s: %s", p.Pointer, p.Message)
			}
		})
	}
}
