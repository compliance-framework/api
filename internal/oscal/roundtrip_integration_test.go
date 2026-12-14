//go:build integration

package oscal_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/labstack/echo/v5"
	"github.com/stretchr/testify/suite"
	"go.uber.org/zap"

	"github.com/compliance-framework/api/internal/api"
	"github.com/compliance-framework/api/internal/api/handler"
	oscalhandler "github.com/compliance-framework/api/internal/api/handler/oscal"
	"github.com/compliance-framework/api/internal/oscal/export"
	"github.com/compliance-framework/api/internal/oscal/validation"
	evidencesvc "github.com/compliance-framework/api/internal/service/relational/evidence"
	"github.com/compliance-framework/api/internal/tests"
)

// The round-trip suite proves the export path of docs/oscal-validation.md ("How we
// prove it"): valid documents import and export back unchanged, and documents built
// through the UI's create routes export as valid OSCAL.
func TestOSCALRoundTrip(t *testing.T) {
	suite.Run(t, new(RoundTripSuite))
}

type RoundTripSuite struct {
	tests.IntegrationTestSuite
	server *api.Server
	token  string
}

func (s *RoundTripSuite) SetupTest() {
	s.Require().NoError(s.Migrator.Refresh())
	token, err := s.GetAuthToken()
	s.Require().NoError(err)
	s.token = *token

	logger := zap.NewNop().Sugar()
	metrics := api.NewMetricsHandler(context.Background(), logger)
	s.server = api.NewServer(context.Background(), logger, s.Config, metrics)
	evidenceSvc := evidencesvc.NewEvidenceService(s.DB, logger, s.Config, nil)
	oscalhandler.RegisterHandlers(s.server, logger, s.DB, s.Config, evidenceSvc, nil, nil)
}

// fixture reads a document from the repository's testdata directory.
func (s *RoundTripSuite) fixture(name string) []byte {
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", name))
	s.Require().NoError(err)
	return b
}

func (s *RoundTripSuite) do(method, path string, body []byte, contentType string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	if contentType != "" {
		req.Header.Set(echo.HeaderContentType, contentType)
	}
	req.Header.Set(echo.HeaderAuthorization, "Bearer "+s.token)
	rec := httptest.NewRecorder()
	s.server.E().ServeHTTP(rec, req)
	return rec
}

// importDocument posts one document to POST /api/oscal/import, as the UI does, and
// returns its result.
func (s *RoundTripSuite) importDocument(name string, doc []byte) oscalhandler.ImportFileResult {
	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)
	part, err := writer.CreateFormFile("files", filepath.Base(name))
	s.Require().NoError(err)
	_, err = part.Write(doc)
	s.Require().NoError(err)
	s.Require().NoError(writer.Close())

	rec := s.do(http.MethodPost, "/api/oscal/import", body.Bytes(), writer.FormDataContentType())
	s.Require().Equal(http.StatusOK, rec.Code, rec.Body.String())
	var resp handler.GenericDataResponse[oscalhandler.ImportResponse]
	s.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &resp))
	s.Require().Len(resp.Data.Results, 1)
	s.Require().True(resp.Data.Results[0].Success, resp.Data.Results[0].Message)
	s.Require().Empty(resp.Data.Results[0].Problems, "the document imports with no problems")
	return resp.Data.Results[0]
}

// create posts a JSON body to one of the UI's create routes and expects it to succeed
// (most answer 201, some 200).
func (s *RoundTripSuite) create(path string, body string) {
	rec := s.do(http.MethodPost, path, []byte(body), echo.MIMEApplicationJSON)
	s.Require().Contains([]int{http.StatusOK, http.StatusCreated}, rec.Code, rec.Body.String())
}

// export fetches GET /api/oscal/{collection}/{id}/export, checks the response is a valid
// bare OSCAL document served as an attachment, and returns it.
func (s *RoundTripSuite) export(collection, typ, id string) []byte {
	rec := s.do(http.MethodGet, fmt.Sprintf("/api/oscal/%s/%s/export", collection, id), nil, "")
	s.Require().Equal(http.StatusOK, rec.Code, rec.Body.String())
	s.Contains(rec.Header().Get(echo.HeaderContentType), echo.MIMEApplicationJSON)
	s.Equal(fmt.Sprintf(`attachment; filename="%s-%s.json"`, typ, id), rec.Header().Get(echo.HeaderContentDisposition))

	body := rec.Body.Bytes()
	var root map[string]json.RawMessage
	s.Require().NoError(json.Unmarshal(body, &root))
	s.Require().Len(root, 1, "the body is the bare document, with no data envelope")
	s.Require().Contains(root, typ)

	problems, err := validation.Validate(body)
	s.Require().NoError(err)
	s.Require().Empty(problems)
	return body
}

// assertSameDocument compares an export with the document it came from, after the
// normalization the export applies: datetimes in UTC with microseconds (what Postgres
// keeps), and oscal-version 1.1.3. Anything else that differs was lost, changed or added.
func (s *RoundTripSuite) assertSameDocument(want, got []byte) {
	s.assertSameDocumentExcept(want, got, nil)
}

// storeLosses are the fields of a fixture that today's import doesn't store, by JSON
// pointer, with the reason. The exporter can't give them back; phase 5 of
// docs/oscal-validation.md (the shared importer) stores them. The round trip fails once one
// of them no longer differs, so the list shrinks as they are fixed.
type storeLosses map[string]string

// assertSameDocumentExcept is assertSameDocument, except that the export must differ at
// each pointer of losses, and only there.
func (s *RoundTripSuite) assertSameDocumentExcept(want, got []byte, losses storeLosses) {
	w, g := normalized(s.T(), want), normalized(s.T(), got)
	var diffs []string
	lost := map[string]bool{}
	for _, d := range diff("", w, g, nil) {
		if pointer, _, _ := strings.Cut(d, ": "); losses[pointer] != "" {
			lost[pointer] = true
			continue
		}
		diffs = append(diffs, d)
	}
	if len(diffs) > 0 {
		if len(diffs) > 25 {
			diffs = append(diffs[:25], fmt.Sprintf("... and %d more", len(diffs)-25))
		}
		s.Fail("export differs from the imported document", strings.Join(diffs, "\n"))
	}
	for pointer, why := range losses {
		s.True(lost[pointer], "%s is now stored (%s): remove it from the store losses", pointer, why)
	}
}

func normalized(t *testing.T, doc []byte) any {
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	return normalize("", v)
}

func normalize(key string, v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, child := range t {
			t[k] = normalize(k, child)
		}
	case []any:
		for i, child := range t {
			t[i] = normalize(key, child)
		}
	case string:
		if key == "oscal-version" {
			return validation.Version
		}
		if at, err := time.Parse(time.RFC3339Nano, t); err == nil {
			return at.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano)
		}
	}
	return v
}

// diff lists the JSON pointers at which two decoded documents differ.
func diff(at string, want, got any, out []string) []string {
	switch w := want.(type) {
	case map[string]any:
		g, ok := got.(map[string]any)
		if !ok {
			return append(out, fmt.Sprintf("%s: want an object, got %T", at, got))
		}
		keys := map[string]struct{}{}
		for k := range w {
			keys[k] = struct{}{}
		}
		for k := range g {
			keys[k] = struct{}{}
		}
		sorted := make([]string, 0, len(keys))
		for k := range keys {
			sorted = append(sorted, k)
		}
		sort.Strings(sorted)
		for _, k := range sorted {
			wv, inW := w[k]
			gv, inG := g[k]
			switch {
			case !inG:
				out = append(out, fmt.Sprintf("%s/%s: lost", at, k))
			case !inW:
				out = append(out, fmt.Sprintf("%s/%s: added %.120s", at, k, compact(gv)))
			default:
				out = diff(at+"/"+k, wv, gv, out)
			}
		}
	case []any:
		g, ok := got.([]any)
		if !ok {
			return append(out, fmt.Sprintf("%s: want an array, got %T", at, got))
		}
		if len(w) != len(g) {
			out = append(out, fmt.Sprintf("%s: want %d items, got %d", at, len(w), len(g)))
		}
		for i := range min(len(w), len(g)) {
			out = diff(fmt.Sprintf("%s/%d", at, i), w[i], g[i], out)
		}
	default:
		if !reflect.DeepEqual(want, got) {
			out = append(out, fmt.Sprintf("%s: want %.80s, got %.80s", at, compact(want), compact(got)))
		}
	}
	return out
}

func compact(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// rootUUID returns the uuid of a document's root object.
func rootUUID(doc []byte, typ string) string {
	var root map[string]struct {
		UUID string `json:"uuid"`
	}
	if err := json.Unmarshal(doc, &root); err != nil {
		return ""
	}
	return root[typ].UUID
}

// hasPlaceholder reports whether any prop in the document marks a placeholder.
func hasPlaceholder(doc []byte) bool {
	return bytes.Contains(doc, []byte(export.PlaceholderNS))
}

func (s *RoundTripSuite) TestCatalogRoundTrip() {
	for _, name := range []string{
		"basic-catalog.json",    // NIST oscal-content example
		"sp800_53_catalog.json", // NIST SP 800-53 rev5: controls nested in controls, 10 MB
		"oscal/NIST_CSF_v2.0_catalog.json",
		// Synthetic: siblings at every level (groups, controls, enhancements, resources)
		// are listed in neither id nor uuid order, so the export has to return rows in
		// the order they were imported.
		"oscal/insert_order_catalog.json",
		"oscal/DO-178C_partial_catalog.json",
		"oscal/generic_demo_security_catalog.json",
	} {
		s.Run(name, func() {
			// Each fixture starts from an empty database: roles are stored by id across
			// documents, so two fixtures defining the same role id would collide.
			s.SetupTest()
			doc := s.fixture(name)
			problems, err := validation.Validate(doc)
			s.Require().NoError(err)
			s.Require().Empty(problems, "the fixture must be valid OSCAL 1.1.3")

			s.importDocument(name, doc)
			s.assertSameDocument(doc, s.export("catalogs", export.TypeCatalog, rootUUID(doc, export.TypeCatalog)))
		})
	}
}

// TestCatalogDraft builds a catalog through the routes the UI uses and checks it exports
// as a valid document, nested by parent, with no placeholders: a catalog needs none.
func (s *RoundTripSuite) TestCatalogDraft() {
	id := uuid.NewString()
	base := "/api/oscal/catalogs/" + id
	s.create("/api/oscal/catalogs", fmt.Sprintf(`{"uuid":%q,"metadata":{"title":"Draft catalog"}}`, id))

	s.Run("empty", func() {
		doc := s.export("catalogs", export.TypeCatalog, id)
		s.False(hasPlaceholder(doc))
		var got struct {
			Catalog struct {
				Metadata struct {
					Version      string `json:"version"`
					OscalVersion string `json:"oscal-version"`
				} `json:"metadata"`
			} `json:"catalog"`
		}
		s.Require().NoError(json.Unmarshal(doc, &got))
		s.Equal(export.DefaultVersion, got.Catalog.Metadata.Version)
		s.Equal(validation.Version, got.Catalog.Metadata.OscalVersion)
	})

	s.create(base+"/groups", `{"id":"g-1","title":"Group 1"}`)
	s.create(base+"/groups/g-1/groups", `{"id":"g-1-1","title":"Group 1.1"}`)
	s.create(base+"/groups/g-1/groups", `{"id":"g-1-2","title":"Group 1.2"}`)
	s.create(base+"/groups/g-1-1/controls", `{"id":"c-2","title":"Control 2"}`)
	s.create(base+"/controls/c-2/controls", `{"id":"c-2.1","title":"Control 2.1"}`)
	s.create(base+"/controls/c-2.1/controls", `{"id":"c-2.1.1","title":"Control 2.1.1"}`)
	s.create(base+"/controls", `{"id":"c-1","title":"Control 1"}`)

	s.Run("nested by parent", func() {
		doc := s.export("catalogs", export.TypeCatalog, id)
		s.False(hasPlaceholder(doc))
		var got struct {
			Catalog struct {
				Groups   []map[string]any `json:"groups"`
				Controls []map[string]any `json:"controls"`
			} `json:"catalog"`
		}
		s.Require().NoError(json.Unmarshal(doc, &got))
		// Each item appears once, under its own parent, in the order it was created.
		s.JSONEq(`[{"id":"g-1","title":"Group 1","groups":[
			{"id":"g-1-1","title":"Group 1.1","controls":[
				{"id":"c-2","title":"Control 2","controls":[
					{"id":"c-2.1","title":"Control 2.1","controls":[
						{"id":"c-2.1.1","title":"Control 2.1.1"}]}]}]},
			{"id":"g-1-2","title":"Group 1.2"}]}]`, compact(got.Catalog.Groups))
		s.JSONEq(`[{"id":"c-1","title":"Control 1"}]`, compact(got.Catalog.Controls))
	})
}

// TestCatalogStableReexport: exporting a draft, importing it under a new UUID and exporting
// again gives the same document apart from the UUID.
func (s *RoundTripSuite) TestCatalogStableReexport() {
	id := uuid.NewString()
	s.create("/api/oscal/catalogs", fmt.Sprintf(`{"uuid":%q,"metadata":{"title":"Draft catalog"}}`, id))
	s.create("/api/oscal/catalogs/"+id+"/groups", `{"id":"g-1","title":"Group 1"}`)
	s.create("/api/oscal/catalogs/"+id+"/groups/g-1/controls", `{"id":"c-1","title":"Control 1"}`)
	first := s.export("catalogs", export.TypeCatalog, id)

	newID := uuid.NewString()
	s.importDocument("draft.json", bytes.Replace(first, []byte(id), []byte(newID), 1))
	second := s.export("catalogs", export.TypeCatalog, newID)

	s.assertSameDocument(bytes.Replace(first, []byte(id), []byte(newID), 1), second)
}

func (s *RoundTripSuite) TestExportErrors() {
	s.Run("unknown id", func() {
		rec := s.do(http.MethodGet, "/api/oscal/catalogs/"+uuid.NewString()+"/export", nil, "")
		s.Equal(http.StatusNotFound, rec.Code)
	})
	s.Run("malformed id", func() {
		rec := s.do(http.MethodGet, "/api/oscal/catalogs/not-a-uuid/export", nil, "")
		s.Equal(http.StatusBadRequest, rec.Code)
	})
	s.Run("stored content that fails validation is a 422 listing the problems", func() {
		// The create routes accept a control id that isn't an OSCAL token. (An empty title
		// doesn't do: 1.1.3's markup-line has no pattern, so "" is valid.)
		id := uuid.NewString()
		s.create("/api/oscal/catalogs", fmt.Sprintf(`{"uuid":%q,"metadata":{"title":"Draft catalog"}}`, id))
		s.create("/api/oscal/catalogs/"+id+"/controls", `{"id":"1 bad id","title":"Control 1"}`)

		rec := s.do(http.MethodGet, "/api/oscal/catalogs/"+id+"/export", nil, "")
		s.Require().Equal(http.StatusUnprocessableEntity, rec.Code, rec.Body.String())
		s.Empty(rec.Header().Get(echo.HeaderContentDisposition))
		var body struct {
			Errors struct {
				Body     string                `json:"body"`
				Problems []api.DocumentProblem `json:"problems"`
			} `json:"errors"`
		}
		s.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &body), rec.Body.String())
		s.Contains(body.Errors.Body, id)
		s.Require().NotEmpty(body.Errors.Problems)
		for _, p := range body.Errors.Problems {
			s.Equal("/catalog/controls/0/id", p.Pointer, p.Message)
			s.NotEmpty(p.Message)
		}
	})
	s.Run("unauthenticated", func() {
		req := httptest.NewRequest(http.MethodGet, "/api/oscal/catalogs/"+uuid.NewString()+"/export", nil)
		rec := httptest.NewRecorder()
		s.server.E().ServeHTTP(rec, req)
		s.Equal(http.StatusUnauthorized, rec.Code)
	})
}

// sp80053CatalogUUID is the catalog the FedRAMP profile fixtures import through their
// back-matter's application/ccf+oscal+json link.
const sp80053CatalogUUID = "9b0c9c43-2722-4bbb-b132-13d34fb94d45"

func (s *RoundTripSuite) TestProfileRoundTrip() {
	for _, name := range []string{
		"profile_fedramp_low.json",
		"profile_fedramp_low_impact_saas.json",
		"profile_fedramp_high.json",
	} {
		s.Run(name, func() {
			s.SetupTest()
			doc := s.fixture(name)
			problems, err := validation.Validate(doc)
			s.Require().NoError(err)
			s.Require().Empty(problems, "the fixture must be valid OSCAL 1.1.3")

			// Profile import resolves controls against the imported catalog, so it needs
			// the catalog first.
			s.importDocument("sp800_53_catalog.json", s.fixture("sp800_53_catalog.json"))
			s.importDocument(name, doc)
			s.assertSameDocument(doc, s.export("profiles", export.TypeProfile, rootUUID(doc, export.TypeProfile)))
		})
	}
}

// profileDraft is what the UI's profile form posts.
func profileDraft(id string) string {
	return fmt.Sprintf(`{
		"uuid": %q,
		"metadata": {"title": "Draft profile"},
		"merge": {"as-is": true},
		"imports": [],
		"modify": {"set-parameters": [], "alters": []},
		"back-matter": {"resources": []}
	}`, id)
}

// TestProfileDraft: a profile with no imports exports with one import of a back-matter
// resource marked as a placeholder, and nothing else made up. Once it imports a catalog,
// the placeholder goes.
func (s *RoundTripSuite) TestProfileDraft() {
	id := uuid.NewString()
	s.create("/api/oscal/profiles", profileDraft(id))

	first := s.export("profiles", export.TypeProfile, id)
	s.Equal(first, s.export("profiles", export.TypeProfile, id), "the placeholder is the same on every export")

	var got struct {
		Profile struct {
			Metadata struct {
				Version string `json:"version"`
			} `json:"metadata"`
			Imports []struct {
				Href       string          `json:"href"`
				IncludeAll json.RawMessage `json:"include-all"`
			} `json:"imports"`
			Merge      map[string]any `json:"merge"`
			BackMatter struct {
				Resources []struct {
					UUID  string           `json:"uuid"`
					Props []map[string]any `json:"props"`
				} `json:"resources"`
			} `json:"back-matter"`
		} `json:"profile"`
	}
	s.Require().NoError(json.Unmarshal(first, &got))
	s.Equal(export.DefaultVersion, got.Profile.Metadata.Version)
	s.Equal(map[string]any{"as-is": true}, got.Profile.Merge)
	s.Require().Len(got.Profile.Imports, 1)
	s.JSONEq(`{}`, string(got.Profile.Imports[0].IncludeAll))
	s.Require().Len(got.Profile.BackMatter.Resources, 1)
	resource := got.Profile.BackMatter.Resources[0]
	s.Equal("#"+resource.UUID, got.Profile.Imports[0].Href)
	s.Equal([]map[string]any{{"name": export.PlaceholderName, "ns": export.PlaceholderNS, "value": export.PlaceholderValue}}, resource.Props)
	s.Equal(1, bytes.Count(first, []byte(export.PlaceholderNS)), "the resource is the only placeholder")

	s.importDocument("catalog.json", s.fixture("basic-catalog.json"))
	rec := s.do(http.MethodPost, "/api/oscal/profiles/"+id+"/imports/add", []byte(`{"type":"catalog","uuid":"74c8ba1e-5cd4-4ad1-bbfd-d888e2f6c724"}`), echo.MIMEApplicationJSON)
	s.Require().Equal(http.StatusCreated, rec.Code, rec.Body.String())
	s.False(hasPlaceholder(s.export("profiles", export.TypeProfile, id)))
}

// TestProfileStableReexport: a profile built in the UI, exported, imported under a new
// UUID and exported again gives the same document apart from the UUID. A profile that
// imports nothing exports a placeholder import, which the import drops again.
func (s *RoundTripSuite) TestProfileStableReexport() {
	for name, build := range map[string]func(id string){
		"no imports": func(string) {},
		"a catalog": func(id string) {
			s.importDocument("catalog.json", s.fixture("basic-catalog.json"))
			rec := s.do(http.MethodPost, "/api/oscal/profiles/"+id+"/imports/add", []byte(`{"type":"catalog","uuid":"74c8ba1e-5cd4-4ad1-bbfd-d888e2f6c724"}`), echo.MIMEApplicationJSON)
			s.Require().Equal(http.StatusCreated, rec.Code, rec.Body.String())
		},
	} {
		s.Run(name, func() {
			s.SetupTest()
			id := uuid.NewString()
			s.create("/api/oscal/profiles", profileDraft(id))
			build(id)
			first := s.export("profiles", export.TypeProfile, id)

			newID := uuid.NewString()
			renamed := bytes.Replace(first, []byte(id), []byte(newID), 1)
			s.importDocument("draft.json", renamed)
			s.assertSameDraft(renamed, s.export("profiles", export.TypeProfile, newID))
		})
	}
}

// unresolvableProfiles are synthetic, valid profiles whose imports CCF can't resolve to a
// stored catalog: one through a back-matter resource that links a catalog outside CCF, and
// one with no back-matter at all, importing a catalog by URL.
var unresolvableProfiles = map[string]string{
	"back-matter link outside CCF": `{"profile": {
	  "uuid": "5d8e2f4a-6b1c-4e3d-9a7f-0c2b4d6e8f1a",
	  "metadata": {"title": "Example baseline", "last-modified": "2026-03-02T10:00:00Z", "version": "1.0.0", "oscal-version": "1.1.3"},
	  "imports": [{"href": "#7a9c1e3f-5b2d-4f6a-8e0c-2d4f6a8c0e1b", "include-controls": [{"with-ids": ["ex-1", "ex-2"]}]}],
	  "merge": {"as-is": true},
	  "back-matter": {"resources": [{
	    "uuid": "7a9c1e3f-5b2d-4f6a-8e0c-2d4f6a8c0e1b",
	    "title": "Example catalog",
	    "rlinks": [{"href": "https://example.com/catalogs/example-catalog.json", "media-type": "application/oscal.catalog+json"}]
	  }]}
	}}`,
	"no back-matter": `{"profile": {
	  "uuid": "8b0d2f4e-6a1c-4b3d-8f5e-7c9a1b3d5f70",
	  "metadata": {"title": "Example tailoring", "last-modified": "2026-03-02T10:00:00Z", "version": "1.0.0", "oscal-version": "1.1.3"},
	  "imports": [{"href": "https://example.com/catalogs/example-catalog.json", "include-all": {}}]
	}}`,
}

// TestProfileWithUnresolvableImports: a valid profile imports, and exports back unchanged,
// even when CCF can't resolve its imports. It lists no controls until they resolve.
func (s *RoundTripSuite) TestProfileWithUnresolvableImports() {
	for name, doc := range unresolvableProfiles {
		s.Run(name, func() {
			s.SetupTest()
			problems, err := validation.Validate([]byte(doc))
			s.Require().NoError(err)
			s.Require().Empty(problems, "the fixture must be valid OSCAL 1.1.3")

			result := s.importDocument("profile.json", []byte(doc))
			s.Contains(result.Message, "couldn't resolve its imports")
			id := rootUUID([]byte(doc), export.TypeProfile)
			s.assertSameDocument([]byte(doc), s.export("profiles", export.TypeProfile, id))

			var controls int64
			s.Require().NoError(s.DB.Table("profile_controls").Where("profile_id = ?", id).Count(&controls).Error)
			s.Zero(controls)
		})
	}
}

func (s *RoundTripSuite) TestComponentDefinitionRoundTrip() {
	for _, name := range []string{
		"aws.json",    // local-dev component_def_aws.json
		"django.json", // local-dev component_def_django.json
		"sp800-53-component.json",
	} {
		s.Run(name, func() {
			s.SetupTest()
			doc := s.fixture(name)
			problems, err := validation.Validate(doc)
			s.Require().NoError(err)
			s.Require().Empty(problems, "the fixture must be valid OSCAL 1.1.3")

			s.importDocument(name, doc)
			s.assertSameDocument(doc, s.export("component-definitions", export.TypeComponentDefinition, rootUUID(doc, export.TypeComponentDefinition)))
		})
	}
}

// TestComponentDefinitionDraft builds a component definition through the UI's routes; it
// exports valid with no placeholders, and re-exports the same after a re-import.
func (s *RoundTripSuite) TestComponentDefinitionDraft() {
	id := uuid.NewString()
	s.create("/api/oscal/component-definitions", fmt.Sprintf(`{"uuid":%q,"metadata":{"title":"Draft component definition","remarks":""}}`, id))
	s.False(hasPlaceholder(s.export("component-definitions", export.TypeComponentDefinition, id)))

	s.create("/api/oscal/component-definitions/"+id+"/components", fmt.Sprintf(`[{"uuid":%q,"type":"software","title":"Web app","description":"The app","purpose":"Serve users"}]`, uuid.NewString()))
	first := s.export("component-definitions", export.TypeComponentDefinition, id)
	s.False(hasPlaceholder(first))

	newID := uuid.NewString()
	renamed := bytes.Replace(first, []byte(id), []byte(newID), 1)
	// Component UUIDs are global keys, so the copy needs its own.
	var doc map[string]map[string]any
	s.Require().NoError(json.Unmarshal(renamed, &doc))
	components := doc[export.TypeComponentDefinition]["components"].([]any)
	components[0].(map[string]any)["uuid"] = uuid.NewString()
	renamed, err := json.Marshal(doc)
	s.Require().NoError(err)

	s.importDocument("draft.json", renamed)
	s.assertSameDocument(renamed, s.export("component-definitions", export.TypeComponentDefinition, newID))
}
