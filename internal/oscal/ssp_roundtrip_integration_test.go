//go:build integration

package oscal_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/labstack/echo/v5"

	"github.com/compliance-framework/api/internal/api"
	"github.com/compliance-framework/api/internal/oscal/export"
	"github.com/compliance-framework/api/internal/oscal/validation"
	"github.com/compliance-framework/api/internal/service/relational"
)

const sspCollection = "system-security-plans"

func (s *RoundTripSuite) TestSystemSecurityPlanRoundTrip() {
	// Read timestamps come back in time.Local. West of UTC, a date-authorized stored as UTC
	// midnight is the day before there, so pin a western zone to catch that.
	local := time.Local
	time.Local = time.FixedZone("UTC-5", -5*60*60)
	defer func() { time.Local = local }()

	for _, name := range []string{
		"ent_logging_ssp.json", // NIST oscal-content ssp-example.json
		"goodread_ssp.json",    // NIST oscal-content ifa_ssp-example.json
		// Synthetic: every SSP collection CCF stores (diagrams, leveraged authorizations,
		// export, inherited, satisfied, statements with by-components, ...), with siblings
		// in neither uuid nor title order.
		"oscal/synthetic_ssp.json",
	} {
		s.Run(name, func() {
			s.SetupTest()
			doc := s.fixture(name)
			problems, err := validation.Validate(doc)
			s.Require().NoError(err)
			s.Require().Empty(problems, "the fixture must be valid OSCAL 1.1.3")

			s.importDocument(name, doc)
			// An update writes a new row version elsewhere in the table; the export still
			// lists siblings in the order they were imported.
			for _, table := range sspTables {
				s.Require().NoError(s.DB.Exec(fmt.Sprintf(`UPDATE %[1]s SET id = id WHERE %[2]s = (SELECT min(%[2]s) FROM %[1]s)`,
					table, relational.InsertOrderColumn)).Error)
			}
			s.assertSameDocument(doc, s.export(sspCollection, export.TypeSystemSecurityPlan, rootUUID(doc, export.TypeSystemSecurityPlan)))
		})
	}
}

// sspTables hold an SSP's arrays whose items have no position of their own.
var sspTables = []string{
	"diagrams", "system_users", "authorized_privileges", "leveraged_authorizations",
	"system_components", "inventory_items", "implemented_components", "implemented_requirements",
	"statements", "by_components", "provided_control_implementations",
	"control_implementation_responsibilities", "inherited_control_implementations",
	"satisfied_control_implementation_responsibilities", "responsible_roles", "back_matter_resources",
}

// sspDraft is what the UI's create form posts: a title and the version it defaults to.
func (s *RoundTripSuite) createSSPDraft() string {
	id := uuid.NewString()
	s.create("/api/oscal/system-security-plans", fmt.Sprintf(`{"uuid":%q,"metadata":{"title":"Draft system","version":"1.0.0"}}`, id))
	return id
}

// placeholders lists the JSON pointers of the objects an export marks as placeholders.
func placeholders(doc []byte) []string {
	var v any
	if err := json.Unmarshal(doc, &v); err != nil {
		return []string{err.Error()}
	}
	var out []string
	var walk func(at string, v any)
	walk = func(at string, v any) {
		switch t := v.(type) {
		case map[string]any:
			if props, ok := t["props"].([]any); ok {
				for _, p := range props {
					if p, ok := p.(map[string]any); ok && p["ns"] == export.PlaceholderNS && p["name"] == export.PlaceholderName {
						out = append(out, at)
					}
				}
			}
			for k, child := range t {
				walk(at+"/"+k, child)
			}
		case []any:
			for i, child := range t {
				walk(fmt.Sprintf("%s/%d", at, i), child)
			}
		}
	}
	walk("", v)
	sort.Strings(out)
	return out
}

type exportedSSP struct {
	SSP struct {
		ImportProfile struct {
			Href string `json:"href"`
		} `json:"import-profile"`
		SystemCharacteristics struct {
			SystemName string           `json:"system-name"`
			SystemIDs  []map[string]any `json:"system-ids"`
			Status     map[string]any   `json:"status"`
		} `json:"system-characteristics"`
		SystemImplementation struct {
			Components []struct {
				Type   string         `json:"type"`
				Title  string         `json:"title"`
				Status map[string]any `json:"status"`
			} `json:"components"`
		} `json:"system-implementation"`
		ControlImplementation struct {
			Description             *string `json:"description"`
			ImplementedRequirements []struct {
				ControlID string `json:"control-id"`
			} `json:"implemented-requirements"`
		} `json:"control-implementation"`
		BackMatter struct {
			Resources []struct {
				UUID   string           `json:"uuid"`
				Rlinks []map[string]any `json:"rlinks"`
			} `json:"resources"`
		} `json:"back-matter"`
	} `json:"system-security-plan"`
}

func (s *RoundTripSuite) parseSSP(doc []byte) exportedSSP {
	var got exportedSSP
	s.Require().NoError(json.Unmarshal(doc, &got))
	return got
}

// TestSystemSecurityPlanDraft: an SSP with only a title exports valid. CCF derives what it
// knows (system name, system id, status) and marks a placeholder for every required list it
// has nothing for, and nothing else.
func (s *RoundTripSuite) TestSystemSecurityPlanDraft() {
	id := s.createSSPDraft()
	doc := s.export(sspCollection, export.TypeSystemSecurityPlan, id)
	s.Equal(doc, s.export(sspCollection, export.TypeSystemSecurityPlan, id), "placeholders are the same on every export")

	got := s.parseSSP(doc)
	sc := got.SSP.SystemCharacteristics
	s.Equal("Draft system", sc.SystemName)
	s.Equal([]map[string]any{{"identifier-type": export.SystemIDTypeUUID, "id": id}}, sc.SystemIDs)
	s.Equal(map[string]any{"state": "other", "remarks": export.StatusNotSet}, sc.Status)
	s.Require().Len(got.SSP.SystemImplementation.Components, 1)
	component := got.SSP.SystemImplementation.Components[0]
	s.Equal("this-system", component.Type)
	s.Equal("Draft system", component.Title)
	s.Equal(sc.Status, component.Status)
	s.Require().Len(got.SSP.ControlImplementation.ImplementedRequirements, 1)
	s.Equal(export.PlaceholderControlID, got.SSP.ControlImplementation.ImplementedRequirements[0].ControlID)
	s.Require().NotNil(got.SSP.ControlImplementation.Description, "control-implementation.description is required, so it stays as \"\"")
	s.Require().Len(got.SSP.BackMatter.Resources, 1)
	s.Equal("#"+got.SSP.BackMatter.Resources[0].UUID, got.SSP.ImportProfile.Href)

	s.Equal([]string{
		"/system-security-plan/back-matter/resources/0",
		"/system-security-plan/control-implementation/implemented-requirements/0",
		"/system-security-plan/system-characteristics/system-information/information-types/0",
		"/system-security-plan/system-implementation/components/0",
		"/system-security-plan/system-implementation/users/0",
	}, placeholders(doc))
}

// fillSSPForms fills every form the UI has for an SSP, through the UI's routes, and attaches
// a profile that includes misc-1 and misc-4 of the insert-order catalog, where misc-4 comes
// first. It returns the profile's
// UUID.
func (s *RoundTripSuite) fillSSPForms(id string) string {
	base := "/api/oscal/system-security-plans/" + id
	put := func(path, body string) {
		rec := s.do(http.MethodPut, base+path, []byte(body), echo.MIMEApplicationJSON)
		s.Require().Equal(http.StatusOK, rec.Code, rec.Body.String())
	}
	party := uuid.NewString()
	put("/metadata", fmt.Sprintf(`{"title":"Draft system","version":"1.0.0",
		"roles":[{"id":"system-owner","title":"System owner"}],
		"parties":[{"uuid":%q,"type":"organization","name":"Example Org"}]}`, party))
	put("/system-characteristics", `{"system-name":"Draft","system-name-short":"DS",
		"description":"A system built in the UI","security-sensitivity-level":"moderate","remarks":"Notes"}`)
	for _, kind := range []string{"authorization-boundary", "network-architecture", "data-flow"} {
		s.create(base+"/system-characteristics/"+kind+"/diagrams", fmt.Sprintf(`{"uuid":%q,"description":"%s diagram","caption":"Figure 1"}`, uuid.NewString(), kind))
	}
	s.create(base+"/system-implementation/users", fmt.Sprintf(`{"uuid":%q,"title":"Administrator","role-ids":["system-owner"],
		"authorized-privileges":[{"title":"Admin","functions-performed":["configure"]}]}`, uuid.NewString()))
	component := uuid.NewString()
	s.create(base+"/system-implementation/components", fmt.Sprintf(`{"uuid":%q,"type":"software","title":"Web app",
		"description":"The app","status":{"state":"operational"}}`, component))
	s.create(base+"/system-implementation/inventory-items", fmt.Sprintf(`{"uuid":%q,"description":"Web server",
		"implemented-components":[{"component-uuid":%q}]}`, uuid.NewString(), component))
	s.create(base+"/system-implementation/leveraged-authorizations", fmt.Sprintf(`{"uuid":%q,"title":"Cloud provider",
		"party-uuid":%q,"date-authorized":"2026-01-15"}`, uuid.NewString(), party))
	put("/control-implementation", `{"description":"How the system implements its controls"}`)

	s.importDocument("catalog.json", s.fixture("oscal/insert_order_catalog.json"))
	profile := uuid.NewString()
	s.create("/api/oscal/profiles", profileDraft(profile))
	rec := s.do(http.MethodPost, "/api/oscal/profiles/"+profile+"/imports/add", []byte(`{"type":"catalog","uuid":"30615b17-abf6-5d34-9fa3-392d4374ec7e"}`), echo.MIMEApplicationJSON)
	s.Require().Equal(http.StatusCreated, rec.Code, rec.Body.String())
	var added struct {
		Data struct {
			Href string `json:"href"`
		} `json:"data"`
	}
	s.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &added))
	rec = s.do(http.MethodPut, "/api/oscal/profiles/"+profile+"/imports/"+url.PathEscape(added.Data.Href),
		fmt.Appendf(nil, `{"href":%q,"include-controls":[{"with-ids":["misc-1","misc-4"]}]}`, added.Data.Href), echo.MIMEApplicationJSON)
	s.Require().Equal(http.StatusOK, rec.Code, rec.Body.String())
	s.create(base+"/profiles", fmt.Sprintf(`{"profileId":%q}`, profile))

	// Attaching the profile created an implemented requirement per control; describe one.
	requirements := s.implementedRequirements(id)
	s.Require().NotEmpty(requirements)
	reqBase := base + "/control-implementation/implemented-requirements/" + requirements[0]
	statement := uuid.NewString()
	s.create(reqBase+"/statements", fmt.Sprintf(`{"uuid":%q,"statement-id":"misc_smt"}`, statement))
	s.create(reqBase+"/statements/"+statement+"/by-components", fmt.Sprintf(`{"uuid":%q,"component-uuid":%q,
		"description":"The app does it","implementation-status":{"state":"implemented"}}`, uuid.NewString(), component))
	return profile
}

// implementedRequirements lists the UUIDs of an SSP's implemented requirements.
func (s *RoundTripSuite) implementedRequirements(id string) []string {
	rec := s.do(http.MethodGet, "/api/oscal/system-security-plans/"+id+"/control-implementation/implemented-requirements", nil, "")
	s.Require().Equal(http.StatusOK, rec.Code, rec.Body.String())
	var body struct {
		Data []struct {
			UUID string `json:"uuid"`
		} `json:"data"`
	}
	s.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &body))
	ids := make([]string, len(body.Data))
	for i, r := range body.Data {
		ids[i] = r.UUID
	}
	return ids
}

// TestSystemSecurityPlanDraftWithEveryForm: once every UI form is filled, the only
// placeholder left is the information type, which the UI has no form for. import-profile
// links the attached profile, and status and system-ids are still derived.
func (s *RoundTripSuite) TestSystemSecurityPlanDraftWithEveryForm() {
	id := s.createSSPDraft()
	profile := s.fillSSPForms(id)

	doc := s.export(sspCollection, export.TypeSystemSecurityPlan, id)
	s.Equal([]string{"/system-security-plan/system-characteristics/system-information/information-types/0"}, placeholders(doc))

	got := s.parseSSP(doc)
	s.Equal("Draft", got.SSP.SystemCharacteristics.SystemName)
	s.Equal(map[string]any{"state": "other", "remarks": export.StatusNotSet}, got.SSP.SystemCharacteristics.Status)
	s.Require().Len(got.SSP.BackMatter.Resources, 1)
	resource := got.SSP.BackMatter.Resources[0]
	s.Equal("#"+resource.UUID, got.SSP.ImportProfile.Href)
	s.Equal([]map[string]any{{"href": "#" + profile, "media-type": export.CCFOSCALMediaType}}, resource.Rlinks)
	s.Len(got.SSP.ControlImplementation.ImplementedRequirements, 2)

	s.Run("a profile with no implemented requirement left exports its first control", func() {
		for _, req := range s.implementedRequirements(id) {
			rec := s.do(http.MethodDelete, "/api/oscal/system-security-plans/"+id+"/control-implementation/implemented-requirements/"+req, nil, "")
			s.Require().Equal(http.StatusNoContent, rec.Code, rec.Body.String())
		}
		doc := s.export(sspCollection, export.TypeSystemSecurityPlan, id)
		got := s.parseSSP(doc)
		s.Require().Len(got.SSP.ControlImplementation.ImplementedRequirements, 1)
		s.Equal("misc-4", got.SSP.ControlImplementation.ImplementedRequirements[0].ControlID, "the profile's first control in catalog order")
		s.Equal([]string{
			"/system-security-plan/control-implementation/implemented-requirements/0",
			"/system-security-plan/system-characteristics/system-information/information-types/0",
		}, placeholders(doc))
	})
}

var uuidPattern = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)

// renameUUIDs gives every UUID in a document a new one, consistently, so the copy imports
// next to the original: CCF keys parties, components and the like by UUID across documents.
func renameUUIDs(doc []byte) []byte {
	renamed := map[string]string{}
	return uuidPattern.ReplaceAllFunc(doc, func(old []byte) []byte {
		if _, ok := renamed[string(old)]; !ok {
			renamed[string(old)] = uuid.NewString()
		}
		return []byte(renamed[string(old)])
	})
}

// canonicalUUIDs replaces each UUID in a document with a sequence number, in the order
// they first appear. Two documents compare equal after it when they differ only in which
// UUIDs they use, and not in which objects share one.
func canonicalUUIDs(doc []byte) []byte {
	seen := map[string]string{}
	return uuidPattern.ReplaceAllFunc(doc, func(id []byte) []byte {
		if _, ok := seen[string(id)]; !ok {
			seen[string(id)] = fmt.Sprintf("00000000-0000-4000-8000-%012d", len(seen))
		}
		return []byte(seen[string(id)])
	})
}

// assertSameDraft checks that re-exporting an imported draft gives the export it was
// imported from, apart from UUIDs: the import drops the placeholders, and the export adds
// them again with UUIDs of the new document. Nothing marked as a placeholder is stored.
func (s *RoundTripSuite) assertSameDraft(imported, reexported []byte) {
	s.assertSameDocument(canonicalUUIDs(imported), canonicalUUIDs(reexported))
	s.assertNoPlaceholdersStored()
}

// assertNoPlaceholdersStored checks that no row of any table holds a placeholder prop or a
// placeholder's text.
func (s *RoundTripSuite) assertNoPlaceholdersStored() {
	var tables []string
	s.Require().NoError(s.DB.Raw(`SELECT quote_ident(relname) FROM pg_class
		WHERE relnamespace = current_schema()::regnamespace AND relkind IN ('r', 'p')`).Scan(&tables).Error)
	s.Require().NotEmpty(tables)
	for _, table := range tables {
		var count int64
		s.Require().NoError(s.DB.Raw(fmt.Sprintf(`SELECT count(*) FROM %s t WHERE t::text LIKE ? OR t::text LIKE ?`, table),
			"%"+export.PlaceholderNS+"%", "%so CCF added this placeholder%").Scan(&count).Error, table)
		s.Zero(count, "%s stores a placeholder", table)
	}
}

// TestSystemSecurityPlanStableReexport: exporting a draft, importing it under new UUIDs and
// exporting again gives the same document, and the import stores none of the placeholders.
func (s *RoundTripSuite) TestSystemSecurityPlanStableReexport() {
	for name, build := range map[string]func(id string){
		"title only": func(string) {},
		"every form": func(id string) { s.fillSSPForms(id) },
	} {
		s.Run(name, func() {
			s.SetupTest()
			id := s.createSSPDraft()
			build(id)
			renamed := renameUUIDs(s.export(sspCollection, export.TypeSystemSecurityPlan, id))

			s.importDocument("draft.json", renamed)
			s.assertSameDraft(renamed, s.export(sspCollection, export.TypeSystemSecurityPlan, rootUUID(renamed, export.TypeSystemSecurityPlan)))
		})
	}
}

// TestSystemSecurityPlanExportInvalid: the implemented-requirement route accepts a
// control-id that isn't an OSCAL token, so the export is a 422 naming that field.
func (s *RoundTripSuite) TestSystemSecurityPlanExportInvalid() {
	id := s.createSSPDraft()
	s.create("/api/oscal/system-security-plans/"+id+"/control-implementation/implemented-requirements",
		fmt.Sprintf(`{"uuid":%q,"control-id":"1 bad id"}`, uuid.NewString()))

	rec := s.do(http.MethodGet, "/api/oscal/system-security-plans/"+id+"/export", nil, "")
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
		s.Equal("/system-security-plan/control-implementation/implemented-requirements/0/control-id", p.Pointer, p.Message)
	}

	s.Run("unknown id", func() {
		rec := s.do(http.MethodGet, "/api/oscal/system-security-plans/"+uuid.NewString()+"/export", nil, "")
		s.Equal(http.StatusNotFound, rec.Code)
	})
}
