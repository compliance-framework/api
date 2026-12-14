//go:build integration

package oscal_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/labstack/echo/v5"

	"github.com/compliance-framework/api/internal/api"
	"github.com/compliance-framework/api/internal/oscal/export"
	"github.com/compliance-framework/api/internal/oscal/validation"
	"github.com/compliance-framework/api/internal/service/relational"
)

const apCollection = "assessment-plans"

// apTables hold an assessment plan's arrays whose items have no position of their own.
var apTables = []string{
	"tasks", "task_dependencies", "associated_activities", "assessment_subjects", "select_subject_by_ids", "local_objectives",
	"activities", "steps", "control_selections", "assessed_controls_select_control_by_ids",
	"control_objective_selections", "select_objective_by_ids", "assessment_platforms", "uses_components",
	"responsible_parties", "responsible_roles", "assessment_parts", "system_components", "inventory_items",
	"system_users", "back_matter_resources",
}

// shuffleRows moves the first-inserted row of each table to the end of its heap: an update
// writes a new row version elsewhere. An export that relied on physical order would then
// list it last.
func (s *RoundTripSuite) shuffleRows(tables []string) {
	for _, table := range tables {
		s.Require().NoError(s.DB.Exec(fmt.Sprintf(`UPDATE %[1]s SET %[2]s = %[2]s WHERE %[2]s = (SELECT min(%[2]s) FROM %[1]s)`,
			table, relational.InsertOrderColumn)).Error, table)
	}
}

func (s *RoundTripSuite) TestAssessmentPlanRoundTrip() {
	// Read timestamps come back in time.Local: pin a zone west of UTC so the export has to
	// normalize them.
	local := time.Local
	time.Local = time.FixedZone("UTC-5", -5*60*60)
	defer func() { time.Local = local }()

	for name, losses := range map[string]storeLosses{
		// NIST oscal-content examples/ap/json/ifa_assessment-plan-example.json, with the
		// UUID of the activity its task references corrected.
		"goodread_ap.json": nil,
		// Synthetic: every assessment plan collection CCF stores (local definitions, terms
		// and conditions, assets, reviewed controls, nested tasks, subjects that include
		// and exclude subjects by id, back-matter), with siblings in neither uuid nor
		// title order.
		"oscal/synthetic_ap.json": nil,
	} {
		s.Run(name, func() {
			s.SetupTest()
			doc := s.fixture(name)
			problems, err := validation.Validate(doc)
			s.Require().NoError(err)
			s.Require().Empty(problems, "the fixture must be valid OSCAL 1.1.3")

			s.importDocument(name, doc)
			s.shuffleRows(apTables)
			s.assertSameDocumentExcept(doc, s.export(apCollection, export.TypeAssessmentPlan, rootUUID(doc, export.TypeAssessmentPlan)), losses)
		})
	}
}

// createAPDraft posts the fields the create route requires: a title, a version and the SSP
// the plan imports, plus any extra members.
func (s *RoundTripSuite) createAPDraft(extra string) string {
	id := uuid.NewString()
	s.create("/api/oscal/"+apCollection, fmt.Sprintf(`{"uuid":%q,"metadata":{"title":"Draft plan","version":"1.0"},
		"import-ssp":{"href":"https://example.com/ssp.json"}%s}`, id, extra))
	return id
}

// TestAssessmentPlanDraft: a plan with only its required create fields exports valid. The
// only placeholder is the control selection OSCAL requires.
func (s *RoundTripSuite) TestAssessmentPlanDraft() {
	id := s.createAPDraft("")
	doc := s.export(apCollection, export.TypeAssessmentPlan, id)
	s.Equal(doc, s.export(apCollection, export.TypeAssessmentPlan, id), "placeholders are the same on every export")

	var got struct {
		AP struct {
			ImportSSP        map[string]any `json:"import-ssp"`
			LocalDefinitions map[string]any `json:"local-definitions"`
			ReviewedControls struct {
				ControlSelections []map[string]any `json:"control-selections"`
			} `json:"reviewed-controls"`
		} `json:"assessment-plan"`
	}
	s.Require().NoError(json.Unmarshal(doc, &got))
	s.Equal(map[string]any{"href": "https://example.com/ssp.json"}, got.AP.ImportSSP)
	s.Nil(got.AP.LocalDefinitions, "no empty local-definitions")
	s.Require().Len(got.AP.ReviewedControls.ControlSelections, 1)
	s.Contains(got.AP.ReviewedControls.ControlSelections[0], "include-all")
	s.Equal([]string{"/assessment-plan/reviewed-controls/control-selections/0"}, placeholders(doc))
}

// TestAssessmentPlanStableReexport: exporting a draft, importing it under new UUIDs and
// exporting again gives the same document, and the import stores none of the placeholders.
func (s *RoundTripSuite) TestAssessmentPlanStableReexport() {
	renamed := renameUUIDs(s.export(apCollection, export.TypeAssessmentPlan, s.createAPDraft("")))
	s.importDocument("draft.json", renamed)
	s.assertSameDraft(renamed, s.export(apCollection, export.TypeAssessmentPlan, rootUUID(renamed, export.TypeAssessmentPlan)))
}

// TestAssessmentPlanExportInvalid: the create route accepts a control-id that isn't an
// OSCAL token, so the export is a 422 naming that field.
func (s *RoundTripSuite) TestAssessmentPlanExportInvalid() {
	id := s.createAPDraft(`,"reviewed-controls":{"control-selections":[{"include-controls":[{"control-id":"1 bad id"}]}]}`)
	s.assertInvalidExport(apCollection, id, "/assessment-plan/reviewed-controls/control-selections/0/include-controls/0/control-id")
}

// assertInvalidExport checks that /export answers 422 with problems only at pointer, and
// 404 for an unknown id.
func (s *RoundTripSuite) assertInvalidExport(collection, id, pointer string) {
	rec := s.do(http.MethodGet, "/api/oscal/"+collection+"/"+id+"/export", nil, "")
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
		s.Equal(pointer, p.Pointer, p.Message)
	}

	rec = s.do(http.MethodGet, "/api/oscal/"+collection+"/"+uuid.NewString()+"/export", nil, "")
	s.Equal(http.StatusNotFound, rec.Code)
}

// TestAssessmentPlanLegacySubjects: include and exclude subjects stored before CCF kept
// their type and list are left as they are (nothing guesses either): both lists read
// them, without a type, so the plan exports as a 422 until it is imported again.
func (s *RoundTripSuite) TestAssessmentPlanLegacySubjects() {
	doc := s.fixture("oscal/synthetic_ap.json")
	s.importDocument("ap.json", doc)
	// The columns are NOT NULL with a default of '', so the migration that adds them gives
	// the rows already stored '' too.
	var columns []struct {
		ColumnName    string
		ColumnDefault string
		IsNullable    string
	}
	s.Require().NoError(s.DB.Raw(`SELECT column_name, column_default, is_nullable FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = 'select_subject_by_ids' AND column_name IN ('selection', 'type')
		ORDER BY column_name`).Scan(&columns).Error)
	s.Require().Len(columns, 2)
	for _, c := range columns {
		s.Equal("''::text", c.ColumnDefault, c.ColumnName)
		s.Equal("NO", c.IsNullable, c.ColumnName)
	}
	s.Require().NoError(s.DB.Exec(`UPDATE select_subject_by_ids SET selection = DEFAULT, type = DEFAULT`).Error)

	rec := s.do(http.MethodGet, "/api/oscal/"+apCollection+"/"+rootUUID(doc, export.TypeAssessmentPlan)+"/export", nil, "")
	s.Require().Equal(http.StatusUnprocessableEntity, rec.Code, rec.Body.String())
	var body struct {
		Errors struct {
			Problems []api.DocumentProblem `json:"problems"`
		} `json:"errors"`
	}
	s.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &body))
	s.Require().NotEmpty(body.Errors.Problems)
	pointers := map[string]bool{}
	for _, p := range body.Errors.Problems {
		pointers[p.Pointer] = true
	}
	// The subject that only excluded one subject now includes it as well.
	s.True(pointers["/assessment-plan/assessment-subjects/2/include-subjects/0/type"], body.Errors.Problems)
	s.True(pointers["/assessment-plan/assessment-subjects/2/exclude-subjects/0/type"], body.Errors.Problems)
}
