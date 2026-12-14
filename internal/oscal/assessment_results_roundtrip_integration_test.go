//go:build integration

package oscal_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/compliance-framework/api/internal/oscal/export"
	"github.com/compliance-framework/api/internal/oscal/validation"
)

const arCollection = "assessment-results"

// arTables hold the arrays of assessment results whose items have no position of their
// own.
var arTables = []string{
	"results", "attestations", "assessment_log_entries", "observations", "findings", "risks",
	"responsible_parties", "local_objectives", "activities", "steps", "control_selections",
	"assessed_controls_select_control_by_ids", "control_objective_selections", "select_objective_by_ids",
	"system_components", "inventory_items", "system_users", "back_matter_resources",
}

func (s *RoundTripSuite) TestAssessmentResultsRoundTrip() {
	// Read timestamps come back in time.Local: pin a zone west of UTC so the export has to
	// normalize them.
	local := time.Local
	time.Local = time.FixedZone("UTC-5", -5*60*60)
	defer func() { time.Local = local }()

	for name, losses := range map[string]storeLosses{
		// NIST oscal-content examples/ar/json/ifa_assessment-results-example.json, as is.
		"goodread_ar.json": {
			// The result's local definitions hold only tasks, so none are left.
			"/assessment-results/results/0/local-definitions": "go-oscal's 1.1.3 LocalDefinitions has no tasks, so parsing drops them",
		},
		// Synthetic: every assessment results collection CCF stores (local definitions,
		// reviewed controls, attestations, assessment log, observations, findings, risks,
		// back-matter), with siblings in neither uuid nor title order. No logged-by or
		// related tasks: their tables are never migrated, so importing them fails.
		"oscal/synthetic_ar.json": {
			"/assessment-results/results/0/assessment-log/entries/0/uuid":       "AssessmentLogEntry.UnmarshalOscal drops the uuid",
			"/assessment-results/results/0/assessment-log/entries/1/uuid":       "AssessmentLogEntry.UnmarshalOscal drops the uuid",
			"/assessment-results/results/0/attestations/0/parts/0/uuid":         "a part without a uuid is given one",
			"/assessment-results/results/0/attestations/0/parts/0/parts/0/uuid": "a part without a uuid is given one",
			"/assessment-results/results/0/attestations/0/parts/1/uuid":         "a part without a uuid is given one",
		},
	} {
		s.Run(name, func() {
			s.SetupTest()
			doc := s.fixture(name)
			problems, err := validation.Validate(doc)
			s.Require().NoError(err)
			s.Require().Empty(problems, "the fixture must be valid OSCAL 1.1.3")

			s.importDocument(name, doc)
			s.shuffleRows(arTables)
			s.assertSameDocumentExcept(doc, s.export(arCollection, export.TypeAssessmentResults, rootUUID(doc, export.TypeAssessmentResults)), losses)
		})
	}
}

// createARDraft posts the fields the create route requires: a title, a version, the plan
// the results import and one result. It returns the UUIDs of the results and the result.
func (s *RoundTripSuite) createARDraft(resultExtra string) (string, string) {
	id, result := uuid.NewString(), uuid.NewString()
	s.create("/api/oscal/"+arCollection, fmt.Sprintf(`{"uuid":%q,"metadata":{"title":"Draft results","version":"1.0"},
		"import-ap":{"href":"#plan"},
		"results":[{"uuid":%q,"title":"Spring","description":"First cycle","start":"2026-05-04T09:00:00Z"%s}]}`, id, result, resultExtra))
	return id, result
}

type exportedAR struct {
	AR struct {
		Metadata struct {
			LastModified string `json:"last-modified"`
		} `json:"metadata"`
		Results []struct {
			Title            string         `json:"title"`
			Start            string         `json:"start"`
			LocalDefinitions map[string]any `json:"local-definitions"`
			ReviewedControls struct {
				ControlSelections []map[string]any `json:"control-selections"`
			} `json:"reviewed-controls"`
		} `json:"results"`
	} `json:"assessment-results"`
}

// TestAssessmentResultsDraft: results with only their required create fields export
// valid, with a placeholder control selection. Once the last result is deleted, a
// placeholder result takes its place.
func (s *RoundTripSuite) TestAssessmentResultsDraft() {
	id, result := s.createARDraft("")
	doc := s.export(arCollection, export.TypeAssessmentResults, id)
	s.Equal(doc, s.export(arCollection, export.TypeAssessmentResults, id), "placeholders are the same on every export")

	var got exportedAR
	s.Require().NoError(json.Unmarshal(doc, &got))
	s.Require().Len(got.AR.Results, 1)
	s.Equal("Spring", got.AR.Results[0].Title)
	s.Nil(got.AR.Results[0].LocalDefinitions, "no empty local-definitions")
	s.Require().Len(got.AR.Results[0].ReviewedControls.ControlSelections, 1)
	s.Contains(got.AR.Results[0].ReviewedControls.ControlSelections[0], "include-all")
	s.Equal([]string{"/assessment-results/results/0/reviewed-controls/control-selections/0"}, placeholders(doc))

	rec := s.do(http.MethodDelete, "/api/oscal/"+arCollection+"/"+id+"/results/"+result, nil, "")
	s.Require().Equal(http.StatusNoContent, rec.Code, rec.Body.String())
	doc = s.export(arCollection, export.TypeAssessmentResults, id)
	got = exportedAR{}
	s.Require().NoError(json.Unmarshal(doc, &got))
	s.Require().Len(got.AR.Results, 1)
	s.Equal("No results recorded", got.AR.Results[0].Title)
	s.Equal(got.AR.Metadata.LastModified, got.AR.Results[0].Start)
	s.Equal([]string{
		"/assessment-results/results/0",
		"/assessment-results/results/0/reviewed-controls/control-selections/0",
	}, placeholders(doc))
}

// TestAssessmentResultsStableReexport: exporting a draft, importing it under new UUIDs and
// exporting again gives the same document. (Until the importer removes placeholders, phase
// 5 of the plan, the copy stores them as content.)
func (s *RoundTripSuite) TestAssessmentResultsStableReexport() {
	id, _ := s.createARDraft("")
	renamed := renameUUIDs(s.export(arCollection, export.TypeAssessmentResults, id))
	s.importDocument("draft.json", renamed)
	s.assertSameDocument(renamed, s.export(arCollection, export.TypeAssessmentResults, rootUUID(renamed, export.TypeAssessmentResults)))
}

// TestAssessmentResultsExportInvalid: the create route accepts a control-id that isn't an
// OSCAL token, so the export is a 422 naming that field.
func (s *RoundTripSuite) TestAssessmentResultsExportInvalid() {
	id, _ := s.createARDraft(`,"reviewed-controls":{"control-selections":[{"include-controls":[{"control-id":"1 bad id"}]}]}`)
	s.assertInvalidExport(arCollection, id, "/assessment-results/results/0/reviewed-controls/control-selections/0/include-controls/0/control-id")
}
