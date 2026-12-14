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

const poamCollection = "plan-of-action-and-milestones"

// poamTables hold the arrays of a POA&M whose items have no position of their own.
var poamTables = []string{"poam_items", "observations", "risks", "findings", "back_matter_resources"}

func (s *RoundTripSuite) TestPlanOfActionAndMilestonesRoundTrip() {
	// Read timestamps come back in time.Local: pin a zone west of UTC so the export has to
	// normalize them.
	local := time.Local
	time.Local = time.FixedZone("UTC-5", -5*60*60)
	defer func() { time.Local = local }()

	for _, name := range []string{
		// NIST oscal-content examples/poam/json/ifa_plan-of-action-and-milestones.json; one
		// item's related risk points at a risk rather than a mitigating factor.
		"goodread_poam.json",
		// Synthetic: local definitions, observations, two risks with every risk field
		// CCF stores, a finding, three items in neither uuid nor title order, and a
		// back-matter.
		"oscal/synthetic_poam.json",
	} {
		s.Run(name, func() {
			s.SetupTest()
			doc := s.fixture(name)
			problems, err := validation.Validate(doc)
			s.Require().NoError(err)
			s.Require().Empty(problems, "the fixture must be valid OSCAL 1.1.3")

			s.importDocument(name, doc)
			s.shuffleRows(poamTables)
			s.assertSameDocument(doc, s.export(poamCollection, export.TypePlanOfActionAndMilestones, rootUUID(doc, export.TypePlanOfActionAndMilestones)))
		})
	}
}

// createPOAMDraft posts the fields the create route requires: a title, a version and a
// system-id.
func (s *RoundTripSuite) createPOAMDraft(extra string) string {
	id := uuid.NewString()
	s.create("/api/oscal/"+poamCollection, fmt.Sprintf(`{"uuid":%q,"metadata":{"title":"Draft POA&M","version":"1.0"},
		"system-id":{"identifier-type":"https://ietf.org/rfc/rfc4122","id":%q}%s}`, id, uuid.NewString(), extra))
	return id
}

// TestPlanOfActionAndMilestonesDraft: a POA&M with only its required create fields exports
// valid, with a placeholder item, which goes once the POA&M has an item.
func (s *RoundTripSuite) TestPlanOfActionAndMilestonesDraft() {
	id := s.createPOAMDraft("")
	doc := s.export(poamCollection, export.TypePlanOfActionAndMilestones, id)
	s.Equal(doc, s.export(poamCollection, export.TypePlanOfActionAndMilestones, id), "placeholders are the same on every export")

	var got struct {
		POAM struct {
			Items []struct {
				Title string `json:"title"`
			} `json:"poam-items"`
		} `json:"plan-of-action-and-milestones"`
	}
	s.Require().NoError(json.Unmarshal(doc, &got))
	s.Require().Len(got.POAM.Items, 1)
	s.Equal("No items recorded", got.POAM.Items[0].Title)
	s.Equal([]string{"/plan-of-action-and-milestones/poam-items/0"}, placeholders(doc))

	body := fmt.Sprintf(`{"uuid":%q,"title":"Rotate keys","description":"Rotate the signing keys."}`, uuid.NewString())
	rec := s.do(http.MethodPost, "/api/oscal/"+poamCollection+"/"+id+"/poam-items", []byte(body), "application/json")
	s.Require().Less(rec.Code, 300, rec.Body.String())
	doc = s.export(poamCollection, export.TypePlanOfActionAndMilestones, id)
	s.Require().NoError(json.Unmarshal(doc, &got))
	s.Require().Len(got.POAM.Items, 1)
	s.Equal("Rotate keys", got.POAM.Items[0].Title)
	s.Empty(placeholders(doc))
}

// TestPlanOfActionAndMilestonesStableReexport: exporting a draft, importing it under new
// UUIDs and exporting again gives the same document. (Until the importer removes
// placeholders, phase 5 of the plan, the copy stores them as content.)
func (s *RoundTripSuite) TestPlanOfActionAndMilestonesStableReexport() {
	id := s.createPOAMDraft("")
	renamed := renameUUIDs(s.export(poamCollection, export.TypePlanOfActionAndMilestones, id))
	s.importDocument("draft.json", renamed)
	s.assertSameDocument(renamed, s.export(poamCollection, export.TypePlanOfActionAndMilestones, rootUUID(renamed, export.TypePlanOfActionAndMilestones)))
}

// TestPlanOfActionAndMilestonesExportInvalid: the create route accepts a prop name that
// isn't an OSCAL token, so the export is a 422 naming that field.
func (s *RoundTripSuite) TestPlanOfActionAndMilestonesExportInvalid() {
	id := s.createPOAMDraft(fmt.Sprintf(`,"poam-items":[{"uuid":%q,"title":"Item","description":"Item","props":[{"name":"1 bad name","value":"x"}]}]`, uuid.NewString()))
	s.assertInvalidExport(poamCollection, id, "/plan-of-action-and-milestones/poam-items/0/props/0/name")
}
