package export

import (
	"context"
	"time"

	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/compliance-framework/api/internal/service/relational"
)

// planOfActionAndMilestonesPaths are the arrays of a POA&M stored as rows. Everything else
// it has (import-ssp, system-id, local definitions, and each item's fields) is a JSON
// column of the rows loaded here.
var planOfActionAndMilestonesPaths = []string{"PoamItems", "Observations", "Risks", "Findings"}

// PlanOfActionAndMilestones exports the POA&M id as a complete OSCAL plan of action and
// milestones document.
func PlanOfActionAndMilestones(ctx context.Context, db *gorm.DB, id uuid.UUID) ([]byte, error) {
	db = db.WithContext(ctx)

	var poam relational.PlanOfActionAndMilestones
	if err := first(preloadDocument(db, nil, planOfActionAndMilestonesPaths), &poam, TypePlanOfActionAndMilestones, id); err != nil {
		return nil, err
	}

	doc := poam.MarshalOscal()
	fillMetadata(&doc.Metadata, time.Now())
	fillPlanOfActionAndMilestones(doc, id)
	return finish(TypePlanOfActionAndMilestones, id.String(), doc)
}

// fillPlanOfActionAndMilestones sets the fields OSCAL requires that a POA&M built in CCF may
// lack: at least one POA&M item.
func fillPlanOfActionAndMilestones(doc *oscalTypes_1_1_3.PlanOfActionAndMilestones, id uuid.UUID) {
	if len(doc.PoamItems) == 0 {
		doc.PoamItems = []oscalTypes_1_1_3.PoamItem{{
			UUID:        placeholderUUID("poam-item", id),
			Title:       "No items recorded",
			Description: "The plan of action and milestones has no item in CCF. OSCAL requires at least one, so CCF added this placeholder.",
			Props:       &[]oscalTypes_1_1_3.Property{PlaceholderProp()},
		}}
	}
}
