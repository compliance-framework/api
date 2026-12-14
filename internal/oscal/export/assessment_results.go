package export

import (
	"context"
	"time"

	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/compliance-framework/api/internal/service/relational"
)

// assessmentResultsPaths are the preload paths of assessment results.
var assessmentResultsPaths = func() assessmentPaths {
	var a assessmentPaths
	a.localDefinitions("LocalDefinitions")
	a.ordered = append(a.ordered,
		"Results",
		"Results.Attestations",
		"Results.AssessmentLog.Entries",
		"Results.AssessmentLog.Entries.LoggedBy",
		"Results.AssessmentLog.Entries.RelatedTasks",
		"Results.Observations",
		"Results.Findings",
		"Results.Risks",
	)
	a.plain = append(a.plain, "Results.AssessmentLog", "Results.AssessmentLog.Entries.RelatedTasks.IdentifiedSubject")
	a.withRoles("Results.AssessmentLog.Entries.RelatedTasks", "ResponsibleParties")
	a.subjects("Results.AssessmentLog.Entries.RelatedTasks.Subjects")
	a.subjects("Results.AssessmentLog.Entries.RelatedTasks.IdentifiedSubject.Subjects")
	a.withRoles("Results.Attestations", "ResponsibleParties")
	a.localDefinitions("Results.LocalDefinitions")
	a.reviewedControls("Results.ReviewedControls")
	return a
}()

// AssessmentResults exports the assessment results id as a complete OSCAL assessment
// results document.
func AssessmentResults(ctx context.Context, db *gorm.DB, id uuid.UUID) ([]byte, error) {
	db = db.WithContext(ctx)

	var ar relational.AssessmentResult
	paths := assessmentResultsPaths
	if err := first(paths.preload(db), &ar, TypeAssessmentResults, id); err != nil {
		return nil, err
	}

	doc := ar.MarshalOscal()
	completeAssessmentResults(doc, &ar)
	fillMetadata(&doc.Metadata, time.Now())
	fillAssessmentResults(doc, id)
	return finish(TypeAssessmentResults, id.String(), doc)
}

// completeAssessmentResults adds what MarshalOscal leaves out of the stored document, and
// drops the empty local definitions it always gives a result. /full, which uses
// MarshalOscal, stays as it is.
func completeAssessmentResults(doc *oscalTypes_1_1_3.AssessmentResults, ar *relational.AssessmentResult) {
	if ar.BackMatter != nil {
		doc.BackMatter = ar.BackMatter.MarshalOscal()
	}
	doc.LocalDefinitions = nonEmpty(doc.LocalDefinitions)
	for i := range doc.Results {
		result := &doc.Results[i]
		result.LocalDefinitions = nonEmpty(result.LocalDefinitions)
		// An assessment log entry's uuid is required, and MarshalOscal leaves it out.
		if result.AssessmentLog != nil {
			for j := range result.AssessmentLog.Entries {
				result.AssessmentLog.Entries[j].UUID = ar.Results[i].AssessmentLog.Entries[j].ID.String()
			}
		}
		if result.Attestations != nil {
			attestations := *result.Attestations
			for j := range min(len(attestations), len(ar.Results[i].Attestations)) {
				dropGeneratedPartUUIDs(ar.Results[i].Attestations[j].Parts, attestations[j].Parts)
			}
		}
	}
}

func nonEmpty(ld *oscalTypes_1_1_3.LocalDefinitions) *oscalTypes_1_1_3.LocalDefinitions {
	if ld == nil || *ld == (oscalTypes_1_1_3.LocalDefinitions{}) {
		return nil
	}
	return ld
}

// fillAssessmentResults sets the fields OSCAL requires that assessment results built in
// CCF may lack. CCF doesn't link assessment results to one of its assessment plans, so a
// missing import-ap can only point at a placeholder. Call it after fillMetadata: a
// placeholder result starts at metadata.last-modified.
func fillAssessmentResults(doc *oscalTypes_1_1_3.AssessmentResults, id uuid.UUID) {
	if doc.ImportAp.Href == "" {
		doc.ImportAp.Href = "#" + addPlaceholderResource(&doc.BackMatter, placeholderUUID("ar-import-ap", id),
			"Placeholder assessment plan",
			"The assessment results import no assessment plan in CCF. OSCAL requires import-ap, so CCF added this placeholder.")
	}
	if len(doc.Results) == 0 {
		doc.Results = []oscalTypes_1_1_3.Result{{
			UUID:        placeholderUUID("ar-result", id),
			Title:       "No results recorded",
			Description: "The assessment results have no result in CCF. OSCAL requires at least one, so CCF added this placeholder.",
			Start:       doc.Metadata.LastModified,
			Props:       &[]oscalTypes_1_1_3.Property{PlaceholderProp()},
		}}
	}
	for i := range doc.Results {
		fillControlSelections(&doc.Results[i].ReviewedControls)
	}
}
