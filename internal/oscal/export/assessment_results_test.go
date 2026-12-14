package export

import (
	"testing"
	"time"

	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFillAssessmentResults(t *testing.T) {
	id := uuid.MustParse("0c6e2f4a-7d3b-4f51-9a8e-2b5d1c7f9e40")
	placeholder := &[]oscalTypes_1_1_3.Property{PlaceholderProp()}
	lastModified := time.Date(2026, 3, 9, 14, 30, 0, 0, time.UTC)

	t.Run("a draft gets a placeholder import-ap and result", func(t *testing.T) {
		doc := &oscalTypes_1_1_3.AssessmentResults{Metadata: oscalTypes_1_1_3.Metadata{LastModified: lastModified}}
		fillAssessmentResults(doc, id)

		require.NotNil(t, doc.BackMatter)
		resources := *doc.BackMatter.Resources
		require.Len(t, resources, 1)
		assert.Equal(t, "#"+resources[0].UUID, doc.ImportAp.Href)
		assert.Equal(t, placeholderUUID("ar-import-ap", id), resources[0].UUID)
		assert.Equal(t, placeholder, resources[0].Props)

		require.Len(t, doc.Results, 1)
		result := doc.Results[0]
		assert.Equal(t, placeholderUUID("ar-result", id), result.UUID, "derived from the results' UUID, so stable")
		assert.Equal(t, "No results recorded", result.Title)
		assert.Equal(t, lastModified, result.Start)
		assert.Equal(t, placeholder, result.Props)
		assert.Equal(t, []oscalTypes_1_1_3.AssessedControls{{IncludeAll: &oscalTypes_1_1_3.IncludeAll{}, Props: placeholder}},
			result.ReviewedControls.ControlSelections)
	})

	t.Run("stored values are kept", func(t *testing.T) {
		selections := []oscalTypes_1_1_3.AssessedControls{{IncludeControls: &[]oscalTypes_1_1_3.AssessedControlsSelectControlById{{ControlId: "ac-1"}}}}
		results := []oscalTypes_1_1_3.Result{
			{UUID: "r1", Title: "Spring", ReviewedControls: oscalTypes_1_1_3.ReviewedControls{ControlSelections: selections}},
			{UUID: "r2", Title: "Autumn"},
		}
		doc := &oscalTypes_1_1_3.AssessmentResults{ImportAp: oscalTypes_1_1_3.ImportAp{Href: "https://example.com/ap.json"}, Results: results}
		fillAssessmentResults(doc, id)

		assert.Equal(t, "https://example.com/ap.json", doc.ImportAp.Href)
		assert.Nil(t, doc.BackMatter)
		require.Len(t, doc.Results, 2)
		assert.Equal(t, "Spring", doc.Results[0].Title)
		assert.Equal(t, selections, doc.Results[0].ReviewedControls.ControlSelections)
		assert.Equal(t, []oscalTypes_1_1_3.AssessedControls{{IncludeAll: &oscalTypes_1_1_3.IncludeAll{}, Props: placeholder}},
			doc.Results[1].ReviewedControls.ControlSelections, "each result without selections gets its own")
	})
}

func TestNonEmpty(t *testing.T) {
	assert.Nil(t, nonEmpty(nil))
	assert.Nil(t, nonEmpty(&oscalTypes_1_1_3.LocalDefinitions{}))
	ld := &oscalTypes_1_1_3.LocalDefinitions{Remarks: "kept"}
	assert.Same(t, ld, nonEmpty(ld))
}
