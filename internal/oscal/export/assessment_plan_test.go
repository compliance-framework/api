package export

import (
	"testing"

	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFillAssessmentPlan(t *testing.T) {
	id := uuid.MustParse("5b0f7c2e-91a4-4d36-8e1f-6c2a9d4b7e13")
	placeholder := &[]oscalTypes_1_1_3.Property{PlaceholderProp()}

	t.Run("a draft gets a placeholder import-ssp and control selection", func(t *testing.T) {
		doc := &oscalTypes_1_1_3.AssessmentPlan{}
		fillAssessmentPlan(doc, id)

		require.NotNil(t, doc.BackMatter)
		resources := *doc.BackMatter.Resources
		require.Len(t, resources, 1)
		assert.Equal(t, "#"+resources[0].UUID, doc.ImportSsp.Href)
		assert.Equal(t, placeholderUUID("ap-import-ssp", id), resources[0].UUID, "derived from the plan's UUID, so stable")
		assert.Equal(t, placeholder, resources[0].Props)
		assert.Equal(t, []oscalTypes_1_1_3.AssessedControls{{IncludeAll: &oscalTypes_1_1_3.IncludeAll{}, Props: placeholder}},
			doc.ReviewedControls.ControlSelections)
	})

	t.Run("stored values are kept", func(t *testing.T) {
		selections := []oscalTypes_1_1_3.AssessedControls{{IncludeControls: &[]oscalTypes_1_1_3.AssessedControlsSelectControlById{{ControlId: "ac-1"}}}}
		doc := &oscalTypes_1_1_3.AssessmentPlan{
			ImportSsp:        oscalTypes_1_1_3.ImportSsp{Href: "https://example.com/ssp.json"},
			ReviewedControls: oscalTypes_1_1_3.ReviewedControls{ControlSelections: selections},
		}
		fillAssessmentPlan(doc, id)

		assert.Equal(t, "https://example.com/ssp.json", doc.ImportSsp.Href)
		assert.Nil(t, doc.BackMatter)
		assert.Equal(t, selections, doc.ReviewedControls.ControlSelections)
	})
}

func TestNested(t *testing.T) {
	assert.Empty(t, nested("Tasks", 0))
	assert.Equal(t, []string{"Tasks", "Tasks.Tasks", "Tasks.Tasks.Tasks"}, nested("Tasks", 3))
}
