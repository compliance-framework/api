package export

import (
	"testing"

	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFillPlanOfActionAndMilestones(t *testing.T) {
	id := uuid.MustParse("7e2a5c19-3b8d-4f06-a1c4-9d6e0b2f8a57")

	t.Run("a draft gets a placeholder item", func(t *testing.T) {
		doc := &oscalTypes_1_1_3.PlanOfActionAndMilestones{}
		fillPlanOfActionAndMilestones(doc, id)

		require.Len(t, doc.PoamItems, 1)
		item := doc.PoamItems[0]
		assert.Equal(t, placeholderUUID("poam-item", id), item.UUID, "derived from the POA&M's UUID, so stable")
		assert.Equal(t, "No items recorded", item.Title)
		assert.NotEmpty(t, item.Description)
		assert.Equal(t, &[]oscalTypes_1_1_3.Property{PlaceholderProp()}, item.Props)
	})

	t.Run("stored items are kept", func(t *testing.T) {
		items := []oscalTypes_1_1_3.PoamItem{{UUID: "i1", Title: "Rotate keys"}, {UUID: "i2", Title: "Patch"}}
		doc := &oscalTypes_1_1_3.PlanOfActionAndMilestones{PoamItems: items}
		fillPlanOfActionAndMilestones(doc, id)

		assert.Equal(t, items, doc.PoamItems)
	})
}
