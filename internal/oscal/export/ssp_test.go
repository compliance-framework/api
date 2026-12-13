package export

import (
	"testing"

	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFillSystemSecurityPlan(t *testing.T) {
	id := uuid.MustParse("3d6f2a8e-7c1b-4e5a-9f0d-2b4c6e8a1f37")
	placeholder := &[]oscalTypes_1_1_3.Property{PlaceholderProp()}

	draft := func() *oscalTypes_1_1_3.SystemSecurityPlan {
		return &oscalTypes_1_1_3.SystemSecurityPlan{
			Metadata: oscalTypes_1_1_3.Metadata{Title: "Draft system"},
			SystemCharacteristics: oscalTypes_1_1_3.SystemCharacteristics{
				Description: "What it does",
				Status:      oscalTypes_1_1_3.Status{State: "under-major-modification"},
			},
		}
	}

	t.Run("a draft gets derived fields and one placeholder per required list", func(t *testing.T) {
		doc := draft()
		doc.SystemCharacteristics.Status = oscalTypes_1_1_3.Status{}
		fillSystemSecurityPlan(doc, id, nil, "")

		sc := doc.SystemCharacteristics
		assert.Equal(t, "Draft system", sc.SystemName)
		assert.Equal(t, []oscalTypes_1_1_3.SystemId{{IdentifierType: SystemIDTypeUUID, ID: id.String()}}, sc.SystemIds)
		assert.Equal(t, oscalTypes_1_1_3.Status{State: "other", Remarks: StatusNotSet}, sc.Status)
		require.Len(t, sc.SystemInformation.InformationTypes, 1)
		assert.Equal(t, placeholder, sc.SystemInformation.InformationTypes[0].Props)

		users := doc.SystemImplementation.Users
		require.Len(t, users, 1)
		assert.Equal(t, placeholder, users[0].Props)
		components := doc.SystemImplementation.Components
		require.Len(t, components, 1)
		assert.Equal(t, "this-system", components[0].Type)
		assert.Equal(t, "Draft system", components[0].Title)
		assert.Equal(t, "What it does", components[0].Description)
		assert.Equal(t, oscalTypes_1_1_3.SystemComponentStatus{State: "other", Remarks: StatusNotSet}, components[0].Status)
		assert.Equal(t, placeholder, components[0].Props)

		requirements := doc.ControlImplementation.ImplementedRequirements
		require.Len(t, requirements, 1)
		assert.Equal(t, PlaceholderControlID, requirements[0].ControlId)
		assert.Equal(t, placeholder, requirements[0].Props)

		require.NotNil(t, doc.BackMatter)
		resources := *doc.BackMatter.Resources
		require.Len(t, resources, 1)
		assert.Equal(t, "#"+resources[0].UUID, doc.ImportProfile.Href)
		assert.Equal(t, placeholder, resources[0].Props, "with no profile attached, import-profile points at a placeholder")
		assert.Nil(t, resources[0].Rlinks)

		again := draft()
		again.SystemCharacteristics.Status = oscalTypes_1_1_3.Status{}
		fillSystemSecurityPlan(again, id, nil, "")
		assert.Equal(t, doc, again, "the same SSP always gets the same placeholders")
		other := draft()
		fillSystemSecurityPlan(other, uuid.New(), nil, "")
		assert.NotEqual(t, doc.SystemImplementation.Users[0].UUID, other.SystemImplementation.Users[0].UUID, "another SSP gets other ones")
	})

	t.Run("import-profile links the attached profiles", func(t *testing.T) {
		doc := draft()
		existing := oscalTypes_1_1_3.Resource{UUID: "5a0e9c1d-3b2f-4d6a-8e7c-1f9b0a2d4c63", Title: "Kept"}
		doc.BackMatter = &oscalTypes_1_1_3.BackMatter{Resources: &[]oscalTypes_1_1_3.Resource{existing}}
		profiles := []string{"1c0c5b2e-4d0e-4c8a-9a51-0f6e2d7b3a10", "8f2d6a4c-1b3e-4f5a-9c7d-2e0b8a6c4f19"}
		fillSystemSecurityPlan(doc, id, profiles, "ac-1")

		resources := *doc.BackMatter.Resources
		require.Len(t, resources, 2)
		assert.Equal(t, existing, resources[0])
		assert.Equal(t, "#"+resources[1].UUID, doc.ImportProfile.Href)
		assert.Nil(t, resources[1].Props, "a resource linking attached profiles is derived, not a placeholder")
		assert.Equal(t, &[]oscalTypes_1_1_3.ResourceLink{
			{Href: "#" + profiles[0], MediaType: CCFOSCALMediaType},
			{Href: "#" + profiles[1], MediaType: CCFOSCALMediaType},
		}, resources[1].Rlinks)
		assert.Equal(t, "ac-1", doc.ControlImplementation.ImplementedRequirements[0].ControlId)
		assert.Equal(t, oscalTypes_1_1_3.SystemComponentStatus{State: "other", Remarks: "The system is under-major-modification."},
			doc.SystemImplementation.Components[0].Status, "a component has no under-major-modification state")
	})

	t.Run("what the SSP has is left alone", func(t *testing.T) {
		full := func() *oscalTypes_1_1_3.SystemSecurityPlan {
			return &oscalTypes_1_1_3.SystemSecurityPlan{
				Metadata:      oscalTypes_1_1_3.Metadata{Title: "System"},
				ImportProfile: oscalTypes_1_1_3.ImportProfile{Href: "https://example.com/profile.json"},
				SystemCharacteristics: oscalTypes_1_1_3.SystemCharacteristics{
					SystemName: "Name",
					SystemIds:  []oscalTypes_1_1_3.SystemId{{ID: "sys-1"}},
					Status:     oscalTypes_1_1_3.Status{State: "operational"},
					SystemInformation: oscalTypes_1_1_3.SystemInformation{
						InformationTypes: []oscalTypes_1_1_3.InformationType{{Title: "Info", Description: "d"}},
					},
				},
				SystemImplementation: oscalTypes_1_1_3.SystemImplementation{
					Users:      []oscalTypes_1_1_3.SystemUser{{UUID: "u"}},
					Components: []oscalTypes_1_1_3.SystemComponent{{UUID: "c", Type: "software"}},
				},
				ControlImplementation: oscalTypes_1_1_3.ControlImplementation{
					ImplementedRequirements: []oscalTypes_1_1_3.ImplementedRequirement{{UUID: "r", ControlId: "ac-2"}},
				},
			}
		}
		doc := full()
		fillSystemSecurityPlan(doc, id, []string{"1c0c5b2e-4d0e-4c8a-9a51-0f6e2d7b3a10"}, "ac-1")
		assert.Equal(t, full(), doc)
	})

	t.Run("a status with remarks but no state keeps its remarks", func(t *testing.T) {
		doc := draft()
		doc.SystemCharacteristics.Status = oscalTypes_1_1_3.Status{Remarks: "Being decided"}
		fillSystemSecurityPlan(doc, id, nil, "")
		assert.Equal(t, oscalTypes_1_1_3.Status{State: "other", Remarks: "Being decided"}, doc.SystemCharacteristics.Status)
	})
}
