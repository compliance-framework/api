package relational

import (
	"encoding/json"
	"os"
	"testing"

	oscaltypes113 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
)

func TestBase64_OscalMarshalling(t *testing.T) {
	oscalBase := oscaltypes113.Base64{
		Filename:  "file.txt",
		MediaType: "text/plain",
		Value:     "dGVzdC12YWx1ZQ==",
	}
	inputJson, err := json.Marshal(oscalBase)
	assert.NoError(t, err)

	b := &Base64{}
	b.UnmarshalOscal(oscalBase)
	output := b.MarshalOscal()
	outputJson, err := json.Marshal(output)
	assert.NoError(t, err)
	assert.JSONEq(t, string(inputJson), string(outputJson))
}

func TestHash_OscalMarshalling(t *testing.T) {
	oscalHash := oscaltypes113.Hash{
		Algorithm: "SHA-256",
		Value:     "abc123",
	}
	inputJson, err := json.Marshal(oscalHash)
	assert.NoError(t, err)

	h := &Hash{}
	h.UnmarshalOscal(oscalHash)
	output := h.MarshalOscal()
	outputJson, err := json.Marshal(output)
	assert.NoError(t, err)
	assert.JSONEq(t, string(inputJson), string(outputJson))
}

func TestResourceLink_OscalMarshalling(t *testing.T) {
	oscalRL := oscaltypes113.ResourceLink{
		Href:      "http://example.com",
		MediaType: "application/pdf",
		Hashes: &[]oscaltypes113.Hash{
			{
				Algorithm: "SHA-256",
				Value:     "def456",
			},
		},
	}
	inputJson, err := json.Marshal(oscalRL)
	assert.NoError(t, err)

	rl := &ResourceLink{}
	rl.UnmarshalOscal(oscalRL)
	output := rl.MarshalOscal()
	outputJson, err := json.Marshal(output)
	assert.NoError(t, err)
	assert.JSONEq(t, string(inputJson), string(outputJson))
}

func TestCitation_OscalMarshalling(t *testing.T) {
	oscalCit := oscaltypes113.Citation{
		Text: "example citation",
	}
	inputJson, err := json.Marshal(oscalCit)
	assert.NoError(t, err)

	c := &Citation{}
	c.UnmarshalOscal(oscalCit)
	output := c.MarshalOscal()
	outputJson, err := json.Marshal(output)
	assert.NoError(t, err)
	assert.JSONEq(t, string(inputJson), string(outputJson))
}

func TestBackMatterResource_OscalMarshalling(t *testing.T) {
	oscalRes := oscaltypes113.Resource{
		UUID:        uuid.New().String(),
		Title:       "title",
		Description: "desc",
		Remarks:     "remarks",
		Citation: &oscaltypes113.Citation{
			Text: "Some Citation",
		},
	}
	inputJson, err := json.Marshal(oscalRes)
	assert.NoError(t, err)

	br := &BackMatterResource{}
	br.UnmarshalOscal(oscalRes)
	output := br.MarshalOscal()
	outputJson, err := json.Marshal(output)
	assert.NoError(t, err)
	assert.JSONEq(t, string(inputJson), string(outputJson))
}

func TestBackMatter_OscalMarshalling(t *testing.T) {
	oscalBM := oscaltypes113.BackMatter{
		Resources: &[]oscaltypes113.Resource{
			{
				UUID:        uuid.New().String(),
				Title:       "res-title",
				Description: "res-desc",
				Remarks:     "res-remarks",
			},
		},
	}
	inputJson, err := json.Marshal(oscalBM)
	assert.NoError(t, err)

	bm := &BackMatter{}
	bm.UnmarshalOscal(oscalBM)
	output := bm.MarshalOscal()
	outputJson, err := json.Marshal(output)
	assert.NoError(t, err)
	assert.JSONEq(t, string(inputJson), string(outputJson))
}

// TestDocumentsLeaveOutEmptyBackMatter: back-matter is optional, but when present its
// resources need at least one entry. A document stored with an empty back-matter (the UI's
// create forms send `back-matter: {resources: []}`) must marshal without the section, not
// as `"back-matter": {"resources": []}`, which the OSCAL schema rejects.
func TestDocumentsLeaveOutEmptyBackMatter(t *testing.T) {
	read := func(t *testing.T, fixture string, model string, into any) {
		raw, err := os.ReadFile("../../../testdata/" + fixture)
		assert.NoError(t, err)
		var wrapped map[string]json.RawMessage
		assert.NoError(t, json.Unmarshal(raw, &wrapped))
		assert.NoError(t, json.Unmarshal(wrapped[model], into))
	}
	marshal := func(t *testing.T, v any) map[string]any {
		raw, err := json.Marshal(v)
		assert.NoError(t, err)
		out := map[string]any{}
		assert.NoError(t, json.Unmarshal(raw, &out))
		return out
	}

	tests := map[string]func(t *testing.T) map[string]any{
		"catalog": func(t *testing.T) map[string]any {
			var o oscaltypes113.Catalog
			read(t, "basic-catalog.json", "catalog", &o)
			doc := (&Catalog{}).UnmarshalOscal(o)
			doc.BackMatter = &BackMatter{}
			return marshal(t, doc.MarshalOscal())
		},
		"profile": func(t *testing.T) map[string]any {
			var o oscaltypes113.Profile
			read(t, "profile_fedramp_low.json", "profile", &o)
			doc := (&Profile{}).UnmarshalOscal(o)
			doc.BackMatter = &BackMatter{}
			return marshal(t, doc.MarshalOscal())
		},
		"system security plan": func(t *testing.T) map[string]any {
			var o oscaltypes113.SystemSecurityPlan
			read(t, "goodread_ssp.json", "system-security-plan", &o)
			doc := (&SystemSecurityPlan{}).UnmarshalOscal(o)
			doc.BackMatter = &BackMatter{}
			return marshal(t, doc.MarshalOscal())
		},
		"component definition": func(t *testing.T) map[string]any {
			var o oscaltypes113.ComponentDefinition
			read(t, "sp800-53-component.json", "component-definition", &o)
			doc := (&ComponentDefinition{}).UnmarshalOscal(o)
			doc.BackMatter = BackMatter{}
			return marshal(t, doc.MarshalOscal())
		},
		"plan of action and milestones": func(t *testing.T) map[string]any {
			var o oscaltypes113.PlanOfActionAndMilestones
			read(t, "goodread_poam.json", "plan-of-action-and-milestones", &o)
			doc := (&PlanOfActionAndMilestones{}).UnmarshalOscal(o)
			doc.BackMatter = BackMatter{}
			return marshal(t, doc.MarshalOscal())
		},
	}
	for name, marshalEmpty := range tests {
		t.Run(name, func(t *testing.T) {
			out := marshalEmpty(t)
			assert.NotEmpty(t, out["uuid"], "the document itself marshalled")
			assert.NotContains(t, out, "back-matter")
		})
	}
}
