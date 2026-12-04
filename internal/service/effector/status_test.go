package effector

import (
	"testing"

	"github.com/compliance-framework/api/sdk/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMergeRefs(t *testing.T) {
	stored := map[string]any{"ts": "1", "channel": "C1", "keep": true}
	got := MergeRefs(stored, map[string]any{"ts": "2", "channel": nil, "new": 3})
	require.Equal(t, map[string]any{"ts": "2", "keep": true, "new": 3}, got)
	require.Equal(t, stored, MergeRefs(stored, nil))
	require.Equal(t, map[string]any{"ts": "1", "channel": "C1", "keep": true}, stored, "the stored refs are untouched")
}

func TestValidateStatusReport(t *testing.T) {
	require.NoError(t, ValidateStatusReport(types.EffectStatusReport{Generation: 1, Status: types.EffectStatusWaiting,
		Links: []types.EffectLink{{Rel: "", Href: "javascript:alert(1)"}}}), "links don't fail a report")
	var verr *ValidationError
	require.ErrorAs(t, ValidateStatusReport(types.EffectStatusReport{Generation: 0, Status: "nope"}), &verr)
	assert.Contains(t, verr.Fields, "generation")
	assert.Contains(t, verr.Fields, "status")
}

func TestValidLinks(t *testing.T) {
	good := types.EffectLink{Rel: "pull-request", Href: "https://github.com/acme/infra/pull/91", Title: "PR"}
	kept, dropped := ValidLinks([]types.EffectLink{
		good,
		{Rel: "page", Href: "http://ccf.example/evidence/1"},
		{Rel: "", Href: "https://ccf.example"},
		{Rel: "x", Href: "javascript:alert(1)"},
		{Rel: "x", Href: "https:///no-host"},
		{Rel: "x", Href: "https://%zz"},
	})
	assert.Equal(t, []types.EffectLink{good}, kept)
	assert.Equal(t, 5, dropped)

	kept, dropped = ValidLinks(nil)
	assert.Nil(t, kept, "no links in the report: the stored ones are kept")
	assert.Zero(t, dropped)
	kept, dropped = ValidLinks([]types.EffectLink{})
	assert.Equal(t, []types.EffectLink{}, kept, "an empty list clears them")
	assert.Zero(t, dropped)
	kept, _ = ValidLinks([]types.EffectLink{{Rel: "x", Href: "http://x"}})
	assert.Equal(t, []types.EffectLink{}, kept, "all dropped: the stored ones are cleared")
}

func TestWithDroppedLinks(t *testing.T) {
	assert.Equal(t, "done", withDroppedLinks("done", 0))
	assert.Equal(t, "", withDroppedLinks("", 0))
	assert.Equal(t, "dropped 1 invalid link", withDroppedLinks(" ", 1))
	assert.Equal(t, "Pull request opened (dropped 2 invalid links)", withDroppedLinks("Pull request opened", 2))
}
