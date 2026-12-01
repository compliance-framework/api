package rules

import (
	"testing"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/stretchr/testify/assert"
	"gorm.io/datatypes"
)

func TestCheckParams(t *testing.T) {
	schema := datatypes.JSON(`{"type":"object","properties":{"layout":{"type":"string"},"mention":{"type":"boolean"}}}`)
	action := &effectors.EffectorAction{ParamsSchema: schema, ParamsLocked: datatypes.JSON(`["layout"]`)}

	assert.Empty(t, CheckParams(nil, map[string]any{"anything": 1}))
	assert.Empty(t, CheckParams(action, map[string]any{"mention": true}))

	errs := CheckParams(action, map[string]any{"layout": "long"})
	if assert.Len(t, errs, 1) {
		assert.Equal(t, "layout", errs[0].Path)
	}
	assert.NotEmpty(t, CheckParams(action, map[string]any{"mention": "yes"}))

	assert.True(t, ParamsMatch(action, []byte(`{"mention":true}`)))
	assert.False(t, ParamsMatch(action, []byte(`{"layout":"long"}`)))
	assert.False(t, ParamsMatch(action, []byte(`not json`)))
}

// A stored lock list that doesn't decode locks everything instead of nothing.
func TestCheckParamsUndecodableLocksFailClosed(t *testing.T) {
	schema := datatypes.JSON(`{"type":"object","properties":{"layout":{"type":"string"}}}`)
	action := &effectors.EffectorAction{ParamsSchema: schema, ParamsLocked: datatypes.JSON(`{"layout":true}`)}

	errs := CheckParams(action, map[string]any{"layout": "long"})
	if assert.Len(t, errs, 1) {
		assert.Equal(t, "layout", errs[0].Path)
	}
	assert.Empty(t, CheckParams(action, nil))
	assert.False(t, ParamsMatch(action, []byte(`{"layout":"long"}`)))
	assert.True(t, ParamsMatch(action, nil))
}
