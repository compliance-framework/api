package effectors

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/datatypes"
)

func TestModelsReversed(t *testing.T) {
	models := Models()
	reversed := ModelsReversed()
	require.Len(t, reversed, len(models))
	for i := range models {
		assert.IsType(t, models[i], reversed[len(models)-1-i])
	}
	assert.IsType(t, &DomainEvent{}, models[0])
	assert.IsType(t, &EffectorAction{}, reversed[0])
}

func TestDecodeParams(t *testing.T) {
	for _, raw := range []string{"", "null", " null ", "{}"} {
		got, err := DecodeParams(datatypes.JSON(raw))
		require.NoError(t, err, raw)
		assert.Equal(t, map[string]any{}, got, raw)
	}
	got, err := DecodeParams(datatypes.JSON(`{"layout":"short","on":{"repeated":{"post":false}}}`))
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"layout": "short", "on": map[string]any{"repeated": map[string]any{"post": false}}}, got)

	_, err = DecodeParams(datatypes.JSON(`["not", "an", "object"]`))
	assert.Error(t, err)
}

func TestEncodeParams(t *testing.T) {
	raw, err := EncodeParams(nil)
	require.NoError(t, err)
	assert.Nil(t, raw, "an empty object is stored as null")
	raw, err = EncodeParams(map[string]any{})
	require.NoError(t, err)
	assert.Nil(t, raw)

	raw, err = EncodeParams(map[string]any{"layout": "short"})
	require.NoError(t, err)
	assert.JSONEq(t, `{"layout":"short"}`, string(raw))
	back, err := DecodeParams(raw)
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"layout": "short"}, back)

	_, err = EncodeParams(map[string]any{"bad": func() {}})
	assert.Error(t, err)
}

func TestEffectorActionParamsAccessors(t *testing.T) {
	var none EffectorAction
	locked, err := none.Locked()
	require.NoError(t, err)
	assert.Empty(t, locked)
	assert.Nil(t, none.Schema())

	nulls := EffectorAction{ParamsLocked: datatypes.JSON("null"), ParamsSchema: datatypes.JSON("null")}
	locked, err = nulls.Locked()
	require.NoError(t, err)
	assert.Empty(t, locked)
	assert.Nil(t, nulls.Schema())

	schema := `{"type":"object","properties":{"layout":{"type":"string"}}}`
	a := EffectorAction{ParamsLocked: datatypes.JSON(`["layout","*"]`), ParamsSchema: datatypes.JSON(schema)}
	locked, err = a.Locked()
	require.NoError(t, err)
	assert.Equal(t, []string{"layout", "*"}, locked)
	assert.Equal(t, json.RawMessage(schema), a.Schema())

	// A stored lock list that doesn't decode is an error, not "nothing locked".
	for _, bad := range []string{`{"layout":true}`, `["layout"`, `[1]`} {
		_, err = EffectorAction{ParamsLocked: datatypes.JSON(bad)}.Locked()
		assert.Error(t, err, bad)
	}
}
