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

// Template fields must parse, and use only the variables they declare.
func TestCheckParamsTemplates(t *testing.T) {
	schema := datatypes.JSON(`{"type":"object","properties":{
		"title":{"type":"string"},
		"on":{"type":"object","properties":{"activated":{"type":"object","properties":{
			"title":{"type":"string","format":"template","x-ccf-variables":[{"name":".Rule"},{"name":".Subject.Title"},{"name":".Subject.Labels"}]},
			"text":{"type":"string","format":"template"}}}}}}}`)
	action := &effectors.EffectorAction{ParamsSchema: schema}

	assert.Empty(t, CheckParams(action, map[string]any{"title": "{{.Nope", "on": map[string]any{"activated": map[string]any{
		"title": "{{.Subject.Title}} {{.Subject.Labels.team}}", "text": "{{.Anything}}"}}}),
		"a plain string field isn't a template; a field without variables only has to parse")

	errs := CheckParams(action, map[string]any{"on": map[string]any{"activated": map[string]any{"title": "{{.Subject.Title"}}})
	if assert.Len(t, errs, 1) {
		assert.Equal(t, "on.activated.title", errs[0].Path)
		assert.Equal(t, "template: unclosed action", errs[0].Message)
	}
	errs = CheckParams(action, map[string]any{"on": map[string]any{"activated": map[string]any{"title": "{{.Nope}}", "text": "{{end}}"}}})
	if assert.Len(t, errs, 2) {
		assert.Equal(t, "on.activated.text", errs[0].Path)
		assert.Equal(t, "on.activated.title", errs[1].Path)
		assert.Equal(t, "template: unknown variable .Nope (known: .Rule, .Subject.Title, .Subject.Labels)", errs[1].Message)
	}
	// A value of the wrong type is the schema's error only.
	errs = CheckParams(action, map[string]any{"on": map[string]any{"activated": map[string]any{"title": 3}}})
	if assert.Len(t, errs, 1) {
		assert.Contains(t, errs[0].Message, "must be a string")
	}
	assert.False(t, ParamsMatch(action, []byte(`{"on":{"activated":{"title":"{{.Nope}}"}}}`)), "a stored bad template no longer matches")
}
