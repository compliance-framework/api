package params

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func decode(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal([]byte(s), &m))
	return m
}

func TestValidate(t *testing.T) {
	long := make([]byte, DefaultMaxLength+1)
	for i := range long {
		long[i] = 'a'
	}
	cases := []struct {
		name   string
		params string
		want   []FieldError
	}{
		{"empty", `{}`, nil},
		{"valid", `{"layout":"short","mention":true,"max-subjects":5,"fields":["url","labels"],"on":{"activated":{"text":"hi","post":false}}}`, nil},
		{"integer as float", `{"max-subjects":5.0}`, nil},
		{"unknown top", `{"colour":"red"}`, []FieldError{{"colour", "unknown parameter"}}},
		{"unknown nested", `{"on":{"cleared":{"text":"x"}}}`, []FieldError{{"on.cleared", "unknown parameter"}}},
		{"enum", `{"layout":"long"}`, []FieldError{{"layout", `"long" is not one of short, detailed`}}},
		{"string type", `{"layout":1}`, []FieldError{{"layout", "must be a string"}}},
		{"null", `{"layout":null}`, []FieldError{{"layout", "must be a string"}}},
		{"boolean type", `{"mention":"yes"}`, []FieldError{{"mention", "must be a boolean"}}},
		{"integer type", `{"max-subjects":1.5}`, []FieldError{{"max-subjects", "must be an integer"}}},
		{"integer min", `{"max-subjects":0}`, []FieldError{{"max-subjects", "must be at least 1"}}},
		{"integer max", `{"max-subjects":51}`, []FieldError{{"max-subjects", "must be at most 50"}}},
		{"integer past int64", `{"max-subjects":9223372036854775808}`, []FieldError{{"max-subjects", "must be an integer"}}},
		{"maxLength", `{"title":"012345678901234567890"}`, []FieldError{{"title", "is 21 characters long, at most 20 allowed"}}},
		{"maxLength runes", `{"title":"ééééééééééééééééééé"}`, nil},
		{"default maxLength", `{"on":{"activated":{"text":"` + string(long) + `"}}}`, []FieldError{{"on.activated.text", "is 4097 characters long, at most 4096 allowed"}}},
		{"array type", `{"fields":"url"}`, []FieldError{{"fields", "must be an array of strings"}}},
		{"array item enum", `{"fields":["url","owner"]}`, []FieldError{{"fields[1]", `"owner" is not one of status, labels, url`}}},
		{"object type", `{"on":"x"}`, []FieldError{{"on", "must be an object"}}},
		{"several sorted", `{"z":1,"layout":"x","a":2}`, []FieldError{{"a", "unknown parameter"}, {"layout", `"x" is not one of short, detailed`}, {"z", "unknown parameter"}}},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, Validate([]byte(slackSchema), decode(t, tt.params)))
		})
	}
}

func TestValidateWithoutSchema(t *testing.T) {
	assert.Empty(t, Validate(nil, nil))
	assert.Empty(t, Validate(nil, map[string]any{}))
	assert.Equal(t, []FieldError{{"layout", "unknown parameter: the action declares no parameters"}}, Validate([]byte("null"), map[string]any{"layout": "short"}))
}

func TestValidateInvalidSchema(t *testing.T) {
	errs := Validate([]byte(`{"type":"string"}`), map[string]any{})
	require.Len(t, errs, 1)
	assert.Equal(t, "", errs[0].Path)
	assert.Contains(t, errs[0].Message, "invalid parameter schema")
}

func TestValidateGoTypes(t *testing.T) {
	s, err := Parse([]byte(slackSchema))
	require.NoError(t, err)
	assert.Empty(t, s.Validate(map[string]any{"max-subjects": 3, "fields": []string{"url"}, "mention": true}))
	assert.Equal(t, []FieldError{{"fields[0]", `"x" is not one of status, labels, url`}}, s.Validate(map[string]any{"fields": []string{"x"}}))
}

func TestCheckLocked(t *testing.T) {
	params := decode(t, `{"layout":"short","on":{"activated":{"text":"x"}}}`)
	cases := []struct {
		name   string
		locked []string
		params map[string]any
		want   []FieldError
	}{
		{"none", nil, params, nil},
		{"unset field", []string{"mention"}, params, nil},
		{"top level", []string{"layout"}, params, []FieldError{{"layout", "locked by the operator"}}},
		{"nested", []string{"on.activated.text"}, params, []FieldError{{"on.activated.text", "locked by the operator"}}},
		{"nested sibling unset", []string{"on.repeated.text"}, params, nil},
		{"parent locked", []string{"on"}, params, []FieldError{{"on", "locked by the operator"}}},
		{"all", []string{"*"}, params, []FieldError{{"layout", "locked by the operator"}, {"on", "locked by the operator"}}},
		{"all, empty params", []string{"*"}, map[string]any{}, nil},
		{"dedup", []string{"layout", "layout", "*"}, params, []FieldError{{"layout", "locked by the operator"}, {"on", "locked by the operator"}}},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, CheckLocked(tt.locked, tt.params))
		})
	}
}

func TestCheckLockedPaths(t *testing.T) {
	assert.Empty(t, CheckLockedPaths([]byte(slackSchema), []string{"*", "layout", "on", "on.activated.text"}))
	assert.Equal(t, []FieldError{{"colour", "no such parameter in the schema"}, {"on.cleared.text", "no such parameter in the schema"}, {"layout.x", "no such parameter in the schema"}},
		CheckLockedPaths([]byte(slackSchema), []string{"colour", "on.cleared.text", "layout.x"}))
	assert.Equal(t, []FieldError{{"layout", "no such parameter in the schema"}}, CheckLockedPaths(nil, []string{"*", "layout"}))
}

func TestDefaults(t *testing.T) {
	got, err := Defaults([]byte(slackSchema))
	require.NoError(t, err)
	assert.Equal(t, decode(t, `{
		"layout": "detailed", "mention": false, "max-subjects": 10, "fields": ["status"],
		"on": {"activated": {"text": "Failing: {{.Subject.Title}}", "post": true}}
	}`), got)

	none, err := Defaults(nil)
	require.NoError(t, err)
	assert.Empty(t, none)

	objDefault, err := Defaults([]byte(`{"type":"object","properties":{"o":{"type":"object","properties":{"a":{"type":"string","default":"x"},"b":{"type":"string","default":"y"}},"default":{"b":"z"}}}}`))
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"o": map[string]any{"a": "x", "b": "z"}}, objDefault, "an object's default is merged over its fields' defaults")

	_, err = Defaults([]byte(`{"type":"string"}`))
	assert.Error(t, err)
}

func TestMerge(t *testing.T) {
	schemaDefaults := decode(t, `{"layout":"detailed","mention":false,"on":{"activated":{"text":"schema","post":true}}}`)
	operator := decode(t, `{"layout":"short","on":{"activated":{"text":"operator"}}}`)
	cases := []struct {
		name   string
		rule   string
		locked []string
		want   string
	}{
		{"defaults only", `{}`, nil, `{"layout":"short","mention":false,"on":{"activated":{"text":"operator","post":true}}}`},
		{"rule wins", `{"layout":"detailed","mention":true}`, nil, `{"layout":"detailed","mention":true,"on":{"activated":{"text":"operator","post":true}}}`},
		{"nested merge", `{"on":{"activated":{"post":false},"repeated":{"text":"again"}}}`, nil, `{"layout":"short","mention":false,"on":{"activated":{"text":"operator","post":false},"repeated":{"text":"again"}}}`},
		{"locked resets to operator", `{"layout":"detailed","mention":true}`, []string{"layout"}, `{"layout":"short","mention":true,"on":{"activated":{"text":"operator","post":true}}}`},
		{"locked resets to schema", `{"mention":true}`, []string{"mention"}, `{"layout":"short","mention":false,"on":{"activated":{"text":"operator","post":true}}}`},
		{"locked nested", `{"on":{"activated":{"text":"rule","post":false}}}`, []string{"on.activated.text"}, `{"layout":"short","mention":false,"on":{"activated":{"text":"operator","post":false}}}`},
		{"locked unset removed", `{"on":{"repeated":{"text":"rule"}}}`, []string{"on.repeated.text"}, `{"layout":"short","mention":false,"on":{"activated":{"text":"operator","post":true},"repeated":{}}}`},
		{"locked all", `{"layout":"detailed","extra":1}`, []string{"*"}, `{"layout":"short","mention":false,"on":{"activated":{"text":"operator","post":true}}}`},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			rule := decode(t, tt.rule)
			assert.Equal(t, decode(t, tt.want), Merge(schemaDefaults, operator, rule, tt.locked))
		})
	}
	// Inputs are untouched.
	assert.Equal(t, decode(t, `{"layout":"detailed","mention":false,"on":{"activated":{"text":"schema","post":true}}}`), schemaDefaults)
	assert.Equal(t, decode(t, `{"layout":"short","on":{"activated":{"text":"operator"}}}`), operator)
	assert.Equal(t, map[string]any{}, Merge(nil, nil, nil, nil))
}
