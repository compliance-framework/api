package params

import (
	"errors"
	"math"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// slackSchema is the kind of schema a notify plugin declares: an enum layout, a template per
// transition under `on`, toggles, integers and a multi-select.
const slackSchema = `{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "layout": {"type": "string", "enum": ["short", "detailed"], "default": "detailed", "title": "Layout"},
    "mention": {"type": "boolean", "default": false},
    "max-subjects": {"type": "integer", "minimum": 1, "maximum": 50, "default": 10},
    "fields": {"type": "array", "items": {"type": "string", "enum": ["status", "labels", "url"]}, "default": ["status"]},
    "title": {"type": "string", "maxLength": 20},
    "on": {
      "type": "object",
      "properties": {
        "activated": {
          "type": "object",
          "properties": {
            "text": {
              "type": "string", "format": "template", "default": "Failing: {{.Subject.Title}}",
              "x-ccf-variables": [{"name": ".Subject.Title", "description": "The subject's title"}]
            },
            "post": {"type": "boolean", "default": true}
          }
        },
        "repeated": {
          "type": "object",
          "properties": {"text": {"type": "string", "format": "template"}}
        }
      }
    }
  }
}`

func TestValidateSchemaAccepts(t *testing.T) {
	cases := map[string]string{
		"slack":          slackSchema,
		"empty":          ``,
		"null":           `null`,
		"bare object":    `{"type": "object"}`,
		"three levels":   `{"type":"object","properties":{"a":{"type":"object","properties":{"b":{"type":"object","properties":{"c":{"type":"object","properties":{"x":{"type":"string"}}}}}}}}}`,
		"integer range":  `{"type":"object","properties":{"n":{"type":"integer","minimum":-5,"maximum":5,"default":0}}}`,
		"maxLength 0":    `{"type":"object","properties":{"s":{"type":"string","maxLength":0}}}`,
		"object default": `{"type":"object","properties":{"o":{"type":"object","properties":{"a":{"type":"string"}},"default":{"a":"x"}}}}`,
	}
	for name, schema := range cases {
		t.Run(name, func(t *testing.T) {
			assert.NoError(t, ValidateSchema([]byte(schema)))
		})
	}
}

func TestValidateSchemaRejects(t *testing.T) {
	cases := []struct {
		name   string
		schema string
		path   string
		want   string
	}{
		{"not json", `{`, "", "not valid JSON"},
		{"not an object", `[]`, "", "must be a JSON object"},
		{"trailing value", `{"type":"object"} x`, "", "not a single JSON value"},
		{"trailing brace", `{"type":"object"}}`, "", "not a single JSON value"},
		{"trailing bracket", `{"type":"object"}]`, "", "not a single JSON value"},
		{"root default", `{"type":"object","default":{"layout":"short"},"properties":{"layout":{"type":"string","enum":["short","detailed"]}}}`, "", `"default" isn't supported on the root`},
		{"root not object", `{"type":"string"}`, "", `root must have type "object"`},
		{"ref", `{"type":"object","properties":{"a":{"$ref":"#/defs/x"}}}`, "a", `"type" is required`},
		{"ref with type", `{"type":"object","properties":{"a":{"type":"string","$ref":"#/defs/x"}}}`, "a", `keyword "$ref" isn't supported`},
		{"oneOf", `{"type":"object","oneOf":[]}`, "", `keyword "oneOf"`},
		{"pattern", `{"type":"object","properties":{"s":{"type":"string","pattern":"^a"}}}`, "s", `keyword "pattern"`},
		{"format other", `{"type":"object","properties":{"s":{"type":"string","format":"email"}}}`, "s", `"format" can only be "template"`},
		{"type list", `{"type":"object","properties":{"s":{"type":["string","null"]}}}`, "s", "single string"},
		{"number type", `{"type":"object","properties":{"n":{"type":"number"}}}`, "n", `type "number" isn't supported`},
		{"null type", `{"type":"object","properties":{"n":{"type":"null"}}}`, "n", `type "null"`},
		{"additionalProperties true", `{"type":"object","additionalProperties":true}`, "", "additionalProperties"},
		{"required", `{"type":"object","required":["a"]}`, "", `keyword "required"`},
		{"$schema nested", `{"type":"object","properties":{"a":{"type":"string","$schema":"x"}}}`, "a", `keyword "$schema"`},
		{"too deep", `{"type":"object","properties":{"a":{"type":"object","properties":{"b":{"type":"object","properties":{"c":{"type":"object","properties":{"d":{"type":"object"}}}}}}}}}`, "a.b.c.d", "nest at most 3"},
		{"enum on integer", `{"type":"object","properties":{"n":{"type":"integer","enum":[1,2]}}}`, "n", `keyword "enum" isn't supported for type integer`},
		{"enum not strings", `{"type":"object","properties":{"s":{"type":"string","enum":[1]}}}`, "s", "non-empty array of strings"},
		{"enum empty", `{"type":"object","properties":{"s":{"type":"string","enum":[]}}}`, "s", "non-empty array"},
		{"enum duplicate", `{"type":"object","properties":{"s":{"type":"string","enum":["a","a"]}}}`, "s", "twice"},
		{"maxLength negative", `{"type":"object","properties":{"s":{"type":"string","maxLength":-1}}}`, "s", "non-negative integer"},
		{"maxLength float", `{"type":"object","properties":{"s":{"type":"string","maxLength":1.5}}}`, "s", "non-negative integer"},
		{"minimum float", `{"type":"object","properties":{"n":{"type":"integer","minimum":0.5}}}`, "n", `"minimum" must be an integer`},
		{"min > max", `{"type":"object","properties":{"n":{"type":"integer","minimum":5,"maximum":1}}}`, "n", "greater than"},
		{"array without items", `{"type":"object","properties":{"a":{"type":"array"}}}`, "a", `needs "items"`},
		{"array of integers", `{"type":"object","properties":{"a":{"type":"array","items":{"type":"integer"}}}}`, "a[]", "type string"},
		{"array items no enum", `{"type":"object","properties":{"a":{"type":"array","items":{"type":"string"}}}}`, "a[]", "need an enum"},
		{"array items maxLength", `{"type":"object","properties":{"a":{"type":"array","items":{"type":"string","enum":["x"],"maxLength":3}}}}`, "a[]", `keyword "maxLength"`},
		{"array uniqueItems", `{"type":"object","properties":{"a":{"type":"array","uniqueItems":true,"items":{"type":"string","enum":["x"]}}}}`, "a", `keyword "uniqueItems"`},
		{"variables without template", `{"type":"object","properties":{"s":{"type":"string","x-ccf-variables":[]}}}`, "s", "only allowed on a field with format"},
		{"variables malformed", `{"type":"object","properties":{"s":{"type":"string","format":"template","x-ccf-variables":[{"description":"x"}]}}}`, "s", "name must be a non-empty string"},
		{"variables extra key", `{"type":"object","properties":{"s":{"type":"string","format":"template","x-ccf-variables":[{"name":"a","type":"x"}]}}}`, "s", `key "type"`},
		{"default wrong type", `{"type":"object","properties":{"b":{"type":"boolean","default":"yes"}}}`, "b", `"default" doesn't match`},
		{"default not in enum", `{"type":"object","properties":{"s":{"type":"string","enum":["a"],"default":"b"}}}`, "s", `"default" doesn't match`},
		{"default too long", `{"type":"object","properties":{"s":{"type":"string","maxLength":2,"default":"abc"}}}`, "s", `"default" doesn't match`},
		{"default out of range", `{"type":"object","properties":{"n":{"type":"integer","maximum":3,"default":4}}}`, "n", `"default" doesn't match`},
		{"title not string", `{"type":"object","properties":{"s":{"type":"string","title":3}}}`, "s", `"title" must be a string`},
		{"dotted name", `{"type":"object","properties":{"a.b":{"type":"string"}}}`, "a.b", "property name"},
		{"star name", `{"type":"object","properties":{"*":{"type":"string"}}}`, "*", "property name"},
		{"property not object", `{"type":"object","properties":{"a":"string"}}`, "a", "must be a schema object"},
		{"properties not object", `{"type":"object","properties":[]}`, "", `"properties" must be an object`},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateSchema([]byte(tt.schema))
			require.Error(t, err)
			assert.True(t, errors.Is(err, ErrInvalidSchema))
			var se *SchemaError
			require.True(t, errors.As(err, &se))
			assert.Equal(t, tt.path, se.Path)
			assert.Contains(t, se.Message, tt.want)
		})
	}
}

func TestLookupAndHasPath(t *testing.T) {
	s, err := Parse([]byte(slackSchema))
	require.NoError(t, err)
	assert.True(t, s.HasPath("on.activated.text"))
	assert.Equal(t, FormatTemplate, s.Lookup("on.activated.text").Format)
	assert.Equal(t, []Variable{{Name: ".Subject.Title", Description: "The subject's title"}}, s.Lookup("on.activated.text").Variables)
	assert.False(t, s.HasPath(""))
	assert.False(t, s.HasPath("layout.x"))
	var nilSchema *Schema
	assert.False(t, nilSchema.HasPath("layout"))
}

func TestFormHints(t *testing.T) {
	ok := `{"type":"object","x-ccf-order":["reply","text"],"properties":{
		"reply":{"type":"boolean","default":true},
		"text":{"type":"string","format":"template","x-ccf-depends-on":"reply"}}}`
	s, err := Parse([]byte(ok))
	if err != nil {
		t.Fatalf("valid hints rejected: %v", err)
	}
	if got := s.Order; len(got) != 2 || got[0] != "reply" || got[1] != "text" {
		t.Fatalf("order = %v", got)
	}
	if s.Properties["text"].DependsOn != "reply" {
		t.Fatalf("depends-on not parsed")
	}
	bad := map[string]string{
		"order names an unknown property": `{"type":"object","x-ccf-order":["nope"],"properties":{"a":{"type":"boolean"}}}`,
		"order repeats a property":        `{"type":"object","x-ccf-order":["a","a"],"properties":{"a":{"type":"boolean"}}}`,
		"order isn't a list":              `{"type":"object","x-ccf-order":"a","properties":{"a":{"type":"boolean"}}}`,
		"depends on a missing sibling":    `{"type":"object","properties":{"t":{"type":"string","x-ccf-depends-on":"x"}}}`,
		"depends on a non-boolean":        `{"type":"object","properties":{"s":{"type":"string"},"t":{"type":"string","x-ccf-depends-on":"s"}}}`,
		"depends on itself":               `{"type":"object","properties":{"b":{"type":"boolean","x-ccf-depends-on":"b"}}}`,
		"depends-on on an object":         `{"type":"object","properties":{"b":{"type":"boolean"},"o":{"type":"object","x-ccf-depends-on":"b"}}}`,
	}
	for name, schema := range bad {
		if err := ValidateSchema([]byte(schema)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestIntegerUnsignedBoundary(t *testing.T) {
	cases := []struct {
		name string
		in   any
		want int64
		ok   bool
	}{
		{"uint", uint(42), 42, true},
		// Fits in int64 only where uint is 32 bits wide.
		{"uint max", uint(math.MaxUint), math.MaxUint32, strconv.IntSize == 32},
		{"uint32 max", uint32(math.MaxUint32), math.MaxUint32, true},
		{"uint64 MaxInt64", uint64(math.MaxInt64), math.MaxInt64, true},
		{"uint64 MaxInt64+1", uint64(math.MaxInt64) + 1, 0, false},
		{"uint64 max", uint64(math.MaxUint64), 0, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := integer(c.in)
			assert.Equal(t, c.ok, ok)
			if c.ok {
				assert.Equal(t, c.want, got)
			}
		})
	}
}

func TestDependsOnValue(t *testing.T) {
	ok := `{"type":"object","properties":{
		"layout":{"type":"string","enum":["short","detailed"],"default":"short"},
		"show_labels":{"type":"boolean","x-ccf-depends-on":"layout=detailed"},
		"reply":{"type":"boolean"},
		"text":{"type":"string","x-ccf-depends-on":"reply"}}}`
	s, err := Parse([]byte(ok))
	require.NoError(t, err)
	labels := s.Properties["show_labels"]
	assert.Equal(t, "layout=detailed", labels.DependsOn, "the raw value is kept")
	assert.Equal(t, "layout", labels.DependsOnName)
	assert.Equal(t, "detailed", labels.DependsOnValue)
	text := s.Properties["text"]
	assert.Equal(t, "reply", text.DependsOn)
	assert.Equal(t, "reply", text.DependsOnName)
	assert.Equal(t, "", text.DependsOnValue, "the bare form has no value")

	// Values are still validated either way.
	assert.Empty(t, s.Validate(map[string]any{"layout": "short", "show_labels": true}))
	assert.NotEmpty(t, s.Validate(map[string]any{"show_labels": "yes"}))

	bad := []struct {
		name, schema, path, want string
	}{
		{"unknown sibling", `{"type":"object","properties":{"t":{"type":"string","x-ccf-depends-on":"mode=a"}}}`, "t", `no sibling property "mode"`},
		{"sibling is a boolean", `{"type":"object","properties":{"b":{"type":"boolean"},"t":{"type":"string","x-ccf-depends-on":"b=true"}}}`, "t", "string property with an enum"},
		{"sibling string without enum", `{"type":"object","properties":{"s":{"type":"string"},"t":{"type":"string","x-ccf-depends-on":"s=a"}}}`, "t", "string property with an enum"},
		{"value not in the enum", `{"type":"object","properties":{"s":{"type":"string","enum":["a","b"]},"t":{"type":"string","x-ccf-depends-on":"s=c"}}}`, "t", `"c" is not one of a, b`},
		{"self reference", `{"type":"object","properties":{"s":{"type":"string","enum":["a"],"x-ccf-depends-on":"s=a"}}}`, "s", "depend on itself"},
		{"bare form on an enum string", `{"type":"object","properties":{"s":{"type":"string","enum":["a"]},"t":{"type":"string","x-ccf-depends-on":"s"}}}`, "t", "bare form names a sibling boolean"},
		{"empty value", `{"type":"object","properties":{"s":{"type":"string","enum":["a"]},"t":{"type":"string","x-ccf-depends-on":"s="}}}`, "t", "needs both"},
		{"empty name", `{"type":"object","properties":{"s":{"type":"string","enum":["a"]},"t":{"type":"string","x-ccf-depends-on":"=a"}}}`, "t", "needs both"},
		{"not a string", `{"type":"object","properties":{"t":{"type":"string","x-ccf-depends-on":true}}}`, "t", "name=value"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateSchema([]byte(tc.schema))
			require.Error(t, err)
			var se *SchemaError
			require.True(t, errors.As(err, &se))
			assert.Equal(t, tc.path, se.Path, "the error is on the dependent field")
			assert.Contains(t, se.Message, tc.want)
		})
	}
}
