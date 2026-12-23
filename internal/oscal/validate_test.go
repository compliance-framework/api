package oscal

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// catalog builds a minimal valid 1.1.3 catalog with the given extra JSON
// fields spliced into the catalog object (e.g. `"groups": []`).
func catalog(oscalVersion, extra string) []byte {
	if extra != "" {
		extra = "," + extra
	}
	return []byte(fmt.Sprintf(`{"catalog": {
		"uuid": "8b1a2c4d-1111-4a1a-8a1a-000000000001",
		"metadata": {
			"title": "Test catalog",
			"last-modified": "2026-12-16T00:00:00Z",
			"version": "1.0",
			"oscal-version": %q
		}%s
	}}`, oscalVersion, extra))
}

func TestValidateAcceptsValidDocuments(t *testing.T) {
	t.Run("minimal catalog", func(t *testing.T) {
		report, err := Validate(catalog("1.1.3", ""))
		require.NoError(t, err)
		assert.True(t, report.Valid(), "problems: %v", report.Problems)
	})

	t.Run("testdata basic catalog", func(t *testing.T) {
		raw, err := os.ReadFile("../../testdata/basic-catalog.json")
		require.NoError(t, err)
		report, err := Validate(raw)
		require.NoError(t, err)
		assert.True(t, report.Valid(), "problems: %v", report.Problems)
	})
}

func TestValidateReportsOneProblemAtItsPointer(t *testing.T) {
	// OSCAL arrays need at least one item, so an empty groups list is invalid.
	report, err := Validate(catalog("1.1.3", `"groups": []`))
	require.NoError(t, err, "an invalid document is a report, not an error")

	assert.False(t, report.Valid())
	assert.Equal(t, 1, report.Total)
	require.Len(t, report.Problems, 1)
	assert.Equal(t, "/catalog/groups", report.Problems[0].Pointer)
	assert.Equal(t, "minItems: got 0, want 1", report.Problems[0].Message, "plain text, not a JSON string literal")
}

func TestValidateUsesSchemaVersionWhateverTheDocumentClaims(t *testing.T) {
	// remarks on an import-component-definition is valid in 1.2.3 but not in
	// 1.1.3, so this document claiming 1.2.3 only has a problem if Validate
	// used the 1.1.3 schema.
	doc := []byte(`{"component-definition": {
		"uuid": "8b1a2c4d-2222-4a1a-8a1a-000000000002",
		"metadata": {
			"title": "Test component definition",
			"last-modified": "2026-12-16T00:00:00Z",
			"version": "1.0",
			"oscal-version": "1.2.3"
		},
		"import-component-definitions": [{"href": "other.json", "remarks": "Added in OSCAL 1.2."}]
	}}`)
	report, err := Validate(doc)
	require.NoError(t, err)
	require.Equal(t, 1, report.Total)
	assert.Equal(t, "/component-definition/import-component-definitions/0", report.Problems[0].Pointer)
}

func TestValidateCapsProblems(t *testing.T) {
	groups := make([]string, MaxProblems+50)
	for i := range groups {
		// Each group has an empty controls array: one problem each.
		groups[i] = fmt.Sprintf(`{"id": "g%d", "title": "Group %d", "controls": []}`, i, i)
	}
	report, err := Validate(catalog("1.1.3", `"groups": [`+strings.Join(groups, ",")+`]`))
	require.NoError(t, err)

	assert.Equal(t, MaxProblems+50, report.Total)
	assert.Len(t, report.Problems, MaxProblems)
}

func TestValidateErrorsWhenItCannotRun(t *testing.T) {
	_, err := Validate([]byte(`{"catalog": `))
	assert.Error(t, err, "not JSON")

	cases := map[string][]byte{
		"two models":             []byte(`{"catalog": {}, "profile": {}}`),
		"two models and $schema": []byte(`{"$schema": "x", "catalog": {}, "profile": {}}`),
		"no model":               []byte(`{}`),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Validate(raw)
			assert.ErrorIs(t, err, ErrNotOneModel)
		})
	}
}

// go-oscal panics on a null oscal-version; Validate must return an error instead.
func TestValidateErrorsOnNullOSCALVersion(t *testing.T) {
	raw := strings.Replace(string(catalog("1.1.3", "")), `"1.1.3"`, "null", 1)
	require.Contains(t, raw, `"oscal-version": null`)

	_, err := Validate([]byte(raw))
	assert.Error(t, err)
}

// A repeated key would be validated as its last copy but imported merged, so
// Validate refuses it, at any depth.
func TestValidateErrorsOnDuplicateKeys(t *testing.T) {
	valid := string(catalog("1.1.3", ""))
	cases := map[string]string{
		"model key":   `{"catalog": {"groups": []}, ` + valid[1:],
		"nested key":  strings.Replace(valid, `"title": "Test catalog",`, `"title": "Test catalog", "title": "Again",`, 1),
		"in an array": string(catalog("1.1.3", `"back-matter": {"resources": [{"uuid": "8b1a2c4d-3333-4a1a-8a1a-000000000003", "title": "a", "title": "b"}]}`)),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Validate([]byte(raw))
			assert.ErrorIs(t, err, ErrDuplicateKey)
		})
	}
}

// Valid JSON that a YAML parser refuses, or that has a $schema beside the
// model, is still a valid document.
func TestValidateAcceptsValidJSONEdgeCases(t *testing.T) {
	cases := map[string][]byte{
		"top-level $schema": []byte(`{"$schema": "https://raw.githubusercontent.com/usnistgov/OSCAL/v1.1.3/json/schema/oscal_complete_schema.json",` +
			string(catalog("1.1.3", ""))[1:]),
		"escaped slash":         catalog("1.1.3", `"back-matter": {"resources": [{"uuid": "8b1a2c4d-3333-4a1a-8a1a-000000000003", "title": "a\/b"}]}`),
		"surrogate-pair escape": catalog("1.1.3", `"back-matter": {"resources": [{"uuid": "8b1a2c4d-3333-4a1a-8a1a-000000000003", "title": "\ud83d\ude00"}]}`),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			report, err := Validate(raw)
			require.NoError(t, err)
			assert.True(t, report.Valid(), "problems: %v", report.Problems)
		})
	}
}

// Dropping $schema must not hide the document's real problems.
func TestValidateReportsProblemsBesideSchemaKey(t *testing.T) {
	raw := []byte(`{"$schema": "x",` + string(catalog("1.1.3", `"groups": []`))[1:])
	report, err := Validate(raw)
	require.NoError(t, err)
	require.Equal(t, 1, report.Total)
	assert.Equal(t, "/catalog/groups", report.Problems[0].Pointer)
}

func TestProblemMessage(t *testing.T) {
	cases := map[string]string{
		`"minItems: got 0, want 1"`:          "minItems: got 0, want 1",
		`"value must be \u003c 5"`:           "value must be < 5",
		`"missing property: id", "bad type"`: "missing property: id; bad type",
		`not JSON at all`:                    "not JSON at all",
	}
	for in, want := range cases {
		assert.Equal(t, want, problemMessage(in), in)
	}
}

// An unknown top-level key is a fault in the document, so go-oscal reports it
// as schema problems (one per model the schema's oneOf tried), not an error.
func TestValidateReportsUnknownModelAsProblems(t *testing.T) {
	report, err := Validate([]byte(`{"not-an-oscal-model": {}}`))
	require.NoError(t, err)
	assert.False(t, report.Valid())
}

// Problems serialise with lower-case keys, as the import response shows them.
func TestProblemJSON(t *testing.T) {
	out, err := json.Marshal(Problem{Pointer: "/catalog/groups", Message: "minItems"})
	require.NoError(t, err)
	assert.JSONEq(t, `{"pointer": "/catalog/groups", "message": "minItems"}`, string(out))
}
