package validation

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// catalog returns a minimal catalog claiming oscal-version, with extra appended inside
// the catalog object (it must start with a comma when set).
func catalog(oscalVersion, extra string) []byte {
	return []byte(`{"catalog":{
		"uuid":"9f8a5c1e-3c1a-4b5e-9a37-2f7a5f2c6b10",
		"metadata":{"title":"Test","last-modified":"2026-12-11T00:00:00Z","version":"1.0.0","oscal-version":"` + oscalVersion + `"}` + extra + `}}`)
}

func TestValidate_ValidDocument(t *testing.T) {
	problems, err := Validate(catalog("1.1.3", ""))
	require.NoError(t, err)
	assert.Empty(t, problems)
}

func TestValidate_RepositoryFixtures(t *testing.T) {
	// Documents in the repository's testdata that are known to pass 1.1.3.
	for _, name := range []string{
		"basic-catalog.json",
		"profile_fedramp_low.json",
		"aws.json",
		"goodread_ssp.json",
		"goodread_ap.json",
		"goodread_ar.json",
		"goodread_poam.json",
	} {
		t.Run(name, func(t *testing.T) {
			doc, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", name))
			require.NoError(t, err)
			problems, err := Validate(doc)
			require.NoError(t, err)
			assert.Empty(t, problems)
		})
	}
}

func TestValidate_InvalidDocument(t *testing.T) {
	doc := []byte(`{"catalog":{
		"uuid":"9f8a5c1e-3c1a-4b5e-9a37-2f7a5f2c6b10",
		"metadata":{"title":"Test","last-modified":"2026-12-11T00:00:00Z","oscal-version":"1.1.3"},
		"groups":[]}}`)

	problems, err := Validate(doc)
	require.NoError(t, err)
	require.Len(t, problems, 2, "%v", problems)
	// Problems are sorted by pointer.
	assert.Equal(t, "/catalog/groups", problems[0].Pointer)
	assert.Contains(t, problems[0].Message, "minItems")
	assert.Equal(t, "/catalog/metadata", problems[1].Pointer)
	assert.Contains(t, problems[1].Message, "missing property 'version'")
}

func TestValidate_ReportsOnlyTheDocumentsOwnType(t *testing.T) {
	// The schema's root is a oneOf over the document types. A broken catalog must not be
	// reported as also missing "profile", "system-security-plan" and the rest.
	problems, err := Validate(catalog("1.1.3", `,"controls":[{"id":"ac-1"}]`))
	require.NoError(t, err)
	require.Len(t, problems, 1, "%v", problems)
	assert.Equal(t, "/catalog/controls/0", problems[0].Pointer)
	assert.Contains(t, problems[0].Message, "missing property 'title'")
}

func TestValidate_PointsAtTheValue(t *testing.T) {
	problems, err := Validate(catalog("1.1.3", `,"controls":[{"id":"ac-1","title":"x","props":[{"name":"x","value":"y","ns":"not a uri"}]}]`))
	require.NoError(t, err)
	require.Len(t, problems, 1, "%v", problems)
	assert.Equal(t, "/catalog/controls/0/props/0/ns", problems[0].Pointer)
	assert.Equal(t, "/catalog/controls/0/props/0/ns: "+problems[0].Message, problems[0].String())
}

func TestPointer(t *testing.T) {
	assert.Equal(t, "", pointer(nil))
	assert.Equal(t, "/a/0", pointer([]string{"a", "0"}))
	assert.Equal(t, "/a~1b/c~0d", pointer([]string{"a/b", "c~d"}))
	assert.Equal(t, "/: x", Problem{Message: "x"}.String())
}

func TestValidate_AlwaysUses113(t *testing.T) {
	t.Run("a valid 1.1.3 document claiming 1.2.3 passes", func(t *testing.T) {
		problems, err := Validate(catalog("1.2.3", ""))
		require.NoError(t, err)
		assert.Empty(t, problems)
	})

	t.Run("a field 1.1.3 doesn't define fails, whatever the claimed version", func(t *testing.T) {
		// 1.2 documents can carry fields 1.1.3 doesn't know. Validating against 1.2.3
		// because the document says so would let CCF silently drop them.
		for _, version := range []string{"1.1.3", "1.2.3"} {
			problems, err := Validate(catalog(version, `,"not-in-1-1-3":"x"`))
			require.NoError(t, err)
			require.Len(t, problems, 1, "%s: %v", version, problems)
			assert.Equal(t, "/catalog", problems[0].Pointer)
			assert.Contains(t, problems[0].Message, "not-in-1-1-3")
		}
	})
}

func TestValidate_CapsProblems(t *testing.T) {
	controls := make([]string, 0, 3*MaxProblems)
	for i := range 3 * MaxProblems {
		// Each control misses its title.
		controls = append(controls, fmt.Sprintf(`{"id":"c-%d"}`, i))
	}
	doc := catalog("1.1.3", `,"controls":[`+strings.Join(controls, ",")+`]`)

	first, err := Validate(doc)
	require.NoError(t, err)
	assert.Len(t, first, MaxProblems)

	again, err := Validate(doc)
	require.NoError(t, err)
	assert.Equal(t, first, again, "the same document gives the same problems")
}

func TestValidate_NotAnOSCALDocument(t *testing.T) {
	for name, doc := range map[string]string{
		"not JSON":         `{"catalog":`,
		"not an object":    `[1,2]`,
		"unknown root":     `{"evidence":{}}`,
		"two documents":    `{"catalog":{},"profile":{}}`,
		"empty object":     `{}`,
		"only $schema key": `{"$schema":"x"}`,
	} {
		t.Run(name, func(t *testing.T) {
			problems, err := Validate([]byte(doc))
			require.NoError(t, err)
			require.Len(t, problems, 1, "%v", problems)
			assert.Equal(t, "", problems[0].Pointer)
		})
	}
}

func TestValidate_AllowsSchemaDirective(t *testing.T) {
	doc := []byte(`{"$schema":"http://csrc.nist.gov/ns/oscal/1.1.3/oscal-complete-schema.json",` + string(catalog("1.1.3", ""))[1:])
	problems, err := Validate(doc)
	require.NoError(t, err)
	assert.Empty(t, problems)
}

// BenchmarkValidate_SP80053Catalog measures one validation of the 10 MB NIST SP 800-53
// rev5 catalog, including decoding it. The schema is compiled before the timer starts.
func BenchmarkValidate_SP80053Catalog(b *testing.B) {
	doc, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "sp800_53_catalog.json"))
	require.NoError(b, err)
	_, err = schema()
	require.NoError(b, err)

	b.SetBytes(int64(len(doc)))
	b.ResetTimer()
	for range b.N {
		problems, err := Validate(doc)
		if err != nil || len(problems) != 0 {
			b.Fatalf("err=%v problems=%v", err, problems)
		}
	}
}
