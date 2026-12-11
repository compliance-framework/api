package export

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/compliance-framework/api/internal/oscal/validation"
	"github.com/compliance-framework/api/internal/service/relational"
)

func TestPruneDocument(t *testing.T) {
	got, err := pruneDocument([]byte(`{
		"a": null,
		"b": [],
		"c": {},
		"d": {"e": [], "f": null, "g": "x"},
		"h": [null, {"i": null}, [], 1],
		"j": [null, []],
		"k": "",
		"l": 0,
		"m": false,
		"n": 12345678901234567890,
		"o": "<p>&</p>"
	}`))
	require.NoError(t, err)
	// Nulls and empty arrays go, recursively; empty objects, empty strings, zeros and
	// false stay; numbers keep their digits; markup isn't HTML-escaped.
	assert.JSONEq(t, `{
		"c": {},
		"d": {"g": "x"},
		"h": [{}, 1],
		"k": "",
		"l": 0,
		"m": false,
		"n": 12345678901234567890,
		"o": "<p>&</p>"
	}`, string(got))
	assert.Contains(t, string(got), `"<p>&</p>"`)
	assert.Contains(t, string(got), `12345678901234567890`)

	_, err = pruneDocument([]byte(`{`))
	assert.Error(t, err)
}

func TestToUTC(t *testing.T) {
	plus1 := time.FixedZone("+01:00", 3600)
	at := time.Date(2026, 12, 11, 10, 0, 0, 0, plus1)
	published := at.Add(time.Hour)
	revisionAt := at.Add(2 * time.Hour)
	doc := &oscalTypes_1_1_3.Catalog{
		Metadata: oscalTypes_1_1_3.Metadata{
			LastModified: at,
			Published:    &published,
			Revisions:    &[]oscalTypes_1_1_3.RevisionHistoryEntry{{Version: "1", LastModified: &revisionAt}},
		},
	}

	toUTC(reflect.ValueOf(doc))

	assert.Equal(t, time.UTC, doc.Metadata.LastModified.Location())
	assert.True(t, doc.Metadata.LastModified.Equal(at))
	assert.Equal(t, time.UTC, doc.Metadata.Published.Location())
	assert.True(t, doc.Metadata.Published.Equal(published))
	assert.Equal(t, time.UTC, (*doc.Metadata.Revisions)[0].LastModified.Location())

	b, err := json.Marshal(doc.Metadata)
	require.NoError(t, err)
	assert.Contains(t, string(b), `"last-modified":"2026-12-11T09:00:00Z"`)
}

func TestFillMetadata(t *testing.T) {
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	published := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	lastModified := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	t.Run("a draft gets a version, last-modified and oscal-version", func(t *testing.T) {
		md := oscalTypes_1_1_3.Metadata{Title: "Draft", OscalVersion: "1.2.3"}
		fillMetadata(&md, now)
		assert.Equal(t, DefaultVersion, md.Version)
		assert.Equal(t, now, md.LastModified)
		assert.Equal(t, validation.Version, md.OscalVersion)
	})

	t.Run("last-modified falls back to published", func(t *testing.T) {
		md := oscalTypes_1_1_3.Metadata{Published: &published}
		fillMetadata(&md, now)
		assert.Equal(t, published, md.LastModified)
	})

	t.Run("values CCF has are kept", func(t *testing.T) {
		md := oscalTypes_1_1_3.Metadata{Version: "2.0", LastModified: lastModified}
		fillMetadata(&md, now)
		assert.Equal(t, "2.0", md.Version)
		assert.Equal(t, lastModified, md.LastModified)
	})

	t.Run("the version comes from the latest revision", func(t *testing.T) {
		md := oscalTypes_1_1_3.Metadata{Revisions: &[]oscalTypes_1_1_3.RevisionHistoryEntry{
			{Version: "3", Published: &published},
			{Version: "4", LastModified: &lastModified},
			{Version: "", LastModified: &now},
			{Version: "2", Published: &published},
		}}
		fillMetadata(&md, now)
		assert.Equal(t, "4", md.Version)
	})
}

func TestLatestRevisionVersion(t *testing.T) {
	assert.Equal(t, DefaultVersion, latestRevisionVersion(nil))
	assert.Equal(t, DefaultVersion, latestRevisionVersion(&[]oscalTypes_1_1_3.RevisionHistoryEntry{{Title: "no version"}}))
	// Without dates, the last listed wins.
	assert.Equal(t, "b", latestRevisionVersion(&[]oscalTypes_1_1_3.RevisionHistoryEntry{{Version: "a"}, {Version: "b"}}))
}

func TestFinish(t *testing.T) {
	t.Run("valid", func(t *testing.T) {
		doc := &oscalTypes_1_1_3.Catalog{
			UUID:     "9f8a5c1e-3c1a-4b5e-9a37-2f7a5f2c6b10",
			Metadata: oscalTypes_1_1_3.Metadata{Title: "T", Version: "1", OscalVersion: validation.Version, LastModified: time.Now()},
			Groups:   &[]oscalTypes_1_1_3.Group{},
		}
		out, err := finish(TypeCatalog, doc.UUID, doc)
		require.NoError(t, err)
		var root map[string]map[string]any
		require.NoError(t, json.Unmarshal(out, &root))
		require.Contains(t, root, TypeCatalog)
		assert.NotContains(t, root[TypeCatalog], "groups", "empty arrays are pruned")
	})

	t.Run("invalid", func(t *testing.T) {
		doc := &oscalTypes_1_1_3.Catalog{UUID: "not-a-uuid", Metadata: oscalTypes_1_1_3.Metadata{Title: "T", Version: "1", OscalVersion: validation.Version, LastModified: time.Now()}}
		_, err := finish(TypeCatalog, "x", doc)
		var invalid *InvalidError
		require.True(t, errors.As(err, &invalid), "%v", err)
		assert.Equal(t, TypeCatalog, invalid.Type)
		assert.Equal(t, "x", invalid.ID)
		require.Len(t, invalid.Problems, 1)
		assert.Equal(t, "/catalog/uuid", invalid.Problems[0].Pointer)
	})
}

func ptr(s string) *string { return &s }

func TestBuildCatalogTree(t *testing.T) {
	groups := []relational.Group{
		{ID: "g1"},
		{ID: "g1.2", ParentType: ptr(parentGroups), ParentID: ptr("g1")},
		{ID: "g1.1", ParentType: ptr(parentGroups), ParentID: ptr("g1")},
		{ID: "g2"},
		// A row that names itself as its parent can't loop forever.
		{ID: "loop", ParentType: ptr(parentGroups), ParentID: ptr("loop")},
	}
	controls := []relational.Control{
		{ID: "c1"},
		{ID: "c1.1", ParentType: ptr(parentControls), ParentID: ptr("c1")},
		{ID: "c1.1.1", ParentType: ptr(parentControls), ParentID: ptr("c1.1")},
		{ID: "gc", ParentType: ptr(parentGroups), ParentID: ptr("g1.1")},
		// A group and a control may share an id: the parent type tells them apart.
		{ID: "gc.1", ParentType: ptr(parentControls), ParentID: ptr("gc")},
		{ID: "g2", ParentType: ptr(parentGroups), ParentID: ptr("g2")},
	}

	topGroups, topControls := buildCatalogTree(groups, controls)

	ids := func(gs []relational.Group) []string {
		out := []string{}
		for _, g := range gs {
			out = append(out, g.ID)
		}
		return out
	}
	cids := func(cs []relational.Control) []string {
		out := []string{}
		for _, c := range cs {
			out = append(out, c.ID)
		}
		return out
	}

	require.Equal(t, []string{"g1", "g2"}, ids(topGroups))
	assert.Equal(t, []string{"c1"}, cids(topControls))
	// Children keep the order they were given in.
	require.Equal(t, []string{"g1.2", "g1.1"}, ids(topGroups[0].Groups))
	assert.Empty(t, topGroups[0].Controls)
	require.Equal(t, []string{"gc"}, cids(topGroups[0].Groups[1].Controls))
	assert.Equal(t, []string{"gc.1"}, cids(topGroups[0].Groups[1].Controls[0].Controls))
	assert.Equal(t, []string{"g2"}, cids(topGroups[1].Controls))
	require.Equal(t, []string{"c1.1"}, cids(topControls[0].Controls))
	assert.Equal(t, []string{"c1.1.1"}, cids(topControls[0].Controls[0].Controls))
}

func TestFillProfileImports(t *testing.T) {
	id := uuid.MustParse("0b8c0d0e-9a39-4c62-8f0a-5b1a5c6b2f11")

	t.Run("a profile that imports nothing gets a placeholder import", func(t *testing.T) {
		existing := oscalTypes_1_1_3.Resource{UUID: "1f3a3f0a-2b57-4a0b-8d4b-2c3e0a1b9c55", Title: "Kept"}
		doc := &oscalTypes_1_1_3.Profile{BackMatter: &oscalTypes_1_1_3.BackMatter{Resources: &[]oscalTypes_1_1_3.Resource{existing}}}
		fillProfileImports(doc, id)

		require.Len(t, doc.Imports, 1)
		require.NotNil(t, doc.Imports[0].IncludeAll)
		resources := *doc.BackMatter.Resources
		require.Len(t, resources, 2)
		assert.Equal(t, existing, resources[0])
		placeholder := resources[1]
		assert.Equal(t, "#"+placeholder.UUID, doc.Imports[0].Href)
		assert.Equal(t, &[]oscalTypes_1_1_3.Property{PlaceholderProp()}, placeholder.Props)

		again := &oscalTypes_1_1_3.Profile{}
		fillProfileImports(again, id)
		assert.Equal(t, doc.Imports, again.Imports, "the same profile always gets the same placeholder")
		assert.NotEqual(t, doc.Imports, func() []oscalTypes_1_1_3.Import {
			other := &oscalTypes_1_1_3.Profile{}
			fillProfileImports(other, uuid.New())
			return other.Imports
		}(), "another profile gets another one")
	})

	t.Run("a profile with imports is left alone", func(t *testing.T) {
		doc := &oscalTypes_1_1_3.Profile{Imports: []oscalTypes_1_1_3.Import{{Href: "#x"}}}
		fillProfileImports(doc, id)
		assert.Equal(t, []oscalTypes_1_1_3.Import{{Href: "#x"}}, doc.Imports)
		assert.Nil(t, doc.BackMatter)
	})
}
