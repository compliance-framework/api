package oscal

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/labstack/echo/v5"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/compliance-framework/api/internal/service/relational"
)

// newCatalogControlTestHandler returns a handler on an in-memory catalog holding group "ac"
// with controls ac-1 and ac-2, and ac-2(1) under ac-2.
func newCatalogControlTestHandler(t *testing.T) (*CatalogHandler, *gorm.DB, uuid.UUID) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&relational.Catalog{}, &relational.Group{}, &relational.Control{}))

	catalogID := uuid.New()
	require.NoError(t, db.Omit(clause.Associations).Create(&relational.Catalog{UUIDModel: relational.UUIDModel{ID: &catalogID}}).Error)
	groups, controls := "groups", "controls"
	ac, ac2 := "ac", "ac-2"
	require.NoError(t, db.Create(&relational.Group{CatalogID: catalogID, ID: "ac", Title: "Access Control"}).Error)
	require.NoError(t, db.Create(&[]relational.Control{
		{CatalogID: catalogID, ID: "ac-1", Title: "Policy", ParentID: &ac, ParentType: &groups},
		{CatalogID: catalogID, ID: "ac-2", Title: "Accounts", ParentID: &ac, ParentType: &groups},
		{CatalogID: catalogID, ID: "ac-2.1", Title: "Automated", ParentID: &ac2, ParentType: &controls},
	}).Error)

	return NewCatalogHandler(zap.NewNop().Sugar(), db), db, catalogID
}

func newCatalogControlRequestContext(body string, params echo.PathValues) (*echo.Context, *httptest.ResponseRecorder) {
	e := echo.New()
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewBufferString(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	ctx := e.NewContext(req, rec)
	ctx.SetPathValues(params)
	return ctx, rec
}

func requireControlParent(t *testing.T, db *gorm.DB, catalogID uuid.UUID, id, parentID, parentType string) {
	t.Helper()
	var ctl relational.Control
	require.NoError(t, db.Where("catalog_id = ? AND id = ?", catalogID, id).First(&ctl).Error)
	require.NotNil(t, ctl.ParentID)
	require.NotNil(t, ctl.ParentType)
	require.Equal(t, parentID, *ctl.ParentID)
	require.Equal(t, parentType, *ctl.ParentType)
}

// Regression for #580: creating a control whose ID is already in the catalog must fail
// with 409 and leave the existing control where it was, not move it to the new parent.
func TestCreateControlRejectsExistingControlID(t *testing.T) {
	cases := []struct {
		name     string
		create   func(*CatalogHandler, *echo.Context) error
		params   func(catalogID uuid.UUID) echo.PathValues
		body     string
		conflict string
	}{
		{
			name:   "top level",
			create: (*CatalogHandler).CreateControl,
			params: func(id uuid.UUID) echo.PathValues {
				return echo.PathValues{{Name: "id", Value: id.String()}}
			},
			body:     `{"id":"ac-1","title":"Anything"}`,
			conflict: "ac-1",
		},
		{
			name:   "under a group",
			create: (*CatalogHandler).CreateGroupControl,
			params: func(id uuid.UUID) echo.PathValues {
				return echo.PathValues{{Name: "id", Value: id.String()}, {Name: "group", Value: "ac"}}
			},
			body:     `{"id":"ac-2.1","title":"Anything"}`,
			conflict: "ac-2.1",
		},
		{
			name:   "under a control",
			create: (*CatalogHandler).CreateControlSubControl,
			params: func(id uuid.UUID) echo.PathValues {
				return echo.PathValues{{Name: "id", Value: id.String()}, {Name: "control", Value: "ac-2"}}
			},
			body:     `{"id":"ac-1","title":"Anything"}`,
			conflict: "ac-1",
		},
		{
			name:   "sub-control with its parent's ID",
			create: (*CatalogHandler).CreateControlSubControl,
			params: func(id uuid.UUID) echo.PathValues {
				return echo.PathValues{{Name: "id", Value: id.String()}, {Name: "control", Value: "ac-1"}}
			},
			body:     `{"id":"ac-1","title":"Anything"}`,
			conflict: "ac-1",
		},
		{
			name:   "nested control with an existing ID",
			create: (*CatalogHandler).CreateControl,
			params: func(id uuid.UUID) echo.PathValues {
				return echo.PathValues{{Name: "id", Value: id.String()}}
			},
			body:     `{"id":"new-1","title":"New","controls":[{"id":"ac-2.1","title":"Anything"}]}`,
			conflict: "ac-2.1",
		},
		{
			name:   "ID repeated within the request",
			create: (*CatalogHandler).CreateControl,
			params: func(id uuid.UUID) echo.PathValues {
				return echo.PathValues{{Name: "id", Value: id.String()}}
			},
			body:     `{"id":"new-1","title":"New","controls":[{"id":"new-1","title":"Again"}]}`,
			conflict: "new-1",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, db, catalogID := newCatalogControlTestHandler(t)
			ctx, rec := newCatalogControlRequestContext(tc.body, tc.params(catalogID))

			require.NoError(t, tc.create(h, ctx))
			require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
			require.Contains(t, rec.Body.String(), "control "+tc.conflict+" already exists in this catalog")

			requireControlParent(t, db, catalogID, "ac-1", "ac", "groups")
			requireControlParent(t, db, catalogID, "ac-2", "ac", "groups")
			requireControlParent(t, db, catalogID, "ac-2.1", "ac-2", "controls")
			var count int64
			require.NoError(t, db.Model(&relational.Control{}).Where("catalog_id = ?", catalogID).Count(&count).Error)
			require.EqualValues(t, 3, count, "nothing must be written")
		})
	}
}

func TestCreateControlAcceptsNewControlID(t *testing.T) {
	h, db, catalogID := newCatalogControlTestHandler(t)
	ctx, rec := newCatalogControlRequestContext(
		`{"id":"ac-2.2","title":"New"}`,
		echo.PathValues{{Name: "id", Value: catalogID.String()}, {Name: "control", Value: "ac-2"}},
	)

	require.NoError(t, h.CreateControlSubControl(ctx))
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	requireControlParent(t, db, catalogID, "ac-2.2", "ac-2", "controls")
}

// Empty IDs are rejected up front: "" is findConflictingControlID's "no conflict" value, so a
// repeated or existing empty ID would otherwise pass the duplicate check.
func TestCreateControlRejectsEmptyControlID(t *testing.T) {
	cases := map[string]string{
		"root":             `{"id":"","title":"Anything"}`,
		"blank root":       `{"id":"  ","title":"Anything"}`,
		"repeated, nested": `{"id":"new-1","title":"New","controls":[{"id":"","title":"A"},{"id":"","title":"B"}]}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			h, db, catalogID := newCatalogControlTestHandler(t)
			ctx, rec := newCatalogControlRequestContext(body, echo.PathValues{{Name: "id", Value: catalogID.String()}})

			require.NoError(t, h.CreateControl(ctx))
			require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			var count int64
			require.NoError(t, db.Model(&relational.Control{}).Where("catalog_id = ?", catalogID).Count(&count).Error)
			require.EqualValues(t, 3, count, "nothing must be written")
		})
	}
}

// A concurrent request can create an ID after the up-front check passed. The write itself
// must then fail with 409 and leave the other request's control where it put it, rather
// than upsert and reparent it.
func TestCreateControlLosesRaceWithConflict(t *testing.T) {
	for name, body := range map[string]string{
		"root":   `{"id":"ac-3","title":"Mine"}`,
		"nested": `{"id":"new-1","title":"New","controls":[{"id":"ac-3","title":"Mine"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			h, db, catalogID := newCatalogControlTestHandler(t)

			// Simulate the other request: it creates ac-3 under ac-1 right after our up-front
			// check (the first query on controls) found no conflict, before our write.
			raced := false
			require.NoError(t, db.Callback().Query().After("gorm:query").Register("test:race", func(tx *gorm.DB) {
				if raced || tx.Statement.Table != "controls" {
					return
				}
				raced = true
				require.NoError(t, tx.Session(&gorm.Session{NewDB: true}).
					Exec("INSERT INTO controls (catalog_id, id, title, parent_id, parent_type) VALUES (?, ?, ?, ?, ?)",
						catalogID, "ac-3", "Theirs", "ac-1", "controls").Error)
			}))

			ctx, rec := newCatalogControlRequestContext(body, echo.PathValues{{Name: "id", Value: catalogID.String()}})
			require.NoError(t, h.CreateControl(ctx))
			require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
			require.Contains(t, rec.Body.String(), "control ac-3 already exists in this catalog")

			requireControlParent(t, db, catalogID, "ac-3", "ac-1", "controls")
			var ctl relational.Control
			require.NoError(t, db.Where("catalog_id = ? AND id = ?", catalogID, "ac-3").First(&ctl).Error)
			require.Equal(t, "Theirs", ctl.Title)
			var count int64
			require.NoError(t, db.Model(&relational.Control{}).Where("catalog_id = ?", catalogID).Count(&count).Error)
			require.EqualValues(t, 4, count, "only the other request's control must be written")
		})
	}
}

// A new tree is written with the same parent links Association("Controls").Append wrote.
func TestCreateControlWritesTreeParents(t *testing.T) {
	h, db, catalogID := newCatalogControlTestHandler(t)
	ctx, rec := newCatalogControlRequestContext(
		`{"id":"new-1","title":"New","controls":[{"id":"new-1.1","title":"Child","controls":[{"id":"new-1.1.1","title":"Grandchild"}]}]}`,
		echo.PathValues{{Name: "id", Value: catalogID.String()}},
	)

	require.NoError(t, h.CreateControl(ctx))
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	require.Contains(t, rec.Body.String(), `"new-1.1.1"`)
	var root relational.Control
	require.NoError(t, db.Where("catalog_id = ? AND id = ?", catalogID, "new-1").First(&root).Error)
	require.Nil(t, root.ParentID, "a top-level control has no parent")
	require.Nil(t, root.ParentType, "a top-level control has no parent")
	requireControlParent(t, db, catalogID, "new-1.1", "new-1", "controls")
	requireControlParent(t, db, catalogID, "new-1.1.1", "new-1.1", "controls")
}

func TestCreateGroupControlWritesTreeParents(t *testing.T) {
	h, db, catalogID := newCatalogControlTestHandler(t)
	ctx, rec := newCatalogControlRequestContext(
		`{"id":"ac-3","title":"New","controls":[{"id":"ac-3.1","title":"Child"}]}`,
		echo.PathValues{{Name: "id", Value: catalogID.String()}, {Name: "group", Value: "ac"}},
	)

	require.NoError(t, h.CreateGroupControl(ctx))
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	requireControlParent(t, db, catalogID, "ac-3", "ac", "groups")
	requireControlParent(t, db, catalogID, "ac-3.1", "ac-3", "controls")
}
