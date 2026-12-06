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
