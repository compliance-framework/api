package oscal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/labstack/echo/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"gorm.io/gorm"

	"github.com/compliance-framework/api/internal/oscal/export"
	"github.com/compliance-framework/api/internal/oscal/validation"
)

func serveFake(t *testing.T, id string, run exporter) (*httptest.ResponseRecorder, *observer.ObservedLogs) {
	t.Helper()
	core, logs := observer.New(zap.WarnLevel)
	e := echo.New()
	e.GET("/:id/export", func(c *echo.Context) error {
		return serveExport(c, zap.New(core).Sugar(), nil, export.TypeCatalog, run)
	})
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/"+id+"/export", http.NoBody))
	return rec, logs
}

func TestServeExport(t *testing.T) {
	id := uuid.New()

	t.Run("serves the bare document as an attachment", func(t *testing.T) {
		rec, _ := serveFake(t, id.String(), func(_ context.Context, _ *gorm.DB, got uuid.UUID) ([]byte, error) {
			assert.Equal(t, id, got)
			return []byte(`{"catalog":{}}`), nil
		})
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, `{"catalog":{}}`, rec.Body.String())
		assert.Contains(t, rec.Header().Get(echo.HeaderContentType), echo.MIMEApplicationJSON)
		assert.Equal(t, `attachment; filename="catalog-`+id.String()+`.json"`, rec.Header().Get(echo.HeaderContentDisposition))
	})

	t.Run("malformed id", func(t *testing.T) {
		rec, _ := serveFake(t, "nope", func(context.Context, *gorm.DB, uuid.UUID) ([]byte, error) {
			t.Fatal("the exporter must not run")
			return nil, nil
		})
		assert.Equal(t, http.StatusBadRequest, rec.Code)
	})

	t.Run("not found", func(t *testing.T) {
		rec, _ := serveFake(t, id.String(), func(context.Context, *gorm.DB, uuid.UUID) ([]byte, error) {
			return nil, errors.Join(errors.New("catalog"), export.ErrNotFound)
		})
		assert.Equal(t, http.StatusNotFound, rec.Code)
	})

	t.Run("an invalid export is a 422 that lists and logs its problems", func(t *testing.T) {
		rec, logs := serveFake(t, id.String(), func(context.Context, *gorm.DB, uuid.UUID) ([]byte, error) {
			return nil, &export.InvalidError{Type: export.TypeCatalog, ID: id.String(), Problems: []validation.Problem{
				{Pointer: "/catalog/metadata", Message: "missing property 'version'"},
				{Pointer: "/catalog/controls/0/id", Message: "'1 bad id' does not match pattern"},
			}}
		})
		assert.Equal(t, http.StatusUnprocessableEntity, rec.Code)
		assert.JSONEq(t, `{"errors":{
			"body":"exported catalog `+id.String()+` fails OSCAL 1.1.3 validation with 2 problem(s)",
			"problems":[
				{"pointer":"/catalog/metadata","message":"missing property 'version'"},
				{"pointer":"/catalog/controls/0/id","message":"'1 bad id' does not match pattern"}
			]}}`, rec.Body.String())
		entries := logs.All()
		if assert.Len(t, entries, 1) {
			fields := entries[0].ContextMap()
			assert.Equal(t, export.TypeCatalog, fields["type"])
			assert.Equal(t, []any{
				"/catalog/metadata: missing property 'version'",
				"/catalog/controls/0/id: '1 bad id' does not match pattern",
			}, fields["problems"])
		}
	})

	t.Run("an invalid export lists at most MaxProblems problems", func(t *testing.T) {
		problems := make([]validation.Problem, validation.MaxProblems+5)
		for i := range problems {
			problems[i] = validation.Problem{Pointer: fmt.Sprintf("/catalog/controls/%d/id", i), Message: "does not match pattern"}
		}
		rec, _ := serveFake(t, id.String(), func(context.Context, *gorm.DB, uuid.UUID) ([]byte, error) {
			return nil, &export.InvalidError{Type: export.TypeCatalog, ID: id.String(), Problems: problems}
		})
		assert.Equal(t, http.StatusUnprocessableEntity, rec.Code)
		var body struct {
			Errors struct {
				Problems []validation.Problem `json:"problems"`
			} `json:"errors"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		assert.Equal(t, problems[:validation.MaxProblems], body.Errors.Problems)
	})

	t.Run("any other failure is a generic 500", func(t *testing.T) {
		rec, logs := serveFake(t, id.String(), func(context.Context, *gorm.DB, uuid.UUID) ([]byte, error) {
			return nil, errors.New("pq: relation \"controls\" does not exist")
		})
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.NotContains(t, rec.Body.String(), "controls")
		assert.Len(t, logs.All(), 1)
	})
}
