package handler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/labstack/echo/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

// A preview compiles its expressions without adding them to the program cache (rule:read is
// enough to preview, so previews mustn't evict saved rules' programs); a save's validation
// caches them.
func TestPreviewDoesNotCachePrograms(t *testing.T) {
	h, err := NewRulesHandler(zap.NewNop().Sugar(), nil, nil, nil, nil)
	require.NoError(t, err)
	send := func(route func(*echo.Context) error, path string) {
		body, err := json.Marshal(map[string]any{
			"name":    "previewed",
			"trigger": map[string]any{"source": "evidence", "when": `subject.title == "previewed"`},
		})
		require.NoError(t, err)
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
		rec := httptest.NewRecorder()
		require.NoError(t, route(echo.New().NewContext(req, rec)))
		// Without a PDP the source read fails closed, after the when compiled.
		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	}

	send(h.Preview, "/api/rules/preview")
	programs, _ := h.env.CacheSize()
	assert.Zero(t, programs, "a preview adds no program")
	send(h.Create, "/api/rules")
	programs, _ = h.env.CacheSize()
	assert.Equal(t, 1, programs, "a save's compile is cached")
}
