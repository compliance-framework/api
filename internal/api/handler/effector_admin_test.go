package handler

import (
	"encoding/json"
	"testing"

	"github.com/compliance-framework/api/internal/service/effector"
	"github.com/labstack/echo/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

// There is no admin resync: an agent fetches its effects at startup only, and failed
// deliveries are re-sent per effect. The handler mounts no resync route, and the view has no
// resync-requested.
func TestEffectorAdminHasNoResync(t *testing.T) {
	e := echo.New()
	pass := func(next echo.HandlerFunc) echo.HandlerFunc { return next }
	NewEffectorAdminHandler(zap.NewNop().Sugar(), nil).Register(e.Group("/api/admin/agents"), pass, pass)
	var routes []string
	for _, r := range e.Router().Routes() {
		routes = append(routes, r.Method+" "+r.Path)
	}
	assert.ElementsMatch(t, []string{"GET /api/admin/agents/:id/effector", "PUT /api/admin/agents/:id/effector"}, routes)

	raw, err := json.Marshal(effector.AgentEffectorView{})
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "resync")
}
