package oscal

import (
	"testing"

	"github.com/labstack/echo/v5"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/compliance-framework/api/internal/api/middleware"
	"github.com/compliance-framework/api/internal/authz"
)

// registeredSSPRoutes returns every route the SSP handler mounts, as "METHOD /path". Route
// existence — and, just as importantly, route *absence* — is part of this feature's contract:
// the whole point of anchoring on the statement is that no requirement-level creation surface
// exists to re-open the hole.
func registeredSSPRoutes(t *testing.T) []string {
	t.Helper()

	pep := middleware.NewPEP(&stubPDP{allow: true}, authz.FailClosed, zap.NewNop().Sugar())
	e := echo.New()
	NewSystemSecurityPlanHandler(zap.NewNop().Sugar(), nil, nil, nil).
		Register(e.Group("/api/oscal/system-security-plans"), pep.For(authz.ResourceSSP))

	registered := e.Router().Routes()
	routes := make([]string, 0, len(registered))
	for _, route := range registered {
		routes = append(routes, route.Method+" "+route.Path)
	}
	return routes
}

// TestNoRequirementLevelByComponentPost: the statement is the canonical anchor, so there must be
// no way to create a *new* requirement-anchored by-component. The requirement-level surface is
// read/update/delete only — enough to wind legacy rows down, and nothing more.
func TestNoRequirementLevelByComponentPost(t *testing.T) {
	const (
		requirementByComponents = "/api/oscal/system-security-plans/:id/control-implementation/implemented-requirements/:reqId/by-components"
		statementByComponents   = "/api/oscal/system-security-plans/:id/control-implementation/implemented-requirements/:reqId/statements/:stmtId/by-components"
	)

	routes := registeredSSPRoutes(t)

	require.NotContains(t, routes, "POST "+requirementByComponents,
		"a requirement-level by-component POST would re-open exactly the hole this work closes")
	require.NotContains(t, routes, "POST "+requirementByComponents+"/:byComponentId")

	// The legacy read/update/delete surface stays, so existing rows remain manageable.
	require.Contains(t, routes, "GET "+requirementByComponents+"/:byComponentId")
	require.Contains(t, routes, "PUT "+requirementByComponents+"/:byComponentId")
	require.Contains(t, routes, "DELETE "+requirementByComponents+"/:byComponentId")

	// Creation happens at the statement level only.
	require.Contains(t, routes, "POST "+statementByComponents)
}

// TestStatementLevelInheritedAndSatisfiedRoutesExist: the consumer-side CRUD exists, and only at
// the statement level.
func TestStatementLevelInheritedAndSatisfiedRoutesExist(t *testing.T) {
	const (
		statementBC   = "/api/oscal/system-security-plans/:id/control-implementation/implemented-requirements/:reqId/statements/:stmtId/by-components/:byComponentId"
		requirementBC = "/api/oscal/system-security-plans/:id/control-implementation/implemented-requirements/:reqId/by-components/:byComponentId"
	)

	routes := registeredSSPRoutes(t)

	for _, method := range []string{"GET", "POST"} {
		require.Contains(t, routes, method+" "+statementBC+"/inherited")
		require.Contains(t, routes, method+" "+statementBC+"/satisfied")
	}
	for _, method := range []string{"PUT", "DELETE"} {
		require.Contains(t, routes, method+" "+statementBC+"/inherited/:inheritedId")
		require.Contains(t, routes, method+" "+statementBC+"/satisfied/:satisfiedId")
	}

	// Inherited/Satisfied describe the downstream half of the export -> inherit -> satisfy loop,
	// which is anchored on a statement — there is deliberately no requirement-level surface.
	//
	// Assert BOTH the collection and the item shapes. A requirement-level PUT/DELETE would be
	// registered at .../inherited/:inheritedId, never at .../inherited — so asserting PUT/DELETE
	// only against the collection path proves nothing, and would keep passing even if someone
	// added the item routes, which is the exact regression this guard exists to prevent.
	for _, path := range []string{
		requirementBC + "/inherited",
		requirementBC + "/inherited/:inheritedId",
		requirementBC + "/satisfied",
		requirementBC + "/satisfied/:satisfiedId",
	} {
		for _, method := range []string{"GET", "POST", "PUT", "DELETE"} {
			require.NotContains(t, routes, method+" "+path)
		}
	}
}

// TestSharedResponsibilityRouteRegistered: the rollup the Controls page reads.
func TestSharedResponsibilityRouteRegistered(t *testing.T) {
	require.Contains(t, registeredSSPRoutes(t),
		"GET /api/oscal/system-security-plans/:id/shared-responsibility")
}
