//go:build integration

package handler

import (
	"context"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/sdk/types"
)

// A list filter that reaches SQL is checked against its closed set first: a NUL or an
// invalid UTF-8 byte (or any unknown value) is a 400, never a 500 from Postgres.
func (suite *RulesApiIntegrationSuite) TestListFiltersRejectBadValues() {
	rule := suite.createRule()
	for _, path := range []string{
		"/api/rules?source=a%00b",
		"/api/rules?source=a%FFb",
		"/api/rules?source=bogus",
		"/api/rules/" + rule.ID.String() + "/effects?state=a%00b",
		"/api/rules/" + rule.ID.String() + "/effects?state=a%FFb",
		"/api/rules/" + rule.ID.String() + "/effects?state=bogus",
		"/api/effector-actions?effect=a%00b",
		"/api/effector-actions?effect=a%FFb",
		"/api/effector-actions?effect=Not%20A%20Slug",
	} {
		rec := suite.do("GET", path, nil)
		suite.Equal(400, rec.Code, "GET %s: %s", path, rec.Body.String())
	}
	for _, path := range []string{
		"/api/rules?source=evidence",
		"/api/rules/" + rule.ID.String() + "/effects?state=pending",
		"/api/effector-actions?effect=notify",
	} {
		rec := suite.do("GET", path, nil)
		suite.Equal(200, rec.Code, "GET %s: %s", path, rec.Body.String())
	}
}

// The agent's effects list: a state or plugin with a NUL or an invalid UTF-8 byte is a 422,
// as for a bad cursor.
func (s *EffectorAgentApiSuite) TestListEffectsRejectsBadFilters() {
	ctx := context.Background()
	s.setBaseURL("https://agent.example", effectors.AgentEffectorReady)
	_, err := s.client.Effector.Register(ctx, s.instance, notifyRegistration("https://agent.example"))
	s.Require().NoError(err)
	for _, opts := range []types.EffectListOptions{
		{State: "a\x00b"}, {State: "a\xffb"}, {Plugin: "a\x00b"}, {Plugin: "a\xffb"},
	} {
		_, err := s.client.Effector.ListEffects(ctx, opts)
		s.Equal(422, apiStatus(err), "%+v: %v", opts, err)
	}
	_, err = s.client.Effector.ListEffects(ctx, types.EffectListOptions{State: types.EffectStateActive, Plugin: "slack"})
	s.NoError(err)
}
