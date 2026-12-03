//go:build integration

package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/sdk/types"
)

// userDo sends a user request to the suite's server.
func (s *EffectorAgentApiSuite) userDo(method, path string) *httptest.ResponseRecorder {
	token, err := s.GetAuthToken()
	s.Require().NoError(err)
	req := httptest.NewRequest(method, path, nil)
	req.Header.Set("Authorization", "Bearer "+*token)
	rec := httptest.NewRecorder()
	s.server.E().ServeHTTP(rec, req)
	return rec
}

// A status report whose observed-at falls outside the years 1 to 9999 in UTC (here through
// its offset) is a 400, so the effect's reads, which encode applied-at as JSON, keep working.
// One far in the future (the agent's clock is off) is ignored: applied-at is the time of the
// report.
func (s *EffectorAgentApiSuite) TestObservedAtOutOfRange() {
	ctx := context.Background()
	s.setBaseURL("https://agent.example", effectors.AgentEffectorReady)
	_, err := s.client.Effector.Register(ctx, s.instance, notifyRegistration("https://agent.example"))
	s.Require().NoError(err)
	e := s.seedEffect(*s.agent.ID, "slack-user:UA", effectors.EffectStateActive, 1, true)

	reads := func() {
		for _, r := range []struct{ method, path string }{
			{http.MethodGet, "/api/effects/" + e.ID.String()},
			{http.MethodGet, "/api/rules/" + e.RuleID.String() + "/effects"},
			{http.MethodPost, "/api/effects/" + e.ID.String() + "/redeliver"},
		} {
			rec := s.userDo(r.method, r.path)
			s.Equal(http.StatusOK, rec.Code, "%s %s: %s", r.method, r.path, rec.Body.String())
		}
		_, err := s.client.Effector.GetEffect(ctx, e.ID.String())
		s.NoError(err)
		_, err = s.client.Effector.ListAllEffects(ctx, "", "")
		s.NoError(err)
	}
	minusOne, plusOne := time.FixedZone("-01:00", -3600), time.FixedZone("+01:00", 3600)
	for _, at := range []time.Time{
		time.Date(9999, 12, 31, 23, 59, 59, 0, minusOne), // 10000-01-01 in UTC
		time.Date(0, 1, 1, 0, 0, 0, 0, plusOne),          // year -1 in UTC
		time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC),
	} {
		err := s.client.Effector.ReportStatus(ctx, e.ID.String(), types.EffectStatusReport{Generation: 1, Status: types.EffectStatusInProgress, ObservedAt: at})
		s.Equal(http.StatusBadRequest, apiStatus(err), "observed-at %s: %v", at.Format(time.RFC3339), err)
		reads()
	}
	var stored effectors.Effect
	s.Require().NoError(s.DB.First(&stored, "id = ?", e.ID).Error)
	s.Nil(stored.AppliedGeneration, "no report was recorded")

	// In range with an offset: stored in UTC.
	at := time.Date(1, 1, 1, 0, 0, 0, 0, minusOne) // 0001-01-01T01:00:00Z
	s.Require().NoError(s.client.Effector.ReportStatus(ctx, e.ID.String(), types.EffectStatusReport{Generation: 1, Status: types.EffectStatusInProgress, ObservedAt: at}))
	s.Require().NoError(s.DB.First(&stored, "id = ?", e.ID).Error)
	s.Require().NotNil(stored.AppliedAt)
	s.True(at.Equal(*stored.AppliedAt), "%s", stored.AppliedAt)
	reads()

	// A day ahead: ignored, applied-at is the time of the report.
	before := time.Now()
	s.Require().NoError(s.client.Effector.ReportStatus(ctx, e.ID.String(), types.EffectStatusReport{Generation: 1, Status: types.EffectStatusApplied, ObservedAt: before.Add(24 * time.Hour)}))
	s.Require().NoError(s.DB.First(&stored, "id = ?", e.ID).Error)
	s.WithinRange(*stored.AppliedAt, before.Add(-time.Second), time.Now().Add(time.Second))
	// A minute ahead is within the skew allowed: kept.
	ahead := time.Now().Add(time.Minute).UTC().Truncate(time.Microsecond)
	s.Require().NoError(s.client.Effector.ReportStatus(ctx, e.ID.String(), types.EffectStatusReport{Generation: 1, Status: types.EffectStatusApplied, ObservedAt: ahead}))
	s.Require().NoError(s.DB.First(&stored, "id = ?", e.ID).Error)
	s.True(ahead.Equal(*stored.AppliedAt), "%s", stored.AppliedAt)
}
