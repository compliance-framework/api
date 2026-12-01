//go:build integration

package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/api"
	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/tests"
	"github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
	"github.com/stretchr/testify/suite"
	"go.uber.org/zap"
	"gorm.io/datatypes"
)

func (suite *RulesApiIntegrationSuite) TestEffectRoutes() {
	rule := suite.createRule()
	now := time.Now().UTC().Truncate(time.Second)
	stream := suite.seedEvidence("UALICE", "not-satisfied")
	effect := effectors.Effect{
		RuleID: rule.ID, RuleActionID: rule.Actions[0].ID, AgentID: *suite.agent.ID, EffectorAction: "notify-owner",
		TargetIdentity: "slack-user:UALICE", State: effectors.EffectStateActive, Generation: 1,
		Transition: "activated", ActiveSince: &now,
	}
	suite.Require().NoError(suite.DB.Create(&effect).Error)
	suite.Require().NoError(suite.DB.Create(&effectors.RuleSubjectMatch{RuleID: rule.ID, SubjectID: stream, MatchedSince: now, Document: datatypes.JSON(`{"id":"x","title":"check UALICE","status":"not-satisfied"}`)}).Error)
	suite.Require().NoError(suite.DB.Create(&effectors.EffectSubject{EffectID: effect.ID, SubjectID: stream, MatchedSince: now, EnteredAt: &now}).Error)
	suite.Require().NoError(suite.DB.Create(&effectors.EffectHistory{
		EffectID: effect.ID, Generation: 1, Transition: "activated", State: "active",
		Entered: datatypes.NewJSONSlice([]string{stream.String()}), Left: datatypes.NewJSONSlice([]string{}), At: now,
	}).Error)

	rec := suite.do("GET", "/api/rules/"+rule.ID.String()+"/effects", nil)
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	var list GenericDataListResponse[effectResponse]
	suite.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &list))
	suite.Require().Len(list.Data, 1)
	suite.Equal("active", list.Data[0].State)
	suite.Require().Len(list.Data[0].Subjects, 1)
	suite.Equal(stream, list.Data[0].Subjects[0].ID)

	rec = suite.do("GET", "/api/rules/"+rule.ID.String()+"/effects?state=inactive", nil)
	suite.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &list))
	suite.Empty(list.Data)

	rec = suite.do("GET", "/api/effects/"+effect.ID.String(), nil)
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	got := decodeData[effectResponse](suite, rec)
	suite.Require().NotNil(got.Document)
	suite.Equal(types.EffectEventApply, got.Document.Type)
	suite.Equal("notify", got.Document.Effect.Action.Effect)
	suite.Equal("check UALICE", got.Document.Effect.Trigger.Subjects[0].Title)
	suite.Equal([]string{stream.String()}, got.Document.Effect.Trigger.Changes.Entered)

	rec = suite.do("GET", "/api/effects/"+effect.ID.String()+"/history", nil)
	suite.Require().Equal(200, rec.Code)
	var history GenericDataListResponse[effectHistoryResponse]
	suite.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &history))
	suite.Require().Len(history.Data, 1)
	suite.Equal("activated", history.Data[0].Transition)

	rec = suite.do("GET", "/api/effects/"+effect.ID.String()+"/deliveries", nil)
	suite.Require().Equal(200, rec.Code)
	suite.Equal(404, suite.do("GET", "/api/effects/"+uuid.NewString(), nil).Code)
	suite.Equal(400, suite.do("GET", "/api/effects/nope", nil).Code)
}

// seedRule creates an enabled rule with one notify-owner action per agent.
func seedRule(s *tests.IntegrationTestSuite, name string, agentIDs ...uuid.UUID) effectors.Rule {
	rule := effectors.Rule{Name: name, Source: effectors.SourceEvidence, Kind: effectors.RuleKindState, WhenExpr: "true", Enabled: true}
	for i, id := range agentIDs {
		target := "slack-user:U" + string(rune('A'+i))
		rule.Actions = append(rule.Actions, effectors.RuleAction{AgentID: id, EffectorAction: "notify-owner", TargetIdentity: &target, Status: effectors.RuleActionStatusOK})
	}
	s.Require().NoError(s.DB.Create(&rule).Error)
	return rule
}

// activeEffect creates a delivered, active effect of the action.
func activeEffect(s *tests.IntegrationTestSuite, rule effectors.Rule, action effectors.RuleAction) effectors.Effect {
	now := time.Now()
	e := effectors.Effect{
		RuleID: rule.ID, RuleActionID: action.ID, AgentID: action.AgentID, EffectorAction: action.EffectorAction,
		TargetIdentity: *action.TargetIdentity, State: effectors.EffectStateActive, Generation: 1,
		Transition: types.EffectTransitionActivated, ActiveSince: &now, LastRepeatAt: &now, Held: true,
	}
	s.Require().NoError(s.DB.Create(&e).Error)
	return e
}

// doAs sends an authenticated user request to server.
func doAs(s *tests.IntegrationTestSuite, server *api.Server, method, path string, body any) *httptest.ResponseRecorder {
	token, err := s.GetAuthToken()
	s.Require().NoError(err)
	var raw []byte
	if body != nil {
		raw, err = json.Marshal(body)
		s.Require().NoError(err)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+*token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.E().ServeHTTP(rec, req)
	return rec
}

func TestEffectsApi(t *testing.T) {
	suite.Run(t, new(EffectsApiSuite))
}

// EffectsApiSuite runs the effect routes with recorded effector jobs.
type EffectsApiSuite struct {
	tests.IntegrationTestSuite
	server *api.Server
	jobs   *recordingEffectorJobs
}

func (s *EffectsApiSuite) SetupSuite() {
	s.IntegrationTestSuite.SetupSuite()
	logger := zap.NewNop().Sugar()
	s.jobs = &recordingEffectorJobs{}
	s.server = api.NewServer(context.Background(), logger, s.Config, api.NewMetricsHandler(context.Background(), logger))
	RegisterHandlers(s.server, logger, s.DB, s.Config, &APIServices{EffectorJobs: s.jobs})
}

func (s *EffectsApiSuite) SetupTest() {
	s.Require().NoError(s.Migrator.Refresh())
	s.jobs.reset()
}

func (s *EffectsApiSuite) do(method, path string, body any) *httptest.ResponseRecorder {
	return doAs(&s.IntegrationTestSuite, s.server, method, path, body)
}

func (s *EffectsApiSuite) TestRedeliver() {
	agent, err := s.CreateAgent("notify")
	s.Require().NoError(err)
	rule := seedRule(&s.IntegrationTestSuite, "r", *agent.ID)
	e := activeEffect(&s.IntegrationTestSuite, rule, rule.Actions[0])

	rec := s.do(http.MethodPost, "/api/effects/"+e.ID.String()+"/redeliver", nil)
	s.Require().Equal(http.StatusOK, rec.Code, rec.Body.String())
	var resp GenericDataResponse[effectResponse]
	s.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &resp))
	s.Equal(int64(2), resp.Data.Generation)
	s.Equal(effects.TransitionRedelivered, resp.Data.Transition)
	s.Equal(effectors.EffectStateActive, resp.Data.State)
	s.Equal([]effectsDeliverCall{{e.ID, 2}}, s.jobs.deliveries)

	var history []effectors.EffectHistory
	s.Require().NoError(s.DB.Where("effect_id = ?", e.ID).Find(&history).Error)
	s.Require().Len(history, 1)
	s.Equal(effects.TransitionRedelivered, history[0].Transition)

	s.Require().NoError(s.DB.Model(&effectors.Effect{}).Where("id = ?", e.ID).Update("state", effectors.EffectStateInactive).Error)
	s.Equal(http.StatusConflict, s.do(http.MethodPost, "/api/effects/"+e.ID.String()+"/redeliver", nil).Code)
	s.Equal(http.StatusNotFound, s.do(http.MethodPost, "/api/effects/"+uuid.NewString()+"/redeliver", nil).Code)
}

func (s *EffectsApiSuite) deliverRows(processed bool) []effectors.DomainEvent {
	var rows []effectors.DomainEvent
	q := s.DB.Where("source = ? AND kind = ?", effectors.SourceEngine, effectors.DomainEventEffectDeliver)
	if processed {
		q = q.Where("processed_at IS NOT NULL")
	} else {
		q = q.Where("processed_at IS NULL")
	}
	s.Require().NoError(q.Find(&rows).Error)
	return rows
}

// A redelivery's new generation is written with its delivery: when enqueuing it fails, the
// outbox row stays for the dispatcher.
func (s *EffectsApiSuite) TestRedeliverIsDurable() {
	agent, err := s.CreateAgent("notify")
	s.Require().NoError(err)
	rule := seedRule(&s.IntegrationTestSuite, "r", *agent.ID)
	e := activeEffect(&s.IntegrationTestSuite, rule, rule.Actions[0])

	s.Require().Equal(http.StatusOK, s.do(http.MethodPost, "/api/effects/"+e.ID.String()+"/redeliver", nil).Code)
	s.Len(s.deliverRows(true), 1, "enqueued: the row is processed")
	s.Empty(s.deliverRows(false))

	s.jobs.mu.Lock()
	s.jobs.failDeliver = true
	s.jobs.mu.Unlock()
	rec := s.do(http.MethodPost, "/api/effects/"+e.ID.String()+"/redeliver", nil)
	s.Require().Equal(http.StatusOK, rec.Code, rec.Body.String())
	pending := s.deliverRows(false)
	s.Require().Len(pending, 1)
	s.Equal(e.ID, pending[0].SubjectID)
	var payload effects.DeliverPayload
	s.Require().NoError(json.Unmarshal(pending[0].Payload, &payload))
	s.Equal(int64(3), payload.Generation)
}

// Without effector jobs (effectors or the worker service off) redelivering answers 503.
func (s *EffectsApiSuite) TestRedeliverWithoutJobs() {
	logger := zap.NewNop().Sugar()
	server := api.NewServer(context.Background(), logger, s.Config, api.NewMetricsHandler(context.Background(), logger))
	RegisterHandlers(server, logger, s.DB, s.Config, &APIServices{})
	s.Equal(http.StatusServiceUnavailable, doAs(&s.IntegrationTestSuite, server, http.MethodPost, "/api/effects/"+uuid.NewString()+"/redeliver", nil).Code)
}

func (s *EffectsApiSuite) TestRuleEffectsArePaginated() {
	agent, err := s.CreateAgent("notify")
	s.Require().NoError(err)
	rule := seedRule(&s.IntegrationTestSuite, "r", *agent.ID)
	for i := range 3 {
		s.Require().NoError(s.DB.Create(&effectors.Effect{
			RuleID: rule.ID, RuleActionID: rule.Actions[0].ID, AgentID: *agent.ID, EffectorAction: "notify-owner",
			TargetIdentity: "slack-user:UP" + string(rune('A'+i)), State: effectors.EffectStateInactive,
		}).Error)
	}
	rec := s.do(http.MethodGet, "/api/rules/"+rule.ID.String()+"/effects?page=2&limit=2", nil)
	s.Require().Equal(http.StatusOK, rec.Code, rec.Body.String())
	var page struct {
		Data       []effectResponse `json:"data"`
		Total      int64            `json:"total"`
		Page       int              `json:"page"`
		Limit      int              `json:"limit"`
		TotalPages int              `json:"totalPages"`
	}
	s.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &page))
	s.Len(page.Data, 1)
	s.Equal(int64(3), page.Total)
	s.Equal(2, page.Page)
	s.Equal(2, page.TotalPages)
	s.Equal(http.StatusBadRequest, s.do(http.MethodGet, "/api/rules/"+rule.ID.String()+"/effects?page=0", nil).Code)
}
