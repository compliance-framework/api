//go:build integration

package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/api"
	"github.com/compliance-framework/api/internal/service"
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
	suite.Equal(int64(1), list.Data[0].SubjectsTotal)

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

// GET one effect lists its first 100 subjects and a document with the entered ones among
// them; /subjects pages through all of them, pending ones included.
func (suite *RulesApiIntegrationSuite) TestEffectSubjectsArePaged() {
	rule := suite.createRule()
	now := time.Now().UTC().Truncate(time.Second)
	effect := effectors.Effect{
		RuleID: rule.ID, RuleActionID: rule.Actions[0].ID, AgentID: *suite.agent.ID, EffectorAction: "notify-owner",
		TargetIdentity: "slack-user:UMANY", State: effectors.EffectStateActive, Generation: 1,
		Transition: "activated", ActiveSince: &now,
	}
	suite.Require().NoError(suite.DB.Create(&effect).Error)
	ids := make([]uuid.UUID, 105)
	for i := range ids {
		ids[i] = uuid.New()
		matched := now.Add(time.Duration(i-len(ids)) * time.Minute)
		subject := effectors.EffectSubject{EffectID: effect.ID, SubjectID: ids[i], MatchedSince: matched}
		if i%50 != 7 { // 7 and 57 are still pending
			subject.EnteredAt = &now
		}
		suite.Require().NoError(suite.DB.Create(&subject).Error)
		suite.Require().NoError(suite.DB.Create(&effectors.RuleSubjectMatch{
			RuleID: rule.ID, SubjectID: ids[i], MatchedSince: matched,
			Document: datatypes.JSON(fmt.Sprintf(`{"title":"subject %03d"}`, i)),
		}).Error)
	}

	rec := suite.do("GET", "/api/effects/"+effect.ID.String(), nil)
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	got := decodeData[effectResponse](suite, rec)
	suite.Equal(int64(105), got.SubjectsTotal)
	suite.Require().Len(got.Subjects, 100)
	suite.Equal(ids[0], got.Subjects[0].ID)
	suite.Equal(ids[99], got.Subjects[99].ID)
	docSubjects := got.Document.Effect.Trigger.Subjects
	suite.Len(docSubjects, 98, "the entered subjects among the first 100")
	listed := map[string]bool{}
	for _, s := range got.Subjects {
		listed[s.ID.String()] = s.EnteredAt != nil
	}
	for _, s := range docSubjects {
		suite.True(listed[s.ID], "document subject %s is listed and entered", s.ID)
	}
	suite.Equal(int64(5), got.DocumentSubjectsOmitted)

	// The rule's effects list caps each effect's subjects the same way.
	rec = suite.do("GET", "/api/rules/"+rule.ID.String()+"/effects", nil)
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	var list GenericDataListResponse[effectResponse]
	suite.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &list))
	suite.Require().Len(list.Data, 1)
	suite.Equal(int64(105), list.Data[0].SubjectsTotal)
	suite.Require().Len(list.Data[0].Subjects, 100)
	suite.Equal(ids[0], list.Data[0].Subjects[0].ID)
	suite.Equal(ids[99], list.Data[0].Subjects[99].ID)

	page := func(query string) service.ListResponse[types.EffectSubject] {
		rec := suite.do("GET", "/api/effects/"+effect.ID.String()+"/subjects"+query, nil)
		suite.Require().Equal(200, rec.Code, rec.Body.String())
		var resp service.ListResponse[types.EffectSubject]
		suite.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &resp))
		return resp
	}
	first := page("")
	suite.Equal(int64(105), first.Total)
	suite.Equal(100, first.Limit)
	suite.Len(first.Data, 100)
	second := page("?page=2&limit=50")
	suite.Equal(3, second.TotalPages)
	suite.Require().Len(second.Data, 50)
	suite.Equal(ids[57].String(), second.Data[7].ID)
	suite.Nil(second.Data[7].EnteredAt, "a pending subject")
	suite.Equal("subject 057", second.Data[7].Title)
	suite.JSONEq(`{"title":"subject 057"}`, string(second.Data[7].Document))
	suite.NotNil(second.Data[8].EnteredAt)
	last := page("?page=3&limit=50")
	suite.Require().Len(last.Data, 5)
	suite.Equal(ids[104].String(), last.Data[4].ID)
	capped := page("?limit=1000")
	suite.Equal(500, capped.Limit, "the limit is capped at 500")
	suite.Len(capped.Data, 105)

	suite.Equal(404, suite.do("GET", "/api/effects/"+uuid.NewString()+"/subjects", nil).Code)
	suite.Equal(400, suite.do("GET", "/api/effects/nope/subjects", nil).Code)
	suite.Equal(400, suite.do("GET", "/api/effects/"+effect.ID.String()+"/subjects?page=0", nil).Code)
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
	return <-sendAs(s, server, method, path, body)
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
	s.Equal([]effects.DeliverArgs{{EffectID: e.ID, Generation: 2}}, s.jobs.deliveries)

	var history []effectors.EffectHistory
	s.Require().NoError(s.DB.Where("effect_id = ?", e.ID).Find(&history).Error)
	s.Require().Len(history, 1)
	s.Equal(effects.TransitionRedelivered, history[0].Transition)

	s.Require().NoError(s.DB.Model(&effectors.Effect{}).Where("id = ?", e.ID).Update("state", effectors.EffectStateInactive).Error)
	s.Equal(http.StatusConflict, s.do(http.MethodPost, "/api/effects/"+e.ID.String()+"/redeliver", nil).Code)
	s.Equal(http.StatusNotFound, s.do(http.MethodPost, "/api/effects/"+uuid.NewString()+"/redeliver", nil).Code)
}

// An effect whose latest generation is undelivered is re-sent as that same generation, in any
// state: a lost cleared reaches the agent. One whose latest generation was delivered keeps
// the usual redeliver: a new generation for an active or finished effect, a 409 otherwise.
func (s *EffectsApiSuite) TestRedeliverUndelivered() {
	agent, err := s.CreateAgent("notify")
	s.Require().NoError(err)
	rule := seedRule(&s.IntegrationTestSuite, "r", *agent.ID)
	e := activeEffect(&s.IntegrationTestSuite, rule, rule.Actions[0])
	set := func(generation int64, state, transition string, undelivered *int64) {
		at, reason := time.Now(), "the agent refused the delivery (422, not retried): unknown-event"
		updates := map[string]any{"generation": generation, "state": state, "transition": transition,
			"undelivered_generation": undelivered, "undelivered_at": nil, "undelivered_reason": nil}
		if undelivered != nil {
			updates["undelivered_at"], updates["undelivered_reason"] = at, reason
		}
		s.Require().NoError(s.DB.Model(&effectors.Effect{}).Where("id = ?", e.ID).Updates(updates).Error)
		s.jobs.reset()
	}
	redeliver := func() (int, effectResponse) {
		rec := s.do(http.MethodPost, "/api/effects/"+e.ID.String()+"/redeliver", nil)
		var resp GenericDataResponse[effectResponse]
		if rec.Code == http.StatusOK {
			s.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &resp))
		}
		return rec.Code, resp.Data
	}
	generations := func() int64 {
		var n int64
		s.Require().NoError(s.DB.Model(&effectors.EffectHistory{}).Where("effect_id = ?", e.ID).Count(&n).Error)
		return n
	}

	// The cleared generation 2 wasn't delivered: it's sent again, still generation 2.
	set(2, effectors.EffectStateInactive, types.EffectTransitionCleared, new(int64(2)))
	code, got := redeliver()
	s.Require().Equal(http.StatusOK, code)
	s.Equal(int64(2), got.Generation)
	s.Equal(types.EffectTransitionCleared, got.Transition)
	s.Equal(effectors.EffectStateInactive, got.State)
	s.Require().NotNil(got.DeliveryFailed, "still failed until a delivery succeeds")
	s.Require().Len(s.jobs.deliveries, 1)
	resend := s.jobs.deliveries[0]
	s.Equal(e.ID, resend.EffectID)
	s.Equal(int64(2), resend.Generation)
	s.NotZero(resend.Resend, "a re-send isn't the generation's first delivery job")
	s.Zero(generations(), "no new generation")

	// Again: another delivery job, not deduplicated against the first.
	code, _ = redeliver()
	s.Require().Equal(http.StatusOK, code)
	s.Require().Len(s.jobs.deliveries, 2)
	s.NotEqual(resend.Resend, s.jobs.deliveries[1].Resend)

	// Pending (matched again inside for), still undelivered: sent again too.
	set(2, effectors.EffectStatePending, types.EffectTransitionCleared, new(int64(2)))
	code, got = redeliver()
	s.Require().Equal(http.StatusOK, code)
	s.Equal(int64(2), got.Generation)
	s.Require().Len(s.jobs.deliveries, 1)
	s.Equal(int64(2), s.jobs.deliveries[0].Generation)

	// A delivered cleared generation: nothing to re-send, and an inactive effect isn't applied
	// again.
	set(2, effectors.EffectStateInactive, types.EffectTransitionCleared, nil)
	code, _ = redeliver()
	s.Equal(http.StatusConflict, code)
	s.Empty(s.jobs.deliveries)

	// An active effect whose latest generation is undelivered: the same generation again.
	set(3, effectors.EffectStateActive, types.EffectTransitionActivated, new(int64(3)))
	code, got = redeliver()
	s.Require().Equal(http.StatusOK, code)
	s.Equal(int64(3), got.Generation)
	s.Equal(types.EffectTransitionActivated, got.Transition)
	s.Zero(generations())

	// An older generation is undelivered and the latest isn't: the usual redeliver, a new
	// generation.
	set(4, effectors.EffectStateActive, types.EffectTransitionUpdated, new(int64(3)))
	code, got = redeliver()
	s.Require().Equal(http.StatusOK, code)
	s.Equal(int64(5), got.Generation)
	s.Equal(effects.TransitionRedelivered, got.Transition)
	s.Equal([]effects.DeliverArgs{{EffectID: e.ID, Generation: 5}}, s.jobs.deliveries)
	s.Equal(int64(1), generations())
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
	s.Zero(payload.Resend)

	// A re-send of an undelivered generation is written to the outbox the same way, with its
	// resend, so the dispatcher enqueues the same job.
	s.Require().NoError(s.DB.Model(&effectors.Effect{}).Where("id = ?", e.ID).Update("undelivered_generation", 3).Error)
	s.Require().NoError(s.DB.Model(&effectors.DomainEvent{}).Where("id = ?", pending[0].ID).Update("processed_at", time.Now()).Error)
	rec = s.do(http.MethodPost, "/api/effects/"+e.ID.String()+"/redeliver", nil)
	s.Require().Equal(http.StatusOK, rec.Code, rec.Body.String())
	pending = s.deliverRows(false)
	s.Require().Len(pending, 1)
	s.Require().NoError(json.Unmarshal(pending[0].Payload, &payload))
	s.Equal(int64(3), payload.Generation)
	s.NotZero(payload.Resend)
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
