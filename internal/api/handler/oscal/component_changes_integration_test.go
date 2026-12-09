//go:build integration

package oscal

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/api"
	"github.com/compliance-framework/api/internal/config"
	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/compliance-framework/api/internal/service/outbox"
	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	evidencesvc "github.com/compliance-framework/api/internal/service/relational/evidence"
	riskrel "github.com/compliance-framework/api/internal/service/relational/risks"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/compliance-framework/api/internal/tests"
	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"github.com/labstack/echo/v5"
	"github.com/stretchr/testify/suite"
	"go.uber.org/zap"
	"gorm.io/datatypes"
)

func TestComponentChanges(t *testing.T) {
	suite.Run(t, new(ComponentChangesSuite))
}

// ComponentChangesSuite checks that the SSP routes that change what evidence subject
// documents show of a system component (its title, its defined component's labels, its
// existence) make the rule engine re-evaluate the evidence that links it.
type ComponentChangesSuite struct {
	tests.IntegrationTestSuite
	// server records domain events (effectors on, worker enabled); off doesn't.
	server, off *api.Server
	evidence    *evidencesvc.EvidenceService
	engine      *effects.Engine
}

type noScheduler struct{}

func (noScheduler) EnqueueTick(context.Context, uuid.UUID, time.Time) error   { return nil }
func (noScheduler) EnqueueDeliver(context.Context, effects.DeliverArgs) error { return nil }
func (noScheduler) EnqueueUpdate(context.Context, effects.DeliverArgs) error  { return nil }
func (noScheduler) EnqueueBackfill(context.Context, uuid.UUID, *uuid.UUID, int64) error {
	return nil
}
func (noScheduler) EnqueueExpiry(context.Context, string, uuid.UUID, time.Time) error { return nil }

func (s *ComponentChangesSuite) SetupSuite() {
	s.IntegrationTestSuite.SetupSuite()
	ctx := context.Background()
	logger := zap.NewNop().Sugar()
	on := *s.Config
	on.Effector = &config.EffectorConfig{SigningKeyPath: "unused"}
	on.Worker = &config.WorkerConfig{Enabled: true}
	s.Require().True(on.EffectorDomainEvents())
	s.Require().False(s.Config.EffectorDomainEvents())
	s.evidence = evidencesvc.NewEvidenceService(s.DB, logger, &on, nil, evidencesvc.WithDomainEvents())
	s.server = api.NewServer(ctx, logger, &on, api.NewMetricsHandler(ctx, logger))
	RegisterHandlers(s.server, logger, s.DB, &on, s.evidence, nil, nil)
	s.off = api.NewServer(ctx, logger, s.Config, api.NewMetricsHandler(ctx, logger))
	RegisterHandlers(s.off, logger, s.DB, s.Config, s.evidence, nil, nil)
	env, err := rules.NewEvidenceEnv(0)
	s.Require().NoError(err)
	s.engine = effects.NewEngine(s.DB, env, noScheduler{}, 10*time.Minute, logger)
}

func (s *ComponentChangesSuite) SetupTest() {
	s.Require().NoError(s.Migrator.Refresh())
}

func (s *ComponentChangesSuite) do(server *api.Server, method, path string, body any) *httptest.ResponseRecorder {
	raw, err := json.Marshal(body)
	s.Require().NoError(err)
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	token, err := s.GetAuthToken()
	s.Require().NoError(err)
	req.Header.Set(echo.HeaderAuthorization, "Bearer "+*token)
	rec := httptest.NewRecorder()
	server.E().ServeHTTP(rec, req)
	return rec
}

// componentChanges returns the unprocessed components.changed rows, and marks every row
// processed.
func (s *ComponentChangesSuite) componentChanges() []effectors.DomainEvent {
	var rows []effectors.DomainEvent
	s.Require().NoError(s.DB.Where("processed_at IS NULL AND source = ? AND kind = ?", effectors.SourceEngine, effectors.DomainEventComponentsChanged).
		Order("id").Find(&rows).Error)
	s.Require().NoError(s.DB.Model(&effectors.DomainEvent{}).Where("processed_at IS NULL").Update("processed_at", time.Now()).Error)
	return rows
}

func componentIDsOf(s *ComponentChangesSuite, row effectors.DomainEvent) []uuid.UUID {
	var p outbox.ComponentsChangedPayload
	s.Require().NoError(json.Unmarshal(row.Payload, &p))
	return p.ComponentIDs
}

// reEvaluate does what the dispatched jobs do with a components.changed row: expand it into
// subject-changed rows, then evaluate each of those streams.
func (s *ComponentChangesSuite) reEvaluate(row effectors.DomainEvent) []uuid.UUID {
	ctx := context.Background()
	_, err := s.engine.ComponentsChanged(ctx, componentIDsOf(s, row))
	s.Require().NoError(err)
	var streams []uuid.UUID
	s.Require().NoError(s.DB.Model(&effectors.DomainEvent{}).
		Where("processed_at IS NULL AND source = ? AND kind = ?", effectors.SourceEvidence, effectors.DomainEventSubjectChanged).
		Order("id").Pluck("subject_id", &streams).Error)
	s.Require().NoError(s.DB.Model(&effectors.DomainEvent{}).Where("processed_at IS NULL").Update("processed_at", time.Now()).Error)
	for _, stream := range streams {
		s.Require().NoError(s.engine.EvaluateSubject(ctx, effectors.SourceEvidence, stream))
	}
	return streams
}

func (s *ComponentChangesSuite) createSSP(server *api.Server) *oscalTypes_1_1_3.SystemSecurityPlan {
	ssp := (&SystemSecurityPlanApiIntegrationSuite{}).createBasicSSP()
	rec := s.do(server, "POST", "/api/oscal/system-security-plans", ssp)
	s.Require().Equal(201, rec.Code, rec.Body.String())
	return ssp
}

func componentPath(ssp *oscalTypes_1_1_3.SystemSecurityPlan, componentID string) string {
	return fmt.Sprintf("/api/oscal/system-security-plans/%s/system-implementation/components/%s", ssp.UUID, componentID)
}

// A PUT that renames a component or changes its defined component re-evaluates the evidence
// that links it, so a rule over subject.components matches without new evidence; a DELETE
// of the component does the same. A PUT that changes neither, and a server without domain
// events, record nothing.
func (s *ComponentChangesSuite) TestComponentEditsReEvaluateTheirEvidence() {
	ctx := context.Background()
	teamA, teamB := uuid.New(), uuid.New()
	s.Require().NoError(s.DB.Create(&[]riskrel.ComponentDefinitionLabel{
		{DefinedComponentID: teamA, ComponentDefinitionID: uuid.New(), Key: "team", Value: "a"},
		{DefinedComponentID: teamB, ComponentDefinitionID: uuid.New(), Key: "team", Value: "b"},
	}).Error)
	ssp := s.createSSP(s.server)
	component := ssp.SystemImplementation.Components[0]
	componentID := uuid.MustParse(component.UUID)
	put := func(server *api.Server, title, description string, defined uuid.UUID) {
		c := component
		c.Title, c.Description = title, description
		rec := s.do(server, "PUT", componentPath(ssp, component.UUID), SystemComponentRequest{SystemComponent: c, DefinedComponentID: &defined})
		s.Require().Equal(200, rec.Code, rec.Body.String())
	}
	put(s.server, "Original", "", teamA)

	agent, err := s.CreateAgent("platform-notify")
	s.Require().NoError(err)
	identity := "slack-user:UOPS"
	rule := effectors.Rule{
		Name: "renamed team b component", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState, Enabled: true,
		WhenExpr: `subject.components.exists(c, c.title == "Renamed" && c.labels["team"] == "b")`,
		Actions:  []effectors.RuleAction{{AgentID: *agent.ID, EffectorAction: "notify-owner", TargetIdentity: &identity, Status: effectors.RuleActionStatusOK}},
	}
	s.Require().NoError(s.DB.Create(&rule).Error)
	matches := func() int64 {
		var n int64
		s.Require().NoError(s.DB.Model(&effectors.RuleSubjectMatch{}).Where("rule_id = ?", rule.ID).Count(&n).Error)
		return n
	}

	stream, other := uuid.New(), uuid.New()
	now := time.Now()
	for _, id := range []uuid.UUID{stream, other} {
		params := evidencesvc.CreateEvidenceParams{Evidence: relational.Evidence{
			UUID: id, Title: "evidence", Start: now.Add(-time.Minute), End: now,
			Status: datatypes.NewJSONType(oscalTypes_1_1_3.ObjectiveStatus{State: "not-satisfied"}),
		}}
		if id == stream {
			params.Components = []relational.SystemComponent{{UUIDModel: relational.UUIDModel{ID: &componentID}}}
		}
		_, err = s.evidence.Create(ctx, params)
		s.Require().NoError(err)
		s.Require().NoError(s.engine.EvaluateSubject(ctx, effectors.SourceEvidence, id))
	}
	s.Zero(matches())
	s.componentChanges()

	// Renamed and moved to team b: the stream that links it is re-evaluated, and matches.
	put(s.server, "Renamed", "", teamB)
	rows := s.componentChanges()
	s.Require().Len(rows, 1)
	s.Equal(componentID, rows[0].SubjectID)
	s.Equal([]uuid.UUID{componentID}, componentIDsOf(s, rows[0]))
	s.Equal([]uuid.UUID{stream}, s.reEvaluate(rows[0]), "only the stream that links it")
	s.Equal(int64(1), matches(), "the rule matches without new evidence")

	// A change documents don't show, or on a server without domain events, records nothing.
	put(s.server, "Renamed", "a new description", teamB)
	put(s.off, "Renamed elsewhere", "", teamB)
	s.Empty(s.componentChanges())
	put(s.server, "Renamed", "", teamB)
	s.Require().Len(s.componentChanges(), 1, "renamed back")

	// Deleted: the evidence keeps its link, but its document shows the component no more.
	rec := s.do(s.server, "DELETE", componentPath(ssp, component.UUID), nil)
	s.Require().Equal(204, rec.Code, rec.Body.String())
	rows = s.componentChanges()
	s.Require().Len(rows, 1)
	s.Equal([]uuid.UUID{stream}, s.reEvaluate(rows[0]))
	s.Zero(matches(), "the rule no longer matches")
}

// Deleting an SSP records its components as changed, in one row for the SSP.
func (s *ComponentChangesSuite) TestDeletingAnSSPReEvaluatesItsComponents() {
	ssp := s.createSSP(s.server)
	var ids []uuid.UUID
	for _, c := range ssp.SystemImplementation.Components {
		ids = append(ids, uuid.MustParse(c.UUID))
	}
	s.Require().NotEmpty(ids)
	s.componentChanges()

	rec := s.do(s.server, "DELETE", "/api/oscal/system-security-plans/"+ssp.UUID, nil)
	s.Require().Equal(204, rec.Code, rec.Body.String())
	rows := s.componentChanges()
	s.Require().Len(rows, 1)
	s.Equal(uuid.MustParse(ssp.UUID), rows[0].SubjectID)
	s.ElementsMatch(ids, componentIDsOf(s, rows[0]))

	other := s.createSSP(s.off)
	s.Require().Equal(204, s.do(s.off, "DELETE", "/api/oscal/system-security-plans/"+other.UUID, nil).Code)
	s.Empty(s.componentChanges(), "nothing without domain events")
}
