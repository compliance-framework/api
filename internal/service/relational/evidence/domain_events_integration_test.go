//go:build integration

package evidence

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/tests"
	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/suite"
	"go.uber.org/zap"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

type DomainEventsIntegrationSuite struct {
	tests.IntegrationTestSuite
}

func TestDomainEventsIntegration(t *testing.T) {
	suite.Run(t, new(DomainEventsIntegrationSuite))
}

func (s *DomainEventsIntegrationSuite) SetupTest() {
	s.Require().NoError(s.Migrator.Refresh())
}

func (s *DomainEventsIntegrationSuite) params(stream uuid.UUID) CreateEvidenceParams {
	now := time.Now().UTC()
	return CreateEvidenceParams{
		Evidence: relational.Evidence{
			UUID: stream, Title: "e", Start: now.Add(-time.Minute), End: now,
			Status: datatypes.NewJSONType(oscalTypes_1_1_3.ObjectiveStatus{State: "not-satisfied"}),
		},
		Labels: []relational.Labels{{Name: "team", Value: "payments"}},
	}
}

func (s *DomainEventsIntegrationSuite) events() []effectors.DomainEvent {
	var rows []effectors.DomainEvent
	s.Require().NoError(s.DB.Order("id").Find(&rows).Error)
	return rows
}

func (s *DomainEventsIntegrationSuite) TestCreateWritesSubjectChanged() {
	svc := NewEvidenceService(s.DB, zap.NewNop().Sugar(), s.Config, nil, WithDomainEvents())
	stream := uuid.New()
	_, err := svc.Create(context.Background(), s.params(stream))
	s.Require().NoError(err)
	_, err = svc.Create(context.Background(), s.params(stream))
	s.Require().NoError(err)

	rows := s.events()
	s.Require().Len(rows, 2, "one row per evidence; the dispatcher folds them")
	s.Equal(effectors.SourceEvidence, rows[0].Source)
	s.Equal(effectors.DomainEventSubjectChanged, rows[0].Kind)
	s.Equal(stream, rows[0].SubjectID)
	s.Nil(rows[0].ProcessedAt)
}

func (s *DomainEventsIntegrationSuite) TestCreateWithoutOptionWritesNothing() {
	svc := NewEvidenceService(s.DB, zap.NewNop().Sugar(), s.Config, nil)
	_, err := svc.Create(context.Background(), s.params(uuid.New()))
	s.Require().NoError(err)
	s.Empty(s.events())
}

func (s *DomainEventsIntegrationSuite) TestRolledBackCreateWritesNothing() {
	svc := NewEvidenceService(s.DB, zap.NewNop().Sugar(), s.Config, nil, WithDomainEvents())
	p := s.params(uuid.New())
	p.OnCreated = func(*gorm.DB, *relational.Evidence) error { return errors.New("boom") }
	_, err := svc.Create(context.Background(), p)
	s.Require().Error(err)
	s.Empty(s.events())
}
