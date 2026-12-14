//go:build integration

package oscal

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/service/outbox"
	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/tests"
	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/suite"
	"go.uber.org/zap"
)

func TestImportIntegration(t *testing.T) {
	suite.Run(t, new(ImportSuite))
}

type ImportSuite struct {
	tests.IntegrationTestSuite
}

func (s *ImportSuite) SetupTest() {
	s.Require().NoError(s.Migrator.Refresh())
}

func importSSP(componentID, title string) oscalTypes_1_1_3.SystemSecurityPlan {
	return oscalTypes_1_1_3.SystemSecurityPlan{
		UUID: "6b1c1c8e-3f0e-4d0b-9a57-4f7d2f0d6a11",
		Metadata: oscalTypes_1_1_3.Metadata{
			Title: "Imported plan", Version: "1.0.0", OscalVersion: "1.1.3", LastModified: time.Now(),
		},
		ImportProfile: oscalTypes_1_1_3.ImportProfile{Href: "https://example.com/profile"},
		SystemCharacteristics: oscalTypes_1_1_3.SystemCharacteristics{
			SystemName: "Imported", Description: "Imported system",
			SystemIds: []oscalTypes_1_1_3.SystemId{{ID: uuid.NewString()}},
			Status:    oscalTypes_1_1_3.Status{State: "operational"},
		},
		SystemImplementation: oscalTypes_1_1_3.SystemImplementation{
			Users: []oscalTypes_1_1_3.SystemUser{{UUID: uuid.NewString(), Title: "Admin"}},
			Components: []oscalTypes_1_1_3.SystemComponent{{
				UUID: componentID, Type: "software", Title: title, Description: "component",
				Status: oscalTypes_1_1_3.SystemComponentStatus{State: "operational"},
			}},
		},
		ControlImplementation: oscalTypes_1_1_3.ControlImplementation{Description: "controls"},
	}
}

func (s *ImportSuite) importFile(ssp oscalTypes_1_1_3.SystemSecurityPlan, domainEvents bool) {
	raw, err := json.Marshal(map[string]any{"system-security-plan": ssp})
	s.Require().NoError(err)
	path := filepath.Join(s.T().TempDir(), "ssp.json")
	s.Require().NoError(os.WriteFile(path, raw, 0o600))
	f, err := os.Open(path)
	s.Require().NoError(err)
	defer func() { _ = f.Close() }()
	s.Require().NoError(importFile(s.DB, zap.NewNop().Sugar(), f, domainEvents))
}

// componentChanges returns the components.changed rows and deletes every outbox row.
func (s *ImportSuite) componentChanges() []outbox.ComponentsChangedPayload {
	var rows []effectors.DomainEvent
	s.Require().NoError(s.DB.Where("source = ? AND kind = ?", effectors.SourceEngine, effectors.DomainEventComponentsChanged).Order("id").Find(&rows).Error)
	s.Require().NoError(s.DB.Where("1 = 1").Delete(&effectors.DomainEvent{}).Error)
	out := make([]outbox.ComponentsChangedPayload, 0, len(rows))
	for _, r := range rows {
		var p outbox.ComponentsChangedPayload
		s.Require().NoError(json.Unmarshal(r.Payload, &p))
		out = append(out, p)
	}
	return out
}

// Importing an SSP, new or again, records its components as changed (an import can rename
// them, change their defined components or bring back ones evidence links), with domain
// events on only.
func (s *ImportSuite) TestImportedSSPReEvaluatesItsComponents() {
	componentID := uuid.New()
	s.importFile(importSSP(componentID.String(), "Original"), true)
	s.Equal([]outbox.ComponentsChangedPayload{{ComponentIDs: []uuid.UUID{componentID}}}, s.componentChanges())

	s.importFile(importSSP(componentID.String(), "Renamed"), true)
	var component relational.SystemComponent
	s.Require().NoError(s.DB.First(&component, "id = ?", componentID).Error)
	s.Equal("Renamed", component.Title, "the import renamed it")
	s.Equal([]outbox.ComponentsChangedPayload{{ComponentIDs: []uuid.UUID{componentID}}}, s.componentChanges())

	s.importFile(importSSP(componentID.String(), "Renamed again"), false)
	s.Empty(s.componentChanges(), "nothing without domain events")
}

// The CLI stores an assessment plan's back-matter, which UnmarshalOscal leaves out.
func (s *ImportSuite) TestImportedAssessmentPlanKeepsItsBackMatter() {
	f, err := os.Open(filepath.Join("..", "..", "testdata", "oscal", "synthetic_ap.json"))
	s.Require().NoError(err)
	defer func() { _ = f.Close() }()
	s.Require().NoError(importFile(s.DB, zap.NewNop().Sugar(), f, false))

	var plan relational.AssessmentPlan
	s.Require().NoError(s.DB.Preload("BackMatter.Resources").First(&plan).Error)
	s.Require().NotNil(plan.BackMatter)
	s.Len(plan.BackMatter.Resources, 2)
}

// The CLI stores assessment results' back-matter, which UnmarshalOscal leaves out.
func (s *ImportSuite) TestImportedAssessmentResultsKeepTheirBackMatter() {
	f, err := os.Open(filepath.Join("..", "..", "testdata", "oscal", "synthetic_ar.json"))
	s.Require().NoError(err)
	defer func() { _ = f.Close() }()
	s.Require().NoError(importFile(s.DB, zap.NewNop().Sugar(), f, false))

	var ar relational.AssessmentResult
	s.Require().NoError(s.DB.Preload("BackMatter.Resources").First(&ar).Error)
	s.Require().NotNil(ar.BackMatter)
	s.Len(ar.BackMatter.Resources, 2)
}
