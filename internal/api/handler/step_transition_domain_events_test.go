package handler

import (
	"context"
	"testing"

	"github.com/compliance-framework/api/internal/config"
	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/relational/workflows"
	"github.com/compliance-framework/api/internal/workflow"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

// A step moved over HTTP writes evidence through the transition service createStepTransitionService
// builds: with effectors on, each write records the stream's subject-changed outbox row, as the
// worker's evidence integration does.
func TestStepTransitionServiceRecordsDomainEvents(t *testing.T) {
	effectorsOn := &config.Config{
		Effector: &config.EffectorConfig{SigningKeyPath: "effector.pem"},
		Worker:   &config.WorkerConfig{Enabled: true},
	}
	for _, tt := range []struct {
		name   string
		cfg    *config.Config
		events bool
	}{
		{"effectors on", effectorsOn, true},
		{"effectors off", &config.Config{}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.events, tt.cfg.EffectorDomainEvents())
			db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: gormlogger.Discard})
			require.NoError(t, err)
			require.NoError(t, db.AutoMigrate(
				&workflows.WorkflowDefinition{}, &workflows.WorkflowStepDefinition{}, &workflows.StepDependency{},
				&workflows.StepTrigger{}, &workflows.WorkflowInstance{}, &workflows.RoleAssignment{},
				&workflows.WorkflowExecution{}, &workflows.StepExecution{}, &workflows.StepEvidence{},
				&workflows.StepReassignmentHistory{}, &workflows.ControlRelationship{},
				&relational.Evidence{}, &relational.EvidenceSubjectReference{}, &relational.Labels{},
				&effectors.DomainEvent{},
			))

			definition := &workflows.WorkflowDefinition{Name: "Review", Version: "1.0"}
			require.NoError(t, db.Create(definition).Error)
			sspID := uuid.New()
			instance := &workflows.WorkflowInstance{WorkflowDefinitionID: definition.ID, Name: "Quarterly", SystemSecurityPlanID: &sspID}
			require.NoError(t, db.Create(instance).Error)
			require.NoError(t, db.Create(&workflows.RoleAssignment{
				WorkflowInstanceID: instance.ID, RoleName: "engineer",
				AssignedToType: workflows.AssignmentTypeUser.String(), AssignedToID: "user-1", IsActive: true,
			}).Error)
			execution := &workflows.WorkflowExecution{WorkflowInstanceID: instance.ID, Status: "in_progress", TriggeredBy: "manual"}
			require.NoError(t, db.Create(execution).Error)
			stepDef := &workflows.WorkflowStepDefinition{WorkflowDefinitionID: definition.ID, Name: "Check", ResponsibleRole: "engineer"}
			require.NoError(t, db.Create(stepDef).Error)
			step := &workflows.StepExecution{WorkflowExecutionID: execution.ID, WorkflowStepDefinitionID: stepDef.ID, Status: "pending"}
			require.NoError(t, db.Create(step).Error)

			svc := createStepTransitionService(db, zap.NewNop().Sugar(), tt.cfg, nil, nil, nil)
			// Starting the step writes "step started" evidence to the execution's stream.
			require.NoError(t, svc.TransitionStepStatus(context.Background(), step.ID, &workflow.StepTransitionRequest{
				Status:                   "in_progress",
				AuthenticatedIdentifiers: []string{"user-1"},
			}))

			var evidence []relational.Evidence
			require.NoError(t, db.Find(&evidence).Error)
			require.NotEmpty(t, evidence, "the transition wrote evidence")
			var events []effectors.DomainEvent
			require.NoError(t, db.Find(&events).Error)
			if !tt.events {
				assert.Empty(t, events)
				return
			}
			// One row per evidence write: the stream's first record and the "step started" one.
			require.Len(t, events, len(evidence))
			for _, ev := range events {
				assert.Equal(t, effectors.DomainEventSubjectChanged, ev.Kind)
				assert.Equal(t, effectors.SourceEvidence, ev.Source)
				assert.Equal(t, evidence[0].UUID, ev.SubjectID)
			}
		})
	}
}
