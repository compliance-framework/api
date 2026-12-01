//go:build integration

package effectors_test

import (
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/tests"
	"github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
	"github.com/stretchr/testify/suite"
	"gorm.io/datatypes"
)

func TestEffectorModels(t *testing.T) {
	suite.Run(t, new(EffectorModelsSuite))
}

type EffectorModelsSuite struct {
	tests.IntegrationTestSuite
}

func (s *EffectorModelsSuite) SetupTest() {
	s.Require().NoError(s.Migrator.Refresh())
}

func (s *EffectorModelsSuite) TestRuleWithActionsAndEffect() {
	agent, err := s.CreateAgent("notify")
	s.Require().NoError(err)

	identity := "slack-channel:#platform"
	rule := effectors.Rule{
		Name: "r", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState,
		WhenExpr: `subject.status == "not-satisfied"`, Enabled: true,
		Actions: []effectors.RuleAction{{AgentID: *agent.ID, EffectorAction: "notify", TargetIdentity: &identity}},
	}
	s.Require().NoError(s.DB.Create(&rule).Error)
	s.Require().NotEqual(uuid.Nil, rule.ID)
	s.Require().Len(rule.Actions, 1)
	s.Equal(effectors.RuleActionStatusOK, rule.Actions[0].Status)

	effect := effectors.Effect{
		RuleID: rule.ID, RuleActionID: rule.Actions[0].ID, AgentID: *agent.ID,
		EffectorAction: "notify", TargetIdentity: identity, State: effectors.EffectStateInactive,
	}
	s.Require().NoError(s.DB.Create(&effect).Error)

	// The effect key is unique.
	dup := effect
	dup.ID = uuid.Nil
	s.Error(s.DB.Create(&dup).Error)
}

func (s *EffectorModelsSuite) TestRuleErrorKeyTreatsNilActionAsOneKey() {
	ruleID := uuid.New()
	subjectID := uuid.New()
	now := time.Now()
	first := effectors.RuleError{ID: uuid.New(), RuleID: ruleID, SubjectID: subjectID, Expression: "x", Error: "e", FirstSeen: now, LastSeen: now}
	s.Require().NoError(s.DB.Create(&first).Error)
	second := first
	second.ID = uuid.New()
	s.Error(s.DB.Create(&second).Error, "a second when error for the same subject must conflict")
}

func (s *EffectorModelsSuite) TestEffectorActionJSONColumns() {
	action := effectors.EffectorAction{
		AgentID: uuid.New(), InstanceID: uuid.New(), Name: "notify", Plugin: "slack", Effect: "notify",
		RuleKinds:     datatypes.NewJSONSlice([]string{"state"}),
		Targets:       datatypes.NewJSONType(types.EffectorActionTargets{Include: []string{"slack-user:*"}}),
		TargetSchemes: datatypes.NewJSONSlice([]types.EffectorTargetScheme{{Name: "slack-user", ValuePattern: "U[A-Z0-9]+"}}),
	}
	s.Require().NoError(s.DB.Create(&action).Error)
	var got effectors.EffectorAction
	s.Require().NoError(s.DB.First(&got, "name = ?", "notify").Error)
	s.Equal([]string{"slack-user:*"}, got.Targets.Data().Include)
	s.Equal("U[A-Z0-9]+", got.TargetSchemes[0].ValuePattern)
}
