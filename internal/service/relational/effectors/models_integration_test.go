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

// Live rules can't share a name (trimmed, ignoring case); a deleted rule's name is free.
func (s *EffectorModelsSuite) TestRuleNamesAreUnique() {
	rule := effectors.Rule{Name: "Notify", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState}
	s.Require().NoError(s.DB.Create(&rule).Error)
	dup := effectors.Rule{Name: " notify ", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState}
	err := s.DB.Create(&dup).Error
	s.Require().Error(err)
	s.Contains(err.Error(), effectors.RuleNameIndex)

	s.Require().NoError(s.DB.Delete(&rule).Error)
	dup.ID = uuid.Nil
	s.NoError(s.DB.Create(&dup).Error)
}

// A database from before the unique name index may hold duplicates: EnsureIndexes keeps the
// oldest rule's name and suffixes the others by age, skipping names already taken, before
// creating the index. Running it again changes nothing.
func (s *EffectorModelsSuite) TestEnsureIndexesRenamesDuplicateRuleNames() {
	s.Require().NoError(s.DB.Exec(`DROP INDEX ` + effectors.RuleNameIndex).Error)
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	seed := []struct {
		name    string
		at      time.Duration
		deleted bool
	}{
		{"Notify", 0, false},
		{"notify ", time.Hour, false},
		{"Notify (2)", 30 * time.Minute, false}, // already taken: the first duplicate skips it
		{" NOTIFY", 2 * time.Hour, false},
		{"Notify", 3 * time.Hour, true}, // deleted: neither kept nor renamed
		{"Other", 0, false},
	}
	ids := make([]uuid.UUID, len(seed))
	for i, r := range seed {
		rule := effectors.Rule{Name: r.name, Source: effectors.SourceEvidence, Kind: effectors.RuleKindState, CreatedAt: t0.Add(r.at)}
		s.Require().NoError(s.DB.Create(&rule).Error)
		ids[i] = rule.ID
		if r.deleted {
			s.Require().NoError(s.DB.Delete(&rule).Error)
		}
	}

	s.Require().NoError(effectors.EnsureIndexes(s.DB))
	names := func() []string {
		out := make([]string, len(ids))
		for i, id := range ids {
			var r effectors.Rule
			s.Require().NoError(s.DB.Unscoped().First(&r, "id = ?", id).Error)
			out[i] = r.Name
		}
		return out
	}
	want := []string{"Notify", "notify (3)", "Notify (2)", "NOTIFY (4)", "Notify", "Other"}
	s.Equal(want, names())

	s.Require().NoError(effectors.EnsureIndexes(s.DB))
	s.Equal(want, names(), "idempotent")
	s.Error(s.DB.Create(&effectors.Rule{Name: "other", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState}).Error, "the index exists")
}
