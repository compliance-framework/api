package rules

import (
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/sdk/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/datatypes"
)

func notifyAction() *effectors.EffectorAction {
	return &effectors.EffectorAction{
		Name:          "notify",
		Targets:       datatypes.NewJSONType(types.EffectorActionTargets{Include: []string{"slack-user:*"}, Exclude: []string{"slack-user:UBOT"}}),
		TargetSchemes: datatypes.NewJSONSlice([]types.EffectorTargetScheme{{Name: "slack-user", ValuePattern: "U[A-Z0-9]+"}}),
	}
}

func TestCheckTarget(t *testing.T) {
	action := notifyAction()
	id, err := CheckTarget("slack-user:U123", action)
	require.NoError(t, err)
	assert.Equal(t, "U123", id.Value)
	for identity, want := range map[string]string{
		"slack-user:alice": "must match",
		"slack-user:UBOT":  "isn't allowed",
		"slack-channel:#x": "isn't one of the schemes",
		"nocolon":          "missing ':'",
		"Slack-user:U1":    "invalid",
	} {
		_, err := CheckTarget(identity, action)
		require.Error(t, err, identity)
		assert.Contains(t, err.Error(), want, identity)
	}
	_, err = CheckTarget("anything:goes", nil)
	assert.NoError(t, err, "without a registered action only the grammar is checked")

	broken := notifyAction()
	broken.TargetSchemes = datatypes.NewJSONSlice([]types.EffectorTargetScheme{{Name: "slack-user", ValuePattern: "("}})
	_, err = CheckTarget("slack-user:U1", broken)
	assert.ErrorContains(t, err, "invalid value-pattern")
}

func TestEvaluateSubject(t *testing.T) {
	env := testEnv(t)
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	compile := func(kind, expr string) *Compiled {
		c, err := env.Compile(kind, expr)
		require.NoError(t, err)
		return c
	}
	fixed := "slack-user:UFIXED"
	plans := []ActionPlan{
		{Action: effectors.RuleAction{TargetIdentity: &fixed}, Registered: notifyAction()},
		// Duplicates are folded, invalid identities left out with a reason, the rest sorted.
		{Target: compile(ExprTarget, `["slack-user:UZED", "slack-user:alice", "slack-user:UAB", "slack-user:UZED", "slack-user:UBOT"]`), Registered: notifyAction()},
		// A failing target is no target.
		{Target: compile(ExprTarget, `"slack-user:" + subject.labels["missing"]`), Registered: notifyAction()},
		// Neither a fixed identity nor a compiled target (it didn't compile): nothing.
		{},
	}

	res := EvaluateSubject(compile(ExprWhen, `subject.status == "not-satisfied"`), plans, sampleSubject(), now)
	require.True(t, res.Matched)
	require.NoError(t, res.WhenErr)
	require.Len(t, res.Actions, len(plans))
	assert.Equal(t, []string{"slack-user:UFIXED"}, res.Actions[0].Targets)
	assert.Equal(t, []string{"slack-user:UAB", "slack-user:UZED"}, res.Actions[1].Targets)
	require.Len(t, res.Actions[1].Invalid, 2)
	assert.Equal(t, "slack-user:alice", res.Actions[1].Invalid[0].Identity)
	assert.Contains(t, res.Actions[1].Invalid[0].Reason, "must match")
	assert.Equal(t, "slack-user:UBOT", res.Actions[1].Invalid[1].Identity)
	assert.ErrorContains(t, res.Actions[2].Err, "no such key")
	assert.Empty(t, res.Actions[2].Targets)
	assert.Equal(t, ActionResult{}, res.Actions[3])

	res = EvaluateSubject(compile(ExprWhen, `subject.status == "satisfied"`), plans, sampleSubject(), now)
	assert.Equal(t, SubjectResult{}, res, "no match: no targets")

	res = EvaluateSubject(compile(ExprWhen, `subject.labels["missing"] == "x"`), plans, sampleSubject(), now)
	assert.False(t, res.Matched, "a failing when is no match")
	assert.ErrorContains(t, res.WhenErr, "no such key")
	assert.Nil(t, res.Actions)

	res = EvaluateSubject(compile(ExprWhen, `now > subject.end`), nil, sampleSubject(), now)
	assert.True(t, res.Matched, "now is the evaluation time")
	res = EvaluateSubject(compile(ExprWhen, `now > subject.end`), nil, sampleSubject(), sampleSubject().End.Add(-time.Hour))
	assert.False(t, res.Matched)
}

func TestTruncateUTF8(t *testing.T) {
	assert.Equal(t, "abc", truncateUTF8("abc", 5))
	assert.Equal(t, "ab", truncateUTF8("abc", 2))
	// "é" is two bytes: cutting inside it drops it whole.
	assert.Equal(t, "a", truncateUTF8("aé", 2))
	assert.Equal(t, "aé", truncateUTF8("aéb", 3))
}

func TestSupportsKind(t *testing.T) {
	action := &effectors.EffectorAction{RuleKinds: datatypes.NewJSONSlice([]string{effectors.RuleKindState})}
	assert.True(t, SupportsKind(action, effectors.RuleKindState))
	assert.False(t, SupportsKind(action, "event"))
	assert.False(t, SupportsKind(&effectors.EffectorAction{}, effectors.RuleKindState))
}
