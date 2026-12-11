package rules

import (
	"fmt"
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

// An action's target resolving to more than MaxTargetsPerAction distinct identities is the
// target's error: no targets for the subject. Exactly the cap is fine, duplicates counted once.
func TestTargetsPerActionAreCapped(t *testing.T) {
	env := testEnv(t)
	when, err := env.Compile(ExprWhen, `true`)
	require.NoError(t, err)
	target, err := env.Compile(ExprTarget, `subject.subjects.map(x, "slack-user:" + x.title)`)
	require.NoError(t, err)
	plans := []ActionPlan{{Target: target, Registered: notifyAction()}}
	subjectWith := func(n int) *EvidenceSubject {
		doc := sampleSubject()
		doc.Subjects = nil
		for i := range n {
			title := fmt.Sprintf("U%07d", i)
			doc.Subjects = append(doc.Subjects, EvidenceSubjectRef{ID: title, Type: "component", Title: title}, EvidenceSubjectRef{ID: title + "-again", Type: "component", Title: title})
		}
		return doc
	}

	res := EvaluateSubject(when, plans, subjectWith(MaxTargetsPerAction), time.Now())
	require.NoError(t, res.Actions[0].Err)
	assert.Len(t, res.Actions[0].Targets, MaxTargetsPerAction)

	res = EvaluateSubject(when, plans, subjectWith(MaxTargetsPerAction+1), time.Now())
	assert.ErrorContains(t, res.Actions[0].Err, fmt.Sprintf("the target resolved to %d identities; at most %d are allowed", MaxTargetsPerAction+1, MaxTargetsPerAction))
	assert.Empty(t, res.Actions[0].Targets)
}

func TestSupportsKind(t *testing.T) {
	action := &effectors.EffectorAction{RuleKinds: datatypes.NewJSONSlice([]string{effectors.RuleKindState})}
	assert.True(t, SupportsKind(action, effectors.RuleKindState))
	assert.False(t, SupportsKind(action, "event"))
	assert.False(t, SupportsKind(&effectors.EffectorAction{}, effectors.RuleKindState))
}

func TestConstantTargetErrors(t *testing.T) {
	env := testEnv(t)
	action := notifyAction()
	compile := func(expr string) *Compiled {
		c, err := env.Compile(ExprTarget, expr)
		require.NoError(t, err, expr)
		return c
	}

	assert.Empty(t, ConstantTargetErrors(compile(`"slack-user:U123"`), action), "an allowed constant")
	assert.Empty(t, ConstantTargetErrors(compile(`["slack-user:U1", "slack-user:U1"]`), action), "duplicates are one identity")

	errs := ConstantTargetErrors(compile(`"slack-channel:#ccf-alerts-dev"`), action)
	require.Len(t, errs, 1)
	assert.Equal(t, `slack-channel:#ccf-alerts-dev: scheme "slack-channel" isn't one of the schemes notify accepts`, errs[0])

	errs = ConstantTargetErrors(compile(`["slack-user:U1", "slack-user:alice", "slack-user:UBOT"]`), action)
	require.Len(t, errs, 2)
	assert.Contains(t, errs[0], "slack-user:alice: ")
	assert.Contains(t, errs[0], "must match U[A-Z0-9]+")
	assert.Contains(t, errs[1], "isn't allowed")

	errs = ConstantTargetErrors(compile(`["slack-user:U1"][1]`), action)
	require.Len(t, errs, 1, "an evaluation error is one error")

	// Subject- or now-dependent expressions are checked per subject at evaluation instead.
	subject := compile(`"slack-channel:" + subject.labels["owner"]`)
	assert.True(t, subject.UsesSubject)
	assert.Empty(t, ConstantTargetErrors(subject, action))
	now := compile(`now > timestamp("2020-01-01T00:00:00Z") ? "slack-channel:#x" : "slack-channel:#y"`)
	assert.True(t, now.UsesNow)
	assert.False(t, now.UsesSubject)
	assert.Empty(t, ConstantTargetErrors(now, action))
	assert.Empty(t, ConstantTargetErrors(nil, action))

	// Without a registered action only the grammar is checked.
	assert.Empty(t, ConstantTargetErrors(compile(`"anything:goes"`), nil))
	assert.NotEmpty(t, ConstantTargetErrors(compile(`"nocolon"`), nil))
}
