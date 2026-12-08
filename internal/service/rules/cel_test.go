package rules

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testEnv(t *testing.T) *Env {
	t.Helper()
	env, err := NewEvidenceEnv(0)
	require.NoError(t, err)
	return env
}

func sampleSubject() *EvidenceSubject {
	end := time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)
	return &EvidenceSubject{
		ID: "4d1a", Title: "Branch protection", Status: "not-satisfied",
		Labels: map[string]string{"team": "payments", "owner": "U123", "organization": "acme", "repository": "repo-1"},
		Start:  end.Add(-time.Minute), End: end,
		Subjects: []EvidenceSubjectRef{{
			ID: "s1", Type: "component", Title: "repo-1",
			Props: []EvidenceProp{{Name: "kind", Value: "repo"}},
			Links: []EvidenceLink{{Href: "https://github.com/acme/repo-1"}},
		}},
		Components: []EvidenceComponent{
			{ID: "c1", Title: "repo-1", Labels: map[string]string{"repository": "repo-1"}},
			{ID: "c2", Title: "tool", Labels: map[string]string{}},
		},
	}
}

func TestCompileWhenEvaluates(t *testing.T) {
	env := testEnv(t)
	cases := []struct {
		expr string
		want bool
	}{
		{`subject.status == "not-satisfied"`, true},
		{`subject.labels["team"] == "payments" && subject.status == "not-satisfied"`, true},
		{`"team" in subject.labels && subject.labels["team"] == "core"`, false},
		{`has(subject.expires) && subject.expires < now`, false},
		{`subject.end < now`, true},
		{`subject.components.exists(c, "repository" in c.labels)`, true},
		{`subject.subjects.exists(s, s.links.exists(l, l.href.startsWith("https://github.com/")))`, true},
		{`subject.title.lowerAscii().contains("branch")`, true},
		{`math.greatest(1, 2) == 2`, true},
	}
	for _, tc := range cases {
		t.Run(tc.expr, func(t *testing.T) {
			c, err := env.Compile(ExprWhen, tc.expr)
			require.NoError(t, err)
			got, err := c.EvalBool(Activation{Subject: sampleSubject(), Now: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)})
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestCompileRejects(t *testing.T) {
	env := testEnv(t)
	cases := []struct {
		kind, expr, wantMsg string
	}{
		{ExprWhen, `subject.staus == "x"`, "undefined field 'staus'"},
		{ExprWhen, `subject.title`, "expected bool"},
		{ExprWhen, ``, "empty"},
		{ExprWhen, `subject.status ==`, "Syntax error"},
		{ExprTarget, `subject.labels`, "expected string or list(string)"},
		{ExprTarget, `size(subject.subjects)`, "expected string or list(string)"},
	}
	for _, tc := range cases {
		t.Run(tc.expr, func(t *testing.T) {
			_, err := env.Compile(tc.kind, tc.expr)
			var ce *CompileError
			require.ErrorAs(t, err, &ce)
			assert.Contains(t, ce.Error(), tc.wantMsg)
		})
	}
}

func TestCompileErrorHasPosition(t *testing.T) {
	_, err := testEnv(t).Compile(ExprWhen, "subject.status == \"x\" &&\n  subject.staus == \"y\"")
	var ce *CompileError
	require.ErrorAs(t, err, &ce)
	require.NotEmpty(t, ce.Issues)
	assert.Equal(t, 2, ce.Issues[0].Line)
	assert.Positive(t, ce.Issues[0].Column)
	assert.True(t, strings.HasPrefix(ce.Error(), "line 2, col "))
}

func TestCompileCostLimit(t *testing.T) {
	env, err := NewEvidenceEnv(50)
	require.NoError(t, err)
	_, err = env.Compile(ExprWhen, `subject.subjects.exists(s, s.props.exists(p, p.value.contains("x")))`)
	var ce *CompileError
	require.ErrorAs(t, err, &ce)
	assert.Contains(t, ce.Error(), "exceeds the limit 50")

	c, err := testEnv(t).Compile(ExprWhen, `subject.status == "x"`)
	require.NoError(t, err)
	assert.LessOrEqual(t, c.Cost.Max, uint64(100))
}

func TestCompileTargets(t *testing.T) {
	env := testEnv(t)
	single, err := env.Compile(ExprTarget, `"github-repo:github.com/" + subject.labels["organization"] + "/" + subject.labels["repository"]`)
	require.NoError(t, err)
	got, err := single.EvalTargets(Activation{Subject: sampleSubject()})
	require.NoError(t, err)
	assert.Equal(t, []string{"github-repo:github.com/acme/repo-1"}, got)

	list, err := env.Compile(ExprTarget, `subject.components.filter(c, "repository" in c.labels).map(c, "github-repo:github.com/acme/" + c.labels["repository"])`)
	require.NoError(t, err)
	got, err = list.EvalTargets(Activation{Subject: sampleSubject()})
	require.NoError(t, err)
	assert.Equal(t, []string{"github-repo:github.com/acme/repo-1"}, got)
	assert.Empty(t, list.Warnings, "the lookup is guarded inside the filter")
}

func TestEvalErrorOnMissingKey(t *testing.T) {
	c, err := testEnv(t).Compile(ExprTarget, `"slack-user:" + subject.labels["missing"]`)
	require.NoError(t, err)
	_, err = c.EvalTargets(Activation{Subject: sampleSubject()})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no such key")
}

func TestUnguardedMapLookupWarnings(t *testing.T) {
	env := testEnv(t)
	c, err := env.Compile(ExprWhen, `subject.labels["team"] == "payments"`)
	require.NoError(t, err)
	require.Len(t, c.Warnings, 1)
	assert.Contains(t, c.Warnings[0].Message, `subject.labels["team"]`)
	assert.Contains(t, c.Warnings[0].Message, `"team" in subject.labels`)
	assert.Equal(t, 1, c.Warnings[0].Line)

	guarded, err := env.Compile(ExprWhen, `"team" in subject.labels && subject.labels["team"] == "payments"`)
	require.NoError(t, err)
	assert.Empty(t, guarded.Warnings)

	// The dotted form reads the key too, and fails the same way at runtime.
	dotted, err := env.Compile(ExprTarget, `"slack-handle:" + subject.labels.owner`)
	require.NoError(t, err)
	require.Len(t, dotted.Warnings, 1)
	assert.Contains(t, dotted.Warnings[0].Message, `subject.labels.owner`)
	assert.Contains(t, dotted.Warnings[0].Message, `"owner" in subject.labels`)
	assert.Equal(t, 1, dotted.Warnings[0].Line)
	_, err = dotted.EvalTargets(Activation{Subject: &EvidenceSubject{Labels: map[string]string{"team": "payments"}}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no such key")

	for _, expr := range []string{
		`has(subject.labels.owner) && subject.labels.owner == "payments"`,
		`"owner" in subject.labels && subject.labels.owner == "payments"`,
		`has(subject.labels.owner) && subject.labels["owner"] == "payments"`,
		`has(subject.labels.owner)`,
	} {
		c, err := env.Compile(ExprWhen, expr)
		require.NoError(t, err, expr)
		assert.Empty(t, c.Warnings, "%s: has() and in are guards, not lookups", expr)
	}

	// A macro's iteration variable is another map than the variable it may be named after:
	// guards match lookups only on the same kind of variable.
	for expr, warns := range map[string]bool{
		`subject.components.exists(c, "owner" in c.labels && c.labels["owner"] == "x")`:                   false,
		`"owner" in subject.labels && subject.components.exists(subject, subject.labels["owner"] == "x")`: true,
		`subject.components.exists(subject, "owner" in subject.labels) && subject.labels["owner"] == "x"`: true,
		`subject.components.exists(subject, "owner" in subject.labels && subject.labels["owner"] == "x")`: false,
	} {
		c, err := env.Compile(ExprWhen, expr)
		require.NoError(t, err, expr)
		if warns {
			assert.Len(t, c.Warnings, 1, expr)
		} else {
			assert.Empty(t, c.Warnings, expr)
		}
	}
}

func TestTargetWarningsGivenCondition(t *testing.T) {
	env := testEnv(t)
	target, err := env.Compile(ExprTarget, `"slack-handle:" + subject.labels["owner"]`)
	require.NoError(t, err)
	require.Len(t, target.Warnings, 1, "on its own, the lookup is unguarded")
	assert.Equal(t, target.Warnings, target.WarningsGiven(nil))

	cases := []struct {
		name, condition string
		warns           bool
	}{
		{"guarded in when", `"owner" in subject.labels && subject.status == "not-satisfied"`, false},
		{"guarded deep in a conjunction", `subject.status == "x" && (subject.title != "" && "owner" in subject.labels)`, false},
		{"has() guard", `has(subject.labels.owner)`, false},
		// An event rule's if isn't covered separately: there is no if kind yet (no source
		// accepts event rules, so if is never compiled). compile collects guards for every
		// kind that returns bool, so an if kind will get them the same way when it's added.
		{"guard only under ||", `"owner" in subject.labels || subject.status == "not-satisfied"`, true},
		{"guard under !", `!("owner" in subject.labels) && subject.status == "x"`, true},
		{"guard in a ternary", `("owner" in subject.labels ? true : false) && subject.status == "x"`, true},
		{"another key guarded", `"team" in subject.labels && subject.status == "x"`, true},
		{"another map guarded", `subject.components.exists(c, "owner" in c.labels)`, true},
		{"no guard", `subject.status == "not-satisfied"`, true},
	}
	for _, tc := range cases {
		cond, err := env.Compile(ExprWhen, tc.condition)
		require.NoError(t, err, tc.condition)
		got := target.WarningsGiven(cond)
		if tc.warns {
			assert.Equal(t, target.Warnings, got, tc.name)
		} else {
			assert.Empty(t, got, tc.name)
		}
	}

	// A dotted lookup is the same lookup: a guard in the condition covers it too.
	dotted, err := env.Compile(ExprTarget, `"slack-handle:" + subject.labels.owner`)
	require.NoError(t, err)
	require.Len(t, dotted.Warnings, 1, "on its own, the dotted lookup is unguarded")
	for _, condition := range []string{
		`"owner" in subject.labels && subject.status == "not-satisfied"`,
		`has(subject.labels.owner) && subject.status == "not-satisfied"`,
	} {
		cond, err := env.Compile(ExprWhen, condition)
		require.NoError(t, err, condition)
		assert.Empty(t, dotted.WarningsGiven(cond), condition)
	}
	unrelated, err := env.Compile(ExprWhen, `"team" in subject.labels`)
	require.NoError(t, err)
	assert.Equal(t, dotted.Warnings, dotted.WarningsGiven(unrelated))

	// Only the keys the condition guards are dropped: the others still warn.
	both, err := env.Compile(ExprTarget, `["slack-handle:" + subject.labels["owner"], "slack-channel:" + subject.labels["team"]]`)
	require.NoError(t, err)
	cond, err := env.Compile(ExprWhen, `"owner" in subject.labels`)
	require.NoError(t, err)
	got := both.WarningsGiven(cond)
	require.Len(t, got, 1)
	assert.Contains(t, got[0].Message, `subject.labels["team"]`)
	require.Len(t, both.Warnings, 2, "the cached target keeps its own warnings")

	// The condition's guards are on the real subject: they never cover a lookup on a
	// macro's iteration variable, even one named subject, which fails at runtime.
	shadowed, err := env.Compile(ExprTarget, `subject.components.map(subject, "slack-handle:" + subject.labels["owner"])`)
	require.NoError(t, err)
	require.Len(t, shadowed.Warnings, 1)
	assert.Equal(t, shadowed.Warnings, shadowed.WarningsGiven(cond), "guarded on the real subject only")
	_, err = shadowed.EvalTargets(Activation{Subject: &EvidenceSubject{
		Labels:     map[string]string{"owner": "UALICE"},
		Components: []EvidenceComponent{{ID: "c1", Labels: map[string]string{}}},
	}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no such key")
}

func TestUsesNow(t *testing.T) {
	env := testEnv(t)
	c, err := env.Compile(ExprWhen, `has(subject.expires) && subject.expires < now`)
	require.NoError(t, err)
	assert.True(t, c.UsesNow)
	c, err = env.Compile(ExprWhen, `subject.status == "x"`)
	require.NoError(t, err)
	assert.False(t, c.UsesNow)
}

func TestDependsOnNow(t *testing.T) {
	env := testEnv(t)
	subject := sampleSubject() // not-satisfied
	cases := []struct {
		expr string
		want bool
	}{
		{`subject.status == "not-satisfied"`, false},                                       // no now
		{`subject.status == "not-satisfied" && now - subject.end > duration("1h")`, true},  // undetermined
		{`subject.status == "satisfied" && now - subject.end > duration("1h")`, false},     // false whatever now is
		{`subject.status == "not-satisfied" || now - subject.end > duration("1h")`, false}, // true whatever now is
	}
	for _, tc := range cases {
		c, err := env.Compile(ExprWhen, tc.expr)
		require.NoError(t, err, tc.expr)
		assert.Equal(t, tc.want, c.DependsOnNow(subject), tc.expr)
	}
}

func TestHasExpires(t *testing.T) {
	c, err := testEnv(t).Compile(ExprWhen, `has(subject.expires)`)
	require.NoError(t, err)
	subject := sampleSubject()
	got, err := c.EvalBool(Activation{Subject: subject})
	require.NoError(t, err)
	assert.False(t, got)
	subject.Expires = time.Now()
	got, err = c.EvalBool(Activation{Subject: subject})
	require.NoError(t, err)
	assert.True(t, got)
}

func TestCompileCaches(t *testing.T) {
	env := testEnv(t)
	a, err := env.Compile(ExprWhen, `true`)
	require.NoError(t, err)
	b, err := env.Compile(ExprWhen, `true`)
	require.NoError(t, err)
	assert.Same(t, a, b)
}

func TestSubjectDocumentJSON(t *testing.T) {
	raw, err := sampleSubject().Document()
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, json.Unmarshal(raw, &doc))
	assert.Equal(t, "not-satisfied", doc["status"])
	assert.NotContains(t, doc, "expires", "an unset expiry is omitted")
	subjects := doc["subjects"].([]any)
	prop := subjects[0].(map[string]any)["props"].([]any)[0].(map[string]any)
	assert.NotContains(t, prop, "ns")
}

func TestSourcesDescribeEveryField(t *testing.T) {
	src, ok := SourceByName("evidence")
	require.True(t, ok)
	assert.Equal(t, []string{"state"}, src.Kinds)
	assert.Equal(t, "Subject", src.Subject)
	byName := map[string]TypeDecl{}
	for _, decl := range src.Types {
		byName[decl.Name] = decl
		assert.NotEmpty(t, decl.Description, decl.Name)
		for _, f := range decl.Fields {
			assert.NotEmpty(t, f.Description, decl.Name+"."+f.Name)
		}
	}
	subject := byName["Subject"]
	types := map[string]string{}
	optional := map[string]bool{}
	for _, f := range subject.Fields {
		types[f.Name] = f.Type
		optional[f.Name] = f.Optional
	}
	assert.Equal(t, "map(string, string)", types["labels"])
	assert.Equal(t, "timestamp", types["end"])
	assert.Equal(t, "list(SubjectRef)", types["subjects"])
	assert.Equal(t, "list(Component)", types["components"])
	assert.True(t, optional["expires"])
	_, ok = SourceByName("risk")
	assert.False(t, ok)
}

func TestCompileUnknownKindAndCacheBound(t *testing.T) {
	env := testEnv(t)
	_, err := env.Compile("other", `true`)
	require.Error(t, err)
	var ce *CompileError
	assert.False(t, errors.As(err, &ce), "an unknown kind is a programming error, not a rejected expression")

	first, err := env.Compile(ExprWhen, `1 == 0`)
	require.NoError(t, err)
	for i := range maxCachedPrograms {
		_, err := env.Compile(ExprWhen, fmt.Sprintf("%d == %d", i, i))
		require.NoError(t, err)
	}
	programs, _ := env.CacheSize()
	assert.LessOrEqual(t, programs, maxCachedPrograms)
	again, err := env.Compile(ExprWhen, `1 == 0`)
	require.NoError(t, err)
	assert.NotSame(t, first, again, "a full cache starts over")
}

// An expression longer than MaxExpressionLength characters is rejected before it's parsed;
// one at the limit compiles. The cache holds at most maxCachedBytes of expressions, and an
// Uncached environment never adds to it.
func TestExpressionLengthAndCacheBytes(t *testing.T) {
	env := testEnv(t)
	sized := func(n int) string { // a when of n characters
		prefix := `subject.title == "`
		return prefix + strings.Repeat("é", n-len(prefix)-1) + `"`
	}
	_, err := env.Compile(ExprWhen, sized(MaxExpressionLength))
	require.NoError(t, err)
	_, err = env.Compile(ExprWhen, sized(MaxExpressionLength+1))
	var ce *CompileError
	require.ErrorAs(t, err, &ce)
	assert.Equal(t, fmt.Sprintf("the expression is %d characters long; at most %d are allowed", MaxExpressionLength+1, MaxExpressionLength), ce.Error())

	// Expressions of about 16 KiB each ("é" is two bytes), more than the byte bound in all.
	for i := range maxCachedBytes/(2*MaxExpressionLength) + 8 {
		_, err := env.Compile(ExprWhen, sized(MaxExpressionLength-i))
		require.NoError(t, err)
		_, bytes := env.CacheSize()
		require.LessOrEqual(t, bytes, maxCachedBytes)
	}

	before, beforeBytes := env.CacheSize()
	preview := env.Uncached()
	c, err := preview.Compile(ExprWhen, `subject.title == "only previewed"`)
	require.NoError(t, err)
	assert.NotNil(t, c)
	after, afterBytes := env.CacheSize()
	assert.Equal(t, before, after, "an uncached compile adds no program")
	assert.Equal(t, beforeBytes, afterBytes)
	cached, err := env.Compile(ExprWhen, `subject.title == "saved"`)
	require.NoError(t, err)
	fromPreview, err := preview.Compile(ExprWhen, `subject.title == "saved"`)
	require.NoError(t, err)
	assert.Same(t, cached, fromPreview, "an uncached environment still uses the cache")
}
