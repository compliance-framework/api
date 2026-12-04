package effector

import (
	"encoding/json"
	"testing"
	"unicode/utf8"

	"github.com/compliance-framework/api/sdk/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func notifyRegistration(baseURL string) types.EffectorRegistration {
	return types.EffectorRegistration{
		Version: "1.9.0",
		BaseURL: baseURL,
		Plugins: []types.EffectorPlugin{{Name: "slack", Version: "1.0.0", Digest: "sha256:41ab"}},
		Actions: []types.EffectorAction{{
			Name: "notify-owner", Description: "DM the owner", Plugin: "slack", Effect: "notify",
			RuleKinds:     []string{"state"},
			Targets:       types.EffectorActionTargets{Include: []string{"slack-user:*"}, Exclude: []string{}},
			TargetSchemes: []types.EffectorTargetScheme{{Name: "slack-user", ValuePattern: "U[A-Z0-9]+"}},
			OnClear:       "resolve",
			Observations:  []types.EffectorObservationType{},
		}},
	}
}

// notifyParams is a parameter schema with a layout enum and a per-transition template.
func notifyParams() *types.EffectorActionParams {
	return &types.EffectorActionParams{
		Schema: json.RawMessage(`{"type":"object","properties":{
			"layout":{"type":"string","enum":["short","detailed"],"default":"detailed"},
			"on":{"type":"object","properties":{"repeated":{"type":"object","properties":{"text":{"type":"string","format":"template","maxLength":100}}}}}}}`),
		Defaults: map[string]any{"layout": "short"},
		Locked:   []string{"layout"},
	}
}

func TestValidateRegistration(t *testing.T) {
	require.NoError(t, ValidateRegistration(notifyRegistration("https://agent.example")))
	withParams := notifyRegistration("https://agent.example")
	withParams.Actions[0].Params = notifyParams()
	require.NoError(t, ValidateRegistration(withParams))
	allLocked := notifyRegistration("https://agent.example")
	allLocked.Actions[0].Params = &types.EffectorActionParams{Locked: []string{"*"}}
	require.NoError(t, ValidateRegistration(allLocked), `"*" needs no schema`)

	cases := []struct {
		name   string
		mutate func(*types.EffectorRegistration)
		field  string
	}{
		{"bad name", func(r *types.EffectorRegistration) { r.Actions[0].Name = "Not A Name" }, "actions[0].name"},
		{"duplicate name", func(r *types.EffectorRegistration) { r.Actions = append(r.Actions, r.Actions[0]) }, "actions[1].name"},
		{"no plugin", func(r *types.EffectorRegistration) { r.Actions[0].Plugin = " " }, "actions[0].plugin"},
		{"bad effect", func(r *types.EffectorRegistration) { r.Actions[0].Effect = "Not A Label" }, "actions[0].effect"},
		{"no rule kinds", func(r *types.EffectorRegistration) { r.Actions[0].RuleKinds = nil }, "actions[0].rule-kinds"},
		{"unknown rule kind", func(r *types.EffectorRegistration) { r.Actions[0].RuleKinds = []string{"nope"} }, "actions[0].rule-kinds"},
		{"bad on-clear", func(r *types.EffectorRegistration) { r.Actions[0].OnClear = "explode" }, "actions[0].on-clear"},
		{"bad scheme", func(r *types.EffectorRegistration) { r.Actions[0].TargetSchemes[0].Name = "Slack User" }, "actions[0].target-schemes[0].name"},
		{"bad value pattern", func(r *types.EffectorRegistration) { r.Actions[0].TargetSchemes[0].ValuePattern = "(" }, "actions[0].target-schemes[0].value-pattern"},
		{"undeclared scheme", func(r *types.EffectorRegistration) { r.Actions[0].Targets.Include = []string{"slack-channel:#x"} }, "actions[0].targets.include[0]"},
		{"bad exclude", func(r *types.EffectorRegistration) { r.Actions[0].Targets.Exclude = []string{"nocolon"} }, "actions[0].targets.exclude[0]"},
		{"schema outside the subset", func(r *types.EffectorRegistration) {
			r.Actions[0].Params = notifyParams()
			r.Actions[0].Params.Schema = json.RawMessage(`{"type":"object","properties":{"x":{"type":"string","pattern":"^a"}}}`)
		}, "actions[0].params.schema"},
		{"defaults don't match", func(r *types.EffectorRegistration) {
			r.Actions[0].Params = notifyParams()
			r.Actions[0].Params.Defaults = map[string]any{"layout": "huge"}
		}, "actions[0].params.defaults.layout"},
		{"unknown default", func(r *types.EffectorRegistration) {
			r.Actions[0].Params = notifyParams()
			r.Actions[0].Params.Defaults = map[string]any{"colour": "red"}
		}, "actions[0].params.defaults.colour"},
		{"locked path missing", func(r *types.EffectorRegistration) {
			r.Actions[0].Params = notifyParams()
			r.Actions[0].Params.Locked = []string{"layout", "on.cleared.text"}
		}, "actions[0].params.locked[1]"},
		{"defaults without schema", func(r *types.EffectorRegistration) {
			r.Actions[0].Params = notifyParams()
			r.Actions[0].Params.Schema = nil
		}, "actions[0].params.defaults"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reg := notifyRegistration("https://agent.example")
			tc.mutate(&reg)
			err := ValidateRegistration(reg)
			var verr *ValidationError
			require.ErrorAs(t, err, &verr)
			assert.Contains(t, verr.Fields, tc.field, "%v", verr.Fields)
			assert.Contains(t, verr.Error(), tc.field)
		})
	}
}

// Free text from the agent is stored without NUL (and with invalid UTF-8 replaced); a NUL
// anywhere else in an action is a 400 naming the field.
func TestStorableRegistration(t *testing.T) {
	reg := notifyRegistration("https://agent.example")
	reg.Version = "1.9\x00.0"
	reg.Actions[0].Description = "DM\x00 the owner \xff"
	reg.Actions[0].TargetSchemes[0].Description = "Slack\x00 user"
	got, err := StorableRegistration(reg)
	require.NoError(t, err)
	assert.Equal(t, "1.9.0", got.Version)
	assert.Equal(t, "DM the owner �", got.Actions[0].Description)
	assert.Equal(t, "Slack user", got.Actions[0].TargetSchemes[0].Description)
	assert.Equal(t, "DM\x00 the owner \xff", reg.Actions[0].Description, "the caller's body is unchanged")
	assert.Equal(t, "Slack\x00 user", reg.Actions[0].TargetSchemes[0].Description)

	cases := map[string]func(*types.EffectorRegistration){
		"actions[0].plugin":                          func(r *types.EffectorRegistration) { r.Actions[0].Plugin = "sl\x00ack" },
		"actions[0].target-schemes[0].value-pattern": func(r *types.EffectorRegistration) { r.Actions[0].TargetSchemes[0].ValuePattern = "U\x00" },
		"actions[0].observations[0].type": func(r *types.EffectorRegistration) {
			r.Actions[0].Observations = []types.EffectorObservationType{{Type: "x\x00", Kind: "notice"}}
		},
		"actions[0].params.schema.properties.layout.description": func(r *types.EffectorRegistration) {
			r.Actions[0].Params = &types.EffectorActionParams{Schema: json.RawMessage(`{"type":"object","properties":{"layout":{"type":"string","description":"a\u0000b"}}}`)}
		},
		"actions[0].params.defaults.layout[0]": func(r *types.EffectorRegistration) {
			r.Actions[0].Params = notifyParams()
			r.Actions[0].Params.Defaults = map[string]any{"layout": []any{"short\x00"}}
		},
		"actions[0].params.defaults": func(r *types.EffectorRegistration) {
			r.Actions[0].Params = notifyParams()
			r.Actions[0].Params.Defaults = map[string]any{"lay\x00out": "short"}
		},
	}
	for field, mutate := range cases {
		t.Run(field, func(t *testing.T) {
			reg := notifyRegistration("https://agent.example")
			mutate(&reg)
			_, err := StorableRegistration(reg)
			var merr *MalformedError
			require.ErrorAs(t, err, &merr)
			assert.Equal(t, nulMessage, merr.Fields[field], "%v", merr.Fields)
		})
	}
}

// A params schema with bytes jsonb can't store (invalid UTF-8, an unpaired surrogate escape)
// gets U+FFFD in their place; any other schema is kept byte for byte.
func TestStorableRegistrationSchema(t *testing.T) {
	schema := func(desc string) *types.EffectorActionParams {
		return &types.EffectorActionParams{Schema: json.RawMessage(`{"type":"object","properties":{"limit":{"type":"integer","maximum":1E1},"layout":{"type":"string","description":"` + desc + `"}}}`)}
	}
	for name, desc := range map[string]string{
		"lone high surrogate": `a\ud800b`,
		"lone low surrogate":  `a\uDC00b`,
		"invalid utf-8":       "a\xffb",
	} {
		t.Run(name, func(t *testing.T) {
			reg := notifyRegistration("https://agent.example")
			reg.Actions[0].Params = schema(desc)
			got, err := StorableRegistration(reg)
			require.NoError(t, err)
			raw := got.Actions[0].Params.Schema
			assert.True(t, utf8.Valid(raw), "%s", raw)
			assert.NotRegexp(t, `\\u[dD][89a-fA-F]`, string(raw))
			assert.Contains(t, string(raw), "\"description\":\"a\uFFFDb\"")
			assert.Contains(t, string(raw), `"maximum":1E1`, "numbers are kept as written")
			assert.Contains(t, string(reg.Actions[0].Params.Schema), desc, "the caller's body is unchanged")
			require.NoError(t, ValidateRegistration(got))
		})
	}

	// A pair is one character, and a schema without such bytes is kept as sent.
	reg := notifyRegistration("https://agent.example")
	reg.Actions[0].Params = schema(`\ud83d\ude00`)
	got, err := StorableRegistration(reg)
	require.NoError(t, err)
	assert.Contains(t, string(got.Actions[0].Params.Schema), "\U0001F600")
	assert.True(t, utf8.Valid(got.Actions[0].Params.Schema))
	reg.Actions[0].Params = notifyParams()
	got, err = StorableRegistration(reg)
	require.NoError(t, err)
	assert.Equal(t, string(notifyParams().Schema), string(got.Actions[0].Params.Schema))
	// Invalid JSON is left for validation to reject.
	reg.Actions[0].Params = &types.EffectorActionParams{Schema: json.RawMessage("{\"type\":\"object\"}}\xff")}
	got, err = StorableRegistration(reg)
	require.NoError(t, err)
	assert.Equal(t, "{\"type\":\"object\"}}\xff", string(got.Actions[0].Params.Schema))
	assert.Error(t, ValidateRegistration(got))
}

func TestStorableStatusReport(t *testing.T) {
	r := types.EffectStatusReport{
		Generation: 2, Status: types.EffectStatusFailed, Message: "bad\x00byte",
		Links: []types.EffectLink{{Rel: "pull\x00-request", Href: "https://x.example", Title: "PR\x00"}},
		Refs:  map[string]any{"ts": "1.2"},
	}
	got, err := StorableStatusReport(r)
	require.NoError(t, err)
	assert.Equal(t, "badbyte", got.Message)
	assert.Equal(t, []types.EffectLink{{Rel: "pull-request", Href: "https://x.example", Title: "PR"}}, got.Links)
	assert.Equal(t, "pull\x00-request", r.Links[0].Rel, "the caller's links are unchanged")
	empty, err := StorableStatusReport(types.EffectStatusReport{})
	require.NoError(t, err)
	assert.Nil(t, empty.Links, "no links keeps the stored ones")

	for field, refs := range map[string]map[string]any{
		"refs.k":      {"k": "a\x00b"},
		"refs.k.n[0]": {"k": map[string]any{"n": []string{"\x00"}}},
		"refs":        {"\x00": 1},
	} {
		_, err := StorableStatusReport(types.EffectStatusReport{Generation: 1, Status: types.EffectStatusApplied, Refs: refs})
		var merr *MalformedError
		require.ErrorAs(t, err, &merr, field)
		assert.Equal(t, nulMessage, merr.Fields[field], "%v", merr.Fields)
	}
}

func TestValidateHeartbeat(t *testing.T) {
	assert.NoError(t, ValidateHeartbeat(types.EffectorHeartbeat{HeldDigest: HeldDigest(nil)}))
	var merr *MalformedError
	require.ErrorAs(t, ValidateHeartbeat(types.EffectorHeartbeat{HeldDigest: "sha256:\x00"}), &merr)
	assert.Contains(t, merr.Fields, "effector.held_digest")
	assert.Contains(t, merr.Error(), "malformed: effector.held_digest")
}
