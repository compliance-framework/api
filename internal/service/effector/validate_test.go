package effector

import (
	"encoding/json"
	"testing"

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
