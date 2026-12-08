package effects

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDocument(t *testing.T) {
	now := time.Date(2026, 11, 30, 9, 12, 0, 0, time.UTC)
	gen := int64(41)
	status := "applied"
	rule := effectors.Rule{ID: uuid.New(), Name: "Repos keep branch protection", Source: "evidence", Kind: "state"}
	effect := effectors.Effect{
		ID: uuid.New(), RuleID: rule.ID, RuleActionID: uuid.New(), AgentID: uuid.New(), EffectorAction: "apply-branch-baseline",
		TargetIdentity: "github-repo:github.com/acme/repo-1", State: effectors.EffectStateActive,
		Generation: 42, Transition: TransitionActivated, ActiveSince: &now, RepeatCount: 0,
		AppliedGeneration: &gen, AppliedStatus: &status,
		AppliedLinks: []byte(`[{"rel":"settings","href":"https://github.com/acme/repo-1/settings"}]`),
		AppliedRefs:  []byte(`{"changed-fields":["required-reviews"]}`),
	}
	in := DocumentInput{
		Effect: effect, Rule: rule, EffectType: "remediate-apply", WebBaseURL: "https://ccf.acme/",
		Subjects: []SubjectEntry{{ID: "4d1a", Title: "Branch protection", MatchedSince: &now, EnteredAt: &now, Document: json.RawMessage(`{"status":"not-satisfied"}`)}},
		Entered:  []string{"4d1a"},
	}
	hook := Webhook(in)
	assert.Equal(t, types.EffectEventApply, hook.Type)
	assert.Equal(t, effect.AgentID.String(), hook.AgentID, "the recipient is inside the signed body")
	doc := hook.Effect
	require.NotNil(t, doc)
	assert.Equal(t, int64(42), doc.Generation)
	assert.Equal(t, "github-repo", doc.Target.Scheme)
	assert.Equal(t, "github.com/acme/repo-1", doc.Target.Value)
	assert.Equal(t, "remediate-apply", doc.Action.Effect)
	assert.Equal(t, "https://ccf.acme/evidence/history/4d1a", doc.Trigger.Subjects[0].URL)
	assert.Equal(t, []string{"4d1a"}, doc.Trigger.Changes.Entered)
	assert.Equal(t, []string{}, doc.Trigger.Changes.Left)
	assert.Equal(t, "https://ccf.acme/admin/rules/"+rule.ID.String()+"/effects/"+effect.ID.String(), doc.Links["ui"])
	require.NotNil(t, doc.Applied)
	assert.Equal(t, int64(41), doc.Applied.Generation)
	assert.Equal(t, "settings", doc.Applied.Links[0].Rel)
	assert.Equal(t, []any{"required-reviews"}, doc.Applied.Refs["changed-fields"])
	assert.Equal(t, []types.EffectException{}, doc.Exceptions)

	raw, err := json.Marshal(hook)
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"active-since":"2026-11-30T09:12:00Z"`)
	assert.Contains(t, string(raw), `"event":null`)
	assert.Contains(t, string(raw), `"params":{}`, "action.params is {} when the rule set none")
	assert.Contains(t, string(raw), `"agent-id":"`+effect.AgentID.String()+`"`)

	in.Params = map[string]any{"layout": "short", "on": map[string]any{"repeated": map[string]any{"text": "again"}}}
	withParams := Document(in)
	assert.Equal(t, in.Params, withParams.Action.Params)
	in.Params = nil

	in.Effect.Transition, in.Effect.State = TransitionCleared, effectors.EffectStateInactive
	in.Subjects, in.Entered, in.Left = nil, nil, []string{"4d1a"}
	cleared := Webhook(in)
	assert.Equal(t, types.EffectEventClear, cleared.Type)
	assert.Equal(t, effect.AgentID.String(), cleared.AgentID)
	assert.Nil(t, cleared.Effect.ActiveSince)
	assert.Empty(t, cleared.Effect.Trigger.Subjects)
	assert.Equal(t, []string{"4d1a"}, cleared.Effect.Trigger.Changes.Left)
}

func TestEventType(t *testing.T) {
	for _, tr := range []string{TransitionCleared, TransitionDisabled, TransitionRemoved} {
		assert.Equal(t, types.EffectEventClear, EventType(tr))
	}
	for _, tr := range []string{TransitionActivated, TransitionUpdated, TransitionRepeated, TransitionFinished, TransitionRedelivered} {
		assert.Equal(t, types.EffectEventApply, EventType(tr))
	}
}
