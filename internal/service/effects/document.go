// Package effects runs the effect state machine (docs/effectors/triggers.md, "Grouping and
// deduplication") and builds effect documents (docs/effectors/wire-interface.md, "The effect
// document"): what a webhook delivery and the agent's effect routes carry for an effect.
package effects

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/pkg/effector/targets"
	"github.com/compliance-framework/api/sdk/types"
)

// Transitions. Generation-bumping transitions are delivered; pending changes aren't.
const (
	TransitionActivated   = types.EffectTransitionActivated
	TransitionUpdated     = types.EffectTransitionUpdated
	TransitionRepeated    = types.EffectTransitionRepeated
	TransitionFinished    = types.EffectTransitionFinished
	TransitionRedelivered = types.EffectTransitionRedelivered
	TransitionCleared     = types.EffectTransitionCleared
	TransitionDisabled    = types.EffectTransitionDisabled
	TransitionRemoved     = types.EffectTransitionRemoved
)

// IsClear reports whether a transition is delivered as effect.clear.
func IsClear(transition string) bool {
	switch transition {
	case TransitionCleared, TransitionDisabled, TransitionRemoved:
		return true
	}
	return false
}

// EventType is the webhook event type of a transition: effect.clear or effect.apply.
func EventType(transition string) string {
	if IsClear(transition) {
		return types.EffectEventClear
	}
	return types.EffectEventApply
}

// SubjectEntry is one subject of an effect, with the document the rule saw.
type SubjectEntry struct {
	ID           string
	Title        string
	MatchedSince *time.Time
	EnteredAt    *time.Time
	Document     json.RawMessage
}

// subjectOf is a subject as documents carry it; base is the UI's URL without a trailing slash.
func subjectOf(s SubjectEntry, source, base string) types.EffectSubject {
	subject := types.EffectSubject{
		ID:           s.ID,
		Title:        s.Title,
		MatchedSince: utcPtr(s.MatchedSince),
		EnteredAt:    utcPtr(s.EnteredAt),
		Document:     s.Document,
	}
	if base != "" && source == effectors.SourceEvidence {
		// An evidence subject's ID is its stream UUID; the UI's /evidence/:id page
		// loads a single evidence record by record id, so link the stream's history.
		subject.URL = base + "/evidence/history/" + s.ID
	}
	return subject
}

// DocumentInput is everything an effect document is built from.
type DocumentInput struct {
	Effect effectors.Effect
	Rule   effectors.Rule
	// EffectType is the effector action's effect (its registered `effect`), when known.
	EffectType string
	// MaxRepeats is the rule action's max_repeats (0: unlimited).
	MaxRepeats int
	// Params are the rule action's params (nil: none).
	Params map[string]any
	// Subjects that have entered the effect.
	Subjects []SubjectEntry
	// Entered and Left are the subject IDs that entered or left since the generation the agent
	// last acted on in the effect's current activation, or since that activation
	// (changesSince).
	Entered, Left []string
	// WebBaseURL builds links to the UI; empty leaves them out.
	WebBaseURL string
}

// Document builds the effect document (the same document webhooks and the agent routes
// carry). It's built when sent, so `applied` is whatever the agent last reported.
func Document(in DocumentInput) types.Effect {
	e := in.Effect
	doc := types.Effect{
		ID:          e.ID.String(),
		Generation:  e.Generation,
		Transition:  e.Transition,
		State:       e.State,
		RepeatCount: e.RepeatCount,
		Rule:        types.EffectRule{ID: in.Rule.ID.String(), Name: in.Rule.Name, Kind: in.Rule.Kind},
		Action: types.EffectAction{
			RuleActionID:   e.RuleActionID.String(),
			EffectorAction: e.EffectorAction,
			Effect:         in.EffectType,
			MaxRepeats:     in.MaxRepeats,
			Params:         in.Params,
		},
		Target:     splitTarget(e.TargetIdentity),
		Exceptions: []types.EffectException{},
		Trigger: types.EffectTrigger{
			Source:   in.Rule.Source,
			Subjects: []types.EffectSubject{},
			Changes:  &types.EffectChanges{Entered: nonNil(in.Entered), Left: nonNil(in.Left)},
		},
	}
	if doc.Action.Params == nil {
		doc.Action.Params = map[string]any{}
	}
	if e.State == effectors.EffectStatePending {
		doc.State = effectors.EffectStateInactive
	}
	if e.ActiveSince != nil && (e.State == effectors.EffectStateActive || e.State == effectors.EffectStateFinished) {
		t := e.ActiveSince.UTC()
		doc.ActiveSince = &t
	}
	base := strings.TrimRight(in.WebBaseURL, "/")
	for _, s := range in.Subjects {
		doc.Trigger.Subjects = append(doc.Trigger.Subjects, subjectOf(s, in.Rule.Source, base))
	}
	if e.AppliedGeneration != nil {
		applied := &types.EffectApplied{Generation: *e.AppliedGeneration, At: utcPtr(e.AppliedAt)}
		if e.AppliedStatus != nil {
			applied.Status = *e.AppliedStatus
		}
		if e.AppliedMessage != nil {
			applied.Message = *e.AppliedMessage
		}
		if len(e.AppliedLinks) > 0 {
			_ = json.Unmarshal(e.AppliedLinks, &applied.Links)
		}
		if len(e.AppliedRefs) > 0 {
			_ = json.Unmarshal(e.AppliedRefs, &applied.Refs)
		}
		doc.Applied = applied
	}
	if base != "" {
		doc.Links = map[string]string{"ui": base + "/admin/rules/" + in.Rule.ID.String() + "/effects/" + e.ID.String()}
	}
	return doc
}

// Webhook wraps the document in its webhook envelope (effect.apply or effect.clear). The
// envelope names the recipient agent, inside the signed bytes: every agent trusts the same
// signing key, so an agent refuses a delivery addressed to another one.
func Webhook(in DocumentInput) types.EffectorWebhook {
	doc := Document(in)
	return types.EffectorWebhook{Type: EventType(doc.Transition), AgentID: in.Effect.AgentID.String(), Effect: &doc}
}

func splitTarget(identity string) types.EffectTarget {
	t := types.EffectTarget{Identity: identity}
	if id, err := targets.ParseIdentity(identity); err == nil {
		t.Scheme, t.Value = id.Scheme, id.Value
	}
	return t
}

func utcPtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
