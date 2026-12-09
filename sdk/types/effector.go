package types

import (
	"encoding/json"
	"time"
)

// Effector wire types (docs/effectors/wire-interface.md). The effector routes under
// /api/agent/ use kebab-case JSON; the heartbeat keeps its existing snake_case.

const (
	// EffectorProtocolHeader names the effector protocol version. The API sends it on every
	// delivery and on its effector route responses; the SDK's effector client sends it on
	// its requests (the heartbeat doesn't). The API never reads it; an agent refuses a
	// delivery whose value it doesn't speak (docs/effectors/wire-interface.md#versioning).
	EffectorProtocolHeader = "ccf-effector-protocol"
	// EffectorProtocolVersion is the protocol version this SDK speaks.
	EffectorProtocolVersion = "1"
)

// Webhook event types (API -> effector).
const (
	EffectorEventVerify = "effector.verify"
	EffectEventApply    = "effect.apply"
	EffectEventClear    = "effect.clear"
)

// Effect transitions.
const (
	EffectTransitionActivated   = "activated"
	EffectTransitionUpdated     = "updated"
	EffectTransitionRepeated    = "repeated"
	EffectTransitionFinished    = "finished"
	EffectTransitionRedelivered = "redelivered"
	EffectTransitionCleared     = "cleared"
	EffectTransitionDisabled    = "disabled"
	EffectTransitionRemoved     = "removed"
	EffectTransitionOccurred    = "occurred"
)

// Effect states.
const (
	EffectStateActive   = "active"
	EffectStateFinished = "finished"
	EffectStateInactive = "inactive"
	EffectStateOccurred = "occurred"
)

// Applied statuses an effector reports (PUT /api/agent/effects/{id}/status). The API also
// derives "unknown" when deliveries give up; effectors never send it.
const (
	EffectStatusInProgress = "in-progress"
	EffectStatusWaiting    = "waiting"
	EffectStatusApplied    = "applied"
	EffectStatusFailed     = "failed"
	EffectStatusDismissed  = "dismissed"
	EffectStatusUnknown    = "unknown"
)

// Delivery key statuses.
const (
	DeliveryKeyCurrent = "current"
	DeliveryKeyNext    = "next"
)

// EffectorRegistration is the body of PUT /api/agent/instances/{instanceId}/effector.
type EffectorRegistration struct {
	Version string           `json:"version"`  // agent version
	BaseURL string           `json:"base-url"` // the agent's effector.public_url
	Plugins []EffectorPlugin `json:"plugins"`
	Actions []EffectorAction `json:"actions"`
}

// EffectorPlugin is one effector plugin of a registration.
type EffectorPlugin struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Digest  string `json:"digest,omitempty"`
}

// EffectorAction is one effector action of a registration. Its config is never sent.
type EffectorAction struct {
	Name               string                    `json:"name"`
	Description        string                    `json:"description,omitempty"`
	Plugin             string                    `json:"plugin"`
	Effect             string                    `json:"effect"`
	RuleKinds          []string                  `json:"rule-kinds"`
	Targets            EffectorActionTargets     `json:"targets"`
	TargetSchemes      []EffectorTargetScheme    `json:"target-schemes"`
	OnClear            string                    `json:"on-clear"`
	PublishTargets     bool                      `json:"publish-targets"`
	SupportsExceptions bool                      `json:"supports-exceptions"`
	Observations       []EffectorObservationType `json:"observations"`
	// Params is the action's parameter schema and the operator's defaults and locks
	// (docs/effectors/action-parameters.md). Nil: the action takes no parameters.
	Params *EffectorActionParams `json:"params,omitempty"`
}

// EffectorActionParams is what rules may set on an action: the plugin's parameter schema (the
// pkg/effector/params subset), the operator's defaults, and the dotted paths the operator
// locked ("*" locks all). All optional.
type EffectorActionParams struct {
	Schema   json.RawMessage `json:"schema,omitempty" swaggertype:"object"`
	Defaults map[string]any  `json:"defaults,omitempty"`
	Locked   []string        `json:"locked,omitempty"`
}

// EffectorActionTargets is an action's include/exclude target patterns
// (pkg/effector/targets grammar).
type EffectorActionTargets struct {
	Include []string `json:"include"`
	Exclude []string `json:"exclude"`
}

// EffectorTargetScheme is a target scheme a plugin declares for an action's effect.
type EffectorTargetScheme struct {
	Name         string `json:"name"`
	ValuePattern string `json:"value-pattern"` // RE2, anchored
	Description  string `json:"description,omitempty"`
	Example      string `json:"example,omitempty"`
}

// EffectorObservationType is an observation type an action may send, with its kind
// (exception-request, dismissed, notice).
type EffectorObservationType struct {
	Type string `json:"type"`
	Kind string `json:"kind"`
}

// EffectorRegistrationResult is the response to a registration.
type EffectorRegistrationResult struct {
	Revision     int64         `json:"revision"`
	DeliveryKeys []DeliveryKey `json:"delivery-keys"`
}

// DeliveryKey is a public key the API signs deliveries with (Standard Webhooks v1a, Ed25519).
type DeliveryKey struct {
	Kid       string `json:"kid"`
	Alg       string `json:"alg"`        // Ed25519
	PublicKey string `json:"public-key"` // base64 raw public key
	Status    string `json:"status"`     // current | next
}

// EffectorWebhook is the body of a delivery to {base-url}/v1/webhook. AgentID names the
// recipient inside the signed bytes: every agent trusts the same signing key, so an agent
// refuses a body whose AgentID isn't its own.
type EffectorWebhook struct {
	Type      string  `json:"type"`                // effector.verify, effect.apply, effect.clear
	AgentID   string  `json:"agent-id,omitempty"`  // the recipient agent's ID, on every event
	Challenge string  `json:"challenge,omitempty"` // effector.verify
	Effect    *Effect `json:"effect,omitempty"`    // effect.apply, effect.clear
}

// Effect is the effect document: the current desired state of one rule action on one target.
// The same document is delivered by webhook and returned by the effects routes.
type Effect struct {
	ID          string            `json:"id"`
	Generation  int64             `json:"generation"`
	Transition  string            `json:"transition"`
	State       string            `json:"state"`
	ActiveSince *time.Time        `json:"active-since,omitempty"`
	RepeatCount int               `json:"repeat-count,omitempty"`
	Rule        EffectRule        `json:"rule"`
	Action      EffectAction      `json:"action"`
	Target      EffectTarget      `json:"target"`
	Trigger     EffectTrigger     `json:"trigger"`
	Exceptions  []EffectException `json:"exceptions"`
	Applied     *EffectApplied    `json:"applied,omitempty"`
	Links       map[string]string `json:"links,omitempty"` // e.g. {"ui": "https://…"}
}

// EffectRule identifies the rule behind an effect.
type EffectRule struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Kind string `json:"kind"` // state | event
}

// EffectAction identifies the rule action and the effector action to run.
type EffectAction struct {
	RuleActionID   string `json:"rule-action-id"`
	EffectorAction string `json:"effector-action"`
	Effect         string `json:"effect"`
	// MaxRepeats is the rule action's max_repeats: how many `repeated` transitions an
	// activation gets before `finished`. 0 (omitted) means unlimited, or no repeat.
	MaxRepeats int `json:"max-repeats,omitempty"`
	// Params are the rule action's parameters: only what the rule set ({} when none). The
	// agent merges them with the schema's and the operator's defaults and applies the locks.
	Params map[string]any `json:"params"`
}

// EffectTarget is the target identity, split into scheme and value.
type EffectTarget struct {
	Identity string `json:"identity"`
	Scheme   string `json:"scheme"`
	Value    string `json:"value"`
}

// EffectTrigger is what caused the effect.
type EffectTrigger struct {
	Source   string          `json:"source"`
	Subjects []EffectSubject `json:"subjects"`
	Changes  *EffectChanges  `json:"changes,omitempty"`
	Event    *EffectEvent    `json:"event"`
}

// EffectSubject is one subject that currently makes the effect hold.
type EffectSubject struct {
	ID           string          `json:"id"`
	Title        string          `json:"title,omitempty"`
	MatchedSince *time.Time      `json:"matched-since,omitempty"`
	EnteredAt    *time.Time      `json:"entered-at,omitempty"`
	URL          string          `json:"url,omitempty"`
	Document     json.RawMessage `json:"document,omitempty" swaggertype:"object"`
}

// EffectChanges are the subjects that entered or left since the generation the agent last
// reported acting on (applied, waiting or dismissed) in the effect's current activation, or
// since that activation if it acted on none, so generations it never got or failed lose
// nothing (state rules). Entered lists only current subjects, Left none of them.
type EffectChanges struct {
	Entered []string `json:"entered"`
	Left    []string `json:"left"`
}

// EffectEvent is the event that fired an event rule.
type EffectEvent struct {
	Type       string          `json:"type"`
	OccurredAt time.Time       `json:"occurred-at"`
	Document   json.RawMessage `json:"document,omitempty" swaggertype:"object"`
}

// EffectException is an accepted exception on an effect.
type EffectException struct {
	Kind    string     `json:"kind"`
	Ref     string     `json:"ref"`
	Expires *time.Time `json:"expires,omitempty"`
	RiskID  string     `json:"risk-id,omitempty"`
	PoamID  string     `json:"poam-id,omitempty"`
}

// EffectApplied is what the effector last reported for the effect.
type EffectApplied struct {
	Generation int64          `json:"generation"`
	Status     string         `json:"status"`
	Message    string         `json:"message,omitempty"`
	Links      []EffectLink   `json:"links,omitempty"`
	Refs       map[string]any `json:"refs,omitempty"`
	At         *time.Time     `json:"at,omitempty"`
}

// EffectLink is a link for people: where to see what the plugin did. href must be https.
type EffectLink struct {
	Rel   string `json:"rel"`
	Href  string `json:"href"`
	Title string `json:"title,omitempty"`
}

// EffectStatusReport is the body of PUT /api/agent/effects/{id}/status.
//
// Links nil keeps the stored links and a non-nil empty slice clears them. Refs are merged key
// by key: a key set to nil is removed, and nil Refs keeps them all.
type EffectStatusReport struct {
	Generation int64          `json:"generation"`
	Status     string         `json:"status"`
	Message    string         `json:"message,omitempty"`
	Links      []EffectLink   `json:"links,omitzero"`
	Refs       map[string]any `json:"refs,omitzero"`
	ObservedAt time.Time      `json:"observed-at"`
}

// EffectListOptions filters GET /api/agent/effects.
type EffectListOptions struct {
	Plugin string // effector plugin name
	State  string // active, finished, inactive, occurred
	Cursor string // from the previous page's NextCursor
}

// EffectPage is one page of GET /api/agent/effects.
type EffectPage struct {
	Effects    []Effect
	NextCursor string // "" on the last page
}

// EffectorHeartbeat is the effector block of a heartbeat (snake_case, like the heartbeat).
// The API doesn't compare what an agent holds: an agent fetches its effects at startup only,
// and the API retries, records and re-sends failed deliveries. A held_digest that an older
// agent sends is ignored.
type EffectorHeartbeat struct {
	RegistrationRevision int64 `json:"registration_revision"`
}

// HeartbeatResponse is the body of a 201 heartbeat response. Older APIs send no body, and
// agents without an effector block get none: Effector is then nil.
type HeartbeatResponse struct {
	Effector *EffectorHeartbeatResponse `json:"effector,omitempty"`
}

// EffectorHeartbeatResponse carries the delivery keys. There's no resync: the API never asks
// an agent to fetch its effects again.
type EffectorHeartbeatResponse struct {
	DeliveryKeys []DeliveryKey
}

// heartbeatDeliveryKey is DeliveryKey in the heartbeat's snake_case.
type heartbeatDeliveryKey struct {
	Kid       string `json:"kid"`
	Alg       string `json:"alg"`
	PublicKey string `json:"public_key"`
	Status    string `json:"status"`
}

type effectorHeartbeatResponseJSON struct {
	DeliveryKeys []heartbeatDeliveryKey `json:"delivery_keys"`
}

// MarshalJSON encodes the response in the heartbeat's snake_case.
func (r EffectorHeartbeatResponse) MarshalJSON() ([]byte, error) {
	out := effectorHeartbeatResponseJSON{DeliveryKeys: []heartbeatDeliveryKey{}}
	for _, k := range r.DeliveryKeys {
		out.DeliveryKeys = append(out.DeliveryKeys, heartbeatDeliveryKey(k))
	}
	return json.Marshal(out)
}

// UnmarshalJSON decodes the heartbeat's snake_case. A resync an older API sends is ignored.
func (r *EffectorHeartbeatResponse) UnmarshalJSON(b []byte) error {
	var in effectorHeartbeatResponseJSON
	if err := json.Unmarshal(b, &in); err != nil {
		return err
	}
	r.DeliveryKeys = nil
	for _, k := range in.DeliveryKeys {
		r.DeliveryKeys = append(r.DeliveryKeys, DeliveryKey(k))
	}
	return nil
}
