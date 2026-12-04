package agentconfig

import (
	"regexp"
	"strings"
	"time"
)

// Apply modes (remote_config.mode).
const (
	ModeOff       = "off"
	ModeReport    = "report"
	ModeApplySafe = "apply_safe"
	ModeApplyAll  = "apply_all"
)

const (
	// MaskedValue replaces redacted values. It is exactly this string (R25) and the API
	// rejects it on write, so a redacted view can never round-trip into an overlay.
	MaskedValue = "••••"

	// MaxOverlayBytes bounds the compact JSON of an overlay.
	MaxOverlayBytes = 256 << 10
	// MaxReportBytes bounds a config report body.
	MaxReportBytes = 4 << 20

	// DefaultPollInterval is the remote_config.poll_interval default.
	DefaultPollInterval = 60 * time.Second
	// MinPollInterval is the smallest accepted remote_config.poll_interval.
	MinPollInterval = 15 * time.Second
)

// LockedKeys are the top-level keys an overlay may never set (D3). They always come from the
// agent's local config. effector is locked because it controls a network listener and where
// deliveries go (docs/effectors/effector-interface.md#remote-configuration).
var LockedKeys = []string{"api", "daemon", "remote_config", "effector"}

// PluginNamePattern is the name pattern for plugins named in an overlay (R28, O6). Viper
// lowercases file plugin names, so upper case would silently create a second plugin.
// ValidateOverlay applies it to every plugin an overlay sets, including file plugins it only
// changes, so a file plugin whose name does not match cannot be changed remotely.
var PluginNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// Config is the declared form of the agent configuration (file, overlay and effective).
// The agent keeps its private runtime structs and converts once from this form (R4).
type Config struct {
	Daemon        bool               `json:"daemon" mapstructure:"daemon"`
	Verbosity     int32              `json:"verbosity" mapstructure:"verbosity"` // 0/1/2 = Info/Debug/Trace
	API           *APIConfig         `json:"api,omitempty" mapstructure:"api"`
	RemoteConfig  *RemoteConfig      `json:"remote_config,omitempty" mapstructure:"remote_config"`
	Plugins       map[string]*Plugin `json:"plugins" mapstructure:"plugins"`
	AgentEvidence *EvidenceConfig    `json:"agent_evidence,omitempty" mapstructure:"agent_evidence"`
	// Effector is the webhook listener and defaults for effector plugins. Only needed when at
	// least one effector plugin is enabled. It is a locked key.
	Effector *Effector `json:"effector,omitempty" mapstructure:"effector"`
}

// APIConfig is the agent's API connection block. It is a locked key.
type APIConfig struct {
	URL  string   `json:"url" mapstructure:"url"`
	Auth *APIAuth `json:"auth,omitempty" mapstructure:"auth"`
}

// APIAuth holds the agent service-account credentials.
type APIAuth struct {
	ClientID     string `json:"client_id" mapstructure:"client_id"`
	ClientSecret string `json:"client_secret,omitempty" mapstructure:"client_secret"`
}

// HasAuth reports whether both client_id and client_secret are set (non-blank).
func (a *APIConfig) HasAuth() bool {
	return a != nil && a.Auth != nil &&
		strings.TrimSpace(a.Auth.ClientID) != "" &&
		strings.TrimSpace(a.Auth.ClientSecret) != ""
}

// HasPartialAuth reports whether exactly one of client_id and client_secret is set.
func (a *APIConfig) HasPartialAuth() bool {
	if a == nil || a.Auth == nil {
		return false
	}
	return (strings.TrimSpace(a.Auth.ClientID) == "") != (strings.TrimSpace(a.Auth.ClientSecret) == "")
}

// RemoteConfig is the agent's remote-configuration policy. It is set locally only (file,
// host env, CLI), never remotely (R30).
type RemoteConfig struct {
	// Mode is off, report, apply_safe or apply_all. Unset means report for an agent with
	// credentials (it reports but never applies), off without (see Normalize).
	Mode                   string   `json:"mode,omitempty" mapstructure:"mode"`
	PollInterval           string   `json:"poll_interval,omitempty" mapstructure:"poll_interval"`
	TrustedSources         []string `json:"trusted_sources" mapstructure:"trusted_sources"`                   // default []
	OverridableConfigFlags []string `json:"overridable_config_flags" mapstructure:"overridable_config_flags"` // default []
	AllowLocalSources      bool     `json:"allow_local_sources" mapstructure:"allow_local_sources"`           // default false
	// OverridableActionConfigFlags lists effector action config keys an overlay may change
	// (Safe), as "<plugin>:<action>:<key>" entries matched segment by segment
	// (MatchOverridableActionConfigFlag). Separate from OverridableConfigFlags so existing
	// entries such as "*" never make action config overridable.
	OverridableActionConfigFlags []string `json:"overridable_action_config_flags,omitempty" mapstructure:"overridable_action_config_flags"` // default []
}

// EvidenceConfig controls the agent's own evidence.
type EvidenceConfig struct {
	Enabled             *bool  `json:"enabled,omitempty" mapstructure:"enabled"`
	EmitOnRunCompletion *bool  `json:"emit_on_run_completion,omitempty" mapstructure:"emit_on_run_completion"`
	Interval            string `json:"interval,omitempty" mapstructure:"interval"`
}

// Plugin is one plugin entry.
type Plugin struct {
	Enabled         *bool               `json:"enabled,omitempty" mapstructure:"enabled"`
	ProtocolVersion int32               `json:"protocol_version,omitempty" mapstructure:"protocol_version"` // 0 = auto (R9)
	Schedule        *string             `json:"schedule,omitempty" mapstructure:"schedule"`
	Source          string              `json:"source" mapstructure:"source"`
	Policies        []string            `json:"policies,omitempty" mapstructure:"policies"`
	Config          map[string]string   `json:"config,omitempty" mapstructure:"config"`
	Labels          map[string]string   `json:"labels,omitempty" mapstructure:"labels"`
	PolicyData      map[string]any      `json:"policy_data,omitempty" mapstructure:"policy_data"`
	PolicyBehavior  map[string][]string `json:"policy_behavior,omitempty" mapstructure:"policy_behavior"`

	// Effector plugin fields (docs/effectors/effector-interface.md#plugin-fields). Type is
	// "" or "collector" (a collector, the default) or "effector". Actions and the overrides
	// below are only allowed on effector plugins; durations are Go duration strings.
	Type              string            `json:"type,omitempty" mapstructure:"type"`
	Actions           map[string]Action `json:"actions,omitempty" mapstructure:"actions"`
	ReconcileInterval string            `json:"reconcile_interval,omitempty" mapstructure:"reconcile_interval"`
	TargetsRefresh    string            `json:"targets_refresh,omitempty" mapstructure:"targets_refresh"`
	OnStale           string            `json:"on_stale,omitempty" mapstructure:"on_stale"`
	ApplyTimeout      string            `json:"apply_timeout,omitempty" mapstructure:"apply_timeout"`
	ReconcileTimeout  string            `json:"reconcile_timeout,omitempty" mapstructure:"reconcile_timeout"`
	MaxConcurrency    int               `json:"max_concurrency,omitempty" mapstructure:"max_concurrency"` // 0 = default (4)
}

// IsEffector reports whether the plugin is an effector plugin.
func (p *Plugin) IsEffector() bool {
	return p != nil && p.Type == PluginTypeEffector
}

// IsEnabled reports whether the plugin runs; a nil Enabled means true.
func (p *Plugin) IsEnabled() bool {
	return p != nil && (p.Enabled == nil || *p.Enabled)
}

// Plugin types (plugins.<p>.type). An empty type is a collector.
const (
	PluginTypeCollector = "collector"
	PluginTypeEffector  = "effector"
)

// PluginTypes is the plugins.<p>.type vocabulary ("" is also accepted and means collector).
var PluginTypes = []string{PluginTypeCollector, PluginTypeEffector}

// Effector on_stale values. Phase 1 has only keep: an agent that cannot reach the API
// keeps its effects as they are (the API may still reach the agent through webhooks).
//
// TODO: add more on_stale behaviours in the future (fail-open, fail-closed)
const (
	OnStaleKeep = "keep"
)

// Effector defaults (docs/effectors/effector-interface.md, plugin-runtime.md#timeouts).
const (
	DefaultOnStale           = OnStaleKeep
	DefaultStaleAfter        = 15 * time.Minute
	DefaultReconcileInterval = 10 * time.Minute
	DefaultTargetsRefresh    = 15 * time.Minute
	DefaultApplyTimeout      = 60 * time.Second
	DefaultReconcileTimeout  = 10 * time.Minute
	DefaultMaxConcurrency    = 4
)

// MinReconcileInterval is the shortest reconcile_interval accepted, as the agent does: every
// Reconcile sends the plugin every effect it holds. The classifier treats reconcile_interval
// as data-only, so without this an overlay under it would be applied, then refused by the agent.
const MinReconcileInterval = time.Minute

// OnStaleValues is the on_stale vocabulary.
//
// TODO: add more on_stale behaviours in the future (fail-open, fail-closed)
var OnStaleValues = []string{OnStaleKeep}

// Effector action on_clear values.
const (
	OnClearRevert  = "revert"
	OnClearResolve = "resolve"
	OnClearNone    = "none"
)

// OnClearValues is the on_clear vocabulary.
var OnClearValues = []string{OnClearRevert, OnClearResolve, OnClearNone}

// Rule kinds an action may narrow to (rule_kinds).
const (
	RuleKindState = "state"
	RuleKindEvent = "event"
)

// RuleKinds is the rule_kinds vocabulary.
var RuleKinds = []string{RuleKindState, RuleKindEvent}

// ActionNamePattern is the effector action name pattern. Viper lowercases keys and treats dots
// as separators, so names are lowercase and dot-free. Names are unique across the agent.
var ActionNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// EffectPattern is the effect label pattern: a lowercase slug such as notify or
// remediate-apply.
var EffectPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

// Effector is the top-level effector block: the webhook listener and defaults.
type Effector struct {
	Listen     string           `json:"listen,omitempty" mapstructure:"listen"`
	PublicURL  string           `json:"public_url,omitempty" mapstructure:"public_url"`   // base URL; must equal the one an admin set in the API
	TLS        *EffectorTLS     `json:"tls,omitempty" mapstructure:"tls"`                 // omit when TLS is terminated in front of the agent
	StaleAfter string           `json:"stale_after,omitempty" mapstructure:"stale_after"` // default 15m
	Defaults   EffectorDefaults `json:"defaults,omitzero" mapstructure:"defaults"`
}

// EffectorTLS is the listener's certificate and key files.
type EffectorTLS struct {
	Cert string `json:"cert,omitempty" mapstructure:"cert"`
	Key  string `json:"key,omitempty" mapstructure:"key"`
}

// EffectorDefaults apply to every effector plugin and action unless overridden there.
type EffectorDefaults struct {
	OnStale           string `json:"on_stale,omitempty" mapstructure:"on_stale"`                     // default keep
	ReconcileInterval string `json:"reconcile_interval,omitempty" mapstructure:"reconcile_interval"` // default 10m
	TargetsRefresh    string `json:"targets_refresh,omitempty" mapstructure:"targets_refresh"`       // default 15m
}

// Action is one effector action, plugins.<p>.actions.<name>.
type Action struct {
	Description    string         `json:"description,omitempty" mapstructure:"description"`
	Effect         string         `json:"effect,omitempty" mapstructure:"effect"`
	Targets        ActionTargets  `json:"targets,omitzero" mapstructure:"targets"`
	RuleKinds      []string       `json:"rule_kinds,omitempty" mapstructure:"rule_kinds"` // empty = what the plugin supports
	OnClear        string         `json:"on_clear,omitempty" mapstructure:"on_clear"`     // empty = the plugin's default for the effect
	OnStale        string         `json:"on_stale,omitempty" mapstructure:"on_stale"`
	TargetsRefresh string         `json:"targets_refresh,omitempty" mapstructure:"targets_refresh"`
	PublishTargets bool           `json:"publish_targets,omitempty" mapstructure:"publish_targets"`
	Config         map[string]any `json:"config,omitempty" mapstructure:"config"`
	// Params is the operator's control over the rule parameters the plugin declares for the
	// action's effect (docs/effectors/action-parameters.md#operator-controls).
	Params *ActionParams `json:"params,omitempty" mapstructure:"params"`
}

// ActionParams is plugins.<p>.actions.<a>.params: defaults over the plugin schema's, and the
// parameters rules can't set, by dotted path (on.repeated.text) or "*" for every parameter.
// Only the agent knows the plugin's schema, so it checks both against it; this package checks
// their shape. Parameter names are kept as written (lowercase snake_case by plugin
// convention, since viper lowercases keys read from the config file).
type ActionParams struct {
	Defaults map[string]any `json:"defaults,omitempty" mapstructure:"defaults"`
	Locked   []string       `json:"locked,omitempty" mapstructure:"locked"`
}

// ActionTargets is an action's target allowlist: patterns in the grammar of
// pkg/effector/targets.
type ActionTargets struct {
	Include []string `json:"include,omitempty" mapstructure:"include"`
	Exclude []string `json:"exclude,omitempty" mapstructure:"exclude"`
}
