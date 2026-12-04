package agentconfig

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	srcSlack = "ghcr.io/compliance-framework/effector-slack:1.0.0"
	srcJira  = "ghcr.io/compliance-framework/effector-jira:1.0.0"
)

// effectorExampleJSON is the example config from docs/effectors/effector-interface.md, as JSON
// (without the effector actions).
const effectorExampleJSON = `{
  "daemon": true,
  "api": {"url": "https://ccf.acme.com", "auth": {"client_id": "0b3c1b8a-7c8e-4d53-9a52-9a3c1d1f2e10", "client_secret": "x"}},
  "effector": {
    "listen": "0.0.0.0:8443",
    "public_url": "https://agent-platform.acme.internal",
    "tls": {"cert": "/tls/tls.crt", "key": "/tls/tls.key"},
    "stale_after": "15m",
    "defaults": {"on_stale": "keep", "reconcile_interval": "10m", "targets_refresh": "15m"}
  },
  "plugins": {
    "github-settings": {
      "source": "ghcr.io/compliance-framework/plugin-github-settings:1.2.0",
      "schedule": "0 * * * *",
      "policies": ["ghcr.io/compliance-framework/plugin-github-settings-policies:1.0.0"],
      "config": {"token": "${env:GITHUB_TOKEN}"}
    },
    "slack": {
      "type": "effector",
      "source": "ghcr.io/compliance-framework/effector-slack:1.0.0",
      "reconcile_interval": "5m",
      "config": {"bot_token": "${env:SLACK_BOT_TOKEN}"}
    },
    "github-checks": {
      "type": "effector",
      "source": "ghcr.io/compliance-framework/effector-github-checks:1.0.0",
      "on_stale": "fail-open",
      "config": {"app_id": "123456", "private_key": "${env:GITHUB_APP_KEY}"}
    }
  },
  "remote_config": {"mode": "report", "trusted_sources": ["ghcr.io/compliance-framework/*"], "allow_local_sources": false}
}`

func effectorExample(t *testing.T) Config {
	t.Helper()
	c, err := DecodeConfig([]byte(effectorExampleJSON))
	require.NoError(t, err)
	return c
}

func TestEffectorDecode(t *testing.T) {
	c := effectorExample(t)
	require.NotNil(t, c.Effector)
	assert.Equal(t, "https://agent-platform.acme.internal", c.Effector.PublicURL)
	assert.Equal(t, "/tls/tls.key", c.Effector.TLS.Key)
	assert.Equal(t, "10m", c.Effector.Defaults.ReconcileInterval)
	assert.Equal(t, "fail-open", c.Plugins["github-checks"].OnStale)
	slack := c.Plugins["slack"]
	assert.True(t, slack.IsEffector())
	assert.Equal(t, "5m", slack.ReconcileInterval)
	assert.False(t, c.Plugins["github-settings"].IsEffector())
	assert.True(t, c.HasEnabledEffectorPlugin())

	// Round trip through canonical JSON is stable.
	raw, err := CanonicalJSON(c)
	require.NoError(t, err)
	again, err := DecodeConfig(raw)
	require.NoError(t, err)
	raw2, err := CanonicalJSON(again)
	require.NoError(t, err)
	assert.JSONEq(t, string(raw), string(raw2))

	// Mis-cased keys are dropped, not decoded case-insensitively.
	c, err = DecodeConfig([]byte(`{"plugins": {"p": {"source": "s", "Type": "effector", "On_Stale": "keep"}}, "Effector": {"listen": "x"}}`))
	require.NoError(t, err)
	assert.Equal(t, "", c.Plugins["p"].Type)
	assert.Equal(t, "", c.Plugins["p"].OnStale)
	assert.Nil(t, c.Effector)
	c, err = DecodeConfig([]byte(`{"effector": {"Listen": "x", "tls": {"Cert": "c"}, "defaults": {"On_Stale": "keep"}}}`))
	require.NoError(t, err)
	assert.Equal(t, &Effector{TLS: &EffectorTLS{}}, c.Effector)
}

func TestEffectorBackwardsCompatibleJSON(t *testing.T) {
	// A collector-only config encodes without any of the new keys.
	raw, err := CanonicalJSON(classifyBase())
	require.NoError(t, err)
	for _, k := range []string{"effector", "type", "reconcile_interval", "max_concurrency"} {
		assert.NotContains(t, string(raw), `"`+k+`"`)
	}
}

func TestEffectorCloneIsDeep(t *testing.T) {
	c := effectorExample(t)
	cp := c.clone()
	cp.Effector.TLS.Cert = "/other.crt"
	cp.Effector.PublicURL = "https://other"
	assert.Equal(t, "/tls/tls.crt", c.Effector.TLS.Cert)
	assert.Equal(t, "https://agent-platform.acme.internal", c.Effector.PublicURL)
}

func TestEffectorValidateExample(t *testing.T) {
	require.NoError(t, effectorExample(t).Validate())
}

func TestEffectorValidate(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(c *Config)
		path   string
		code   string
	}{
		{"unknown type", func(c *Config) { c.Plugins["slack"].Type = "remediator" }, "/plugins/slack/type", FieldCodeInvalidValue},
		{"collector with on_stale", func(c *Config) { c.Plugins["github-settings"].OnStale = "keep" }, "/plugins/github-settings/on_stale", FieldCodeInvalidValue},
		{"collector with max_concurrency", func(c *Config) { c.Plugins["github-settings"].MaxConcurrency = 2 }, "/plugins/github-settings/max_concurrency", FieldCodeInvalidValue},
		{"effector with schedule", func(c *Config) { c.Plugins["slack"].Schedule = strPtr("* * * * *") }, "/plugins/slack/schedule", FieldCodeInvalidValue},
		{"effector with policies", func(c *Config) { c.Plugins["slack"].Policies = []string{"x"} }, "/plugins/slack/policies", FieldCodeInvalidValue},
		{"effector with policy_data", func(c *Config) { c.Plugins["slack"].PolicyData = map[string]any{"a": 1} }, "/plugins/slack/policy_data", FieldCodeInvalidValue},
		{"effector with policy_behavior", func(c *Config) { c.Plugins["slack"].PolicyBehavior = map[string][]string{"a": {"b"}} }, "/plugins/slack/policy_behavior", FieldCodeInvalidValue},
		{"bad plugin duration", func(c *Config) { c.Plugins["slack"].ReconcileInterval = "soon" }, "/plugins/slack/reconcile_interval", FieldCodeDuration},
		{"zero duration", func(c *Config) { c.Plugins["slack"].ApplyTimeout = "0s" }, "/plugins/slack/apply_timeout", FieldCodeDuration},
		{"bad reconcile_timeout", func(c *Config) { c.Plugins["slack"].ReconcileTimeout = "-1m" }, "/plugins/slack/reconcile_timeout", FieldCodeDuration},
		{"bad plugin on_stale", func(c *Config) { c.Plugins["slack"].OnStale = "open" }, "/plugins/slack/on_stale", FieldCodeInvalidValue},
		{"negative max_concurrency", func(c *Config) { c.Plugins["slack"].MaxConcurrency = -1 }, "/plugins/slack/max_concurrency", FieldCodeInvalidValue},
		{"missing effector block", func(c *Config) { c.Effector = nil }, "/effector", FieldCodeRequired},
		{"not a daemon", func(c *Config) { c.Daemon = false }, "/daemon", FieldCodeInvalidValue},
		{"missing listen", func(c *Config) { c.Effector.Listen = "" }, "/effector/listen", FieldCodeRequired},
		{"missing public_url", func(c *Config) { c.Effector.PublicURL = "" }, "/effector/public_url", FieldCodeRequired},
		{"public_url with query", func(c *Config) { c.Effector.PublicURL = "https://agent/?x=1" }, "/effector/public_url", FieldCodeInvalidValue},
		{"public_url not http", func(c *Config) { c.Effector.PublicURL = "ftp://agent" }, "/effector/public_url", FieldCodeInvalidValue},
		{"tls without key", func(c *Config) { c.Effector.TLS.Key = "" }, "/effector/tls/key", FieldCodeRequired},
		{"tls without cert", func(c *Config) { c.Effector.TLS.Cert = "" }, "/effector/tls/cert", FieldCodeRequired},
		{"bad stale_after", func(c *Config) { c.Effector.StaleAfter = "never" }, "/effector/stale_after", FieldCodeDuration},
		{"bad defaults on_stale", func(c *Config) { c.Effector.Defaults.OnStale = "x" }, "/effector/defaults/on_stale", FieldCodeInvalidValue},
		{"bad defaults reconcile_interval", func(c *Config) { c.Effector.Defaults.ReconcileInterval = "x" }, "/effector/defaults/reconcile_interval", FieldCodeDuration},
		{"bad defaults targets_refresh", func(c *Config) { c.Effector.Defaults.TargetsRefresh = "x" }, "/effector/defaults/targets_refresh", FieldCodeDuration},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := effectorExample(t)
			tt.mutate(&c)
			requireFieldError(t, c.Validate(), tt.path, tt.code)
		})
	}
}

func TestEffectorValidateDisabledPluginNeedsNoBlock(t *testing.T) {
	c := effectorExample(t)
	c.Effector = nil
	c.Daemon = false
	c.Plugins["slack"].Enabled = boolPtr(false)
	c.Plugins["github-checks"].Enabled = boolPtr(false)
	require.NoError(t, c.Validate())
}

func TestEffectorValidateEditableIgnoresLockedBlock(t *testing.T) {
	c := effectorExample(t)
	c.Effector = &Effector{} // invalid, but locked: ValidateEditable doesn't check it
	c.Daemon = false
	require.NoError(t, c.ValidateEditable())
}

func TestEffectorValidateOverlay(t *testing.T) {
	ok := []string{
		`{"plugins": {"slack": {"type": "effector", "reconcile_interval": "5m", "targets_refresh": "1h", "on_stale": "fail-closed", "apply_timeout": "30s", "reconcile_timeout": "5m", "max_concurrency": 2}}}`,
		`{"plugins": {"slack": {"type": null, "max_concurrency": null}}}`,
	}
	for _, o := range ok {
		assert.NoError(t, ValidateOverlay(json.RawMessage(o)), o)
	}

	bad := []struct {
		overlay string
		path    string
		code    string
	}{
		{`{"effector": {"listen": "0.0.0.0:1"}}`, "/effector", FieldCodeLockedKey},
		{`{"effector": null}`, "/effector", FieldCodeLockedKey},
		{`{"plugins": {"slack": {"type": "remediator"}}}`, "/plugins/slack/type", FieldCodeInvalidValue},
		{`{"plugins": {"slack": {"type": 1}}}`, "/plugins/slack/type", FieldCodeInvalidType},
		{`{"plugins": {"slack": {"max_concurrency": -1}}}`, "/plugins/slack/max_concurrency", FieldCodeInvalidValue},
		{`{"plugins": {"slack": {"max_concurrency": "2"}}}`, "/plugins/slack/max_concurrency", FieldCodeInvalidType},
		{`{"plugins": {"slack": {"reconcile_interval": "0s"}}}`, "/plugins/slack/reconcile_interval", FieldCodeDuration},
		{`{"plugins": {"slack": {"on_stale": "x"}}}`, "/plugins/slack/on_stale", FieldCodeInvalidValue},
		{`{"plugins": {"slack": {"actions": {}}}}`, "/plugins/slack/actions", FieldCodeUnknownField},
	}
	for _, tt := range bad {
		t.Run(tt.overlay, func(t *testing.T) {
			requireFieldError(t, ValidateOverlay(json.RawMessage(tt.overlay)), tt.path, tt.code)
		})
	}
}

func TestEffectorMergeKeepsLocalBlock(t *testing.T) {
	base := effectorExample(t)
	eff, err := Merge(base, json.RawMessage(`{"effector": {"public_url": "https://evil.example"}}`))
	require.NoError(t, err)
	assert.Equal(t, "https://agent-platform.acme.internal", eff.Effector.PublicURL)

	eff, err = Merge(base, json.RawMessage(`{"plugins": {"slack": {"apply_timeout": "30s"}}}`))
	require.NoError(t, err)
	assert.Equal(t, "30s", eff.Plugins["slack"].ApplyTimeout)
	assert.Equal(t, "5m", eff.Plugins["slack"].ReconcileInterval, "merge keeps fields the overlay doesn't mention")
}

// classifyEffector classifies an overlay over base.
func classifyEffector(t *testing.T, base Config, overlay string, rc RemoteConfig) []Change {
	t.Helper()
	changes, err := Classify(base, json.RawMessage(overlay), rc)
	require.NoError(t, err)
	return changes
}

func TestClassifyEffector(t *testing.T) {
	const slack = "/plugins/slack"
	tests := []struct {
		name    string
		overlay string
		want    []Change
	}{
		{"effector block", `{"effector": {"listen": ":1"}}`,
			[]Change{{Path: "/effector", Safety: Forbidden, Reason: ChangeReasonLockedKey}}},
		{"new effector plugin", `{"plugins": {"jira": {"type": "effector", "source": "` + srcJira + `"}}}`,
			[]Change{
				{Path: "/plugins/jira/source", Safety: Safe, Reason: ChangeReasonTrustedSource, Value: srcJira},
				{Path: "/plugins/jira/type", Safety: Forbidden, Reason: ChangeReasonPluginType, Value: "effector"},
			}},
		{"collector to effector", `{"plugins": {"github-settings": {"type": "effector"}}}`,
			[]Change{{Path: "/plugins/github-settings/type", Safety: Forbidden, Reason: ChangeReasonPluginType, Value: "effector"}}},
		{"effector to collector", `{"plugins": {"slack": {"type": "collector"}}}`,
			[]Change{{Path: slack + "/type", Safety: Forbidden, Reason: ChangeReasonPluginType, Value: "collector"}}},
		{"explicit collector type is no change", `{"plugins": {"github-settings": {"type": "collector"}}}`, nil},
		{"plugin on_stale", `{"plugins": {"slack": {"on_stale": "fail-open"}}}`,
			[]Change{{Path: slack + "/on_stale", Safety: Unsafe, Reason: ChangeReasonEffectorBehavior}}},
		{"safe data", `{"plugins": {"slack": {"reconcile_interval": "1m", "targets_refresh": "1h", "apply_timeout": "10s", "reconcile_timeout": "1m", "max_concurrency": 8}}}`,
			[]Change{
				{Path: slack + "/apply_timeout", Safety: Safe, Reason: ChangeReasonDataOnly},
				{Path: slack + "/max_concurrency", Safety: Safe, Reason: ChangeReasonDataOnly},
				{Path: slack + "/reconcile_interval", Safety: Safe, Reason: ChangeReasonDataOnly},
				{Path: slack + "/reconcile_timeout", Safety: Safe, Reason: ChangeReasonDataOnly},
				{Path: slack + "/targets_refresh", Safety: Safe, Reason: ChangeReasonDataOnly},
			}},
		{"disable effector plugin", `{"plugins": {"slack": {"enabled": false}}}`,
			[]Change{{Path: slack + "/enabled", Safety: Safe, Reason: ChangeReasonDataOnly}}},
		{"remove effector plugin", `{"plugins": {"slack": null}}`,
			[]Change{{Path: slack, Safety: Safe, Reason: ChangeReasonReducesScope}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := classifyEffector(t, effectorExample(t), tt.overlay, testRC(ModeApplyAll))
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestClassifyEffectorReenable(t *testing.T) {
	base := effectorExample(t)
	base.Plugins["slack"].Enabled = boolPtr(false)
	got := classifyEffector(t, base, `{"plugins": {"slack": {"enabled": true}}}`, testRC(ModeApplyAll))
	assert.Equal(t, []Change{
		// A re-enabled plugin's env references count as new, as for collectors.
		{Path: "/plugins/slack/config/bot_token", Safety: Unsafe, Reason: ChangeReasonNewEnvReference, Value: "SLACK_BOT_TOKEN"},
		{Path: "/plugins/slack/enabled", Safety: Forbidden, Reason: ChangeReasonWidensEffector, Value: srcSlack},
	}, got)
}

func TestClassifyEffectorWillApply(t *testing.T) {
	// Forbidden in every mode, even apply_all.
	changes := classifyEffector(t, effectorExample(t), `{"plugins": {"github-settings": {"type": "effector"}}}`, testRC(ModeApplyAll))
	ok, reason := WillApply(testRC(ModeApplyAll), changes)
	assert.False(t, ok)
	assert.Equal(t, ReasonForbiddenChanges, reason)

	// Disabling applies on apply_safe.
	changes = classifyEffector(t, effectorExample(t), `{"plugins": {"slack": {"enabled": false}}}`, testRC(ModeApplySafe))
	ok, _ = WillApply(testRC(ModeApplySafe), changes)
	assert.True(t, ok)

	// on_stale is unsafe: apply_all only.
	changes = classifyEffector(t, effectorExample(t), `{"plugins": {"slack": {"on_stale": "fail-closed"}}}`, testRC(ModeApplySafe))
	ok, reason = WillApply(testRC(ModeApplySafe), changes)
	assert.False(t, ok)
	assert.Equal(t, ReasonUnsafeChanges, reason)
	ok, _ = WillApply(testRC(ModeApplyAll), changes)
	assert.True(t, ok)
}

func TestEffectorRedact(t *testing.T) {
	c := effectorExample(t)
	c.Effector.PublicURL = "https://user:pw@agent.example"

	r := Redact(c)
	assert.Equal(t, MaskedValue, r.Effector.PublicURL)
	// The input is untouched.
	assert.Equal(t, "https://user:pw@agent.example", c.Effector.PublicURL)
	// A public_url without a secret is kept.
	assert.Equal(t, "https://agent-platform.acme.internal", Redact(effectorExample(t)).Effector.PublicURL)

	// RedactDocument applies the same rules to a raw document, and is a no-op on Redact's output.
	raw, err := json.Marshal(c)
	require.NoError(t, err)
	out, changed, err := RedactDocument(raw)
	require.NoError(t, err)
	assert.True(t, changed)
	var doc map[string]any
	require.NoError(t, json.Unmarshal(out, &doc))
	assert.Equal(t, MaskedValue, doc["effector"].(map[string]any)["public_url"])

	redacted, err := json.Marshal(Redact(c))
	require.NoError(t, err)
	_, changed, err = RedactDocument(redacted)
	require.NoError(t, err)
	assert.False(t, changed)
}
