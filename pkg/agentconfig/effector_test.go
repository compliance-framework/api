package agentconfig

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	srcSlack = "ghcr.io/compliance-framework/effector-slack:1.0.0"
	srcJira  = "ghcr.io/compliance-framework/effector-jira:1.0.0"
)

// effectorExampleJSON is the example config from docs/effectors/effector-interface.md, as JSON.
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
      "config": {"bot_token": "${env:SLACK_BOT_TOKEN}"},
      "actions": {
        "notify-platform": {
          "description": "Short alert to platform channels",
          "effect": "notify",
          "targets": {"include": ["slack-channel:#platform", "slack-channel:#platform-*"], "exclude": ["slack-channel:#platform-exec"]},
          "on_clear": "resolve",
          "publish_targets": true,
          "config": {"template": "short", "max_lines": 12345678901234567890},
          "params": {"defaults": {"layout": "short", "max-subjects": 3}, "locked": ["layout", "on.repeated.text"]}
        },
        "notify-person": {
          "description": "Detailed direct message",
          "effect": "notify",
          "targets": {"include": ["slack-user:*"]},
          "config": {"template": "detailed"}
        }
      }
    },
    "github-checks": {
      "type": "effector",
      "source": "ghcr.io/compliance-framework/effector-github-checks:1.0.0",
      "config": {"app_id": "123456", "private_key": "${env:GITHUB_APP_KEY}"},
      "actions": {
        "block-prs": {
          "description": "Required check that fails while the rule is active",
          "effect": "block",
          "targets": {"include": ["github-repo:github.com/acme/*"]},
          "on_clear": "revert",
          "on_stale": "keep",
          "config": {"check_name": "CCF compliance"}
        }
      }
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
	assert.Equal(t, "keep", c.Plugins["github-checks"].Actions["block-prs"].OnStale)
	slack := c.Plugins["slack"]
	assert.True(t, slack.IsEffector())
	assert.False(t, c.Plugins["github-settings"].IsEffector())
	assert.True(t, c.HasEnabledEffectorPlugin())
	a := slack.Actions["notify-platform"]
	assert.Equal(t, []string{"slack-channel:#platform-exec"}, a.Targets.Exclude)
	assert.True(t, a.PublishTargets)
	// Free-form action config keeps exact numbers.
	assert.Equal(t, json.Number("12345678901234567890"), a.Config["max_lines"])

	// Round trip through canonical JSON is stable.
	raw, err := CanonicalJSON(c)
	require.NoError(t, err)
	again, err := DecodeConfig(raw)
	require.NoError(t, err)
	raw2, err := CanonicalJSON(again)
	require.NoError(t, err)
	assert.JSONEq(t, string(raw), string(raw2))

	// Mis-cased keys are dropped, not decoded case-insensitively.
	c, err = DecodeConfig([]byte(`{"plugins": {"p": {"source": "s", "Type": "effector", "actions": {"a": {"Effect": "x", "targets": {"Include": ["s:x"]}}}}}, "Effector": {"listen": "x"}}`))
	require.NoError(t, err)
	assert.Equal(t, "", c.Plugins["p"].Type)
	assert.Equal(t, "", c.Plugins["p"].Actions["a"].Effect)
	assert.Empty(t, c.Plugins["p"].Actions["a"].Targets.Include)
	assert.Nil(t, c.Effector)
	c, err = DecodeConfig([]byte(`{"effector": {"Listen": "x", "tls": {"Cert": "c"}, "defaults": {"On_Stale": "keep"}}}`))
	require.NoError(t, err)
	assert.Equal(t, &Effector{TLS: &EffectorTLS{}}, c.Effector)
}

func TestEffectorBackwardsCompatibleJSON(t *testing.T) {
	// A collector-only config encodes without any of the new keys.
	raw, err := CanonicalJSON(classifyBase())
	require.NoError(t, err)
	for _, k := range []string{"effector", "type", "actions", "reconcile_interval", "max_concurrency", "overridable_action_config_flags"} {
		assert.NotContains(t, string(raw), `"`+k+`"`)
	}
	rc, err := json.Marshal(RemoteConfig{}.Normalize(true))
	require.NoError(t, err)
	assert.NotContains(t, string(rc), "overridable_action_config_flags")
}

func TestEffectorCloneIsDeep(t *testing.T) {
	c := effectorExample(t)
	cp := c.clone()
	cp.Effector.TLS.Cert = "/other.crt"
	cp.Effector.PublicURL = "https://other"
	assert.Equal(t, "/tls/tls.crt", c.Effector.TLS.Cert)
	assert.Equal(t, "https://agent-platform.acme.internal", c.Effector.PublicURL)
	setAction(&cp, "slack", "notify-person", func(a *Action) {
		a.Targets.Include[0] = "slack-user:x"
		a.Config["template"] = "short"
	})
	assert.Equal(t, "slack-user:*", c.Plugins["slack"].Actions["notify-person"].Targets.Include[0])
	assert.Equal(t, "detailed", c.Plugins["slack"].Actions["notify-person"].Config["template"])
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
		{"collector with actions", func(c *Config) {
			c.Plugins["github-settings"].Actions = map[string]Action{"x": {Effect: "notify", Targets: ActionTargets{Include: []string{"s:x"}}}}
		}, "/plugins/github-settings/actions", FieldCodeInvalidValue},
		{"collector with on_stale", func(c *Config) { c.Plugins["github-settings"].OnStale = "keep" }, "/plugins/github-settings/on_stale", FieldCodeInvalidValue},
		{"collector with max_concurrency", func(c *Config) { c.Plugins["github-settings"].MaxConcurrency = 2 }, "/plugins/github-settings/max_concurrency", FieldCodeInvalidValue},
		{"effector with schedule", func(c *Config) { c.Plugins["slack"].Schedule = strPtr("* * * * *") }, "/plugins/slack/schedule", FieldCodeInvalidValue},
		{"effector with policies", func(c *Config) { c.Plugins["slack"].Policies = []string{"x"} }, "/plugins/slack/policies", FieldCodeInvalidValue},
		{"effector with policy_data", func(c *Config) { c.Plugins["slack"].PolicyData = map[string]any{"a": 1} }, "/plugins/slack/policy_data", FieldCodeInvalidValue},
		{"effector with policy_behavior", func(c *Config) { c.Plugins["slack"].PolicyBehavior = map[string][]string{"a": {"b"}} }, "/plugins/slack/policy_behavior", FieldCodeInvalidValue},
		{"effector without actions", func(c *Config) { c.Plugins["slack"].Actions = nil }, "/plugins/slack/actions", FieldCodeRequired},
		{"bad plugin duration", func(c *Config) { c.Plugins["slack"].ReconcileInterval = "soon" }, "/plugins/slack/reconcile_interval", FieldCodeDuration},
		{"zero duration", func(c *Config) { c.Plugins["slack"].ApplyTimeout = "0s" }, "/plugins/slack/apply_timeout", FieldCodeDuration},
		{"bad reconcile_timeout", func(c *Config) { c.Plugins["slack"].ReconcileTimeout = "-1m" }, "/plugins/slack/reconcile_timeout", FieldCodeDuration},
		{"bad plugin on_stale", func(c *Config) { c.Plugins["slack"].OnStale = "open" }, "/plugins/slack/on_stale", FieldCodeInvalidValue},
		{"negative max_concurrency", func(c *Config) { c.Plugins["slack"].MaxConcurrency = -1 }, "/plugins/slack/max_concurrency", FieldCodeInvalidValue},
		{"bad action name", func(c *Config) {
			c.Plugins["slack"].Actions["Notify.All"] = c.Plugins["slack"].Actions["notify-person"]
		}, "/plugins/slack/actions/Notify.All", FieldCodePattern},
		{"duplicate action name", func(c *Config) {
			c.Plugins["github-checks"].Actions["notify-person"] = c.Plugins["github-checks"].Actions["block-prs"]
		}, "/plugins/slack/actions/notify-person", FieldCodeInvalidValue},
		{"missing effect", func(c *Config) { setAction(c, "slack", "notify-person", func(a *Action) { a.Effect = "" }) }, "/plugins/slack/actions/notify-person/effect", FieldCodeRequired},
		{"bad effect", func(c *Config) { setAction(c, "slack", "notify-person", func(a *Action) { a.Effect = "Notify" }) }, "/plugins/slack/actions/notify-person/effect", FieldCodePattern},
		{"no include", func(c *Config) { setAction(c, "slack", "notify-person", func(a *Action) { a.Targets.Include = nil }) }, "/plugins/slack/actions/notify-person/targets/include", FieldCodeRequired},
		{"bad include", func(c *Config) {
			setAction(c, "slack", "notify-person", func(a *Action) { a.Targets.Include = []string{"slack-user:*", "Slack:x"} })
		}, "/plugins/slack/actions/notify-person/targets/include/1", FieldCodePattern},
		{"bad exclude", func(c *Config) {
			setAction(c, "slack", "notify-person", func(a *Action) { a.Targets.Exclude = []string{"*:x"} })
		}, "/plugins/slack/actions/notify-person/targets/exclude/0", FieldCodePattern},
		{"bad rule kind", func(c *Config) {
			setAction(c, "slack", "notify-person", func(a *Action) { a.RuleKinds = []string{"state", "edge"} })
		}, "/plugins/slack/actions/notify-person/rule_kinds/1", FieldCodeInvalidValue},
		{"duplicate rule kind", func(c *Config) {
			setAction(c, "slack", "notify-person", func(a *Action) { a.RuleKinds = []string{"state", "state"} })
		}, "/plugins/slack/actions/notify-person/rule_kinds/1", FieldCodeInvalidValue},
		{"bad on_clear", func(c *Config) { setAction(c, "slack", "notify-person", func(a *Action) { a.OnClear = "undo" }) }, "/plugins/slack/actions/notify-person/on_clear", FieldCodeInvalidValue},
		{"bad action on_stale", func(c *Config) { setAction(c, "slack", "notify-person", func(a *Action) { a.OnStale = "close" }) }, "/plugins/slack/actions/notify-person/on_stale", FieldCodeInvalidValue},
		{"bad action targets_refresh", func(c *Config) { setAction(c, "slack", "notify-person", func(a *Action) { a.TargetsRefresh = "1" }) }, "/plugins/slack/actions/notify-person/targets_refresh", FieldCodeDuration},
		{"env outside action config", func(c *Config) {
			setAction(c, "slack", "notify-person", func(a *Action) { a.Description = "${env:X}" })
		}, "/plugins/slack/actions/notify-person/description", FieldCodeEnvLocation},
		{"forbidden env in action config", func(c *Config) {
			setAction(c, "slack", "notify-person", func(a *Action) { a.Config["nested"] = map[string]any{"k": "${env:CCF_API_AUTH_CLIENT_SECRET}"} })
		}, "/plugins/slack/actions/notify-person/config/nested/k", FieldCodeForbiddenEnv},
		{"bad locked param", func(c *Config) {
			setAction(c, "slack", "notify-platform", func(a *Action) { a.Params.Locked = []string{"layout", "on..text"} })
		}, "/plugins/slack/actions/notify-platform/params/locked/1", FieldCodeInvalidValue},
		{"duplicate locked param", func(c *Config) {
			setAction(c, "slack", "notify-platform", func(a *Action) { a.Params.Locked = []string{"layout", "layout"} })
		}, "/plugins/slack/actions/notify-platform/params/locked/1", FieldCodeInvalidValue},
		{"env in params defaults", func(c *Config) {
			setAction(c, "slack", "notify-platform", func(a *Action) { a.Params.Defaults["layout"] = "${env:LAYOUT}" })
		}, "/plugins/slack/actions/notify-platform/params/defaults/layout", FieldCodeEnvLocation},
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
		{"defaults reconcile_interval under the minimum", func(c *Config) { c.Effector.Defaults.ReconcileInterval = "59s" }, "/effector/defaults/reconcile_interval", FieldCodeInvalidValue},
		{"plugin reconcile_interval under the minimum", func(c *Config) { c.Plugins["slack"].ReconcileInterval = "30s" }, "/plugins/slack/reconcile_interval", FieldCodeInvalidValue},
		{"bad defaults targets_refresh", func(c *Config) { c.Effector.Defaults.TargetsRefresh = "x" }, "/effector/defaults/targets_refresh", FieldCodeDuration},
		{"action config flag with two segments", func(c *Config) {
			c.RemoteConfig.OverridableActionConfigFlags = []string{"slack:template"}
		}, "/remote_config/overridable_action_config_flags/0", FieldCodePattern},
		{"action config flag bad glob", func(c *Config) {
			c.RemoteConfig.OverridableActionConfigFlags = []string{"slack:[:template"}
		}, "/remote_config/overridable_action_config_flags/0", FieldCodePattern},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := effectorExample(t)
			tt.mutate(&c)
			requireFieldError(t, c.Validate(), tt.path, tt.code)
		})
	}
}

// TestEffectorValidateOnStaleKeepOnly: phase 1 implements only on_stale=keep. The designed
// fail-open and fail-closed values are rejected everywhere on_stale is accepted, with a
// message that says they are not supported yet.
func TestEffectorValidateOnStaleKeepOnly(t *testing.T) {
	for _, v := range []string{"fail-open", "fail-closed"} {
		mutations := []struct {
			path   string
			mutate func(c *Config)
		}{
			{"/effector/defaults/on_stale", func(c *Config) { c.Effector.Defaults.OnStale = v }},
			{"/plugins/slack/on_stale", func(c *Config) { c.Plugins["slack"].OnStale = v }},
			{"/plugins/slack/actions/notify-person/on_stale", func(c *Config) {
				setAction(c, "slack", "notify-person", func(a *Action) { a.OnStale = v })
			}},
		}
		for _, m := range mutations {
			t.Run(v+m.path, func(t *testing.T) {
				c := effectorExample(t)
				m.mutate(&c)
				fe := requireFieldError(t, c.Validate(), m.path, FieldCodeInvalidValue)
				assert.Contains(t, fe.Message, "not supported yet")
				assert.Contains(t, fe.Message, "only keep")
			})
		}
		for _, o := range []struct{ overlay, path string }{
			{`{"plugins": {"slack": {"on_stale": "` + v + `"}}}`, "/plugins/slack/on_stale"},
			{`{"plugins": {"slack": {"actions": {"a": {"on_stale": "` + v + `"}}}}}`, "/plugins/slack/actions/a/on_stale"},
		} {
			t.Run(v+" overlay "+o.path, func(t *testing.T) {
				fe := requireFieldError(t, ValidateOverlay(json.RawMessage(o.overlay)), o.path, FieldCodeInvalidValue)
				assert.Contains(t, fe.Message, "not supported yet")
			})
		}
	}
	assert.Equal(t, []string{OnStaleKeep}, OnStaleValues)
}

func setAction(c *Config, plugin, action string, fn func(*Action)) {
	a := c.Plugins[plugin].Actions[action]
	fn(&a)
	c.Plugins[plugin].Actions[action] = a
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
		`{"plugins": {"slack": {"type": "effector", "reconcile_interval": "5m", "targets_refresh": "1h", "on_stale": "keep", "apply_timeout": "30s", "reconcile_timeout": "5m", "max_concurrency": 2}}}`,
		`{"plugins": {"slack": {"actions": {"notify-person": {"description": "d", "effect": "notify", "targets": {"include": ["slack-user:*"], "exclude": null}, "rule_kinds": ["state"], "on_clear": "none", "on_stale": "keep", "targets_refresh": "5m", "publish_targets": false, "config": {"template": "${env:TPL}", "nested": {"list": ["${env:A}"]}}}}}}}`,
		`{"plugins": {"slack": {"actions": {"notify-person": null}}}}`,
		`{"plugins": {"slack": {"actions": {"notify-person": {"params": {"defaults": {"layout": "short", "on": {"repeated": {"text": "t"}}}, "locked": ["*", "on.repeated.text"]}}}}}}`,
		`{"plugins": {"slack": {"actions": {"notify-person": {"params": {"defaults": null, "locked": null}}}}}}`,
		`{"plugins": {"slack": {"actions": {"notify-person": {"params": null}}}}}`,
		`{"plugins": {"slack": {"type": null, "actions": null, "max_concurrency": null}}}`,
		`{"plugins": {"slack": {"reconcile_interval": "1m"}}}`,
	}
	for _, o := range ok {
		assert.NoError(t, ValidateOverlay(json.RawMessage(o)), o)
	}
	fe := requireFieldError(t, ValidateOverlay(json.RawMessage(`{"plugins": {"slack": {"reconcile_interval": "30s"}}}`)),
		"/plugins/slack/reconcile_interval", FieldCodeInvalidValue)
	assert.Equal(t, "30s is under the minimum of 1m0s: every Reconcile sends the plugin every effect it holds", fe.Message)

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
		{`{"plugins": {"slack": {"reconcile_interval": "59s"}}}`, "/plugins/slack/reconcile_interval", FieldCodeInvalidValue},
		{`{"plugins": {"slack": {"on_stale": "x"}}}`, "/plugins/slack/on_stale", FieldCodeInvalidValue},
		{`{"plugins": {"slack": {"actions": []}}}`, "/plugins/slack/actions", FieldCodeInvalidType},
		{`{"plugins": {"slack": {"actions": {"Bad": {}}}}}`, "/plugins/slack/actions/Bad", FieldCodePattern},
		{`{"plugins": {"slack": {"actions": {"a": {"unknown": 1}}}}}`, "/plugins/slack/actions/a/unknown", FieldCodeUnknownField},
		{`{"plugins": {"slack": {"actions": {"a": {"effect": "Notify"}}}}}`, "/plugins/slack/actions/a/effect", FieldCodePattern},
		{`{"plugins": {"slack": {"actions": {"a": {"targets": {"include": ["bad"]}}}}}}`, "/plugins/slack/actions/a/targets/include/0", FieldCodePattern},
		{`{"plugins": {"slack": {"actions": {"a": {"targets": {"only": []}}}}}}`, "/plugins/slack/actions/a/targets/only", FieldCodeUnknownField},
		{`{"plugins": {"slack": {"actions": {"a": {"rule_kinds": ["x"]}}}}}`, "/plugins/slack/actions/a/rule_kinds/0", FieldCodeInvalidValue},
		{`{"plugins": {"slack": {"actions": {"a": {"on_clear": "undo"}}}}}`, "/plugins/slack/actions/a/on_clear", FieldCodeInvalidValue},
		{`{"plugins": {"slack": {"actions": {"a": {"publish_targets": "yes"}}}}}`, "/plugins/slack/actions/a/publish_targets", FieldCodeInvalidType},
		{`{"plugins": {"slack": {"actions": {"a": {"config": "x"}}}}}`, "/plugins/slack/actions/a/config", FieldCodeInvalidType},
		{`{"plugins": {"slack": {"actions": {"a": {"description": "${env:X}"}}}}}`, "/plugins/slack/actions/a/description", FieldCodeEnvLocation},
		{`{"plugins": {"slack": {"actions": {"a": {"config": {"k": ["${env:CCF_API_AUTH_CLIENT_ID}"]}}}}}}`, "/plugins/slack/actions/a/config/k/0", FieldCodeForbiddenEnv},
		{`{"plugins": {"slack": {"actions": {"a": {"config": {"k": "••••"}}}}}}`, "/plugins/slack/actions/a/config/k", FieldCodeMaskedValue},
		{`{"plugins": {"slack": {"actions": {"a": {"params": "x"}}}}}`, "/plugins/slack/actions/a/params", FieldCodeInvalidType},
		{`{"plugins": {"slack": {"actions": {"a": {"params": {"lock": []}}}}}}`, "/plugins/slack/actions/a/params/lock", FieldCodeUnknownField},
		{`{"plugins": {"slack": {"actions": {"a": {"params": {"defaults": []}}}}}}`, "/plugins/slack/actions/a/params/defaults", FieldCodeInvalidType},
		{`{"plugins": {"slack": {"actions": {"a": {"params": {"locked": "*"}}}}}}`, "/plugins/slack/actions/a/params/locked", FieldCodeInvalidType},
		{`{"plugins": {"slack": {"actions": {"a": {"params": {"locked": ["a.", "b"]}}}}}}`, "/plugins/slack/actions/a/params/locked/0", FieldCodeInvalidValue},
		{`{"plugins": {"slack": {"actions": {"a": {"params": {"locked": ["b", "b"]}}}}}}`, "/plugins/slack/actions/a/params/locked/1", FieldCodeInvalidValue},
		{`{"plugins": {"slack": {"actions": {"a": {"params": {"defaults": {"text": "${env:X}"}}}}}}}`, "/plugins/slack/actions/a/params/defaults/text", FieldCodeEnvLocation},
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

	eff, err = Merge(base, json.RawMessage(`{"plugins": {"slack": {"actions": {"notify-person": {"config": {"template": "short"}}}}}}`))
	require.NoError(t, err)
	a := eff.Plugins["slack"].Actions["notify-person"]
	assert.Equal(t, "short", a.Config["template"])
	assert.Equal(t, []string{"slack-user:*"}, a.Targets.Include, "merge keeps fields the overlay doesn't mention")
}

func TestMatchOverridableActionConfigFlag(t *testing.T) {
	tests := []struct {
		flags               []string
		plugin, action, key string
		want                bool
	}{
		{[]string{"slack:notify-person:template"}, "slack", "notify-person", "template", true},
		{[]string{"slack:notify-person:template"}, "slack", "notify-person", "channel", false},
		{[]string{"slack:notify-person:template"}, "slack", "notify-platform", "template", false},
		{[]string{"slack:notify-*:template"}, "slack", "notify-platform", "template", true},
		{[]string{"slack:*:*"}, "slack", "any", "key", true},
		{[]string{"slack:*:*"}, "github-checks", "any", "key", false},
		{[]string{"*:*:template"}, "github-checks", "block-prs", "template", true},
		// Entries that are not three segments never match: no accidental opt-in.
		{[]string{"*"}, "slack", "notify-person", "template", false},
		{[]string{"slack:*"}, "slack", "notify-person", "template", false},
		{[]string{"slack:notify-person:"}, "slack", "notify-person", "template", false},
		// '*' does not cross segments.
		{[]string{"*:template"}, "slack", "notify-person", "template", false},
		// A key may contain ':'.
		{[]string{"slack:a:url:path"}, "slack", "a", "url:path", true},
		// Case-sensitive.
		{[]string{"slack:a:Template"}, "slack", "a", "template", false},
		{[]string{"slack:[:k"}, "slack", "[", "k", false},
		{nil, "slack", "a", "k", false},
	}
	for _, tt := range tests {
		got := MatchOverridableActionConfigFlag(RemoteConfig{OverridableActionConfigFlags: tt.flags}, tt.plugin, tt.action, tt.key)
		assert.Equal(t, tt.want, got, "%v %s:%s:%s", tt.flags, tt.plugin, tt.action, tt.key)
	}
	// Existing overridable_config_flags never apply to action config.
	rc := RemoteConfig{OverridableConfigFlags: []string{"*", "slack:*"}}
	assert.False(t, MatchOverridableActionConfigFlag(rc, "slack", "a", "template"))
}

// classifyEffector classifies an overlay over the effector example and returns the changes
// under the given pointer prefix.
func classifyEffector(t *testing.T, base Config, overlay string, rc RemoteConfig) []Change {
	t.Helper()
	changes, err := Classify(base, json.RawMessage(overlay), rc)
	require.NoError(t, err)
	return changes
}

func TestClassifyEffector(t *testing.T) {
	const slack = "/plugins/slack"
	const np = slack + "/actions/notify-platform"
	tests := []struct {
		name    string
		overlay string
		rc      func(*RemoteConfig)
		want    []Change
	}{
		{"effector block", `{"effector": {"listen": ":1"}}`, nil,
			[]Change{{Path: "/effector", Safety: Forbidden, Reason: ChangeReasonLockedKey}}},
		{"new effector plugin", `{"plugins": {"jira": {"type": "effector", "source": "` + srcJira + `", "actions": {"open-ticket": {"effect": "ticket", "targets": {"include": ["jira-project:*"]}}}}}}`, nil,
			[]Change{
				{Path: "/plugins/jira/actions/open-ticket", Safety: Forbidden, Reason: ChangeReasonWidensEffector},
				{Path: "/plugins/jira/source", Safety: Safe, Reason: ChangeReasonTrustedSource, Value: srcJira},
				{Path: "/plugins/jira/type", Safety: Forbidden, Reason: ChangeReasonPluginType, Value: "effector"},
			}},
		{"collector to effector", `{"plugins": {"github-settings": {"type": "effector"}}}`, nil,
			[]Change{{Path: "/plugins/github-settings/type", Safety: Forbidden, Reason: ChangeReasonPluginType, Value: "effector"}}},
		{"effector to collector", `{"plugins": {"slack": {"type": "collector"}}}`, nil,
			[]Change{{Path: slack + "/type", Safety: Forbidden, Reason: ChangeReasonPluginType, Value: "collector"}}},
		{"explicit collector type is no change", `{"plugins": {"github-settings": {"type": "collector"}}}`, nil, nil},
		{"add action", `{"plugins": {"slack": {"actions": {"notify-all": {"effect": "notify", "targets": {"include": ["slack-channel:*"]}}}}}}`, nil,
			[]Change{{Path: slack + "/actions/notify-all", Safety: Forbidden, Reason: ChangeReasonWidensEffector}}},
		{"remove action", `{"plugins": {"slack": {"actions": {"notify-person": null}}}}`, nil,
			[]Change{{Path: slack + "/actions/notify-person", Safety: Safe, Reason: ChangeReasonReducesScope}}},
		{"add include", `{"plugins": {"slack": {"actions": {"notify-platform": {"targets": {"include": ["slack-channel:#platform", "slack-channel:#platform-*", "slack-channel:*"]}}}}}}`, nil,
			[]Change{{Path: np + "/targets/include", Safety: Forbidden, Reason: ChangeReasonWidensEffector, Value: "slack-channel:*"}}},
		{"remove include", `{"plugins": {"slack": {"actions": {"notify-platform": {"targets": {"include": ["slack-channel:#platform"]}}}}}}`, nil,
			[]Change{{Path: np + "/targets/include", Safety: Safe, Reason: ChangeReasonReducesScope, Value: "slack-channel:#platform-*"}}},
		{"remove exclude", `{"plugins": {"slack": {"actions": {"notify-platform": {"targets": {"exclude": null}}}}}}`, nil,
			[]Change{{Path: np + "/targets/exclude", Safety: Forbidden, Reason: ChangeReasonWidensEffector, Value: "slack-channel:#platform-exec"}}},
		{"add exclude", `{"plugins": {"slack": {"actions": {"notify-platform": {"targets": {"exclude": ["slack-channel:#platform-exec", "slack-channel:#platform-hr"]}}}}}}`, nil,
			[]Change{{Path: np + "/targets/exclude", Safety: Safe, Reason: ChangeReasonReducesScope, Value: "slack-channel:#platform-hr"}}},
		{"change effect", `{"plugins": {"slack": {"actions": {"notify-platform": {"effect": "block"}}}}}`, nil,
			[]Change{{Path: np + "/effect", Safety: Forbidden, Reason: ChangeReasonWidensEffector, Value: "block"}}},
		{"publish_targets on", `{"plugins": {"slack": {"actions": {"notify-person": {"publish_targets": true}}}}}`, nil,
			[]Change{{Path: slack + "/actions/notify-person/publish_targets", Safety: Forbidden, Reason: ChangeReasonWidensEffector}}},
		{"publish_targets off", `{"plugins": {"slack": {"actions": {"notify-platform": {"publish_targets": false}}}}}`, nil,
			[]Change{{Path: np + "/publish_targets", Safety: Safe, Reason: ChangeReasonReducesScope}}},
		{"narrow rule kinds", `{"plugins": {"slack": {"actions": {"notify-platform": {"rule_kinds": ["state"]}}}}}`, nil,
			[]Change{{Path: np + "/rule_kinds", Safety: Safe, Reason: ChangeReasonReducesScope}}},
		{"on_clear", `{"plugins": {"slack": {"actions": {"notify-platform": {"on_clear": "none"}}}}}`, nil,
			[]Change{{Path: np + "/on_clear", Safety: Unsafe, Reason: ChangeReasonEffectorBehavior}}},
		{"action on_stale", `{"plugins": {"slack": {"actions": {"notify-platform": {"on_stale": "keep"}}}}}`, nil,
			[]Change{{Path: np + "/on_stale", Safety: Unsafe, Reason: ChangeReasonEffectorBehavior}}},
		{"plugin on_stale", `{"plugins": {"slack": {"on_stale": "keep"}}}`, nil,
			[]Change{{Path: slack + "/on_stale", Safety: Unsafe, Reason: ChangeReasonEffectorBehavior}}},
		{"safe data", `{"plugins": {"slack": {"reconcile_interval": "1m", "targets_refresh": "1h", "apply_timeout": "10s", "reconcile_timeout": "1m", "max_concurrency": 8, "actions": {"notify-platform": {"description": "new", "targets_refresh": "2h"}}}}}`, nil,
			[]Change{
				{Path: np + "/description", Safety: Safe, Reason: ChangeReasonDataOnly},
				{Path: np + "/targets_refresh", Safety: Safe, Reason: ChangeReasonDataOnly},
				{Path: slack + "/apply_timeout", Safety: Safe, Reason: ChangeReasonDataOnly},
				{Path: slack + "/max_concurrency", Safety: Safe, Reason: ChangeReasonDataOnly},
				{Path: slack + "/reconcile_interval", Safety: Safe, Reason: ChangeReasonDataOnly},
				{Path: slack + "/reconcile_timeout", Safety: Safe, Reason: ChangeReasonDataOnly},
				{Path: slack + "/targets_refresh", Safety: Safe, Reason: ChangeReasonDataOnly},
			}},
		{"action config not overridable", `{"plugins": {"slack": {"actions": {"notify-platform": {"config": {"template": "long"}}}}}}`, nil,
			[]Change{{Path: np + "/config/template", Safety: Unsafe, Reason: ChangeReasonActionConfigNotOverridable}}},
		{"action config not overridable via plugin flags", `{"plugins": {"slack": {"actions": {"notify-platform": {"config": {"template": "long"}}}}}}`,
			func(rc *RemoteConfig) { rc.OverridableConfigFlags = []string{"*", "slack:*"} },
			[]Change{{Path: np + "/config/template", Safety: Unsafe, Reason: ChangeReasonActionConfigNotOverridable}}},
		{"action config overridable", `{"plugins": {"slack": {"actions": {"notify-platform": {"config": {"template": "long", "max_lines": null}}}}}}`,
			func(rc *RemoteConfig) { rc.OverridableActionConfigFlags = []string{"slack:notify-*:template"} },
			[]Change{
				{Path: np + "/config/max_lines", Safety: Unsafe, Reason: ChangeReasonActionConfigNotOverridable},
				{Path: np + "/config/template", Safety: Safe, Reason: ChangeReasonOverridableActionConfigFlag},
			}},
		{"action config new env", `{"plugins": {"slack": {"actions": {"notify-platform": {"config": {"template": {"body": "${env:TPL}"}}}}}}}`,
			func(rc *RemoteConfig) { rc.OverridableActionConfigFlags = []string{"slack:*:*"} },
			[]Change{{Path: np + "/config/template", Safety: Unsafe, Reason: ChangeReasonNewEnvReference, Value: "TPL"}}},
		{"action config forbidden env", `{"plugins": {"slack": {"actions": {"notify-platform": {"config": {"template": "${env:CCF_API_AUTH_CLIENT_SECRET}"}}}}}}`,
			func(rc *RemoteConfig) { rc.OverridableActionConfigFlags = []string{"slack:*:*"} },
			[]Change{{Path: np + "/config/template", Safety: Forbidden, Reason: ChangeReasonForbiddenEnvReference, Value: "CCF_API_AUTH_CLIENT_SECRET"}}},
		{"disable effector plugin", `{"plugins": {"slack": {"enabled": false}}}`, nil,
			[]Change{{Path: slack + "/enabled", Safety: Safe, Reason: ChangeReasonDataOnly}}},
		{"remove effector plugin", `{"plugins": {"slack": null}}`, nil,
			[]Change{{Path: slack, Safety: Safe, Reason: ChangeReasonReducesScope}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rc := testRC(ModeApplyAll)
			if tt.rc != nil {
				tt.rc(&rc)
			}
			got := classifyEffector(t, effectorExample(t), tt.overlay, rc)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestClassifyEffectorRuleKinds(t *testing.T) {
	base := effectorExample(t)
	setAction(&base, "slack", "notify-platform", func(a *Action) { a.RuleKinds = []string{"state"} })
	const np = "/plugins/slack/actions/notify-platform"
	got := classifyEffector(t, base, `{"plugins": {"slack": {"actions": {"notify-platform": {"rule_kinds": ["state", "event"]}}}}}`, testRC(ModeApplyAll))
	assert.Equal(t, []Change{{Path: np + "/rule_kinds", Safety: Forbidden, Reason: ChangeReasonWidensEffector, Value: "event"}}, got)
	got = classifyEffector(t, base, `{"plugins": {"slack": {"actions": {"notify-platform": {"rule_kinds": null}}}}}`, testRC(ModeApplyAll))
	assert.Equal(t, []Change{{Path: np + "/rule_kinds", Safety: Forbidden, Reason: ChangeReasonWidensEffector}}, got)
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
	changes := classifyEffector(t, effectorExample(t), `{"plugins": {"slack": {"actions": {"notify-person": {"targets": {"include": ["slack-user:*", "slack-channel:*"]}}}}}}`, testRC(ModeApplyAll))
	ok, reason := WillApply(testRC(ModeApplyAll), changes)
	assert.False(t, ok)
	assert.Equal(t, ReasonForbiddenChanges, reason)

	// Narrowing applies on apply_safe.
	changes = classifyEffector(t, effectorExample(t), `{"plugins": {"slack": {"actions": {"notify-person": null}}}}`, testRC(ModeApplySafe))
	ok, _ = WillApply(testRC(ModeApplySafe), changes)
	assert.True(t, ok)

	// on_clear is unsafe: apply_all only.
	changes = classifyEffector(t, effectorExample(t), `{"plugins": {"slack": {"actions": {"notify-person": {"on_clear": "none"}}}}}`, testRC(ModeApplySafe))
	ok, reason = WillApply(testRC(ModeApplySafe), changes)
	assert.False(t, ok)
	assert.Equal(t, ReasonUnsafeChanges, reason)
	ok, _ = WillApply(testRC(ModeApplyAll), changes)
	assert.True(t, ok)
}

func TestEffectorRedact(t *testing.T) {
	c := effectorExample(t)
	setAction(&c, "slack", "notify-person", func(a *Action) {
		a.Config["webhook_token"] = "plain-secret"
		a.Config["nested"] = map[string]any{"password": "p", "url": "https://u:p@host/x", "keep": "visible", "ref": "${env:SLACK_TOKEN}"}
		a.Config["hook"] = "https://hooks.slack.com/services/" + strings.Repeat("A", 44)
	})
	c.Effector.PublicURL = "https://user:pw@agent.example"

	r := Redact(c)
	cfg := r.Plugins["slack"].Actions["notify-person"].Config
	assert.Equal(t, MaskedValue, cfg["webhook_token"])
	assert.Equal(t, MaskedValue, cfg["hook"])
	nested := cfg["nested"].(map[string]any)
	assert.Equal(t, MaskedValue, nested["password"])
	assert.Equal(t, MaskedValue, nested["url"])
	assert.Equal(t, "visible", nested["keep"])
	assert.Equal(t, "${env:SLACK_TOKEN}", nested["ref"])
	assert.Equal(t, "detailed", cfg["template"])
	assert.Equal(t, MaskedValue, r.Effector.PublicURL)
	assert.Equal(t, "https://agent-platform.acme.internal", Redact(effectorExample(t)).Effector.PublicURL, "a public_url without a secret is kept")
	// The input is untouched.
	assert.Equal(t, "plain-secret", c.Plugins["slack"].Actions["notify-person"].Config["webhook_token"])

	// Masked pointers reach action config.
	r = Redact(c, WithMaskedPointers(Pointer("plugins", "slack", "actions", "notify-person", "config", "template")))
	assert.Equal(t, MaskedValue, r.Plugins["slack"].Actions["notify-person"].Config["template"])

	// Digest changes with action config and ignores secrets' values.
	d1 := Digest(c)
	c2 := effectorExample(t)
	setAction(&c2, "slack", "notify-person", func(a *Action) { a.Config["template"] = "short" })
	assert.NotEqual(t, d1, Digest(c2))
	c3 := effectorExample(t)
	setAction(&c3, "slack", "notify-person", func(a *Action) { a.Config["webhook_token"] = "one" })
	c4 := effectorExample(t)
	setAction(&c4, "slack", "notify-person", func(a *Action) { a.Config["webhook_token"] = "two" })
	assert.Equal(t, Digest(c3), Digest(c4))

	// RedactDocument applies the same rules to a raw document, and is a no-op on Redact's output.
	raw, err := json.Marshal(c)
	require.NoError(t, err)
	out, changed, err := RedactDocument(raw)
	require.NoError(t, err)
	assert.True(t, changed)
	var doc map[string]any
	require.NoError(t, json.Unmarshal(out, &doc))
	dcfg := doc["plugins"].(map[string]any)["slack"].(map[string]any)["actions"].(map[string]any)["notify-person"].(map[string]any)["config"].(map[string]any)
	assert.Equal(t, MaskedValue, dcfg["webhook_token"])
	assert.Equal(t, MaskedValue, dcfg["nested"].(map[string]any)["password"])
	assert.Equal(t, MaskedValue, doc["effector"].(map[string]any)["public_url"])

	redacted, err := json.Marshal(Redact(c))
	require.NoError(t, err)
	_, changed, err = RedactDocument(redacted)
	require.NoError(t, err)
	assert.False(t, changed)
}

func TestEffectorResolveEnv(t *testing.T) {
	c := effectorExample(t)
	setAction(&c, "slack", "notify-person", func(a *Action) {
		a.Config["token"] = "Bearer ${env:SLACK_TOKEN}"
		a.Config["nested"] = map[string]any{"list": []any{"${env:CHANNEL}", json.Number("1"), true}}
	})
	env := map[string]string{"SLACK_TOKEN": "xoxb", "CHANNEL": "#x", "SLACK_BOT_TOKEN": "b", "GITHUB_TOKEN": "g", "GITHUB_APP_KEY": "k"}
	lookup := func(n string) (string, bool) { v, ok := env[n]; return v, ok }

	out, err := ResolveEnv(c, lookup)
	require.NoError(t, err)
	cfg := out.Plugins["slack"].Actions["notify-person"].Config
	assert.Equal(t, "Bearer xoxb", cfg["token"])
	assert.Equal(t, []any{"#x", json.Number("1"), true}, cfg["nested"].(map[string]any)["list"])
	assert.Equal(t, "b", out.Plugins["slack"].Config["bot_token"])
	// The input keeps its placeholders.
	assert.Equal(t, "Bearer ${env:SLACK_TOKEN}", c.Plugins["slack"].Actions["notify-person"].Config["token"])
	assert.Equal(t, "${env:CHANNEL}", c.Plugins["slack"].Actions["notify-person"].Config["nested"].(map[string]any)["list"].([]any)[0])

	delete(env, "CHANNEL")
	_, err = ResolveEnv(c, lookup)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrEnvMissing))
	assert.Contains(t, err.Error(), "/plugins/slack/actions/notify-person/config/nested/list/0")

	env["CHANNEL"] = "#x"
	setAction(&c, "slack", "notify-person", func(a *Action) { a.Config["x"] = "${env:CCF_API_AUTH_CLIENT_SECRET}" })
	_, err = ResolveEnv(c, lookup)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrEnvForbidden))
}

func TestEffectorActionParams(t *testing.T) {
	c := effectorExample(t)
	p := c.Plugins["slack"].Actions["notify-platform"].Params
	require.NotNil(t, p)
	assert.Equal(t, "short", p.Defaults["layout"])
	// Free-form defaults keep exact numbers.
	assert.Equal(t, json.Number("3"), p.Defaults["max-subjects"])
	assert.Equal(t, []string{"layout", "on.repeated.text"}, p.Locked)
	assert.Nil(t, c.Plugins["slack"].Actions["notify-person"].Params)

	// The clone is deep.
	cp := c.clone()
	cp.Plugins["slack"].Actions["notify-platform"].Params.Defaults["layout"] = "detailed"
	cp.Plugins["slack"].Actions["notify-platform"].Params.Locked[0] = "*"
	assert.Equal(t, "short", p.Defaults["layout"])
	assert.Equal(t, "layout", p.Locked[0])

	// Params are rule-facing (registered with the API): Redact keeps them.
	r := Redact(c)
	assert.Equal(t, p, r.Plugins["slack"].Actions["notify-platform"].Params)

	// Mis-cased keys are dropped.
	c, err := DecodeConfig([]byte(`{"plugins": {"p": {"source": "s", "type": "effector", "actions": {"a": {"Params": {"locked": ["x"]}, "params": {"Locked": ["y"], "defaults": {"K": 1}}}}}}}`))
	require.NoError(t, err)
	a := c.Plugins["p"].Actions["a"]
	require.NotNil(t, a.Params)
	assert.Empty(t, a.Params.Locked)
	assert.Equal(t, map[string]any{"K": json.Number("1")}, a.Params.Defaults, "parameter names are kept as written")
}

func TestClassifyEffectorActionParams(t *testing.T) {
	const np = "/plugins/slack/actions/notify-platform"
	tests := []struct {
		name    string
		overlay string
		want    []Change
	}{
		{"change a default", `{"plugins": {"slack": {"actions": {"notify-platform": {"params": {"defaults": {"layout": "detailed"}}}}}}}`,
			[]Change{{Path: np + "/params/defaults/layout", Safety: Unsafe, Reason: ChangeReasonActionParams}}},
		{"add a default", `{"plugins": {"slack": {"actions": {"notify-person": {"params": {"defaults": {"layout": "short"}}}}}}}`,
			[]Change{{Path: "/plugins/slack/actions/notify-person/params/defaults/layout", Safety: Unsafe, Reason: ChangeReasonActionParams}}},
		{"add a lock", `{"plugins": {"slack": {"actions": {"notify-platform": {"params": {"locked": ["layout", "on.repeated.text", "*"]}}}}}}`,
			[]Change{{Path: np + "/params/locked", Safety: Safe, Reason: ChangeReasonReducesScope, Value: "*"}}},
		{"remove a lock", `{"plugins": {"slack": {"actions": {"notify-platform": {"params": {"locked": ["layout"]}}}}}}`,
			[]Change{{Path: np + "/params/locked", Safety: Unsafe, Reason: ChangeReasonActionParams, Value: "on.repeated.text"}}},
		{"remove params", `{"plugins": {"slack": {"actions": {"notify-platform": {"params": null}}}}}`,
			[]Change{
				{Path: np + "/params/defaults/layout", Safety: Unsafe, Reason: ChangeReasonActionParams},
				{Path: np + "/params/defaults/max-subjects", Safety: Unsafe, Reason: ChangeReasonActionParams},
				{Path: np + "/params/locked", Safety: Unsafe, Reason: ChangeReasonActionParams, Value: "layout"},
				{Path: np + "/params/locked", Safety: Unsafe, Reason: ChangeReasonActionParams, Value: "on.repeated.text"},
			}},
		{"same params", `{"plugins": {"slack": {"actions": {"notify-platform": {"params": {"defaults": {"layout": "short", "max-subjects": 3}}}}}}}`, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := classifyEffector(t, effectorExample(t), tt.overlay, testRC(ModeApplyAll, func(rc *RemoteConfig) {
				rc.OverridableActionConfigFlags = []string{"*:*:*"}
			}))
			assert.Equal(t, tt.want, got)
		})
	}

	// Removing a lock is unsafe: apply_all only.
	changes := classifyEffector(t, effectorExample(t), `{"plugins": {"slack": {"actions": {"notify-platform": {"params": {"locked": null}}}}}}`, testRC(ModeApplySafe))
	ok, reason := WillApply(testRC(ModeApplySafe), changes)
	assert.False(t, ok)
	assert.Equal(t, ReasonUnsafeChanges, reason)
}
