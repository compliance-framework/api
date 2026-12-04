package agentconfig

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/compliance-framework/api/pkg/effector/targets"
)

// Effector validation (docs/effectors/lld/agent.md "Validation",
// docs/effectors/effector-interface.md "Plugin fields" and "Effector actions").

// effectorOnlyPluginFields are the plugin fields only an effector plugin may set.
var effectorOnlyPluginFields = []string{"reconcile_interval", "targets_refresh", "on_stale", "apply_timeout", "reconcile_timeout", "max_concurrency"}

// checkPositiveDuration returns "" when s is a Go duration > 0, else a message.
func checkPositiveDuration(s string) string {
	d, err := time.ParseDuration(strings.TrimSpace(s))
	if err != nil {
		return fmt.Sprintf("must be a duration such as 30s or 5m: %s", err.Error())
	}
	if d <= 0 {
		return "must be greater than zero"
	}
	return ""
}

func (ov *overlayValidator) duration(ptr, s string) {
	if strings.TrimSpace(s) == "" {
		return
	}
	if msg := checkPositiveDuration(s); msg != "" {
		ov.add(ptr, FieldCodeDuration, "%s", msg)
	}
}

func (ov *overlayValidator) enum(ptr, s string, values []string) {
	if s != "" && !slices.Contains(values, s) {
		ov.add(ptr, FieldCodeInvalidValue, "must be one of %s", strings.Join(values, ", "))
	}
}

func (ov *overlayValidator) pluginType(ptr, s string) {
	if s != "" && !slices.Contains(PluginTypes, s) {
		ov.add(ptr, FieldCodeInvalidValue, "must be collector or effector")
	}
}

// effectorPluginField applies O12 to one effector plugin field of an overlay (fv non-null).
func (ov *overlayValidator) effectorPluginField(ptr, key string, fv any) {
	switch key {
	case "type":
		if s, ok := ov.str(ptr, fv); ok {
			ov.pluginType(ptr, s)
		}
	case "reconcile_interval", "targets_refresh", "apply_timeout", "reconcile_timeout":
		if s, ok := ov.str(ptr, fv); ok {
			ov.duration(ptr, s)
		}
	case "on_stale":
		if s, ok := ov.str(ptr, fv); ok {
			ov.enum(ptr, s, OnStaleValues)
		}
	case "max_concurrency":
		if n, ok := ov.integer(ptr, fv); ok && n < 0 {
			ov.add(ptr, FieldCodeInvalidValue, "must not be negative")
		}
	}
}

// effectorPlugin checks one plugin's type and effector fields in a decoded config.
func (ov *overlayValidator) effectorPlugin(pptr string, p *Plugin) {
	ov.pluginType(pptr+"/type", p.Type)
	if !p.IsEffector() {
		for _, f := range p.setEffectorOnlyFields() {
			ov.add(pptr+"/"+f, FieldCodeInvalidValue, "%s is only allowed on effector plugins (type: effector)", f)
		}
		return
	}
	if p.Schedule != nil {
		ov.add(pptr+"/schedule", FieldCodeInvalidValue, "effector plugins are driven by effects and have no schedule")
	}
	if len(p.Policies) > 0 {
		ov.add(pptr+"/policies", FieldCodeInvalidValue, "effector plugins do not evaluate policies")
	}
	if len(p.PolicyData) > 0 {
		ov.add(pptr+"/policy_data", FieldCodeInvalidValue, "effector plugins do not evaluate policies")
	}
	if len(p.PolicyBehavior) > 0 {
		ov.add(pptr+"/policy_behavior", FieldCodeInvalidValue, "effector plugins do not evaluate policies")
	}
	ov.duration(pptr+"/reconcile_interval", p.ReconcileInterval)
	ov.duration(pptr+"/targets_refresh", p.TargetsRefresh)
	ov.duration(pptr+"/apply_timeout", p.ApplyTimeout)
	ov.duration(pptr+"/reconcile_timeout", p.ReconcileTimeout)
	ov.enum(pptr+"/on_stale", p.OnStale, OnStaleValues)
	if p.MaxConcurrency < 0 {
		ov.add(pptr+"/max_concurrency", FieldCodeInvalidValue, "must not be negative")
	}
}

// setEffectorOnlyFields returns the effector-only fields a plugin sets.
func (p *Plugin) setEffectorOnlyFields() []string {
	var out []string
	set := map[string]bool{
		"reconcile_interval": p.ReconcileInterval != "",
		"targets_refresh":    p.TargetsRefresh != "",
		"on_stale":           p.OnStale != "",
		"apply_timeout":      p.ApplyTimeout != "",
		"reconcile_timeout":  p.ReconcileTimeout != "",
		"max_concurrency":    p.MaxConcurrency != 0,
	}
	for _, f := range effectorOnlyPluginFields {
		if set[f] {
			out = append(out, f)
		}
	}
	return out
}

// HasEnabledEffectorPlugin reports whether any enabled plugin is an effector plugin.
func (c Config) HasEnabledEffectorPlugin() bool {
	for _, p := range c.Plugins {
		if p.IsEffector() && p.IsEnabled() {
			return true
		}
	}
	return false
}

// validateEffector checks the effector block, and that an enabled effector plugin has one
// and runs in daemon mode.
func (c Config) validateEffector() []FieldError {
	ov := &overlayValidator{}
	if c.HasEnabledEffectorPlugin() {
		if c.Effector == nil {
			ov.add("/effector", FieldCodeRequired, "the effector block is required when an effector plugin is enabled")
		}
		if !c.Daemon {
			ov.add("/daemon", FieldCodeInvalidValue, "daemon must be true when an effector plugin is enabled")
		}
	}
	ef := c.Effector
	if ef == nil {
		return ov.errs
	}
	if strings.TrimSpace(ef.Listen) == "" {
		ov.add("/effector/listen", FieldCodeRequired, "listen address is required")
	}
	if strings.TrimSpace(ef.PublicURL) == "" {
		ov.add("/effector/public_url", FieldCodeRequired, "public_url is required")
	} else if _, err := targets.NormalizeBaseURL(ef.PublicURL); err != nil {
		ov.add("/effector/public_url", FieldCodeInvalidValue, "%s", err.Error())
	}
	if ef.TLS != nil {
		if strings.TrimSpace(ef.TLS.Cert) == "" {
			ov.add("/effector/tls/cert", FieldCodeRequired, "tls.cert is required when tls is set")
		}
		if strings.TrimSpace(ef.TLS.Key) == "" {
			ov.add("/effector/tls/key", FieldCodeRequired, "tls.key is required when tls is set")
		}
	}
	ov.duration("/effector/stale_after", ef.StaleAfter)
	ov.enum("/effector/defaults/on_stale", ef.Defaults.OnStale, OnStaleValues)
	ov.duration("/effector/defaults/reconcile_interval", ef.Defaults.ReconcileInterval)
	ov.duration("/effector/defaults/targets_refresh", ef.Defaults.TargetsRefresh)
	return ov.errs
}
