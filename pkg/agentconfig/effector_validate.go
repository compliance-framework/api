package agentconfig

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/compliance-framework/api/pkg/effector/params"
	"github.com/compliance-framework/api/pkg/effector/targets"
)

// Effector validation (docs/effectors/lld/agent.md "Validation",
// docs/effectors/effector-interface.md "Plugin fields" and "Effector actions").

// effectorOnlyPluginFields are the plugin fields only an effector plugin may set.
var effectorOnlyPluginFields = []string{"actions", "reconcile_interval", "targets_refresh", "on_stale", "apply_timeout", "reconcile_timeout", "max_concurrency"}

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

// reconcileInterval is duration, refusing a value under MinReconcileInterval.
func (ov *overlayValidator) reconcileInterval(ptr, s string) {
	if strings.TrimSpace(s) == "" {
		return
	}
	if msg := checkPositiveDuration(s); msg != "" {
		ov.add(ptr, FieldCodeDuration, "%s", msg)
		return
	}
	if d, _ := time.ParseDuration(strings.TrimSpace(s)); d < MinReconcileInterval {
		ov.add(ptr, FieldCodeInvalidValue, "%s is under the minimum of %s: every Reconcile sends the plugin every effect it holds", d, MinReconcileInterval)
	}
}

func (ov *overlayValidator) enum(ptr, s string, values []string) {
	if s != "" && !slices.Contains(values, s) {
		ov.add(ptr, FieldCodeInvalidValue, "must be one of %s", strings.Join(values, ", "))
	}
}

// onStale accepts only the on_stale values implemented today. fail-open and fail-closed
// were designed but are not implemented: say so instead of a bare enum error.
func (ov *overlayValidator) onStale(ptr, s string) {
	switch {
	case s == "" || slices.Contains(OnStaleValues, s):
	case s == "fail-open" || s == "fail-closed":
		ov.add(ptr, FieldCodeInvalidValue, "on_stale %q is not supported yet: only %s is implemented", s, strings.Join(OnStaleValues, ", "))
	default:
		ov.add(ptr, FieldCodeInvalidValue, "must be one of %s", strings.Join(OnStaleValues, ", "))
	}
}

func (ov *overlayValidator) pluginType(ptr, s string) {
	if s != "" && !slices.Contains(PluginTypes, s) {
		ov.add(ptr, FieldCodeInvalidValue, "must be collector or effector")
	}
}

func (ov *overlayValidator) actionName(ptr, name string) {
	if !ActionNamePattern.MatchString(name) {
		ov.add(ptr, FieldCodePattern, "action name %q must match %s", name, ActionNamePattern.String())
	}
}

func (ov *overlayValidator) effect(ptr, s string) {
	if s != "" && !EffectPattern.MatchString(s) {
		ov.add(ptr, FieldCodePattern, "effect %q must be a lowercase slug matching %s", s, EffectPattern.String())
	}
}

func (ov *overlayValidator) targetPattern(ptr, s string) {
	if _, err := targets.ParsePattern(s); err != nil {
		ov.add(ptr, FieldCodePattern, "%s", err.Error())
	}
}

func (ov *overlayValidator) ruleKinds(ptr string, kinds []string) {
	for i, k := range kinds {
		kptr := appendPointer(ptr, strconv.Itoa(i))
		if !slices.Contains(RuleKinds, k) {
			ov.add(kptr, FieldCodeInvalidValue, "must be one of %s", strings.Join(RuleKinds, ", "))
		} else if slices.Index(kinds, k) != i {
			ov.add(kptr, FieldCodeInvalidValue, "duplicate rule kind %q", k)
		}
	}
}

// effectorPluginField applies O12 to one effector plugin field of an overlay (fv non-null).
func (ov *overlayValidator) effectorPluginField(ptr, key string, fv any) {
	switch key {
	case "type":
		if s, ok := ov.str(ptr, fv); ok {
			ov.pluginType(ptr, s)
		}
	case "actions":
		ov.overlayActions(ptr, fv)
	case "reconcile_interval":
		if s, ok := ov.str(ptr, fv); ok {
			ov.reconcileInterval(ptr, s)
		}
	case "targets_refresh", "apply_timeout", "reconcile_timeout":
		if s, ok := ov.str(ptr, fv); ok {
			ov.duration(ptr, s)
		}
	case "on_stale":
		if s, ok := ov.str(ptr, fv); ok {
			ov.onStale(ptr, s)
		}
	case "max_concurrency":
		if n, ok := ov.integer(ptr, fv); ok && n < 0 {
			ov.add(ptr, FieldCodeInvalidValue, "must not be negative")
		}
	}
}

// overlayActions strictly checks plugins.<p>.actions in an overlay. A null action deletes it.
func (ov *overlayValidator) overlayActions(ptr string, v any) {
	obj, ok := ov.object(ptr, v)
	if !ok {
		return
	}
	for _, name := range sortedKeys(obj) {
		aptr := appendPointer(ptr, name)
		val := obj[name]
		if val == nil {
			continue
		}
		ov.actionName(aptr, name)
		action, ok := ov.object(aptr, val)
		if !ok {
			continue
		}
		for _, key := range sortedKeys(action) {
			fv := action[key]
			fptr := appendPointer(aptr, key)
			if fv == nil {
				if slices.Contains(actionFields, key) {
					continue
				}
			}
			switch key {
			case "description":
				ov.str(fptr, fv)
			case "effect":
				if s, ok := ov.str(fptr, fv); ok {
					ov.effect(fptr, s)
				}
			case "targets":
				t, ok := ov.object(fptr, fv)
				if !ok {
					continue
				}
				for _, tk := range sortedKeys(t) {
					tptr := appendPointer(fptr, tk)
					switch tk {
					case "include", "exclude":
						patterns, _ := ov.stringArray(tptr, t[tk])
						for i, p := range patterns {
							ov.targetPattern(appendPointer(tptr, strconv.Itoa(i)), p)
						}
					default:
						ov.add(tptr, FieldCodeUnknownField, "unknown field %q", tk)
					}
				}
			case "rule_kinds":
				kinds, _ := ov.stringArray(fptr, fv)
				ov.ruleKinds(fptr, kinds)
			case "on_clear":
				if s, ok := ov.str(fptr, fv); ok {
					ov.enum(fptr, s, OnClearValues)
				}
			case "on_stale":
				if s, ok := ov.str(fptr, fv); ok {
					ov.onStale(fptr, s)
				}
			case "targets_refresh":
				if s, ok := ov.str(fptr, fv); ok {
					ov.duration(fptr, s)
				}
			case "publish_targets":
				ov.boolean(fptr, fv)
			case "config":
				ov.object(fptr, fv)
			case "params":
				ov.overlayActionParams(fptr, fv)
			default:
				ov.add(fptr, FieldCodeUnknownField, "unknown field %q", key)
			}
		}
	}
}

// overlayActionParams strictly checks plugins.<p>.actions.<a>.params in an overlay. A null
// member deletes it.
func (ov *overlayValidator) overlayActionParams(ptr string, v any) {
	obj, ok := ov.object(ptr, v)
	if !ok {
		return
	}
	for _, key := range sortedKeys(obj) {
		fv := obj[key]
		fptr := appendPointer(ptr, key)
		switch key {
		case "defaults":
			if fv != nil {
				ov.object(fptr, fv)
			}
		case "locked":
			if fv != nil {
				locked, _ := ov.stringArray(fptr, fv)
				ov.lockedParams(fptr, locked)
			}
		default:
			ov.add(fptr, FieldCodeUnknownField, "unknown field %q", key)
		}
	}
}

// lockedParams checks params.locked entries: "*" or a dotted path of non-empty segments, each
// listed once. Whether a path names a parameter of the plugin's schema is the agent's check.
func (ov *overlayValidator) lockedParams(ptr string, locked []string) {
	for i, l := range locked {
		lptr := appendPointer(ptr, strconv.Itoa(i))
		if !validLockedParam(l) {
			ov.add(lptr, FieldCodeInvalidValue, "must be %q or a dotted parameter path such as on.repeated.text", params.LockAll)
		} else if slices.Index(locked, l) != i {
			ov.add(lptr, FieldCodeInvalidValue, "duplicate locked parameter %q", l)
		}
	}
}

func validLockedParam(s string) bool {
	if s == params.LockAll {
		return true
	}
	for _, seg := range strings.Split(s, ".") {
		if seg == "" || strings.TrimSpace(seg) != seg {
			return false
		}
	}
	return true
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
	if len(p.Actions) == 0 {
		ov.add(pptr+"/actions", FieldCodeRequired, "an effector plugin needs at least one action")
	}
	ov.reconcileInterval(pptr+"/reconcile_interval", p.ReconcileInterval)
	ov.duration(pptr+"/targets_refresh", p.TargetsRefresh)
	ov.duration(pptr+"/apply_timeout", p.ApplyTimeout)
	ov.duration(pptr+"/reconcile_timeout", p.ReconcileTimeout)
	ov.onStale(pptr+"/on_stale", p.OnStale)
	if p.MaxConcurrency < 0 {
		ov.add(pptr+"/max_concurrency", FieldCodeInvalidValue, "must not be negative")
	}
	for _, name := range sortedKeys(p.Actions) {
		ov.action(appendPointer(pptr+"/actions", name), name, p.Actions[name])
	}
}

// setEffectorOnlyFields returns the effector-only fields a plugin sets.
func (p *Plugin) setEffectorOnlyFields() []string {
	var out []string
	set := map[string]bool{
		"actions":            len(p.Actions) > 0,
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

// action checks one effector action in a decoded config.
func (ov *overlayValidator) action(aptr, name string, a Action) {
	ov.actionName(aptr, name)
	if strings.TrimSpace(a.Effect) == "" {
		ov.add(aptr+"/effect", FieldCodeRequired, "effect is required")
	} else {
		ov.effect(aptr+"/effect", a.Effect)
	}
	if len(a.Targets.Include) == 0 {
		ov.add(aptr+"/targets/include", FieldCodeRequired, "at least one include pattern is required (targets are an allowlist)")
	}
	for i, p := range a.Targets.Include {
		ov.targetPattern(aptr+"/targets/include/"+strconv.Itoa(i), p)
	}
	for i, p := range a.Targets.Exclude {
		ov.targetPattern(aptr+"/targets/exclude/"+strconv.Itoa(i), p)
	}
	ov.ruleKinds(aptr+"/rule_kinds", a.RuleKinds)
	ov.enum(aptr+"/on_clear", a.OnClear, OnClearValues)
	ov.onStale(aptr+"/on_stale", a.OnStale)
	ov.duration(aptr+"/targets_refresh", a.TargetsRefresh)
	if a.Params != nil {
		ov.lockedParams(aptr+"/params/locked", a.Params.Locked)
	}
}

// uniqueActionNames reports action names used by more than one plugin.
func (ov *overlayValidator) uniqueActionNames(plugins map[string]*Plugin) {
	owner := map[string]string{}
	for _, pname := range sortedKeys(plugins) {
		p := plugins[pname]
		if p == nil {
			continue
		}
		for _, aname := range sortedKeys(p.Actions) {
			if first, dup := owner[aname]; dup {
				ov.add(Pointer("plugins", pname, "actions", aname), FieldCodeInvalidValue, "action name %q is already used by plugin %q; action names are unique across the agent", aname, first)
				continue
			}
			owner[aname] = pname
		}
	}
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
	ov.onStale("/effector/defaults/on_stale", ef.Defaults.OnStale)
	ov.reconcileInterval("/effector/defaults/reconcile_interval", ef.Defaults.ReconcileInterval)
	ov.duration("/effector/defaults/targets_refresh", ef.Defaults.TargetsRefresh)
	return ov.errs
}
