package agentconfig

import (
	"slices"
)

// Change reasons for effector fields (docs/effectors/effector-interface.md#remote-configuration).
const (
	// ChangeReasonWidensEffector: the change widens what an effector can do (a new action, an
	// added include pattern, a removed exclude pattern, a changed effect, publish_targets
	// turned on, an added rule kind, a re-enabled effector plugin). Forbidden in every mode.
	ChangeReasonWidensEffector = "widens-effector"
	// ChangeReasonPluginType: a plugin's type changed, or a new plugin is an effector.
	// Forbidden in every mode.
	ChangeReasonPluginType = "plugin-type"
	// ChangeReasonEffectorBehavior: on_clear or on_stale changed. Unsafe.
	ChangeReasonEffectorBehavior = "effector-behavior"
	// ChangeReasonOverridableActionConfigFlag: an action config key listed in
	// remote_config.overridable_action_config_flags. Safe.
	ChangeReasonOverridableActionConfigFlag = "overridable-action-config-flag"
	// ChangeReasonActionConfigNotOverridable: an action config key not listed there. Unsafe.
	ChangeReasonActionConfigNotOverridable = "action-config-not-overridable"
	// ChangeReasonActionParams: an action's params.defaults changed, or a params.locked entry
	// was removed (rules may now set that parameter). Unsafe.
	ChangeReasonActionParams = "action-params"
)

// normalizedPluginType maps "" to collector.
func normalizedPluginType(t string) string {
	if t == "" {
		return PluginTypeCollector
	}
	return t
}

// classifyEffectorFields classifies the effector fields of one plugin present in the
// effective config. bp is the base plugin (an empty Plugin for a new one).
//
//	type changed (a new plugin with type effector included)     forbidden (plugin-type)
//	action added, include added, exclude removed, effect changed,
//	publish_targets turned on, rule kind added or rule_kinds
//	cleared (back to every kind the plugin supports)             forbidden (widens-effector)
//	on_clear, on_stale (plugin or action)                        unsafe (effector-behavior)
//	action removed, include removed, exclude added,
//	publish_targets turned off, rule kinds narrowed              safe (reduces-scope)
//	description, targets_refresh, reconcile_interval,
//	apply_timeout, reconcile_timeout, max_concurrency            safe (data-only)
//	action config key                                            safe if listed in
//	    overridable_action_config_flags, unsafe otherwise; a new ${env:} reference is unsafe
//	    and a forbidden one forbidden, as for plugin config
//	params.locked entry added                                    safe (reduces-scope)
//	params.locked entry removed, params.defaults key changed     unsafe (action-params)
//
// Params never widen what the effector can act on (actions, effects and targets stay as the
// operator wrote them), so no params change is forbidden; they change wording and layout
// the operator chose, like on_clear, so loosening them needs apply_all.
func (cl classifier) classifyEffectorFields(ptr, name string, bp, ep *Plugin) []Change {
	var out []Change
	if normalizedPluginType(bp.Type) != normalizedPluginType(ep.Type) {
		out = append(out, Change{Path: ptr + "/type", Safety: Forbidden, Reason: ChangeReasonPluginType, Value: ep.Type})
	}
	dataOnly := func(field string, a, b any) {
		if !jsonValueEqual(a, b) {
			out = append(out, Change{Path: ptr + "/" + field, Safety: Safe, Reason: ChangeReasonDataOnly})
		}
	}
	dataOnly("reconcile_interval", bp.ReconcileInterval, ep.ReconcileInterval)
	dataOnly("targets_refresh", bp.TargetsRefresh, ep.TargetsRefresh)
	dataOnly("apply_timeout", bp.ApplyTimeout, ep.ApplyTimeout)
	dataOnly("reconcile_timeout", bp.ReconcileTimeout, ep.ReconcileTimeout)
	dataOnly("max_concurrency", bp.MaxConcurrency, ep.MaxConcurrency)
	if bp.OnStale != ep.OnStale {
		out = append(out, Change{Path: ptr + "/on_stale", Safety: Unsafe, Reason: ChangeReasonEffectorBehavior})
	}

	for _, actionName := range unionMapKeys(bp.Actions, ep.Actions) {
		aptr := ptr + "/actions/" + EscapePointerToken(actionName)
		ba, inBase := bp.Actions[actionName]
		ea, inEff := ep.Actions[actionName]
		switch {
		case inBase && !inEff:
			out = append(out, Change{Path: aptr, Safety: Safe, Reason: ChangeReasonReducesScope})
		case !inBase && inEff:
			out = append(out, Change{Path: aptr, Safety: Forbidden, Reason: ChangeReasonWidensEffector})
		default:
			out = append(out, cl.classifyAction(aptr, name, actionName, ba, ea)...)
		}
	}
	return out
}

func (cl classifier) classifyAction(aptr, pluginName, actionName string, ba, ea Action) []Change {
	var out []Change
	widens := func(field, value string) {
		out = append(out, Change{Path: aptr + field, Safety: Forbidden, Reason: ChangeReasonWidensEffector, Value: value})
	}
	narrows := func(field, value string) {
		out = append(out, Change{Path: aptr + field, Safety: Safe, Reason: ChangeReasonReducesScope, Value: value})
	}

	if ba.Effect != ea.Effect {
		widens("/effect", ea.Effect)
	}
	for _, p := range ea.Targets.Include {
		if !slices.Contains(ba.Targets.Include, p) {
			widens("/targets/include", p)
		}
	}
	for _, p := range ba.Targets.Include {
		if !slices.Contains(ea.Targets.Include, p) {
			narrows("/targets/include", p)
		}
	}
	for _, p := range ba.Targets.Exclude {
		if !slices.Contains(ea.Targets.Exclude, p) {
			widens("/targets/exclude", p)
		}
	}
	for _, p := range ea.Targets.Exclude {
		if !slices.Contains(ba.Targets.Exclude, p) {
			narrows("/targets/exclude", p)
		}
	}
	switch {
	case !ba.PublishTargets && ea.PublishTargets:
		widens("/publish_targets", "")
	case ba.PublishTargets && !ea.PublishTargets:
		narrows("/publish_targets", "")
	}
	// rule_kinds: empty means every kind the plugin supports for the effect.
	switch {
	case len(ba.RuleKinds) == 0 && len(ea.RuleKinds) == 0:
	case len(ea.RuleKinds) == 0:
		widens("/rule_kinds", "")
	case len(ba.RuleKinds) == 0:
		narrows("/rule_kinds", "")
	default:
		for _, k := range ea.RuleKinds {
			if !slices.Contains(ba.RuleKinds, k) {
				widens("/rule_kinds", k)
			}
		}
		for _, k := range ba.RuleKinds {
			if !slices.Contains(ea.RuleKinds, k) {
				narrows("/rule_kinds", k)
			}
		}
	}
	if ba.OnClear != ea.OnClear {
		out = append(out, Change{Path: aptr + "/on_clear", Safety: Unsafe, Reason: ChangeReasonEffectorBehavior})
	}
	if ba.OnStale != ea.OnStale {
		out = append(out, Change{Path: aptr + "/on_stale", Safety: Unsafe, Reason: ChangeReasonEffectorBehavior})
	}
	if ba.Description != ea.Description {
		out = append(out, Change{Path: aptr + "/description", Safety: Safe, Reason: ChangeReasonDataOnly})
	}
	if ba.TargetsRefresh != ea.TargetsRefresh {
		out = append(out, Change{Path: aptr + "/targets_refresh", Safety: Safe, Reason: ChangeReasonDataOnly})
	}
	out = append(out, classifyActionParams(aptr, ba.Params, ea.Params)...)

	for _, key := range unionMapKeys(ba.Config, ea.Config) {
		bv, inBase := ba.Config[key]
		ev, inEff := ea.Config[key]
		if inBase == inEff && jsonValueEqual(bv, ev) {
			continue
		}
		kptr := aptr + "/config/" + EscapePointerToken(key)
		// Env rule (R24), as for plugin config: a variable not referenced by the base value.
		baseRefs := envRefsTree(bv)
		var envChanges []Change
		for _, n := range envRefsTree(ev) {
			if slices.Contains(baseRefs, n) {
				continue
			}
			if IsForbiddenEnvName(n) {
				envChanges = append(envChanges, Change{Path: kptr, Safety: Forbidden, Reason: ChangeReasonForbiddenEnvReference, Value: n})
			} else {
				envChanges = append(envChanges, Change{Path: kptr, Safety: Unsafe, Reason: ChangeReasonNewEnvReference, Value: n})
			}
		}
		if len(envChanges) > 0 {
			out = append(out, envChanges...)
			continue
		}
		if MatchOverridableActionConfigFlag(cl.rc, pluginName, actionName, key) {
			out = append(out, Change{Path: kptr, Safety: Safe, Reason: ChangeReasonOverridableActionConfigFlag})
		} else {
			out = append(out, Change{Path: kptr, Safety: Unsafe, Reason: ChangeReasonActionConfigNotOverridable})
		}
	}
	return out
}

// classifyActionParams classifies an action's params (see classifyEffectorFields).
func classifyActionParams(aptr string, bp, ep *ActionParams) []Change {
	var bd, ed map[string]any
	var bl, el []string
	if bp != nil {
		bd, bl = bp.Defaults, bp.Locked
	}
	if ep != nil {
		ed, el = ep.Defaults, ep.Locked
	}
	var out []Change
	for _, key := range unionMapKeys(bd, ed) {
		bv, inBase := bd[key]
		ev, inEff := ed[key]
		if inBase == inEff && jsonValueEqual(bv, ev) {
			continue
		}
		out = append(out, Change{Path: aptr + "/params/defaults/" + EscapePointerToken(key), Safety: Unsafe, Reason: ChangeReasonActionParams})
	}
	for _, l := range el {
		if !slices.Contains(bl, l) {
			out = append(out, Change{Path: aptr + "/params/locked", Safety: Safe, Reason: ChangeReasonReducesScope, Value: l})
		}
	}
	for _, l := range bl {
		if !slices.Contains(el, l) {
			out = append(out, Change{Path: aptr + "/params/locked", Safety: Unsafe, Reason: ChangeReasonActionParams, Value: l})
		}
	}
	return out
}

// envRefsTree returns the variables referenced by every string in a free-form value, in
// order of first appearance and deduplicated.
func envRefsTree(v any) []string {
	var out []string
	walkStrings("", toDecoded(v), func(_, s string) {
		for _, n := range EnvRefs(s) {
			if !slices.Contains(out, n) {
				out = append(out, n)
			}
		}
	})
	return out
}
