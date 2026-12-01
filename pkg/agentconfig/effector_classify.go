package agentconfig

// Change reasons for effector fields (docs/effectors/effector-interface.md#remote-configuration).
const (
	// ChangeReasonWidensEffector: the change widens what an effector can do (a re-enabled
	// effector plugin). Forbidden in every mode.
	ChangeReasonWidensEffector = "widens-effector"
	// ChangeReasonPluginType: a plugin's type changed, or a new plugin is an effector.
	// Forbidden in every mode.
	ChangeReasonPluginType = "plugin-type"
	// ChangeReasonEffectorBehavior: on_stale changed. Unsafe.
	ChangeReasonEffectorBehavior = "effector-behavior"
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
//	on_stale                                                     unsafe (effector-behavior)
//	targets_refresh, reconcile_interval, apply_timeout,
//	reconcile_timeout, max_concurrency                           safe (data-only)
//
// Re-enabling an effector plugin is classified by classifyPlugin (forbidden, widens-effector).
func (cl classifier) classifyEffectorFields(ptr string, bp, ep *Plugin) []Change {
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
	return out
}
