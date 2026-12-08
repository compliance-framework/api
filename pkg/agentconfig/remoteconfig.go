package agentconfig

import (
	"path"
	"strings"
)

// Normalize applies the remote_config defaults (R29):
//   - Mode "" becomes report with auth (the agent reports but never applies a revision
//     until the operator opts in with apply_safe or apply_all), off without; no auth
//     always forces off;
//   - PollInterval "" becomes "60s";
//   - nil TrustedSources / OverridableConfigFlags become [];
//   - AllowLocalSources stays false unless set.
func (rc RemoteConfig) Normalize(hasAuth bool) RemoteConfig {
	out := rc
	switch {
	case !hasAuth:
		out.Mode = ModeOff
	case out.Mode == "":
		out.Mode = ModeReport
	}
	if out.PollInterval == "" {
		out.PollInterval = "60s" // DefaultPollInterval, in the form operators write
	}
	out.TrustedSources = cloneStrings(rc.TrustedSources)
	if out.TrustedSources == nil {
		out.TrustedSources = []string{}
	}
	out.OverridableConfigFlags = cloneStrings(rc.OverridableConfigFlags)
	if out.OverridableConfigFlags == nil {
		out.OverridableConfigFlags = []string{}
	}
	// OverridableActionConfigFlags stays nil when unset (omitted from JSON), so reports from
	// agents without effectors keep their shape.
	out.OverridableActionConfigFlags = cloneStrings(rc.OverridableActionConfigFlags)
	return out
}

// EffectiveRemoteConfig returns the normalized remote_config block of c, using c.API to
// decide whether the agent has credentials.
func (c Config) EffectiveRemoteConfig() RemoteConfig {
	var rc RemoteConfig
	if c.RemoteConfig != nil {
		rc = *c.RemoteConfig
	}
	return rc.Normalize(c.API.HasAuth())
}

// MatchTrustedSource reports whether source matches one of rc.TrustedSources using
// path.Match semantics: case-sensitive, and '*' does not cross '/'.
func MatchTrustedSource(rc RemoteConfig, source string) bool {
	for _, pattern := range rc.TrustedSources {
		if ok, err := path.Match(pattern, source); err == nil && ok {
			return true
		}
	}
	return false
}

// MatchOverridableConfigFlag reports whether plugins.<plugin>.config.<key> may be changed
// remotely. An entry containing ':' is "<plugin-glob>:<key-glob>" (split at the first ':');
// otherwise it is "<key-glob>" for any plugin. Matching is path.Match, case-sensitive; base
// keys are lowercased by viper (R28).
func MatchOverridableConfigFlag(rc RemoteConfig, plugin, key string) bool {
	for _, entry := range rc.OverridableConfigFlags {
		pluginGlob, keyGlob, scoped := strings.Cut(entry, ":")
		if !scoped {
			keyGlob = entry
			pluginGlob = "*"
		}
		pluginOK, err := path.Match(pluginGlob, plugin)
		if err != nil || !pluginOK {
			continue
		}
		if keyOK, err := path.Match(keyGlob, key); err == nil && keyOK {
			return true
		}
	}
	return false
}

// MatchOverridableActionConfigFlag reports whether plugins.<plugin>.actions.<action>.config.<key>
// may be changed remotely. Each entry of rc.OverridableActionConfigFlags is
// "<plugin>:<action>:<key>" (split at the first two ':', so a key may contain ':'), and is
// matched segment by segment with path.Match, case-sensitively: each glob only ever matches
// its own segment. An entry without exactly three segments never matches, so a bare "*" does
// not make every action's config overridable. key is the top-level key of the action config.
func MatchOverridableActionConfigFlag(rc RemoteConfig, plugin, action, key string) bool {
	for _, entry := range rc.OverridableActionConfigFlags {
		segs, ok := splitActionConfigFlag(entry)
		if !ok {
			continue
		}
		matched := true
		for i, v := range []string{plugin, action, key} {
			if ok, err := path.Match(segs[i], v); err != nil || !ok {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

// splitActionConfigFlag splits "<plugin>:<action>:<key>" into three non-empty segments.
func splitActionConfigFlag(entry string) ([3]string, bool) {
	parts := strings.SplitN(entry, ":", 3)
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return [3]string{}, false
	}
	return [3]string{parts[0], parts[1], parts[2]}, true
}
