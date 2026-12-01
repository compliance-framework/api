package agentconfig

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// EnvRefPattern matches a ${env:NAME} placeholder. Placeholders are resolved only in
// plugins.*.config values and plugins.*.actions.*.config strings (whole or embedded), in the
// file and in the overlay (R24).
var EnvRefPattern = regexp.MustCompile(`\$\{env:([A-Za-z_][A-Za-z0-9_]*)\}`)

var (
	// ErrEnvMissing is returned by ResolveEnv when a referenced variable is unset.
	ErrEnvMissing = errors.New("environment variable is not set")
	// ErrEnvForbidden is returned by ResolveEnv for a forbidden variable name.
	ErrEnvForbidden = errors.New("environment variable may not be referenced")
)

// forbiddenEnvPrefix protects the agent's own API credentials.
const forbiddenEnvPrefix = "CCF_API_AUTH_"

// EnvRefs returns the variable names referenced in s, in order of first appearance and
// deduplicated.
func EnvRefs(s string) []string {
	matches := EnvRefPattern.FindAllStringSubmatch(s, -1)
	if len(matches) == 0 {
		return nil
	}
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		if !slices.Contains(out, m[1]) {
			out = append(out, m[1])
		}
	}
	return out
}

// IsForbiddenEnvName reports whether a variable may never be referenced (CCF_API_AUTH_*,
// case-insensitive).
func IsForbiddenEnvName(name string) bool {
	return strings.HasPrefix(strings.ToUpper(name), forbiddenEnvPrefix)
}

// ResolveEnv returns a copy of c with ${env:NAME} placeholders in plugins.*.config values and
// in every string of plugins.*.actions.*.config (any depth: action config is free-form)
// replaced by lookup(NAME). Nothing else is resolved. An unset variable yields an error
// wrapping ErrEnvMissing; a forbidden name yields an error wrapping ErrEnvForbidden. There is
// no escaping syntax in v1. Agent only: reports, redaction and digests use the unresolved
// config.
func ResolveEnv(c Config, lookup func(string) (string, bool)) (Config, error) {
	out := c.clone()
	for _, pluginName := range sortedKeys(out.Plugins) {
		p := out.Plugins[pluginName]
		if p == nil {
			continue
		}
		for _, key := range sortedKeys(p.Config) {
			resolved, err := resolveEnvString(Pointer("plugins", pluginName, "config", key), p.Config[key], lookup)
			if err != nil {
				return Config{}, err
			}
			p.Config[key] = resolved
		}
		for _, actionName := range sortedKeys(p.Actions) {
			a := p.Actions[actionName]
			if a.Config == nil {
				continue
			}
			ptr := Pointer("plugins", pluginName, "actions", actionName, "config")
			resolved, err := resolveEnvTree(ptr, a.Config, lookup)
			if err != nil {
				return Config{}, err
			}
			a.Config = resolved.(map[string]any)
			p.Actions[actionName] = a
		}
	}
	return out, nil
}

// resolveEnvString resolves the placeholders of one string value at ptr.
func resolveEnvString(ptr, value string, lookup func(string) (string, bool)) (string, error) {
	names := EnvRefs(value)
	if len(names) == 0 {
		return value, nil
	}
	for _, n := range names {
		if IsForbiddenEnvName(n) {
			return "", fmt.Errorf("%w: ${env:%s} at %s", ErrEnvForbidden, n, ptr)
		}
	}
	var missing string
	resolved := EnvRefPattern.ReplaceAllStringFunc(value, func(ref string) string {
		n := EnvRefPattern.FindStringSubmatch(ref)[1]
		v, ok := lookup(n)
		if !ok && missing == "" {
			missing = n
		}
		return v
	})
	if missing != "" {
		return "", fmt.Errorf("%w: ${env:%s} at %s", ErrEnvMissing, missing, ptr)
	}
	return resolved, nil
}

// resolveEnvTree resolves placeholders in every string of a free-form value (in place for
// maps and slices, which the caller owns), visiting keys in sorted order so the first error
// is deterministic.
func resolveEnvTree(ptr string, v any, lookup func(string) (string, bool)) (any, error) {
	switch t := v.(type) {
	case string:
		return resolveEnvString(ptr, t, lookup)
	case map[string]any:
		for _, k := range sortedKeys(t) {
			r, err := resolveEnvTree(appendPointer(ptr, k), t[k], lookup)
			if err != nil {
				return nil, err
			}
			t[k] = r
		}
		return t, nil
	case []any:
		for i, item := range t {
			r, err := resolveEnvTree(appendPointer(ptr, strconv.Itoa(i)), item, lookup)
			if err != nil {
				return nil, err
			}
			t[i] = r
		}
		return t, nil
	default:
		return v, nil
	}
}
