package params

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"
)

// FieldError is a parameter that fails validation, at a dotted path (`on.repeated.text`,
// `channels[1]`). Path "" is the parameter object itself.
type FieldError struct {
	Path    string `json:"path"`
	Message string `json:"message"`
}

func (e FieldError) Error() string {
	if e.Path == "" {
		return e.Message
	}
	return e.Path + ": " + e.Message
}

// Validate checks a parameter object against a schema: unknown properties, types, enums,
// string lengths and integer ranges. An empty schema declares no parameters, so every
// parameter is unknown. A schema outside the subset is one error at path "".
func Validate(schema []byte, params map[string]any) []FieldError {
	s, err := Parse(schema)
	if err != nil {
		return []FieldError{{Message: err.Error()}}
	}
	return s.Validate(params)
}

// Validate checks a parameter object against the schema. A nil schema declares no
// parameters.
func (s *Schema) Validate(params map[string]any) []FieldError {
	if s == nil {
		var out []FieldError
		for _, k := range slices.Sorted(maps.Keys(params)) {
			out = append(out, FieldError{Path: k, Message: "unknown parameter: the action declares no parameters"})
		}
		return out
	}
	if params == nil {
		params = map[string]any{}
	}
	return s.validate("", params)
}

// validate checks one value against the node at path. Parse uses it to check defaults.
func (s *Schema) validate(path string, v any) []FieldError {
	fail := func(format string, args ...any) []FieldError {
		return []FieldError{{Path: path, Message: fmt.Sprintf(format, args...)}}
	}
	switch s.Type {
	case TypeObject:
		m, ok := v.(map[string]any)
		if !ok {
			return fail("must be an object")
		}
		var out []FieldError
		for _, k := range slices.Sorted(maps.Keys(m)) {
			child, ok := s.Properties[k]
			if !ok {
				out = append(out, FieldError{Path: join(path, k), Message: "unknown parameter"})
				continue
			}
			out = append(out, child.validate(join(path, k), m[k])...)
		}
		return out
	case TypeString:
		str, ok := v.(string)
		if !ok {
			return fail("must be a string")
		}
		if len(s.Enum) > 0 && !slices.Contains(s.Enum, str) {
			return fail("%q is not one of %s", str, strings.Join(s.Enum, ", "))
		}
		limit := DefaultMaxLength
		if s.MaxLength != nil {
			limit = *s.MaxLength
		}
		if n := utf8.RuneCountInString(str); n > limit {
			return fail("is %d characters long, at most %d allowed", n, limit)
		}
		return nil
	case TypeBoolean:
		if _, ok := v.(bool); !ok {
			return fail("must be a boolean")
		}
		return nil
	case TypeInteger:
		n, ok := integer(v)
		if !ok {
			return fail("must be an integer")
		}
		if s.Minimum != nil && n < *s.Minimum {
			return fail("must be at least %d", *s.Minimum)
		}
		if s.Maximum != nil && n > *s.Maximum {
			return fail("must be at most %d", *s.Maximum)
		}
		return nil
	case TypeArray:
		var items []any
		switch t := v.(type) {
		case []any:
			items = t
		case []string:
			for _, x := range t {
				items = append(items, x)
			}
		default:
			return fail("must be an array of strings")
		}
		var out []FieldError
		for i, item := range items {
			out = append(out, s.Items.validate(fmt.Sprintf("%s[%d]", path, i), item)...)
		}
		return out
	}
	return fail("unsupported type %q", s.Type)
}

// CheckLocked reports the parameters a rule sets that the operator locked. locked holds dotted
// paths, or "*" for every parameter; setting a parent of a locked path counts only when the
// locked path itself is set.
func CheckLocked(locked []string, params map[string]any) []FieldError {
	seen := map[string]bool{}
	var out []FieldError
	add := func(path string) {
		if !seen[path] {
			seen[path] = true
			out = append(out, FieldError{Path: path, Message: "locked by the operator"})
		}
	}
	for _, l := range locked {
		if l == LockAll {
			for _, k := range slices.Sorted(maps.Keys(params)) {
				add(k)
			}
			continue
		}
		if _, ok := lookup(params, l); ok {
			add(l)
		}
	}
	return out
}

// CheckLockedPaths reports locked entries that are neither "*" nor a field of the schema.
// Each error's Path is the entry.
func CheckLockedPaths(schema []byte, locked []string) []FieldError {
	s, err := Parse(schema)
	if err != nil {
		return []FieldError{{Message: err.Error()}}
	}
	return s.CheckLockedPaths(locked)
}

// CheckLockedPaths reports locked entries that are neither "*" nor a field of the schema.
func (s *Schema) CheckLockedPaths(locked []string) []FieldError {
	var out []FieldError
	for _, l := range locked {
		if l == LockAll || s.HasPath(l) {
			continue
		}
		out = append(out, FieldError{Path: l, Message: "no such parameter in the schema"})
	}
	return out
}

// Defaults extracts the schema's defaults as a parameter object: every field's `default`,
// nested under its objects. An object's own default is merged over its fields' defaults.
func Defaults(schema []byte) (map[string]any, error) {
	s, err := Parse(schema)
	if err != nil {
		return nil, err
	}
	return s.Defaults(), nil
}

// Defaults extracts the schema's defaults (an empty object for a nil schema).
func (s *Schema) Defaults() map[string]any {
	out := map[string]any{}
	if s == nil || s.Type != TypeObject {
		return out
	}
	for name, child := range s.Properties {
		var v any
		has := false
		if child.Type == TypeObject {
			if nested := child.Defaults(); len(nested) > 0 {
				v, has = nested, true
			}
		}
		if child.HasDefault {
			if base, ok := v.(map[string]any); ok {
				if def, ok := child.Default.(map[string]any); ok {
					v = mergeInto(base, def)
				} else {
					v = deepCopy(child.Default)
				}
			} else {
				v = deepCopy(child.Default)
			}
			has = true
		}
		if has {
			out[name] = v
		}
	}
	return out
}

// Merge computes the parameters a plugin gets (last one wins): the schema's defaults, the
// operator's defaults, then the rule's parameters; objects merge key by key. Each locked path
// is then reset to its value without the rule (the operator's default, else the schema's), or
// removed when neither sets it; "*" discards the rule's parameters entirely. The inputs are
// not modified.
func Merge(schemaDefaults, operatorDefaults, ruleParams map[string]any, locked []string) map[string]any {
	base := mergeInto(mergeInto(map[string]any{}, schemaDefaults), operatorDefaults)
	if slices.Contains(locked, LockAll) {
		return base
	}
	out := mergeInto(deepCopy(base).(map[string]any), ruleParams)
	for _, l := range locked {
		if v, ok := lookup(base, l); ok {
			set(out, l, deepCopy(v))
		} else {
			remove(out, l)
		}
	}
	return out
}

// mergeInto merges src into dst (objects key by key, anything else replaced by a copy) and
// returns dst.
func mergeInto(dst, src map[string]any) map[string]any {
	if dst == nil {
		dst = map[string]any{}
	}
	for k, v := range src {
		if vm, ok := v.(map[string]any); ok {
			if dm, ok := dst[k].(map[string]any); ok {
				dst[k] = mergeInto(dm, vm)
				continue
			}
		}
		dst[k] = deepCopy(v)
	}
	return dst
}

func deepCopy(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[k] = deepCopy(val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = deepCopy(val)
		}
		return out
	case []string:
		return slices.Clone(t)
	}
	return v
}

func lookup(m map[string]any, path string) (any, bool) {
	parts := strings.Split(path, ".")
	var cur any = m
	for _, p := range parts {
		cm, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		cur, ok = cm[p]
		if !ok {
			return nil, false
		}
	}
	return cur, true
}

func set(m map[string]any, path string, v any) {
	parts := strings.Split(path, ".")
	cur := m
	for _, p := range parts[:len(parts)-1] {
		next, ok := cur[p].(map[string]any)
		if !ok {
			next = map[string]any{}
			cur[p] = next
		}
		cur = next
	}
	cur[parts[len(parts)-1]] = v
}

func remove(m map[string]any, path string) {
	parts := strings.Split(path, ".")
	cur := m
	for _, p := range parts[:len(parts)-1] {
		next, ok := cur[p].(map[string]any)
		if !ok {
			return
		}
		cur = next
	}
	delete(cur, parts[len(parts)-1])
}
