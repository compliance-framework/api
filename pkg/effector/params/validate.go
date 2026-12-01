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
