// Package params implements effector action parameters shared by the CCF API and agent
// (docs/effectors/action-parameters.md): the JSON Schema subset a plugin declares for a
// capability's parameters, validation of a parameter object against it, the operator's locks,
// and the merge the agent does before calling the plugin.
//
// Both sides import this package so the API never accepts parameters the agent then refuses.
// The validator is hand-written for the subset; it does no I/O and has no dependencies
// outside the standard library.
package params

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"slices"
	"strings"
)

const (
	// MaxNesting is how deep objects nest below the root object.
	MaxNesting = 3
	// DefaultMaxLength is a string field's maxLength when the schema sets none.
	DefaultMaxLength = 4096
	// FormatTemplate is the only supported string format: a template the plugin renders.
	FormatTemplate = "template"
	// LockAll in an operator's locked list locks every parameter.
	LockAll = "*"
	// VariablesKeyword lists the variables a template field can use.
	VariablesKeyword = "x-ccf-variables"
	// OrderKeyword, on an object, lists its properties in the order a form shows them.
	// Properties it doesn't list come after, by name. JSON objects (and jsonb) don't keep
	// key order, so a schema that cares says it here.
	OrderKeyword = "x-ccf-order"
	// DependsOnKeyword, on a field, makes it conditional on a sibling property: either the
	// name of a sibling boolean (a form shows the field only while that property is true),
	// or `name=value` with a sibling enum string property and one of its enum values (shown
	// only while that property's value is value). Values are still validated either way.
	DependsOnKeyword = "x-ccf-depends-on"
)

// Types of the subset.
const (
	TypeObject  = "object"
	TypeString  = "string"
	TypeBoolean = "boolean"
	TypeInteger = "integer"
	TypeArray   = "array"
)

// ErrInvalidSchema wraps every SchemaError.
var ErrInvalidSchema = errors.New("invalid parameter schema")

// SchemaError is a schema outside the supported subset, at a dotted property path ("" is the
// root).
type SchemaError struct {
	Path    string
	Message string
}

func (e *SchemaError) Error() string {
	path := e.Path
	if path == "" {
		path = "(root)"
	}
	return fmt.Sprintf("%s: %s: %s", ErrInvalidSchema, path, e.Message)
}

// Unwrap makes errors.Is(err, ErrInvalidSchema) true.
func (e *SchemaError) Unwrap() error { return ErrInvalidSchema }

// Variable is a variable a template field can use (`x-ccf-variables`).
type Variable struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

// Schema is a parsed parameter schema node. Parse only returns nodes inside the subset.
type Schema struct {
	Type        string
	Title       string
	Description string
	// Default is the field's default (JSON-decoded: numbers are float64), when HasDefault.
	Default    any
	HasDefault bool

	// Object.
	Properties map[string]*Schema

	// String.
	Enum      []string
	MaxLength *int
	Format    string
	Variables []Variable

	// Integer.
	Minimum, Maximum *int64

	// Array: Items is a string node with an enum.
	Items *Schema

	// Form hints: Order (objects) and DependsOn (any field but an object). DependsOn is the
	// raw `x-ccf-depends-on` value; DependsOnName is the sibling it names and DependsOnValue
	// the enum value it must have ("" for the boolean form: the sibling must be true).
	Order          []string
	DependsOn      string
	DependsOnName  string
	DependsOnValue string
}

// IsEmpty reports whether raw holds no schema (absent or JSON null): the action declares no
// parameters.
func IsEmpty(raw []byte) bool {
	t := bytes.TrimSpace(raw)
	return len(t) == 0 || bytes.Equal(t, []byte("null"))
}

// ValidateSchema checks that a parameter schema stays inside the supported subset. An empty
// schema (no parameters) is valid. The error is a *SchemaError naming the path.
func ValidateSchema(schema []byte) error {
	_, err := Parse(schema)
	return err
}

// Parse parses and checks a parameter schema. It returns nil, nil for an empty schema.
func Parse(raw []byte) (*Schema, error) {
	if IsEmpty(raw) {
		return nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, &SchemaError{Message: "not valid JSON: " + err.Error()}
	}
	// Anything but the end of input after the value: at the top level More() is false before
	// a stray "}" or "]", so check for io.EOF instead.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, &SchemaError{Message: "not a single JSON value"}
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, &SchemaError{Message: "must be a JSON object"}
	}
	if t, _ := m["type"].(string); t != TypeObject {
		return nil, &SchemaError{Message: `the root must have type "object"`}
	}
	return parseNode("", m, 0, true)
}

var commonKeys = []string{"type", "title", "description", "default"}

var keysByType = map[string][]string{
	TypeObject:  {"properties", "additionalProperties", OrderKeyword},
	TypeString:  {"enum", "maxLength", "format", VariablesKeyword, DependsOnKeyword},
	TypeBoolean: {DependsOnKeyword},
	TypeInteger: {"minimum", "maximum", DependsOnKeyword},
	TypeArray:   {"items", DependsOnKeyword},
}

func parseNode(path string, m map[string]any, depth int, root bool) (*Schema, error) {
	fail := func(format string, args ...any) (*Schema, error) {
		return nil, &SchemaError{Path: path, Message: fmt.Sprintf(format, args...)}
	}
	rawType, present := m["type"]
	if !present {
		return fail(`"type" is required`)
	}
	typ, ok := rawType.(string)
	if !ok {
		return fail(`"type" must be a single string`)
	}
	extra, ok := keysByType[typ]
	if !ok {
		return fail("type %q isn't supported (object, string, boolean, integer, array)", typ)
	}
	for _, k := range slices.Sorted(maps.Keys(m)) {
		if slices.Contains(commonKeys, k) || slices.Contains(extra, k) || (root && k == "$schema") {
			continue
		}
		return fail("keyword %q isn't supported for type %s", k, typ)
	}
	if _, ok := m["default"]; ok && root {
		// Defaults() only collects the properties' defaults, so a root default would be
		// validated, then dropped by the API's effective defaults and the agent's Merge.
		return fail(`"default" isn't supported on the root object: set it on each property`)
	}
	s := &Schema{Type: typ}
	var err error
	if raw, ok := m[DependsOnKeyword]; ok {
		cond, ok := raw.(string)
		if !ok || cond == "" {
			return fail("%q must name a sibling boolean property, or be name=value with a sibling enum string property", DependsOnKeyword)
		}
		name, value, isValue := strings.Cut(cond, "=")
		if name == "" || (isValue && value == "") {
			return fail("%q %q: name=value needs both a property name and a value", DependsOnKeyword, cond)
		}
		s.DependsOn, s.DependsOnName, s.DependsOnValue = cond, name, value
	}
	if s.Title, err = optString(m, "title"); err != nil {
		return fail("%s", err)
	}
	if s.Description, err = optString(m, "description"); err != nil {
		return fail("%s", err)
	}

	switch typ {
	case TypeObject:
		if depth > MaxNesting {
			return fail("objects nest at most %d levels below the root", MaxNesting)
		}
		if ap, ok := m["additionalProperties"]; ok && ap != false {
			return fail(`"additionalProperties" can only be false (unknown properties are always rejected)`)
		}
		s.Properties = map[string]*Schema{}
		if rawProps, ok := m["properties"]; ok {
			props, ok := rawProps.(map[string]any)
			if !ok {
				return fail(`"properties" must be an object`)
			}
			for _, name := range slices.Sorted(maps.Keys(props)) {
				childPath := join(path, name)
				if name == "" || name == LockAll || strings.ContainsAny(name, ".[]") {
					return nil, &SchemaError{Path: childPath, Message: `a property name must be non-empty and contain no ".", "[", "]", nor be "*"`}
				}
				pm, ok := props[name].(map[string]any)
				if !ok {
					return nil, &SchemaError{Path: childPath, Message: "must be a schema object"}
				}
				child, err := parseNode(childPath, pm, depth+1, false)
				if err != nil {
					return nil, err
				}
				s.Properties[name] = child
			}
		}
		for _, name := range slices.Sorted(maps.Keys(s.Properties)) {
			if err := s.checkDependsOn(path, name); err != nil {
				return nil, err
			}
		}
		if raw, ok := m[OrderKeyword]; ok {
			list, ok := raw.([]any)
			if !ok {
				return fail("%q must be an array of property names", OrderKeyword)
			}
			seen := map[string]bool{}
			for i, v := range list {
				name, ok := v.(string)
				if !ok || s.Properties[name] == nil || seen[name] {
					return fail("%s[%d] must name a property of this object, once", OrderKeyword, i)
				}
				seen[name] = true
				s.Order = append(s.Order, name)
			}
		}
	case TypeString:
		if raw, ok := m["enum"]; ok {
			enum, err := stringEnum(raw)
			if err != nil {
				return fail("%s", err)
			}
			s.Enum = enum
		}
		if raw, ok := m["maxLength"]; ok {
			n, ok := integer(raw)
			if !ok || n < 0 || n > math.MaxInt32 {
				return fail(`"maxLength" must be a non-negative integer`)
			}
			l := int(n)
			s.MaxLength = &l
		}
		if raw, ok := m["format"]; ok {
			if f, _ := raw.(string); f != FormatTemplate {
				return fail(`"format" can only be %q`, FormatTemplate)
			}
			s.Format = FormatTemplate
		}
		if raw, ok := m[VariablesKeyword]; ok {
			if s.Format != FormatTemplate {
				return fail("%q is only allowed on a field with format %q", VariablesKeyword, FormatTemplate)
			}
			vars, err := variables(raw)
			if err != nil {
				return fail("%s", err)
			}
			s.Variables = vars
		}
	case TypeInteger:
		for _, k := range []string{"minimum", "maximum"} {
			raw, ok := m[k]
			if !ok {
				continue
			}
			n, ok := integer(raw)
			if !ok {
				return fail("%q must be an integer", k)
			}
			if k == "minimum" {
				s.Minimum = &n
			} else {
				s.Maximum = &n
			}
		}
		if s.Minimum != nil && s.Maximum != nil && *s.Minimum > *s.Maximum {
			return fail(`"minimum" is greater than "maximum"`)
		}
	case TypeArray:
		raw, ok := m["items"]
		if !ok {
			return fail(`an array needs "items" of type string with an enum`)
		}
		im, ok := raw.(map[string]any)
		if !ok {
			return fail(`"items" must be a schema object`)
		}
		itemPath := path + "[]"
		for _, k := range slices.Sorted(maps.Keys(im)) {
			if !slices.Contains([]string{"type", "enum", "title", "description"}, k) {
				return nil, &SchemaError{Path: itemPath, Message: fmt.Sprintf("keyword %q isn't supported on array items", k)}
			}
		}
		if t, _ := im["type"].(string); t != TypeString {
			return nil, &SchemaError{Path: itemPath, Message: "array items must be of type string with an enum"}
		}
		rawEnum, ok := im["enum"]
		if !ok {
			return nil, &SchemaError{Path: itemPath, Message: "array items need an enum"}
		}
		enum, err := stringEnum(rawEnum)
		if err != nil {
			return nil, &SchemaError{Path: itemPath, Message: err.Error()}
		}
		items := &Schema{Type: TypeString, Enum: enum}
		if items.Title, err = optString(im, "title"); err != nil {
			return nil, &SchemaError{Path: itemPath, Message: err.Error()}
		}
		if items.Description, err = optString(im, "description"); err != nil {
			return nil, &SchemaError{Path: itemPath, Message: err.Error()}
		}
		s.Items = items
	}

	if raw, ok := m["default"]; ok {
		def := normalize(raw)
		if errs := s.validate("", def); len(errs) > 0 {
			return fail(`"default" doesn't match the field: %s`, errs[0].Error())
		}
		s.Default, s.HasDefault = def, true
	}
	return s, nil
}

// checkDependsOn checks the `x-ccf-depends-on` of the object's property name: it names
// another property of the same object, a boolean for the bare form, or an enum string whose
// enum lists the value for the name=value form.
func (s *Schema) checkDependsOn(path, name string) error {
	child := s.Properties[name]
	if child.DependsOn == "" {
		return nil
	}
	fail := func(format string, args ...any) error {
		return &SchemaError{Path: join(path, name), Message: fmt.Sprintf("%q %q: ", DependsOnKeyword, child.DependsOn) + fmt.Sprintf(format, args...)}
	}
	if child.DependsOnName == name {
		return fail("a field can't depend on itself")
	}
	dep, ok := s.Properties[child.DependsOnName]
	if !ok {
		return fail("no sibling property %q", child.DependsOnName)
	}
	if child.DependsOnValue == "" {
		if dep.Type != TypeBoolean {
			return fail("%q is a %s: the bare form names a sibling boolean property (use name=value for an enum string)", child.DependsOnName, dep.Type)
		}
		return nil
	}
	if dep.Type != TypeString || len(dep.Enum) == 0 {
		return fail("name=value names a sibling string property with an enum, and %q isn't one", child.DependsOnName)
	}
	if !slices.Contains(dep.Enum, child.DependsOnValue) {
		return fail("%q is not one of %s", child.DependsOnValue, strings.Join(dep.Enum, ", "))
	}
	return nil
}

func optString(m map[string]any, key string) (string, error) {
	raw, ok := m[key]
	if !ok {
		return "", nil
	}
	s, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("%q must be a string", key)
	}
	return s, nil
}

func stringEnum(raw any) ([]string, error) {
	list, ok := raw.([]any)
	if !ok || len(list) == 0 {
		return nil, errors.New(`"enum" must be a non-empty array of strings`)
	}
	out := make([]string, 0, len(list))
	for _, v := range list {
		s, ok := v.(string)
		if !ok {
			return nil, errors.New(`"enum" must be a non-empty array of strings`)
		}
		if slices.Contains(out, s) {
			return nil, fmt.Errorf(`"enum" lists %q twice`, s)
		}
		out = append(out, s)
	}
	return out, nil
}

func variables(raw any) ([]Variable, error) {
	list, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("%q must be an array of {name, description}", VariablesKeyword)
	}
	out := make([]Variable, 0, len(list))
	for i, v := range list {
		vm, ok := v.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s[%d] must be an object {name, description}", VariablesKeyword, i)
		}
		for k := range vm {
			if k != "name" && k != "description" {
				return nil, fmt.Errorf("%s[%d]: key %q isn't supported (name, description)", VariablesKeyword, i, k)
			}
		}
		name, _ := vm["name"].(string)
		if strings.TrimSpace(name) == "" {
			return nil, fmt.Errorf("%s[%d].name must be a non-empty string", VariablesKeyword, i)
		}
		desc, err := optString(vm, "description")
		if err != nil {
			return nil, fmt.Errorf("%s[%d]: %w", VariablesKeyword, i, err)
		}
		out = append(out, Variable{Name: name, Description: desc})
	}
	return out, nil
}

// integer converts a JSON number (json.Number, float64 or any Go integer) with an integral
// value to int64.
func integer(v any) (int64, bool) {
	switch n := v.(type) {
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return i, true
		}
		f, err := n.Float64()
		if err != nil {
			return 0, false
		}
		return floatInt(f)
	case float64:
		return floatInt(n)
	case float32:
		return floatInt(float64(n))
	case int:
		return int64(n), true
	case int8:
		return int64(n), true
	case int16:
		return int64(n), true
	case int32:
		return int64(n), true
	case int64:
		return n, true
	case uint:
		return int64(n), uint64(n) <= math.MaxInt64
	case uint8:
		return int64(n), true
	case uint16:
		return int64(n), true
	case uint32:
		return int64(n), true
	case uint64:
		return int64(n), n <= math.MaxInt64
	}
	return 0, false
}

func floatInt(f float64) (int64, bool) {
	// float64(math.MaxInt64) rounds up to 2^63, which int64 can't hold: compare with 2^63.
	if math.IsNaN(f) || math.IsInf(f, 0) || f != math.Trunc(f) || f >= 0x1p63 || f < -0x1p63 {
		return 0, false
	}
	return int64(f), true
}

// normalize converts json.Number values (from parsing with UseNumber) to float64, so defaults
// look like values decoded by encoding/json.
func normalize(v any) any {
	switch t := v.(type) {
	case json.Number:
		f, err := t.Float64()
		if err != nil {
			return t.String()
		}
		return f
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[k] = normalize(val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = normalize(val)
		}
		return out
	}
	return v
}

func join(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

// Lookup finds the node at a dotted property path, or nil.
func (s *Schema) Lookup(path string) *Schema {
	if s == nil || path == "" {
		return s
	}
	node := s
	for _, part := range strings.Split(path, ".") {
		if node.Type != TypeObject {
			return nil
		}
		next, ok := node.Properties[part]
		if !ok {
			return nil
		}
		node = next
	}
	return node
}

// HasPath reports whether a dotted property path names a field of the schema.
func (s *Schema) HasPath(path string) bool {
	return path != "" && s.Lookup(path) != nil
}
