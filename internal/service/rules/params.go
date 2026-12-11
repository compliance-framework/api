package rules

import (
	"maps"
	"slices"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/pkg/effector/params"
)

// CheckParams checks a rule action's params against the effector action as registered: the
// plugin's parameter schema (an action without one takes no parameters), the templates of its
// `format: template` fields (params.CheckTemplate) and the operator's locks. The agent does
// the schema and lock checks on delivery; a template that doesn't parse would only fail in the
// plugin. A stored lock list that doesn't decode fails closed: every parameter is treated as
// locked.
func CheckParams(action *effectors.EffectorAction, p map[string]any) []params.FieldError {
	if action == nil {
		return nil
	}
	schema, err := params.Parse(action.Schema())
	if err != nil {
		return []params.FieldError{{Message: err.Error()}}
	}
	errs := schema.Validate(p)
	errs = append(errs, checkTemplates(schema, "", p)...)
	locked, err := action.Locked()
	if err != nil {
		locked = []string{params.LockAll}
	}
	return append(errs, params.CheckLocked(locked, p)...)
}

// checkTemplates runs params.CheckTemplate on every string value of p (at path prefix) whose
// schema node is a `format: template` field. Values of another type, or at paths the schema
// doesn't declare, are Validate's errors.
func checkTemplates(schema *params.Schema, prefix string, p map[string]any) []params.FieldError {
	if schema == nil {
		return nil
	}
	var out []params.FieldError
	for _, k := range slices.Sorted(maps.Keys(p)) {
		path := k
		if prefix != "" {
			path = prefix + "." + k
		}
		switch v := p[k].(type) {
		case map[string]any:
			out = append(out, checkTemplates(schema, path, v)...)
		case string:
			node := schema.Lookup(path)
			if node == nil || node.Type != params.TypeString || node.Format != params.FormatTemplate {
				continue
			}
			for _, e := range params.CheckTemplate(node, v) {
				out = append(out, params.FieldError{Path: path, Message: e.Message})
			}
		}
	}
	return out
}

// ParamsMatch reports whether a rule action's stored params still pass CheckParams.
func ParamsMatch(action *effectors.EffectorAction, stored []byte) bool {
	p, err := effectors.DecodeParams(stored)
	if err != nil {
		return false
	}
	return len(CheckParams(action, p)) == 0
}
