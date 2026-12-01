package rules

import (
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/pkg/effector/params"
)

// CheckParams checks a rule action's params against the effector action as registered: the
// plugin's parameter schema (an action without one takes no parameters) and the operator's
// locks. The agent does the same checks on delivery.
func CheckParams(action *effectors.EffectorAction, p map[string]any) []params.FieldError {
	if action == nil {
		return nil
	}
	errs := params.Validate(action.Schema(), p)
	return append(errs, params.CheckLocked(action.Locked(), p)...)
}

// ParamsMatch reports whether a rule action's stored params still pass CheckParams.
func ParamsMatch(action *effectors.EffectorAction, stored []byte) bool {
	p, err := effectors.DecodeParams(stored)
	if err != nil {
		return false
	}
	return len(CheckParams(action, p)) == 0
}
