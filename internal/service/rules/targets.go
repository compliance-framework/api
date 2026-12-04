package rules

import (
	"fmt"
	"slices"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/pkg/effector/targets"
	"github.com/compliance-framework/api/sdk/types"
)

// CheckTarget checks an identity against an effector action the way the agent will: the
// `scheme:value` grammar, a scheme the action declares, the scheme's value format, and the
// action's include/exclude target patterns.
func CheckTarget(identity string, action *effectors.EffectorAction) (targets.Identity, error) {
	id, err := targets.ParseIdentity(identity)
	if err != nil {
		return targets.Identity{}, err
	}
	if action == nil {
		return id, nil
	}
	schemes := action.TargetSchemes
	if len(schemes) > 0 {
		idx := slices.IndexFunc(schemes, func(s types.EffectorTargetScheme) bool { return s.Name == id.Scheme })
		if idx < 0 {
			return id, fmt.Errorf("scheme %q isn't one of the schemes %s accepts", id.Scheme, action.Name)
		}
		scheme := schemes[idx]
		if scheme.ValuePattern != "" {
			vp, err := targets.CompileValuePattern(scheme.ValuePattern)
			if err != nil {
				return id, fmt.Errorf("scheme %q has an invalid value-pattern: %w", id.Scheme, err)
			}
			if !vp.MatchValue(id.Value) {
				desc := scheme.Description
				if desc != "" {
					desc = " (" + desc + ")"
				}
				return id, fmt.Errorf("%s must match %s%s", identity, scheme.ValuePattern, desc)
			}
		}
	}
	t := action.Targets.Data()
	m, err := targets.NewMatcher(t.Include, t.Exclude)
	if err != nil {
		return id, fmt.Errorf("%s has invalid target patterns: %w", action.Name, err)
	}
	if !m.Allows(id) {
		return id, fmt.Errorf("%s isn't allowed by %s's targets", identity, action.Name)
	}
	return id, nil
}

// SupportsKind reports whether an effector action registered a rule kind.
func SupportsKind(action *effectors.EffectorAction, kind string) bool {
	return slices.Contains([]string(action.RuleKinds), kind)
}
