package rules

import (
	"fmt"
	"sort"
	"time"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
)

// ActionPlan is a rule action ready to evaluate: its compiled target expression (nil for a
// fixed identity) and the effector action it registered (nil when unknown, which skips the
// format and allowlist checks).
type ActionPlan struct {
	Action     effectors.RuleAction
	Target     *Compiled
	Registered *effectors.EffectorAction
}

// InvalidTarget is an identity a target produced that the effector action can't accept.
type InvalidTarget struct {
	Identity string
	Reason   string
}

// ActionResult is one action's targets for one matching subject.
type ActionResult struct {
	// Targets are the valid identities, sorted and unique.
	Targets []string
	// Err is the target expression's evaluation error, if it failed (no targets).
	Err error
	// Invalid are identities the action's schemes or allowlist reject.
	Invalid []InvalidTarget
}

// SubjectResult is one rule evaluated against one subject.
type SubjectResult struct {
	Matched bool
	// WhenErr is the when expression's evaluation error; it counts as no match.
	WhenErr error
	// Actions are per action, in plan order, and only set when Matched.
	Actions []ActionResult
}

// EvaluateSubject evaluates when against a subject document and, when it holds, every
// action's target. Errors never escape: a failing when is no match, a failing target is no
// target, and identities the action can't accept are left out with a reason.
func EvaluateSubject(when *Compiled, plans []ActionPlan, doc *EvidenceSubject, now time.Time) SubjectResult {
	act := Activation{Subject: doc, Now: now}
	matched, err := when.EvalBool(act)
	if err != nil {
		return SubjectResult{WhenErr: err}
	}
	if !matched {
		return SubjectResult{}
	}
	out := SubjectResult{Matched: true, Actions: make([]ActionResult, len(plans))}
	for i, plan := range plans {
		out.Actions[i] = evaluateTargets(plan, act)
	}
	return out
}

// ConstantTargetErrors checks a target expression that depends on neither the subject nor now
// (!UsesSubject && !UsesNow) against the effector action it targets: its value is the same for
// every subject, so an identity the action can't accept would drop every effect. It evaluates
// the expression once, as for a subject (deduplicated, at most MaxTargetsPerAction, each
// identity checked with CheckTarget), and returns the evaluation error, or one
// "<identity>: <reason>" per rejected identity. A subject- or now-dependent expression, or a
// nil one, gives nothing.
func ConstantTargetErrors(target *Compiled, registered *effectors.EffectorAction) []string {
	if target == nil || target.UsesSubject || target.UsesNow {
		return nil
	}
	res := evaluateTargets(ActionPlan{Target: target, Registered: registered}, Activation{})
	if res.Err != nil {
		return []string{res.Err.Error()}
	}
	var out []string
	for _, inv := range res.Invalid {
		out = append(out, inv.Identity+": "+inv.Reason)
	}
	return out
}

func evaluateTargets(plan ActionPlan, act Activation) ActionResult {
	var raw []string
	switch {
	case plan.Action.TargetIdentity != nil:
		raw = []string{*plan.Action.TargetIdentity}
	case plan.Target != nil:
		ids, err := plan.Target.EvalTargets(act)
		if err != nil {
			return ActionResult{Err: err}
		}
		raw = ids
	}
	seen := make(map[string]struct{}, len(raw))
	for _, identity := range raw {
		seen[identity] = struct{}{}
	}
	if len(seen) > MaxTargetsPerAction {
		return ActionResult{Err: fmt.Errorf("the target resolved to %d identities; at most %d are allowed", len(seen), MaxTargetsPerAction)}
	}
	var res ActionResult
	clear(seen)
	for _, identity := range raw {
		if _, ok := seen[identity]; ok {
			continue
		}
		seen[identity] = struct{}{}
		if _, err := CheckTarget(identity, plan.Registered); err != nil {
			res.Invalid = append(res.Invalid, InvalidTarget{Identity: identity, Reason: err.Error()})
			continue
		}
		res.Targets = append(res.Targets, identity)
	}
	sort.Strings(res.Targets)
	return res
}
