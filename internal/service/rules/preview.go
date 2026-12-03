package rules

import (
	"context"
	"sort"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// Preview bounds: a preview (the rule dry run of docs/effectors/user-interface.md) evaluates
// at most MaxSubjects subjects and lists at most the other limits.
const (
	DefaultPreviewMaxSubjects = 10000
	DefaultPreviewMaxListed   = 100
	DefaultPreviewMaxErrors   = 100
	DefaultPreviewMaxTargets  = 100
)

// previewPageSize is how many subjects a preview loads at a time.
const previewPageSize = 500

// PreviewOptions bound a preview; zero values take the defaults.
type PreviewOptions struct {
	MaxSubjects, MaxListed, MaxErrors, MaxTargets int
}

func (o PreviewOptions) withDefaults() PreviewOptions {
	if o.MaxSubjects <= 0 {
		o.MaxSubjects = DefaultPreviewMaxSubjects
	}
	if o.MaxListed <= 0 {
		o.MaxListed = DefaultPreviewMaxListed
	}
	if o.MaxErrors <= 0 {
		o.MaxErrors = DefaultPreviewMaxErrors
	}
	if o.MaxTargets <= 0 {
		o.MaxTargets = DefaultPreviewMaxTargets
	}
	return o
}

// PreviewResult is a rule evaluated against the source's subjects without saving anything.
type PreviewResult struct {
	// Evaluated is how many subjects were evaluated; Matched how many match now.
	Evaluated, Matched int
	// Truncated: the source has more subjects than the preview evaluates.
	Truncated bool
	// Subjects are the first matching subjects, up to MaxListed.
	Subjects []*EvidenceSubject
	// Documents are every matching subject by ID, for building effect documents.
	Documents map[string]*EvidenceSubject
	// Actions are per action, in plan order.
	Actions []PreviewAction
	// Errors are evaluation errors, up to MaxErrors.
	Errors []PreviewError
	// ErrorCount counts every evaluation error, listed or not.
	ErrorCount int
	// ErrorsTruncated: more errors than listed (ErrorCount > len(Errors)).
	ErrorsTruncated bool
}

// PreviewAction is what one action resolves the matching subjects to.
type PreviewAction struct {
	// Targets are by identity, sorted, up to MaxTargets.
	Targets []PreviewTarget
	// TargetsTruncated: more targets than listed.
	TargetsTruncated bool
	// NoTarget counts matching subjects the action resolved to nothing (and rejected nothing).
	NoTarget int
}

// PreviewTarget is one identity and the matching subjects (IDs) that resolve to it.
type PreviewTarget struct {
	Identity string
	Subjects []string
	// Reason is why the effector action rejects the identity; empty when it's allowed.
	Reason string
}

// Allowed reports whether the effector action accepts the identity.
func (t PreviewTarget) Allowed() bool { return t.Reason == "" }

// PreviewError is one evaluation error.
type PreviewError struct {
	SubjectID string
	// ActionIndex is the action whose target failed; nil for when.
	ActionIndex *int
	Expression  string
	Error       string
}

// Preview evaluates when and the actions' targets against the source's subjects, as
// rules.evaluate-subject would now, without writing anything. Errors are collected like
// EvaluateSubject's: a failing when is no match, a failing target no target.
func Preview(ctx context.Context, db *gorm.DB, when *Compiled, plans []ActionPlan, now time.Time, opts PreviewOptions) (*PreviewResult, error) {
	opts = opts.withDefaults()
	res := &PreviewResult{
		Subjects:  []*EvidenceSubject{},
		Documents: map[string]*EvidenceSubject{},
		Actions:   make([]PreviewAction, len(plans)),
		Errors:    []PreviewError{},
	}
	byTarget := make([]map[string]*PreviewTarget, len(plans))
	for i := range byTarget {
		byTarget[i] = map[string]*PreviewTarget{}
	}
	addTarget := func(i int, identity, reason, subjectID string) {
		t := byTarget[i][identity]
		if t == nil {
			t = &PreviewTarget{Identity: identity, Reason: reason}
			byTarget[i][identity] = t
		}
		t.Subjects = append(t.Subjects, subjectID)
	}
	addError := func(subjectID string, actionIndex *int, expr string, err error) {
		res.ErrorCount++
		if len(res.Errors) < opts.MaxErrors {
			res.Errors = append(res.Errors, PreviewError{SubjectID: subjectID, ActionIndex: actionIndex, Expression: expr, Error: err.Error()})
			return
		}
		res.ErrorsTruncated = true
	}

	after := uuid.Nil
	for !res.Truncated {
		page, err := EvidenceStreamPage(ctx, db, after, previewPageSize)
		if err != nil {
			return nil, err
		}
		if len(page) == 0 {
			break
		}
		after = page[len(page)-1]
		docs, err := EvidenceSubjects(ctx, db, page, now)
		if err != nil {
			return nil, err
		}
		for _, id := range page {
			doc := docs[id]
			if doc == nil {
				continue
			}
			if res.Evaluated >= opts.MaxSubjects {
				res.Truncated = true
				break
			}
			res.Evaluated++
			sr := EvaluateSubject(when, plans, doc, now)
			if sr.WhenErr != nil {
				addError(doc.ID, nil, when.Expr, sr.WhenErr)
				continue
			}
			if !sr.Matched {
				continue
			}
			res.Matched++
			res.Documents[doc.ID] = doc
			if len(res.Subjects) < opts.MaxListed {
				res.Subjects = append(res.Subjects, doc)
			}
			for i, ar := range sr.Actions {
				if ar.Err != nil {
					idx := i
					addError(doc.ID, &idx, targetExpr(plans[i]), ar.Err)
				}
				if len(ar.Targets) == 0 && len(ar.Invalid) == 0 {
					res.Actions[i].NoTarget++
				}
				for _, t := range ar.Targets {
					addTarget(i, t, "", doc.ID)
				}
				for _, inv := range ar.Invalid {
					addTarget(i, inv.Identity, inv.Reason, doc.ID)
				}
			}
		}
		if len(page) < previewPageSize {
			break
		}
	}

	for i := range plans {
		identities := make([]string, 0, len(byTarget[i]))
		for identity := range byTarget[i] {
			identities = append(identities, identity)
		}
		sort.Strings(identities)
		if len(identities) > opts.MaxTargets {
			identities = identities[:opts.MaxTargets]
			res.Actions[i].TargetsTruncated = true
		}
		res.Actions[i].Targets = make([]PreviewTarget, 0, len(identities))
		for _, identity := range identities {
			res.Actions[i].Targets = append(res.Actions[i].Targets, *byTarget[i][identity])
		}
	}
	return res, nil
}

// targetExpr is the expression an action's targets come from: its CEL target, or its fixed
// identity.
func targetExpr(plan ActionPlan) string {
	switch {
	case plan.Target != nil:
		return plan.Target.Expr
	case plan.Action.TargetExpr != nil:
		return *plan.Action.TargetExpr
	case plan.Action.TargetIdentity != nil:
		return *plan.Action.TargetIdentity
	}
	return ""
}
