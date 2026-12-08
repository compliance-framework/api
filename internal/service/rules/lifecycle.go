package rules

import (
	"context"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"gorm.io/gorm"
)

// ChangeKind is a change to a rule or one of its actions that affects its effects
// (docs/effectors/user-interface.md, "Rule actions are resources").
type ChangeKind string

const (
	// RuleCreated: evaluate the new rule against every subject (when enabled).
	RuleCreated ChangeKind = "rule-created"
	// RuleTriggerChanged: re-evaluate the rule; effects are diffed by (action, target).
	RuleTriggerChanged ChangeKind = "rule-trigger-changed"
	// RuleEnabled: evaluate the rule from scratch.
	RuleEnabled ChangeKind = "rule-enabled"
	// RuleDisabled: every effect of the rule is cleared as disabled.
	RuleDisabled ChangeKind = "rule-disabled"
	// RuleDeleted: every effect of the rule is cleared as removed.
	RuleDeleted ChangeKind = "rule-deleted"
	// ActionCreated: evaluate the new action.
	ActionCreated ChangeKind = "action-created"
	// ActionChanged: the action's target, delay, repeat or max repeats changed; re-evaluate it.
	ActionChanged ChangeKind = "action-changed"
	// ActionParamsChanged: only the action's params changed; its delivered effects are
	// redelivered so plugins re-render them.
	ActionParamsChanged ChangeKind = "action-params-changed"
	// ActionRepointed: the action's agent or effector action changed; its effects are
	// cleared as removed on the old agent and it's evaluated from scratch.
	ActionRepointed ChangeKind = "action-repointed"
	// ActionDeleted: the action's effects are cleared as removed.
	ActionDeleted ChangeKind = "action-deleted"
)

// Change is one change, with the rule (and action) as saved.
type Change struct {
	Kind   ChangeKind
	Rule   effectors.Rule
	Action *effectors.RuleAction
	// ParamsChanged: the action's params changed (ActionChanged, ActionParamsChanged): its
	// active and finished effects are redelivered.
	ParamsChanged bool
	// RepeatsChanged: the action's repeat or max repeats changed (ActionChanged): its
	// finished effects with repeats left resume.
	RepeatsChanged bool
	// TargetChanged: the action's target changed (ActionChanged): subjects that haven't
	// entered its effects yet are dropped until the backfill re-evaluates them.
	TargetChanged bool
}

// AfterCommit is work to run once the transaction that saved a change commits (enqueuing
// jobs). Nil means nothing to do.
type AfterCommit func(ctx context.Context) error

// Lifecycle applies rule changes to effects. Apply runs inside the transaction that saves
// the change.
type Lifecycle interface {
	Apply(ctx context.Context, tx *gorm.DB, change Change) (AfterCommit, error)
}
