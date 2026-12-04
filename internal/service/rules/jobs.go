package rules

import "github.com/google/uuid"

// Job kinds of the rule engine.
const (
	JobKindEvaluateSubject = "rules.evaluate-subject"
	JobKindBackfill        = "rules.backfill"
)

// EvaluateSubjectArgs evaluates every enabled rule of a source against one subject.
type EvaluateSubjectArgs struct {
	Source    string    `json:"source"`
	SubjectID uuid.UUID `json:"subject_id"`
}

// Kind implements river.JobArgs.
func (EvaluateSubjectArgs) Kind() string { return JobKindEvaluateSubject }

// BackfillArgs evaluates one rule (or, with RuleActionID, one of its actions) against every
// subject of its source.
type BackfillArgs struct {
	RuleID       uuid.UUID  `json:"rule_id"`
	RuleActionID *uuid.UUID `json:"rule_action_id,omitempty"`
}

// Kind implements river.JobArgs.
func (BackfillArgs) Kind() string { return JobKindBackfill }
