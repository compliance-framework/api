package rules

import (
	"time"

	"github.com/google/uuid"
)

// Job kinds of the rule engine.
const (
	JobKindEvaluateSubject = "rules.evaluate-subject"
	JobKindBackfill        = "rules.backfill"
	JobKindEvaluateExpiry  = "rules.evaluate-expiry"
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
	// EventID is the outbox row that asked for the backfill. The job is unique by its args,
	// so the row enqueued after commit and again by the dispatcher (before it was marked
	// processed) is one backfill. Zero when no row asked for it: not unique.
	EventID int64 `json:"event_id,omitempty"`
}

// Kind implements river.JobArgs.
func (BackfillArgs) Kind() string { return JobKindBackfill }

// EvaluateExpiryArgs evaluates a subject when its latest evidence expires, so the stream
// turns expired on time. There is at most one per subject (the unique fields): the job runs at
// the earliest expiry it was asked for and, when the subject's latest evidence expires later
// by then, waits for that instead. At is the expiry it was scheduled for.
type EvaluateExpiryArgs struct {
	Source    string    `json:"source" river:"unique"`
	SubjectID uuid.UUID `json:"subject_id" river:"unique"`
	At        time.Time `json:"at"`
}

// Kind implements river.JobArgs.
func (EvaluateExpiryArgs) Kind() string { return JobKindEvaluateExpiry }
