// Package effectors holds the GORM models of rules, effects and effector registrations
// (docs/effectors/lld/api.md, "Data model").
package effectors

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

// Sources, rule kinds and domain event kinds.
const (
	SourceEvidence = "evidence"

	RuleKindState = "state"
	RuleKindEvent = "event"

	DomainEventSubjectChanged = "subject-changed"

	// SourceEngine is the outbox source of the rule engine's jobs: rows written in the
	// transaction that decided them (by the engine, or by a writer of data that subject
	// documents show), so a job is never lost to a failure after commit. The dispatcher
	// turns each into the River job of its kind.
	SourceEngine = "engine"
	// DomainEventEffectTick: effects.tick for an effect (subject_id), payload {"at"}.
	DomainEventEffectTick = "effect.tick"
	// DomainEventEffectDeliver: effects.deliver for an effect (subject_id), payload
	// {"generation"}.
	DomainEventEffectDeliver = "effect.deliver"
	// DomainEventRuleBackfill: rules.backfill for a rule (subject_id), payload
	// {"rule_action_id"}.
	DomainEventRuleBackfill = "rule.backfill"
	// DomainEventSubjectExpiry: rules.evaluate-expiry for a subject (subject_id), payload
	// {"source", "at"}: its latest evidence expires at "at".
	DomainEventSubjectExpiry = "subject.expiry"
	// DomainEventComponentsChanged: rules.components-changed for system components whose
	// title or defined component changed, or that were deleted or imported (subject_id: the
	// component, or the SSP for several), payload {"component_ids"}. The evidence streams
	// whose latest evidence links one of them are re-evaluated.
	DomainEventComponentsChanged = "components.changed"
)

// Effect states. pending is internal to the API and never delivered.
const (
	EffectStatePending  = "pending"
	EffectStateActive   = types.EffectStateActive
	EffectStateFinished = types.EffectStateFinished
	EffectStateInactive = types.EffectStateInactive
)

// Rule action statuses.
const (
	RuleActionStatusOK       = "ok"
	RuleActionStatusDegraded = "degraded"
)

// Agent effector (webhook) statuses.
const (
	AgentEffectorNotSet        = "not-set"
	AgentEffectorPendingVerify = "pending-verify"
	AgentEffectorReady         = "ready"
	AgentEffectorFailing       = "failing"
)

// DomainEvent is one row of the outbox: a producer records that a subject of a source
// changed, in the same transaction as the change. The dispatcher turns rows into rule
// evaluations and marks them processed.
type DomainEvent struct {
	ID         int64     `gorm:"primaryKey;autoIncrement"`
	Source     string    `gorm:"type:text;not null"`
	Kind       string    `gorm:"type:text;not null"`
	SubjectID  uuid.UUID `gorm:"type:uuid;not null"`
	OccurredAt time.Time `gorm:"not null"`
	// Payload carries a job row's arguments beyond the subject (SourceEngine rows).
	Payload     datatypes.JSON `gorm:"type:jsonb"`
	ProcessedAt *time.Time
}

func (DomainEvent) TableName() string { return "ccf_domain_events" }

// Rule is a trigger over a source and the actions it runs. Rules are soft-deleted so the
// effects they leave behind can still be delivered as removed.
type Rule struct {
	ID          uuid.UUID `gorm:"type:uuid;primaryKey"`
	Name        string    `gorm:"type:text;not null"`
	Description string    `gorm:"type:text"`
	Source      string    `gorm:"type:text;not null"`
	Kind        string    `gorm:"type:text;not null"`
	WhenExpr    string    `gorm:"type:text"`
	ForSeconds  int64     `gorm:"not null;default:0"`
	Enabled     bool      `gorm:"not null;default:false;index"`

	CreatedBy *uuid.UUID `gorm:"type:uuid"`
	UpdatedBy *uuid.UUID `gorm:"type:uuid"`
	CreatedAt time.Time
	UpdatedAt time.Time
	DeletedAt gorm.DeletedAt `gorm:"index"`

	Actions []RuleAction `gorm:"foreignKey:RuleID;constraint:OnDelete:CASCADE"`
}

func (Rule) TableName() string { return "ccf_rules" }

// BeforeCreate assigns the ID.
func (r *Rule) BeforeCreate(*gorm.DB) error {
	if r.ID == uuid.Nil {
		r.ID = uuid.New()
	}
	return nil
}

// RuleAction is one action of a rule: an effector action on an agent, and a target. Its ID
// is stable; effects are keyed by it. Soft-deleted, like rules.
type RuleAction struct {
	ID             uuid.UUID `gorm:"type:uuid;primaryKey"`
	RuleID         uuid.UUID `gorm:"type:uuid;not null;index"`
	AgentID        uuid.UUID `gorm:"type:uuid;not null;index"`
	EffectorAction string    `gorm:"type:text;not null"`
	// Exactly one of TargetIdentity (a fixed target) and TargetExpr (CEL) is set.
	TargetIdentity *string `gorm:"type:text"`
	TargetExpr     *string `gorm:"type:text"`
	DelaySeconds   int64   `gorm:"not null;default:0"`
	RepeatSeconds  int64   `gorm:"not null;default:0"`
	// MaxRepeats 0 means unlimited.
	MaxRepeats int    `gorm:"not null;default:0"`
	Status     string `gorm:"type:text;not null;default:'ok'"`
	// Params are the values the rule set for the effector action's parameters (a JSON
	// object; null when none), checked against the registered schema on save.
	Params datatypes.JSON `gorm:"type:jsonb"`

	CreatedAt time.Time
	UpdatedAt time.Time
	DeletedAt gorm.DeletedAt `gorm:"index"`
}

func (RuleAction) TableName() string { return "ccf_rule_actions" }

// BeforeCreate assigns the ID.
func (a *RuleAction) BeforeCreate(*gorm.DB) error {
	if a.ID == uuid.Nil {
		a.ID = uuid.New()
	}
	return nil
}

// RuleSubjectWatch is a subject that doesn't match a rule whose `when` references now, but
// whose result depends on now (partial evaluation with now unknown is undetermined): it can
// start matching without a write, so rules.sweep re-evaluates it. Matching now-dependent
// subjects are RuleSubjectMatch rows flagged now_dependent instead.
type RuleSubjectWatch struct {
	RuleID    uuid.UUID `gorm:"type:uuid;primaryKey"`
	SubjectID uuid.UUID `gorm:"type:uuid;primaryKey"`
	UpdatedAt time.Time
}

// TableName implements gorm's Tabler.
func (RuleSubjectWatch) TableName() string { return "ccf_rule_subject_watches" }

// RuleSubjectMatch is a subject that currently matches a rule's when, and since when, so
// `for` is timed per subject. Document is the subject document last evaluated.
type RuleSubjectMatch struct {
	RuleID       uuid.UUID      `gorm:"type:uuid;primaryKey"`
	SubjectID    uuid.UUID      `gorm:"type:uuid;primaryKey"`
	MatchedSince time.Time      `gorm:"not null"`
	Document     datatypes.JSON `gorm:"type:jsonb"`
	// NowDependent marks subjects whose result depends on `now` (rules.sweep).
	NowDependent bool `gorm:"not null;default:false"`
	UpdatedAt    time.Time
}

func (RuleSubjectMatch) TableName() string { return "ccf_rule_subject_matches" }

// Effect is the desired state of one rule action on one target, delivered to the agent it
// was created for. AgentID and EffectorAction are copied from the rule action when the
// effect is created, so repointing an action leaves its old effects (cleared as removed) on
// the old agent and starts new ones.
type Effect struct {
	ID             uuid.UUID `gorm:"type:uuid;primaryKey"`
	RuleID         uuid.UUID `gorm:"type:uuid;not null;index"`
	RuleActionID   uuid.UUID `gorm:"type:uuid;not null;uniqueIndex:idx_ccf_effects_key,priority:1"`
	AgentID        uuid.UUID `gorm:"type:uuid;not null;uniqueIndex:idx_ccf_effects_key,priority:2;index"`
	EffectorAction string    `gorm:"type:text;not null;uniqueIndex:idx_ccf_effects_key,priority:3"`
	TargetIdentity string    `gorm:"type:text;not null;uniqueIndex:idx_ccf_effects_key,priority:4"`

	State      string `gorm:"type:text;not null"`
	Generation int64  `gorm:"not null;default:0"`
	Transition string `gorm:"type:text"`
	// RepeatCount counts repeats since the last entry; reset to 0 when a subject enters.
	RepeatCount int `gorm:"not null;default:0"`
	// RetryCount counts the consecutive due repeats that found the current generation's
	// delivery not taken (no report, failed, unknown, or an in-progress report older than
	// max(repeat, 1h)): each was a retry (redelivered), and the one past the action's retry
	// cap gave the effect up (finished). Reset to 0 by a counted repeat, an activation, a
	// subject entering, a clear, and, for an effect that gave up, a redelivered generation
	// reported applied or waiting (effects.Machine.ResumeGaveUp).
	RetryCount int `gorm:"not null;default:0"`
	// RepeatsStopped is set when a due repeat found the current generation reported dismissed
	// (a person rejected the plugin's result in the provider): nothing was delivered, the
	// effect kept its state and dismissed report, and it repeats no more, whatever its
	// action's repeats, until a new activation, a subject entering or a clear resets it.
	RepeatsStopped bool       `gorm:"not null;default:false"`
	ActiveSince    *time.Time `gorm:""`
	LastRepeatAt   *time.Time `gorm:""`

	// ChangesFrom is the generation a document's trigger.changes count from (exclusive): the
	// latest generation the agent reported acting on (applied, waiting or dismissed) since the
	// effect last activated, or the generation before that activation while it reported none.
	// A report that isn't acting on one (in-progress, failed, unknown) leaves it, so the
	// changes of a delivery that failed are sent again. Nil on effects from before it.
	ChangesFrom *int64 `gorm:""`

	// Applied* are what the agent last reported, and only that.
	AppliedGeneration *int64         `gorm:""`
	AppliedStatus     *string        `gorm:"type:text"`
	AppliedMessage    *string        `gorm:"type:text"`
	AppliedLinks      datatypes.JSON `gorm:"type:jsonb"`
	AppliedRefs       datatypes.JSON `gorm:"type:jsonb"`
	AppliedAt         *time.Time     `gorm:""`
	// Undelivered* record a generation whose delivery failed for good: retries ran out
	// (24h), or the agent answered without taking it in a way a retry doesn't change (401,
	// 421 wrong-recipient, 400, 413, 422, 431, or any other answer but 2xx, 409, 403, 410,
	// 429 and 5xx).
	// When and why. The agent never accepted it, so it isn't a report; the agent applies it
	// when it next fetches its effects, or when a person re-sends it. Cleared once a delivery
	// of that generation or a later one succeeds, or the agent reports one.
	UndeliveredGeneration *int64     `gorm:""`
	UndeliveredAt         *time.Time `gorm:""`
	UndeliveredReason     *string    `gorm:"type:text"`
	// Held: whether it's in the agent's held set.
	Held bool `gorm:"not null;default:false"`

	CreatedAt time.Time
	UpdatedAt time.Time

	RuleAction *RuleAction `gorm:"foreignKey:RuleActionID;constraint:OnDelete:CASCADE"`
}

func (Effect) TableName() string { return "ccf_effects" }

// BeforeCreate assigns the ID.
func (e *Effect) BeforeCreate(*gorm.DB) error {
	if e.ID == uuid.Nil {
		e.ID = uuid.New()
	}
	return nil
}

// EffectSubject is a subject that maps to an effect's target. It counts for the effect once
// it has entered (EnteredAt set): it matched for the rule's `for` plus the action's delay.
type EffectSubject struct {
	EffectID     uuid.UUID  `gorm:"type:uuid;primaryKey"`
	SubjectID    uuid.UUID  `gorm:"type:uuid;primaryKey;index"`
	MatchedSince time.Time  `gorm:"not null"`
	EnteredAt    *time.Time `gorm:""`

	Effect *Effect `gorm:"foreignKey:EffectID;constraint:OnDelete:CASCADE"`
}

func (EffectSubject) TableName() string { return "ccf_effect_subjects" }

// EffectHistory is one generation of an effect: its transition, state and which subjects
// entered or left with it. Kept 24h.
type EffectHistory struct {
	ID          int64                       `gorm:"primaryKey;autoIncrement"`
	EffectID    uuid.UUID                   `gorm:"type:uuid;not null;index:idx_ccf_effect_history_effect,priority:1"`
	Generation  int64                       `gorm:"not null;index:idx_ccf_effect_history_effect,priority:2"`
	Transition  string                      `gorm:"type:text;not null"`
	State       string                      `gorm:"type:text;not null"`
	Entered     datatypes.JSONSlice[string] `gorm:"type:jsonb"`
	Left        datatypes.JSONSlice[string] `gorm:"type:jsonb"`
	RepeatCount int                         `gorm:"not null;default:0"`
	At          time.Time                   `gorm:"not null;index"`

	Effect *Effect `gorm:"foreignKey:EffectID;constraint:OnDelete:CASCADE"`
}

func (EffectHistory) TableName() string { return "ccf_effect_history" }

// EffectDelivery is one webhook delivery attempt. Kept 24h.
type EffectDelivery struct {
	ID         int64     `gorm:"primaryKey;autoIncrement"`
	EffectID   uuid.UUID `gorm:"type:uuid;not null;index"`
	Generation int64     `gorm:"not null"`
	WebhookID  string    `gorm:"type:text;not null"`
	Attempt    int       `gorm:"not null"`
	StatusCode *int      `gorm:""`
	Error      *string   `gorm:"type:text"`
	At         time.Time `gorm:"not null;index"`

	Effect *Effect `gorm:"foreignKey:EffectID;constraint:OnDelete:CASCADE"`
}

func (EffectDelivery) TableName() string { return "ccf_effect_deliveries" }

// RuleError is an expression that failed at evaluation time, upserted per (rule, rule
// action, subject). RuleActionID is nil for the rule's `when`.
type RuleError struct {
	ID           uuid.UUID  `gorm:"type:uuid;primaryKey"`
	RuleID       uuid.UUID  `gorm:"type:uuid;not null;index"`
	RuleActionID *uuid.UUID `gorm:"type:uuid"`
	SubjectID    uuid.UUID  `gorm:"type:uuid;not null"`
	Expression   string     `gorm:"type:text;not null"`
	Error        string     `gorm:"type:text;not null"`
	Count        int64      `gorm:"not null;default:1"`
	FirstSeen    time.Time  `gorm:"not null"`
	LastSeen     time.Time  `gorm:"not null"`

	Rule *Rule `gorm:"foreignKey:RuleID;constraint:OnDelete:CASCADE"`
}

func (RuleError) TableName() string { return "ccf_rule_errors" }

// AgentEffector is an agent's effector side: where the API delivers to and whether that URL
// is verified.
type AgentEffector struct {
	AgentID     uuid.UUID  `gorm:"type:uuid;primaryKey"`
	BaseURL     string     `gorm:"type:text"`
	Status      string     `gorm:"type:text;not null;default:'not-set'"`
	VerifiedAt  *time.Time `gorm:""`
	VerifiedKid *string    `gorm:"type:text"`
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

func (AgentEffector) TableName() string { return "ccf_agent_effectors" }

// AgentEffectorInstance is one agent instance's effector registration.
type AgentEffectorInstance struct {
	AgentID      uuid.UUID  `gorm:"type:uuid;primaryKey"`
	InstanceID   uuid.UUID  `gorm:"type:uuid;primaryKey"`
	Revision     int64      `gorm:"not null;default:0"`
	BodyDigest   string     `gorm:"type:text"`
	Version      string     `gorm:"type:text"`
	RegisteredAt time.Time  `gorm:"not null"`
	HeartbeatAt  *time.Time `gorm:""`
}

func (AgentEffectorInstance) TableName() string { return "ccf_agent_effector_instances" }

// EffectorAction is an effector action an agent instance registered. Its config never
// leaves the agent.
type EffectorAction struct {
	AgentID            uuid.UUID                                          `gorm:"type:uuid;primaryKey"`
	InstanceID         uuid.UUID                                          `gorm:"type:uuid;primaryKey"`
	Name               string                                             `gorm:"type:text;primaryKey"`
	Plugin             string                                             `gorm:"type:text;not null"`
	Effect             string                                             `gorm:"type:text;not null"`
	RuleKinds          datatypes.JSONSlice[string]                        `gorm:"type:jsonb"`
	Targets            datatypes.JSONType[types.EffectorActionTargets]    `gorm:"type:jsonb"`
	TargetSchemes      datatypes.JSONSlice[types.EffectorTargetScheme]    `gorm:"type:jsonb"`
	OnClear            string                                             `gorm:"type:text"`
	Description        string                                             `gorm:"type:text"`
	PublishTargets     bool                                               `gorm:"not null;default:false"`
	SupportsExceptions bool                                               `gorm:"not null;default:false"`
	Observations       datatypes.JSONSlice[types.EffectorObservationType] `gorm:"type:jsonb"`
	// ParamsSchema, ParamsDefaults and ParamsLocked are the registered params: the plugin's
	// parameter schema, the operator's defaults (an object) and locked paths (an array of
	// strings). Each is null when not registered.
	ParamsSchema   datatypes.JSON `gorm:"type:jsonb"`
	ParamsDefaults datatypes.JSON `gorm:"type:jsonb"`
	ParamsLocked   datatypes.JSON `gorm:"type:jsonb"`
}

func (EffectorAction) TableName() string { return "ccf_effector_actions" }

// Models lists every model of the package in dependency order, for AutoMigrate.
func Models() []any {
	return []any{
		&DomainEvent{},
		&Rule{},
		&RuleAction{},
		&RuleSubjectMatch{},
		&RuleSubjectWatch{},
		&Effect{},
		&EffectSubject{},
		&EffectHistory{},
		&EffectDelivery{},
		&RuleError{},
		&AgentEffector{},
		&AgentEffectorInstance{},
		&EffectorAction{},
	}
}

// ModelsReversed lists the models in reverse dependency order, for DropTable.
func ModelsReversed() []any {
	models := Models()
	out := make([]any, 0, len(models))
	for i := len(models) - 1; i >= 0; i-- {
		out = append(out, models[i])
	}
	return out
}

// RuleNameIndex is the unique index on live rules' names, compared trimmed and
// case-insensitively: two rules (not deleted) can't share a name.
const RuleNameIndex = "idx_ccf_rules_name_lower"

// EnsureIndexes creates the indexes GORM tags can't express: the outbox's partial index on
// unprocessed rows, the rule error upsert key (a nil rule action is one key), an effect's
// pending and entered subjects (the state machine reads the earliest pending match and
// whether any subject entered without loading the effect's subjects) and the unique rule
// name (RuleNameIndex, after ensureRuleNameIndex renames existing duplicates).
func EnsureIndexes(db *gorm.DB) error {
	if db.Name() != "postgres" {
		return nil
	}
	stmts := []string{
		`CREATE INDEX IF NOT EXISTS idx_ccf_domain_events_unprocessed ON ccf_domain_events (id) WHERE processed_at IS NULL`,
		`CREATE INDEX IF NOT EXISTS idx_ccf_domain_events_processed ON ccf_domain_events (processed_at) WHERE processed_at IS NOT NULL`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_ccf_rule_errors_key ON ccf_rule_errors (rule_id, COALESCE(rule_action_id, '00000000-0000-0000-0000-000000000000'::uuid), subject_id)`,
		`CREATE INDEX IF NOT EXISTS idx_ccf_effect_subjects_pending ON ccf_effect_subjects (effect_id, matched_since) WHERE entered_at IS NULL`,
		`CREATE INDEX IF NOT EXISTS idx_ccf_effect_subjects_entered ON ccf_effect_subjects (effect_id, entered_at, subject_id) WHERE entered_at IS NOT NULL`,
		// An effect's subjects in the order its views page them.
		`CREATE INDEX IF NOT EXISTS idx_ccf_effect_subjects_order ON ccf_effect_subjects (effect_id, matched_since, subject_id)`,
	}
	for _, stmt := range stmts {
		if err := db.Exec(stmt).Error; err != nil {
			return err
		}
	}
	return ensureRuleNameIndex(db)
}

// ensureRuleNameIndex creates RuleNameIndex. A database from before it may hold live rules
// sharing a name, which would fail the index: in the same transaction, under a lock that keeps
// rule writes out, each group of duplicates keeps its oldest rule's name (by created_at, then
// id) and the others are renamed "<name> (2)", "<name> (3)", ... in that order, skipping a
// suffix another live rule already has. Once the index exists this does nothing.
func ensureRuleNameIndex(db *gorm.DB) error {
	var exists bool
	if err := db.Raw(`SELECT EXISTS (SELECT 1 FROM pg_indexes WHERE schemaname = current_schema() AND indexname = ?)`, RuleNameIndex).Scan(&exists).Error; err != nil {
		return fmt.Errorf("look up %s: %w", RuleNameIndex, err)
	}
	if exists {
		return nil
	}
	return db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec(`LOCK TABLE ccf_rules IN SHARE ROW EXCLUSIVE MODE`).Error; err != nil {
			return fmt.Errorf("lock rules: %w", err)
		}
		if err := dedupeRuleNames(tx); err != nil {
			return err
		}
		return tx.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS ` + RuleNameIndex + ` ON ccf_rules (lower(btrim(name))) WHERE deleted_at IS NULL`).Error
	})
}

// dedupeRuleNames renames every live rule whose name (trimmed, case-insensitively) an older
// live rule already has, as ensureRuleNameIndex describes. It is idempotent: without
// duplicates it changes nothing.
func dedupeRuleNames(tx *gorm.DB) error {
	var dups []struct {
		ID   uuid.UUID
		Name string
	}
	if err := tx.Raw(`
		SELECT id, name FROM (
			SELECT id, name, lower(btrim(name)) AS key,
				row_number() OVER (PARTITION BY lower(btrim(name)) ORDER BY created_at, id) AS n
			FROM ccf_rules WHERE deleted_at IS NULL
		) r WHERE n > 1 ORDER BY key, n`).Scan(&dups).Error; err != nil {
		return fmt.Errorf("list duplicate rule names: %w", err)
	}
	for _, d := range dups {
		base := strings.TrimSpace(d.Name)
		for k := 2; ; k++ {
			candidate := fmt.Sprintf("%s (%d)", base, k)
			var taken bool
			if err := tx.Raw(`SELECT EXISTS (SELECT 1 FROM ccf_rules WHERE deleted_at IS NULL AND lower(btrim(name)) = lower(btrim(?)))`, candidate).Scan(&taken).Error; err != nil {
				return fmt.Errorf("check rule name: %w", err)
			}
			if taken {
				continue
			}
			if err := tx.Exec(`UPDATE ccf_rules SET name = ?, updated_at = now() WHERE id = ?`, candidate, d.ID).Error; err != nil {
				return fmt.Errorf("rename duplicate rule %s: %w", d.ID, err)
			}
			break
		}
	}
	return nil
}

// DecodeParams decodes a stored parameter object (a rule action's params, an action's
// operator defaults); null or empty is an empty object.
func DecodeParams(raw datatypes.JSON) (map[string]any, error) {
	out := map[string]any{}
	if isNullJSON(raw) {
		return out, nil
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	if out == nil {
		out = map[string]any{}
	}
	return out, nil
}

// EncodeParams encodes a parameter object for storage; an empty one is stored as null.
func EncodeParams(p map[string]any) (datatypes.JSON, error) {
	if len(p) == 0 {
		return nil, nil
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	return datatypes.JSON(raw), nil
}

// Locked decodes the action's locked parameter paths. A stored list that doesn't decode is
// an error, never "nothing locked": callers must fail closed.
func (a EffectorAction) Locked() ([]string, error) {
	var out []string
	if isNullJSON(a.ParamsLocked) {
		return out, nil
	}
	if err := json.Unmarshal(a.ParamsLocked, &out); err != nil {
		return nil, fmt.Errorf("decode params_locked: %w", err)
	}
	return out, nil
}

// Schema returns the action's raw parameter schema, nil when it registered none.
func (a EffectorAction) Schema() json.RawMessage {
	if isNullJSON(a.ParamsSchema) {
		return nil
	}
	return json.RawMessage(a.ParamsSchema)
}

func isNullJSON(raw datatypes.JSON) bool {
	t := strings.TrimSpace(string(raw))
	return t == "" || t == "null"
}
