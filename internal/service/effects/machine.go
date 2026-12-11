package effects

import (
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"maps"
	"slices"
	"sort"
	"strconv"
	"time"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// Machine is the effect state machine over one transaction
// (docs/effectors/triggers.md, "Grouping and deduplication").
type Machine struct {
	tx  *gorm.DB
	now time.Time
	out *Outcome
	// stripes are the effect key stripes locked in tx (LockEffectKeys).
	stripes map[int]bool
}

// NewMachine runs state transitions in tx at time now, collecting jobs into out.
func NewMachine(tx *gorm.DB, now time.Time, out *Outcome) *Machine {
	return &Machine{tx: tx, now: now.UTC(), out: out, stripes: map[int]bool{}}
}

// ReconcileSubject applies one subject's evaluation to one rule action: the targets it
// resolves to now (none when it doesn't match), and since when it has matched. The subject
// joins the effect of every target in targets and leaves every other effect of the action.
//
// Lock order. Before touching any effect row, the transaction holds an advisory lock on
// the stripe of the key of every effect it can touch (the ones the subject is in, and the
// targets'): LockEffectKeys spreads keys over EffectKeyStripes stripes and takes the ones
// needed in ascending order, once per transaction, before the first reconcile (an
// evaluation locks the keys of every rule action it evaluates up front; a lone reconcile
// locks its own). Two reconciles that share an effect, or only a stripe, therefore never
// both hold effect rows: the second waits for the first's stripes holding none of them, so
// the row locks below (targets' order, then id order) can't deadlock between subjects
// (subject A joining [T1, T2] while subject B leaves T1 for T2), and the stripes themselves
// are taken in one global order. A transaction holds at most EffectKeyStripes of them,
// whatever the number of keys (Postgres's lock table is shared and small). The other lockers
// of effect rows can't close a cycle with it either:
//   - Tick, Redeliver and the agent's status report lock a single effect and wait for nothing
//     else while they hold it;
//   - rule and rule action changes (Clear, DropPending, RedeliverAction; ResumeAction locks
//     none) update the rule's row before they touch its effects, which waits for every
//     evaluation holding the rule's share lock, and new evaluations wait for the change:
//     they never work on the same rule's effects at once;
//   - deleting an agent locks its rules the same way, then their rule actions in id order
//     (as a registration of another agent updates its rule actions, RecheckRuleActions),
//     then its effects in id order (as Clear does), before dropping them;
//   - Prune skips effect rows locked by anyone (SKIP LOCKED, in each pass that deletes
//     effects), so it never waits for one.
func (m *Machine) ReconcileSubject(rule *effectors.Rule, action *effectors.RuleAction, subjectID uuid.UUID, targets []string, matchedSince time.Time) error {
	// Effects the subject belongs to now. Only reconciles of this subject (serialized by the
	// subject lock) and rule changes (serialized by the rule's lock) change them, so they
	// hold until commit.
	var current []struct {
		EffectID       uuid.UUID
		AgentID        uuid.UUID
		EffectorAction string
		TargetIdentity string
	}
	if err := m.tx.Raw(`
		SELECT es.effect_id, e.agent_id, e.effector_action, e.target_identity FROM ccf_effect_subjects es
		JOIN ccf_effects e ON e.id = es.effect_id
		WHERE e.rule_action_id = ? AND es.subject_id = ?`, action.ID, subjectID).Scan(&current).Error; err != nil {
		return fmt.Errorf("load subject effects: %w", err)
	}

	want := map[string]bool{}
	var lockKeys []string
	for _, t := range targets {
		want[t] = true
		lockKeys = append(lockKeys, effectKey(action.ID, action.AgentID, action.EffectorAction, t))
	}
	ids := map[uuid.UUID]struct{}{}
	for _, c := range current {
		ids[c.EffectID] = struct{}{}
		lockKeys = append(lockKeys, effectKey(action.ID, c.AgentID, c.EffectorAction, c.TargetIdentity))
	}
	if err := m.LockEffectKeys(lockKeys); err != nil {
		return err
	}
	// Create or find each target's effect. The no-op update on conflict locks an existing
	// row until commit, so retention can't prune it between here and the subject joining.
	for _, t := range targets {
		var row struct{ ID uuid.UUID }
		if err := m.tx.Raw(`
			INSERT INTO ccf_effects (id, rule_id, rule_action_id, agent_id, effector_action, target_identity, state, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (rule_action_id, agent_id, effector_action, target_identity)
			DO UPDATE SET target_identity = EXCLUDED.target_identity
			RETURNING id`,
			uuid.New(), rule.ID, action.ID, action.AgentID, action.EffectorAction, t, effectors.EffectStateInactive, m.now, m.now,
		).Scan(&row).Error; err != nil {
			return fmt.Errorf("create effect: %w", err)
		}
		ids[row.ID] = struct{}{}
	}
	if len(ids) == 0 {
		return nil
	}
	effects, err := m.lockEffects(keys(ids))
	if err != nil {
		return err
	}
	for i := range effects {
		e := &effects[i]
		var left []string
		belongs := want[e.TargetIdentity] && e.AgentID == action.AgentID && e.EffectorAction == action.EffectorAction
		if belongs {
			row := effectors.EffectSubject{EffectID: e.ID, SubjectID: subjectID, MatchedSince: matchedSince.UTC()}
			if err := m.tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&row).Error; err != nil {
				return fmt.Errorf("add effect subject: %w", err)
			}
		} else {
			var removed []effectors.EffectSubject
			if err := m.tx.Clauses(clause.Returning{}).
				Where("effect_id = ? AND subject_id = ?", e.ID, subjectID).
				Delete(&removed).Error; err != nil {
				return fmt.Errorf("remove effect subject: %w", err)
			}
			for _, r := range removed {
				if r.EnteredAt != nil {
					left = append(left, r.SubjectID.String())
				}
			}
		}
		if err := m.Settle(e, rule, action, left); err != nil {
			return err
		}
	}
	return nil
}

// effectKey is an effect's unique key (ccf_effects' unique index), as an advisory lock name.
func effectKey(ruleActionID, agentID uuid.UUID, effectorAction, target string) string {
	return fmt.Sprintf("rules-effect:%s:%s:%q:%s", ruleActionID, agentID, effectorAction, target)
}

// EffectKeyStripes is how many advisory locks effect keys are spread over (lock stripes): the
// most effect-key locks a transaction holds. Keys sharing a stripe only serialize their
// reconciles.
const EffectKeyStripes = 256

// stripeLockIDs are the stripes' advisory lock IDs.
var stripeLockIDs = func() [EffectKeyStripes]int64 {
	var ids [EffectKeyStripes]int64
	for i := range ids {
		h := fnv.New64a()
		_, _ = fmt.Fprintf(h, "rules-effect-stripe:%d", i)
		ids[i] = int64(h.Sum64())
	}
	return ids
}()

// effectKeyStripe is the stripe of an effect key.
func effectKeyStripe(key string) int {
	h := fnv.New64a()
	_, _ = h.Write([]byte(key))
	return int(h.Sum64() % EffectKeyStripes)
}

// errEffectKeysNotLocked is a reconcile needing a stripe its transaction didn't lock up front.
var errEffectKeysNotLocked = errors.New("lock effect keys: a transaction locks every effect key it reconciles up front")

// LockEffectKeys takes a transaction-level advisory lock on the stripe of each effect key, in
// ascending stripe order, so every transaction takes them in one global order. A transaction
// takes its stripes once: a later call whose keys need a stripe not taken yet fails (taking
// it then could deadlock), so a transaction reconciling several rule actions locks all their
// keys before the first.
func (m *Machine) LockEffectKeys(keys []string) error {
	need := map[int]bool{}
	for _, k := range keys {
		if s := effectKeyStripe(k); !m.stripes[s] {
			need[s] = true
		}
	}
	if len(need) == 0 {
		return nil
	}
	if len(m.stripes) > 0 {
		return errEffectKeysNotLocked
	}
	stripes := slices.Sorted(maps.Keys(need))
	ids := make([]string, len(stripes))
	for i, s := range stripes {
		ids[i] = strconv.FormatInt(stripeLockIDs[s], 10)
	}
	raw, err := json.Marshal(ids)
	if err != nil {
		return fmt.Errorf("lock effect keys: %w", err)
	}
	if err := m.tx.Exec(`
		SELECT pg_advisory_xact_lock(l) FROM (
			SELECT l::bigint AS l FROM jsonb_array_elements_text(?::jsonb) WITH ORDINALITY AS t(l, i) ORDER BY i
		) AS locks`, string(raw)).Error; err != nil {
		return fmt.Errorf("lock effect keys: %w", err)
	}
	for _, s := range stripes {
		m.stripes[s] = true
	}
	return nil
}

// SubjectEffectKeys are the keys of the effects of the rule actions that the subject is in.
func (m *Machine) SubjectEffectKeys(actionIDs []uuid.UUID, subjectID uuid.UUID) ([]string, error) {
	if len(actionIDs) == 0 {
		return nil, nil
	}
	var current []struct {
		RuleActionID   uuid.UUID
		AgentID        uuid.UUID
		EffectorAction string
		TargetIdentity string
	}
	if err := m.tx.Raw(`
		SELECT e.rule_action_id, e.agent_id, e.effector_action, e.target_identity FROM ccf_effect_subjects es
		JOIN ccf_effects e ON e.id = es.effect_id
		WHERE e.rule_action_id IN ? AND es.subject_id = ?`, actionIDs, subjectID).Scan(&current).Error; err != nil {
		return nil, fmt.Errorf("load subject effects: %w", err)
	}
	keys := make([]string, 0, len(current))
	for _, c := range current {
		keys = append(keys, effectKey(c.RuleActionID, c.AgentID, c.EffectorAction, c.TargetIdentity))
	}
	return keys, nil
}

func (m *Machine) lockEffects(ids []uuid.UUID) ([]effectors.Effect, error) {
	var effects []effectors.Effect
	if err := m.tx.Clauses(clause.Locking{Strength: "UPDATE"}).
		Where("id IN ?", ids).Order("id").Find(&effects).Error; err != nil {
		return nil, fmt.Errorf("lock effects: %w", err)
	}
	return effects, nil
}

// LockEffect loads one effect FOR UPDATE, or nil when it doesn't exist.
func (m *Machine) LockEffect(id uuid.UUID) (*effectors.Effect, error) {
	effects, err := m.lockEffects([]uuid.UUID{id})
	if err != nil || len(effects) == 0 {
		return nil, err
	}
	return &effects[0], nil
}

// Settle runs the state machine for a locked effect: subjects whose for + delay elapsed
// enter, and the effect activates, updates, repeats, finishes or clears accordingly. left are
// subjects that had entered and just left. Each delivered transition bumps the generation,
// records history and enqueues a delivery; the next due time is scheduled as a tick.
//
// Its cost doesn't grow with the effect's subjects: it updates only the pending subjects that
// are due, and reads whether any subject has entered or is pending and the earliest pending
// match, each through a partial index (EnsureIndexes), rather than loading every subject.
func (m *Machine) Settle(e *effectors.Effect, rule *effectors.Rule, action *effectors.RuleAction, left []string) error {
	entryDelay := time.Duration(rule.ForSeconds+action.DelaySeconds) * time.Second
	// A pending subject enters once matched_since + for + delay has passed.
	var entered []string
	if err := m.tx.Raw(`
		UPDATE ccf_effect_subjects SET entered_at = ?
		WHERE effect_id = ? AND entered_at IS NULL AND matched_since <= ?
		RETURNING subject_id`, m.now, e.ID, m.now.Add(-entryDelay)).Scan(&entered).Error; err != nil {
		return fmt.Errorf("enter subjects: %w", err)
	}
	slices.Sort(entered) // RETURNING has no order; history lists them by ID
	var held struct {
		Entered     bool
		NextPending *time.Time
	}
	if err := m.tx.Raw(`
		SELECT
			EXISTS (SELECT 1 FROM ccf_effect_subjects WHERE effect_id = ? AND entered_at IS NOT NULL) AS entered,
			(SELECT MIN(matched_since) FROM ccf_effect_subjects WHERE effect_id = ? AND entered_at IS NULL) AS next_pending`,
		e.ID, e.ID).Scan(&held).Error; err != nil {
		return fmt.Errorf("load effect subjects: %w", err)
	}
	pending := held.NextPending != nil
	var nextEntry *time.Time
	if pending {
		due := held.NextPending.Add(entryDelay)
		nextEntry = &due
	}

	transition := ""
	prev := e.State
	repeat := time.Duration(action.RepeatSeconds) * time.Second
	repeatDue := repeat > 0 && e.LastRepeatAt != nil && !m.now.Before(e.LastRepeatAt.Add(repeat))
	// recheck is when a due repeat that delivered nothing (waiting for a report, or for its
	// retry's backoff) is looked at again.
	var recheck *time.Time
	// nextRepeat handles a due repeat. The Nth (last) counted repeat is itself delivered as
	// finished, with repeat-count N. Only a repeat after a delivery that took counts
	// (repeatOutcome): the current generation reported applied or waiting. One reported
	// dismissed (a person rejected the result) stops the repeats without a delivery: the
	// state and the dismissed report stay, and the effect repeats no more (RepeatsStopped)
	// until it clears or a subject enters. One reported in-progress waits for the next
	// report: nothing is delivered, and the repeat stays due and is checked again one repeat interval later; an in-progress report older
	// than max(repeat, 1h) is taken as failed (the plugin may have crashed). Otherwise (no
	// report for the current generation, failed, unknown or a stale in-progress) the repeat
	// is a retry, delivered as redelivered with the state and repeat count unchanged;
	// consecutive retries back off (retryWait), and the one past the action's retry cap
	// (retryCap) is not sent: the effect gives up, finished, with its last report kept.
	nextRepeat := func() {
		switch repeatOutcome(e, repeat, m.now) {
		case repeatStops:
			// Nothing more is delivered for this instance: no generation, so the agent's
			// dismissed report stays the effect's status, and no state change (a state
			// changes only with a delivered generation).
			e.RetryCount = 0
			e.RepeatsStopped = true
			return
		case repeatWaits:
			r := m.now.Add(repeat)
			recheck = &r
			return
		case repeatRetries:
			due := e.LastRepeatAt.Add(retryWait(repeat, e.RetryCount+1))
			if m.now.Before(due) {
				recheck = &due
				return
			}
			now := m.now
			e.LastRepeatAt = &now
			e.RetryCount++
			transition = TransitionRedelivered
			if e.RetryCount > retryCap(action) {
				transition, e.State = TransitionFinished, effectors.EffectStateFinished
			}
			return
		}
		now := m.now
		e.LastRepeatAt = &now
		e.RetryCount = 0
		e.RepeatCount++
		transition, e.State = TransitionRepeated, effectors.EffectStateActive
		if action.MaxRepeats > 0 && e.RepeatCount >= action.MaxRepeats {
			transition, e.State = TransitionFinished, effectors.EffectStateFinished
		}
	}
	switch {
	case !held.Entered:
		if prev == effectors.EffectStateActive || prev == effectors.EffectStateFinished {
			transition = TransitionCleared
			e.State = effectors.EffectStateInactive
			e.ActiveSince, e.LastRepeatAt, e.RepeatCount, e.RetryCount = nil, nil, 0, 0
			e.RepeatsStopped = false
		} else if pending {
			e.State = effectors.EffectStatePending
		} else {
			e.State = effectors.EffectStateInactive
		}
	case prev == effectors.EffectStateInactive || prev == effectors.EffectStatePending:
		transition = TransitionActivated
		e.State = effectors.EffectStateActive
		now := m.now
		e.ActiveSince, e.LastRepeatAt, e.RepeatCount, e.RetryCount = &now, &now, 0, 0
		e.RepeatsStopped = false
	case prev == effectors.EffectStateFinished:
		switch {
		case len(entered) > 0:
			// A new subject entered a finished effect: it acts again, repeats counted afresh.
			transition = TransitionActivated
			e.State = effectors.EffectStateActive
			now := m.now
			e.LastRepeatAt, e.RepeatCount, e.RetryCount = &now, 0, 0
			e.RepeatsStopped = false
		case len(left) > 0:
			// Subjects left but others still hold: delivered as updated so the plugin can act
			// on the ones that left (resolve their messages). It stays finished.
			transition = TransitionUpdated
		case repeatDue && hasRepeatsLeft(e, action):
			// The action's repeats were raised (ResumeAction): the effect resumes at its next
			// repeat, its repeat count kept. Until then it stayed finished, so its state
			// changes only with a delivered generation. If its last delivery didn't take,
			// that repeat is a retry (redelivered) and it stays finished.
			nextRepeat()
		}
	case prev == effectors.EffectStateActive:
		switch {
		case len(entered) > 0 || len(left) > 0:
			transition = TransitionUpdated
			if len(entered) > 0 {
				// A new subject entered: repeats counted afresh, even after a dismissed report.
				now := m.now
				e.LastRepeatAt, e.RepeatCount, e.RetryCount = &now, 0, 0
				e.RepeatsStopped = false
			}
		case repeatDue && !e.RepeatsStopped:
			nextRepeat()
		}
	}

	if transition != "" {
		if err := m.bump(e, transition, entered, left); err != nil {
			return err
		}
	}
	if transition == TransitionActivated {
		// A new activation: its documents' changes count from it until the agent reports
		// acting on one of its generations (effector.ReportStatus moves ChangesFrom on).
		from := e.Generation - 1
		e.ChangesFrom = &from
	}
	if err := m.tx.Model(&effectors.Effect{}).Where("id = ?", e.ID).Updates(map[string]any{
		"state": e.State, "generation": e.Generation, "transition": e.Transition,
		"repeat_count": e.RepeatCount, "retry_count": e.RetryCount, "repeats_stopped": e.RepeatsStopped,
		"active_since": e.ActiveSince, "last_repeat_at": e.LastRepeatAt, "held": e.Held,
		"changes_from": e.ChangesFrom, "updated_at": m.now,
	}).Error; err != nil {
		return fmt.Errorf("save effect: %w", err)
	}

	next := nextEntry
	// An active effect whose repeats a dismissed report stopped has no repeat tick: its
	// LastRepeatAt + repeat stays past due.
	repeats := e.State == effectors.EffectStateActive && !e.RepeatsStopped
	resumes := e.State == effectors.EffectStateFinished && hasRepeatsLeft(e, action)
	if (repeats || resumes) && repeat > 0 && e.LastRepeatAt != nil {
		r := e.LastRepeatAt.Add(repeat)
		if recheck != nil {
			r = *recheck
		}
		if next == nil || r.Before(*next) {
			next = &r
		}
	}
	if next != nil {
		m.out.tick(e.ID, *next)
	}
	return nil
}

// What a due repeat does, from the agent's report of the effect's current generation.
const (
	repeatCounts  = iota // the delivery took: the repeat counts
	repeatStops          // dismissed: no more repeats, nothing delivered
	repeatWaits          // in-progress: wait for the next report
	repeatRetries        // not taken: retry it
)

// repeatOutcome is what a due repeat at now does: it counts when the agent reported the
// current generation applied or waiting; it stops the repeats on dismissed (a person rejected
// the result in the provider: it is neither repeated nor redelivered); it waits
// on in-progress, until that report is older than inProgressLimit(repeat); anything else (no
// report for the current generation, including one whose delivery failed for good, failed,
// unknown, or a stale in-progress) retries.
func repeatOutcome(e *effectors.Effect, repeat time.Duration, now time.Time) int {
	if e.AppliedGeneration == nil || *e.AppliedGeneration != e.Generation || e.AppliedStatus == nil {
		return repeatRetries
	}
	if TookEffect(*e.AppliedStatus) {
		return repeatCounts
	}
	switch *e.AppliedStatus {
	case types.EffectStatusDismissed:
		return repeatStops
	case types.EffectStatusInProgress:
		if e.AppliedAt != nil && !now.After(e.AppliedAt.Add(inProgressLimit(repeat))) {
			return repeatWaits
		}
	}
	return repeatRetries
}

// TookEffect reports whether a status says the delivery took: applied, or waiting (the plugin
// did its part and waits on someone, such as a pull request open for review). A due repeat
// counts after it (repeatOutcome), and a redelivery of an effect that gave up resumes it
// (ResumeGaveUp).
func TookEffect(status string) bool {
	return status == types.EffectStatusApplied || status == types.EffectStatusWaiting
}

// minInProgressLimit is the least time an in-progress report holds a due repeat.
const minInProgressLimit = time.Hour

// inProgressLimit is how long after an in-progress report (its applied_at) a due repeat keeps
// waiting for the next report: max(repeat, 1h). Plugins are third-party and may crash after
// reporting in-progress; an older report is taken as failed, so the effect is retried (and
// gives up at its retry cap) instead of waiting for ever.
func inProgressLimit(repeat time.Duration) time.Duration {
	return max(repeat, minInProgressLimit)
}

// minRetryCap and maxRetryBackoff bound an effect's consecutive retries: at least
// minRetryCap of them (max_repeats when higher), each waiting at most an hour (or repeat,
// when longer) after the last.
const (
	minRetryCap     = 3
	maxRetryBackoff = time.Hour
)

// retryCap is how many consecutive retries an effect gets before it gives up:
// max(max_repeats, 3), 3 when max_repeats is unset.
func retryCap(action *effectors.RuleAction) int {
	return max(action.MaxRepeats, minRetryCap)
}

// retryWait is how long the n-th consecutive retry (n >= 1) waits after the previous delivery:
// min(repeat * 2^(n-1), max(repeat, 1h)).
func retryWait(repeat time.Duration, n int) time.Duration {
	limit := max(repeat, maxRetryBackoff)
	wait := repeat
	for i := 1; i < n && wait < limit; i++ {
		wait *= 2
	}
	return min(wait, limit)
}

// hasRepeatsLeft reports whether the action repeats, the effect is below its max repeats, it
// hasn't given up retrying (retryCap) and a dismissed report didn't stop its repeats.
func hasRepeatsLeft(e *effectors.Effect, action *effectors.RuleAction) bool {
	return action.RepeatSeconds > 0 && (action.MaxRepeats <= 0 || e.RepeatCount < action.MaxRepeats) &&
		e.RetryCount <= retryCap(action) && !e.RepeatsStopped
}

// bump records a delivered transition: generation + 1, a history row and a delivery job (for
// an updated generation, one that may be coalesced with the effect's next updates).
// Every delivered generation is in the agent's held set until the agent reports it final
// (wire-interface.md "What the agent holds").
func (m *Machine) bump(e *effectors.Effect, transition string, entered, left []string) error {
	e.Generation++
	e.Transition = transition
	e.Held = true
	sort.Strings(entered)
	sort.Strings(left)
	history := effectors.EffectHistory{
		EffectID: e.ID, Generation: e.Generation, Transition: transition, State: e.State,
		Entered: datatypes.NewJSONSlice(nonNil(entered)), Left: datatypes.NewJSONSlice(nonNil(left)),
		RepeatCount: e.RepeatCount, At: m.now,
	}
	if err := m.tx.Create(&history).Error; err != nil {
		return fmt.Errorf("record effect history: %w", err)
	}
	if transition == TransitionUpdated {
		m.out.update(e.ID, e.Generation)
	} else {
		m.out.deliver(e.ID, e.Generation)
	}
	return nil
}

// Clear takes effects out of play: every subject is dropped, a delivered effect (active or
// finished) gets transition (disabled or removed) and turns inactive, and a pending one
// turns inactive silently.
func (m *Machine) Clear(effectIDs []uuid.UUID, transition string) error {
	if len(effectIDs) == 0 {
		return nil
	}
	effects, err := m.lockEffects(effectIDs)
	if err != nil {
		return err
	}
	for i := range effects {
		e := &effects[i]
		var removed []effectors.EffectSubject
		if err := m.tx.Clauses(clause.Returning{}).Where("effect_id = ?", e.ID).Delete(&removed).Error; err != nil {
			return fmt.Errorf("drop effect subjects: %w", err)
		}
		var left []string
		for _, r := range removed {
			if r.EnteredAt != nil {
				left = append(left, r.SubjectID.String())
			}
		}
		delivered := e.State == effectors.EffectStateActive || e.State == effectors.EffectStateFinished
		e.State = effectors.EffectStateInactive
		e.ActiveSince, e.LastRepeatAt, e.RepeatCount, e.RetryCount = nil, nil, 0, 0
		e.RepeatsStopped = false
		if delivered {
			if err := m.bump(e, transition, nil, left); err != nil {
				return err
			}
		}
		if err := m.tx.Model(&effectors.Effect{}).Where("id = ?", e.ID).Updates(map[string]any{
			"state": e.State, "generation": e.Generation, "transition": e.Transition,
			"repeat_count": 0, "retry_count": 0, "repeats_stopped": false, "active_since": nil, "last_repeat_at": nil,
			"held": e.Held, "updated_at": m.now,
		}).Error; err != nil {
			return fmt.Errorf("save effect: %w", err)
		}
	}
	return nil
}

// DropPending removes the subjects that haven't entered yet from the effects of a rule (or of
// one of its actions, when actionID is set) whose condition or target just changed: until the
// backfill reaches them they were evaluated against the old one, and a tick must not enter
// them meanwhile. A pending effect left without subjects turns inactive silently (nothing was
// delivered for it). The backfill adds back the subjects that still match, with the
// matched_since their match kept; subjects that entered stay until it re-evaluates them.
func (m *Machine) DropPending(ruleID uuid.UUID, actionID *uuid.UUID) error {
	q := m.tx.Model(&effectors.Effect{}).Where("rule_id = ?", ruleID).
		Where("EXISTS (SELECT 1 FROM ccf_effect_subjects s WHERE s.effect_id = ccf_effects.id AND s.entered_at IS NULL)")
	if actionID != nil {
		q = q.Where("rule_action_id = ?", *actionID)
	}
	var ids []uuid.UUID
	if err := q.Order("id").Pluck("id", &ids).Error; err != nil {
		return fmt.Errorf("list effects with pending subjects: %w", err)
	}
	if len(ids) == 0 {
		return nil
	}
	effects, err := m.lockEffects(ids)
	if err != nil {
		return err
	}
	for i := range effects {
		e := &effects[i]
		if err := m.tx.Where("effect_id = ? AND entered_at IS NULL", e.ID).Delete(&effectors.EffectSubject{}).Error; err != nil {
			return fmt.Errorf("drop pending subjects: %w", err)
		}
		if e.State != effectors.EffectStatePending {
			continue // active or finished: its entered subjects hold it
		}
		var left int64
		if err := m.tx.Model(&effectors.EffectSubject{}).Where("effect_id = ?", e.ID).Count(&left).Error; err != nil {
			return fmt.Errorf("count effect subjects: %w", err)
		}
		if left > 0 {
			continue
		}
		if err := m.tx.Model(&effectors.Effect{}).Where("id = ?", e.ID).Updates(map[string]any{
			"state": effectors.EffectStateInactive, "updated_at": m.now,
		}).Error; err != nil {
			return fmt.Errorf("save effect: %w", err)
		}
	}
	return nil
}

func keys(m map[uuid.UUID]struct{}) []uuid.UUID {
	out := make([]uuid.UUID, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.SortFunc(out, func(a, b uuid.UUID) int { return compareUUID(a, b) })
	return out
}

func compareUUID(a, b uuid.UUID) int {
	for i := range a {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

// ErrNotRedeliverable is returned by Redeliver for an effect that isn't active or finished
// and whose latest generation was delivered.
var ErrNotRedeliverable = errors.New("only an active or finished effect, or one whose latest generation wasn't delivered, can be redelivered")

// Redeliver is a person's redeliver of an effect. Two cases:
//
//   - The effect's latest generation is undelivered (UndeliveredGeneration == Generation: its
//     delivery failed for good, and the agent never accepted it). That same generation is
//     delivered again, in any state, without a new generation: it isn't a duplicate to the
//     agent, and an agent that fetched it since answers duplicate, which is harmless. This is
//     how a lost cleared reaches the agent, which otherwise keeps acting as if the effect is
//     active. A successful delivery clears the undelivered record.
//   - Otherwise an active or finished effect is applied again: a new generation with
//     transition redelivered and the same content, so the agent doesn't drop it as already
//     applied. Any other effect is ErrNotRedeliverable.
func (m *Machine) Redeliver(effectID uuid.UUID) (*effectors.Effect, error) {
	return m.redeliver(effectID, true)
}

// redeliver is Redeliver; resendUndelivered false always applies the effect again (a new
// generation), as RedeliverAction needs for changed params.
func (m *Machine) redeliver(effectID uuid.UUID, resendUndelivered bool) (*effectors.Effect, error) {
	e, err := m.LockEffect(effectID)
	if err != nil {
		return nil, err
	}
	if e == nil {
		return nil, ErrEffectNotFound
	}
	if resendUndelivered && e.UndeliveredGeneration != nil && *e.UndeliveredGeneration == e.Generation {
		m.out.resend(e.ID, e.Generation, m.now)
		return e, nil
	}
	if e.State != effectors.EffectStateActive && e.State != effectors.EffectStateFinished {
		return nil, ErrNotRedeliverable
	}
	if err := m.bump(e, TransitionRedelivered, nil, nil); err != nil {
		return nil, err
	}
	if err := m.tx.Model(&effectors.Effect{}).Where("id = ?", e.ID).Updates(map[string]any{
		"generation": e.Generation, "transition": e.Transition, "held": e.Held, "updated_at": m.now,
	}).Error; err != nil {
		return nil, fmt.Errorf("save effect: %w", err)
	}
	return e, nil
}

// RedeliverAction redelivers every active or finished effect of a rule action on its current
// agent and effector action (its params changed): plugins re-render what they posted, so each
// gets a new generation, even one whose latest generation is undelivered (the agent may hold
// that one with the old params). Pending and inactive effects aren't delivered as applied, so
// their next delivery simply carries the new params.
func (m *Machine) RedeliverAction(action *effectors.RuleAction) error {
	var ids []uuid.UUID
	if err := m.tx.Model(&effectors.Effect{}).
		Where("rule_action_id = ? AND agent_id = ? AND effector_action = ? AND state IN ?", action.ID, action.AgentID, action.EffectorAction,
			[]string{effectors.EffectStateActive, effectors.EffectStateFinished}).
		Order("id").Pluck("id", &ids).Error; err != nil {
		return fmt.Errorf("list the action's effects: %w", err)
	}
	for _, id := range ids {
		if _, err := m.redeliver(id, false); err != nil && !errors.Is(err, ErrNotRedeliverable) && !errors.Is(err, ErrEffectNotFound) {
			return err
		}
	}
	return nil
}

// ResumeAction resumes the reminders of a rule action whose repeat or max repeats changed:
// every finished effect on its current agent and effector action that has repeats left
// (repeat set, max repeats unset or above its repeat count, retries left, and not stopped by
// a dismissed report) gets a tick at
// its next repeat, last repeat + repeat (at once when that has passed). Nothing changes or is
// delivered now: the effect stays finished until Settle delivers that repeat, as repeated
// (active again, repeat count kept) or as finished when it reaches the new max repeats (or as
// a redelivered retry, still finished, when its last delivery didn't take). An effect that
// gave up retrying resumes here only when the raise lifts its retry cap above its retries
// (otherwise through ResumeGaveUp, once a redelivery of it is applied or waiting). An
// effect's state changes only together with a delivered generation, which status reports
// and the agent's held set rely on.
func (m *Machine) ResumeAction(action *effectors.RuleAction) error {
	if action.RepeatSeconds <= 0 {
		return nil
	}
	q := m.tx.Model(&effectors.Effect{}).Select("id", "last_repeat_at").
		Where("rule_action_id = ? AND agent_id = ? AND effector_action = ? AND state = ?", action.ID, action.AgentID, action.EffectorAction, effectors.EffectStateFinished)
	if action.MaxRepeats > 0 {
		q = q.Where("repeat_count < ?", action.MaxRepeats)
	}
	q = q.Where("retry_count <= ? AND NOT repeats_stopped", retryCap(action))
	var rows []struct {
		ID           uuid.UUID
		LastRepeatAt *time.Time
	}
	if err := q.Order("id").Scan(&rows).Error; err != nil {
		return fmt.Errorf("list the action's finished effects: %w", err)
	}
	repeat := time.Duration(action.RepeatSeconds) * time.Second
	for _, r := range rows {
		m.out.tick(r.ID, nextRepeatAt(r.LastRepeatAt, repeat, m.now))
	}
	return nil
}

// nextRepeatAt is when a resumed effect's next repeat is due: one repeat after its last one,
// or now when that has passed.
func nextRepeatAt(lastRepeatAt *time.Time, repeat time.Duration, now time.Time) time.Time {
	if lastRepeatAt != nil && lastRepeatAt.Add(repeat).After(now) {
		return lastRepeatAt.Add(repeat)
	}
	return now
}

// ResumeGaveUp resumes the repeats of an effect that gave up retrying (finished, its retries
// past its action's retry cap) once the agent reports applied or waiting (the delivery took,
// as repeatOutcome counts it) for a generation delivered after it gave up as redelivered: a person's redeliver, or its action's params changed
// (RedeliverAction). The target works again, so the reminders continue while the condition
// holds: its retries reset and its next repeat is scheduled one repeat after its last one (at
// once when that has passed), where it counts as usual (repeated, active again, or finished at
// max_repeats). Only such a generation resumes it: the finished delivery that gave up being
// applied doesn't, or a target that keeps failing would retry again and again. e is the
// effect, locked, with the agent's report recorded.
func (m *Machine) ResumeGaveUp(e *effectors.Effect) error {
	if e.State != effectors.EffectStateFinished || e.Transition != TransitionRedelivered ||
		e.AppliedGeneration == nil || *e.AppliedGeneration != e.Generation ||
		e.AppliedStatus == nil || !TookEffect(*e.AppliedStatus) {
		return nil
	}
	var action effectors.RuleAction
	err := m.tx.Take(&action, "id = ?", e.RuleActionID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("load the effect's rule action: %w", err)
	}
	if e.RetryCount <= retryCap(&action) {
		return nil
	}
	e.RetryCount = 0
	if err := m.tx.Model(&effectors.Effect{}).Where("id = ?", e.ID).
		Updates(map[string]any{"retry_count": 0, "updated_at": m.now}).Error; err != nil {
		return fmt.Errorf("reset the effect's retries: %w", err)
	}
	if hasRepeatsLeft(e, &action) {
		m.out.tick(e.ID, nextRepeatAt(e.LastRepeatAt, time.Duration(action.RepeatSeconds)*time.Second, m.now))
	}
	return nil
}
