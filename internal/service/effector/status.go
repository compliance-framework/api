package effector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// Errors of the agent's effect routes.
var (
	// ErrEffectNotFound: the effect doesn't exist or the agent doesn't own it (404).
	ErrEffectNotFound = errors.New("effect not found")
	// ErrStaleGeneration: a status report for a generation lower than one already reported
	// (409).
	ErrStaleGeneration = errors.New("a higher generation was already reported")
	// ErrNoActions: the agent has registered no effector actions (403 on the effects routes).
	ErrNoActions = errors.New("the agent has not registered effector actions")
)

// DefaultEffectsPageSize is the page size of the agent's effects list.
const DefaultEffectsPageSize = 100

// HeldPair is one (effect ID, generation) of a held set.
type HeldPair struct {
	ID         string
	Generation int64
}

// HeldDigest is the heartbeat's held_digest over pairs, in the agent's format: "sha256:" and
// the hex SHA-256 over "<effect-id> <generation>\n" lines sorted by effect ID. An empty set
// hashes the empty string.
func HeldDigest(pairs []HeldPair) string {
	sorted := slices.Clone(pairs)
	slices.SortFunc(sorted, func(a, b HeldPair) int { return strings.Compare(a.ID, b.ID) })
	h := sha256.New()
	for _, p := range sorted {
		h.Write([]byte(p.ID))
		h.Write([]byte{' '})
		h.Write([]byte(strconv.FormatInt(p.Generation, 10)))
		h.Write([]byte{'\n'})
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// DesiredHeldDigest is the digest of the set the API wants the agent to hold.
func (s *Service) DesiredHeldDigest(ctx context.Context, agentID uuid.UUID) (string, error) {
	var rows []struct {
		ID         uuid.UUID
		Generation int64
	}
	if err := s.db.WithContext(ctx).Model(&effectors.Effect{}).Select("id", "generation").
		Where("agent_id = ? AND held", agentID).Scan(&rows).Error; err != nil {
		return "", err
	}
	pairs := make([]HeldPair, 0, len(rows))
	for _, r := range rows {
		pairs = append(pairs, HeldPair{ID: r.ID.String(), Generation: r.Generation})
	}
	return HeldDigest(pairs), nil
}

// Heartbeat handles a heartbeat's effector block: it stores the held digest, re-checks the
// agent's rule actions, compares the digest with the desired held set, consumes an admin's
// resync request, and enqueues verification while it's pending.
func (s *Service) Heartbeat(ctx context.Context, agentID, instanceID uuid.UUID, block types.EffectorHeartbeat) (*types.EffectorHeartbeatResponse, error) {
	db := s.db.WithContext(ctx)
	now := s.now().UTC()
	digest := block.HeldDigest
	if err := db.Model(&effectors.AgentEffectorInstance{}).Where("agent_id = ? AND instance_id = ?", agentID, instanceID).
		Updates(map[string]any{"held_digest": digest, "heartbeat_at": now}).Error; err != nil {
		return nil, err
	}
	// A heartbeat keeps the instance fresh: rule actions degraded while it was stale recover.
	if err := s.RecheckRuleActions(ctx, s.db, agentID); err != nil {
		s.logger.Warnw("Failed to re-check the agent's rule actions", "agent_id", agentID, "error", err)
	}
	desired, err := s.DesiredHeldDigest(ctx, agentID)
	if err != nil {
		return nil, err
	}
	resync := desired != digest
	res := db.Model(&effectors.AgentEffector{}).Where("agent_id = ? AND resync_requested", agentID).
		Updates(map[string]any{"resync_requested": false, "updated_at": now})
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected > 0 {
		resync = true
	}
	ae, err := s.agentEffector(ctx, s.db, agentID)
	if err != nil {
		return nil, err
	}
	if s.needsVerify(ae) {
		s.enqueueVerify(ctx, agentID)
	}
	return &types.EffectorHeartbeatResponse{Resync: resync, DeliveryKeys: s.DeliveryKeys()}, nil
}

// hasActions reports whether the agent has registered any effector action.
func (s *Service) hasActions(ctx context.Context, agentID uuid.UUID) (bool, error) {
	var n int64
	err := s.db.WithContext(ctx).Model(&effectors.EffectorAction{}).Where("agent_id = ?", agentID).Limit(1).Count(&n).Error
	return n > 0, err
}

// wireStates maps each state an effect document shows (types.Effect.State) to the effect
// states it shows that way: a pending effect is shown as inactive (effects.Document), so the
// agent's ?state= filter matches what its documents say.
var wireStates = map[string][]string{
	types.EffectStateActive:   {effectors.EffectStateActive},
	types.EffectStateFinished: {effectors.EffectStateFinished},
	types.EffectStateInactive: {effectors.EffectStateInactive, effectors.EffectStatePending},
	types.EffectStateOccurred: {types.EffectStateOccurred},
}

// wireStateNames are the keys of wireStates, for the error message.
var wireStateNames = []string{types.EffectStateActive, types.EffectStateFinished, types.EffectStateInactive, types.EffectStateOccurred}

// PrintableText reports whether a query value can be compared with a text column: valid
// UTF-8 of printable characters (no NUL, which Postgres rejects, 22021).
func PrintableText(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// ListEffects returns one page of the effects the agent holds, ordered by ID, with their
// documents built now. state filters by the state the documents show (active, finished,
// inactive, occurred); any other value, and a plugin that isn't PrintableText, is a
// *ValidationError. cursor is the previous page's next cursor ("" for the first page);
// the returned cursor is "" on the last page.
func (s *Service) ListEffects(ctx context.Context, agentID uuid.UUID, plugin, state, cursor string, limit int) ([]types.Effect, string, error) {
	ok, err := s.hasActions(ctx, agentID)
	if err != nil {
		return nil, "", err
	}
	if !ok {
		return nil, "", ErrNoActions
	}
	if limit <= 0 {
		limit = DefaultEffectsPageSize
	}
	q := s.db.WithContext(ctx).Model(&effectors.Effect{}).Where("agent_id = ? AND held", agentID).Order("id").Limit(limit + 1)
	if cursor != "" {
		after, err := uuid.Parse(cursor)
		if err != nil {
			return nil, "", &ValidationError{Fields: map[string]any{"cursor": "invalid cursor"}}
		}
		q = q.Where("id > ?", after)
	}
	if state != "" {
		states, ok := wireStates[state]
		if !ok {
			return nil, "", &ValidationError{Fields: map[string]any{"state": fmt.Sprintf("%q must be one of %s", state, strings.Join(wireStateNames, ", "))}}
		}
		q = q.Where("state IN ?", states)
	}
	if plugin != "" {
		if !PrintableText(plugin) {
			return nil, "", &ValidationError{Fields: map[string]any{"plugin": "must be printable UTF-8"}}
		}
		q = q.Where("effector_action IN (?)", s.db.Model(&effectors.EffectorAction{}).Distinct("name").Where("agent_id = ? AND plugin = ?", agentID, plugin))
	}
	var ids []uuid.UUID
	if err := q.Pluck("id", &ids).Error; err != nil {
		return nil, "", err
	}
	next := ""
	if len(ids) > limit {
		ids = ids[:limit]
		next = ids[len(ids)-1].String()
	}
	out := make([]types.Effect, 0, len(ids))
	for _, id := range ids {
		hook, _, err := effects.LoadWebhook(ctx, s.db, id, s.webBaseURL)
		if errors.Is(err, effects.ErrEffectNotFound) {
			continue
		}
		if err != nil {
			return nil, "", err
		}
		out = append(out, *hook.Effect)
	}
	return out, next, nil
}

// GetEffect returns one of the agent's effects at its current generation.
func (s *Service) GetEffect(ctx context.Context, agentID, effectID uuid.UUID) (*types.Effect, error) {
	ok, err := s.hasActions(ctx, agentID)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrNoActions
	}
	var n int64
	if err := s.db.WithContext(ctx).Model(&effectors.Effect{}).Where("id = ? AND agent_id = ?", effectID, agentID).Count(&n).Error; err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, ErrEffectNotFound
	}
	hook, _, err := effects.LoadWebhook(ctx, s.db, effectID, s.webBaseURL)
	if errors.Is(err, effects.ErrEffectNotFound) {
		return nil, ErrEffectNotFound
	}
	if err != nil {
		return nil, err
	}
	return hook.Effect, nil
}

// MergeRefs merges reported refs into stored ones key by key: reported keys overwrite, a
// null value removes the key, unmentioned keys are kept.
func MergeRefs(stored, reported map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range stored {
		out[k] = v
	}
	for k, v := range reported {
		if v == nil {
			delete(out, k)
			continue
		}
		out[k] = v
	}
	return out
}

// isFinal reports whether a status for an effect in state ends its time in the held set
// (wire-interface.md "What the agent holds"): finished and inactive state effects once
// applied; event effects on any final status. The status is for the effect's current
// generation. A pending effect counts as inactive: it's an inactive one a subject matches
// again before entering, which changes its state without a new generation, and the agent was
// given it as inactive (effects.Document). Inactive and pending are the only states an effect
// moves between without one.
func isFinal(state, status string) bool {
	switch state {
	case effectors.EffectStateFinished, effectors.EffectStateInactive, effectors.EffectStatePending:
		return status == types.EffectStatusApplied
	case types.EffectStateOccurred:
		return status == types.EffectStatusApplied || status == types.EffectStatusFailed || status == types.EffectStatusDismissed
	}
	return false
}

// maxObservedSkew is how far ahead of the API's clock a status report's observed-at may be
// (the agent's clock skew). A later observed-at is ignored.
const maxObservedSkew = 5 * time.Minute

// ReportStatus records an agent's status report for one of its effects (wire-interface.md,
// Status): status and message replaced, refs merged, links replaced when present (invalid
// ones dropped and counted in the message). A report of the current generation's final status drops the effect
// from the held set.
func (s *Service) ReportStatus(ctx context.Context, agentID, effectID uuid.UUID, r types.EffectStatusReport) error {
	r, err := StorableStatusReport(r)
	if err != nil {
		return err
	}
	if err := ValidateStatusReport(r); err != nil {
		return err
	}
	ok, err := s.hasActions(ctx, agentID)
	if err != nil {
		return err
	}
	if !ok {
		return ErrNoActions
	}
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var e effectors.Effect
		err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&e, "id = ? AND agent_id = ?", effectID, agentID).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrEffectNotFound
		}
		if err != nil {
			return err
		}
		if r.Generation > e.Generation {
			return &ValidationError{Fields: map[string]any{"generation": fmt.Sprintf("generation %d doesn't exist (current %d)", r.Generation, e.Generation)}}
		}
		if e.AppliedGeneration != nil && r.Generation < *e.AppliedGeneration {
			return fmt.Errorf("%w: reported %d, already %d", ErrStaleGeneration, r.Generation, *e.AppliedGeneration)
		}
		updates := map[string]any{
			"applied_generation": r.Generation,
			"applied_status":     r.Status,
			"applied_message":    nil,
			"applied_at":         s.now().UTC(),
			"updated_at":         s.now().UTC(),
		}
		links, dropped := ValidLinks(r.Links)
		if msg := withDroppedLinks(r.Message, dropped); msg != "" {
			updates["applied_message"] = msg
		}
		// observed-at is the agent's clock: one further ahead than maxObservedSkew is
		// ignored, and applied_at is the API's time of the report.
		if !r.ObservedAt.IsZero() && !r.ObservedAt.After(s.now().Add(maxObservedSkew)) {
			updates["applied_at"] = r.ObservedAt.UTC()
		}
		if r.Refs != nil {
			stored := map[string]any{}
			if len(e.AppliedRefs) > 0 {
				if err := json.Unmarshal(e.AppliedRefs, &stored); err != nil {
					stored = map[string]any{}
				}
			}
			raw, err := json.Marshal(MergeRefs(stored, r.Refs))
			if err != nil {
				return err
			}
			updates["applied_refs"] = datatypes.JSON(raw)
		}
		if links != nil {
			raw, err := json.Marshal(links)
			if err != nil {
				return err
			}
			updates["applied_links"] = datatypes.JSON(raw)
		}
		if e.Held && r.Generation == e.Generation && isFinal(e.State, r.Status) {
			updates["held"] = false
		}
		if e.UndeliveredGeneration != nil && r.Generation >= *e.UndeliveredGeneration {
			updates["undelivered_generation"], updates["undelivered_at"], updates["undelivered_reason"] = nil, nil, nil
		}
		return tx.Model(&effectors.Effect{}).Where("id = ?", e.ID).Updates(updates).Error
	})
}

// validStatuses are the statuses an agent may report.
var validStatuses = []string{
	types.EffectStatusInProgress, types.EffectStatusWaiting, types.EffectStatusApplied,
	types.EffectStatusFailed, types.EffectStatusDismissed,
}

// ValidateStatusReport checks what a status report can't do without: a positive generation
// and a known status. Links are checked separately (ValidLinks): a bad one is dropped, not
// the report.
func ValidateStatusReport(r types.EffectStatusReport) error {
	fe := fieldErrors{}
	if r.Generation < 1 {
		fe.add("generation", "must be at least 1")
	}
	if !slices.Contains(validStatuses, r.Status) {
		fe.add("status", "%q must be one of %s", r.Status, strings.Join(validStatuses, ", "))
	}
	return fe.err()
}

// ValidLinks keeps the links people can follow safely: a rel, and an https href with a host.
// It returns them and how many it dropped. A report with one bad link keeps its status and
// its other links (PoC follow-up 8: rejecting the whole report left the effect without any
// result).
func ValidLinks(links []types.EffectLink) ([]types.EffectLink, int) {
	if links == nil {
		return nil, 0
	}
	kept := make([]types.EffectLink, 0, len(links))
	for _, l := range links {
		u, err := url.Parse(l.Href)
		if strings.TrimSpace(l.Rel) == "" || err != nil || u.Scheme != "https" || u.Host == "" {
			continue
		}
		kept = append(kept, l)
	}
	return kept, len(links) - len(kept)
}

// withDroppedLinks appends "dropped N invalid links" to a reported message.
func withDroppedLinks(message string, dropped int) string {
	if dropped == 0 {
		return message
	}
	note := fmt.Sprintf("dropped %d invalid links", dropped)
	if dropped == 1 {
		note = "dropped 1 invalid link"
	}
	if strings.TrimSpace(message) == "" {
		return note
	}
	return message + " (" + note + ")"
}
