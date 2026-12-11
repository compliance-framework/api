package effects

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

// ErrEffectNotFound is returned for an effect that doesn't exist.
var ErrEffectNotFound = errors.New("effect not found")

// LoadWebhook builds an effect's current webhook (effect.apply or effect.clear) from the
// database: the document is built now, so `applied` is the agent's latest report. The
// delivery job and the agent's effects routes use it.
func LoadWebhook(ctx context.Context, db *gorm.DB, effectID uuid.UUID, webBaseURL string) (*types.EffectorWebhook, *effectors.Effect, error) {
	in, effect, err := LoadDocumentInput(ctx, db, effectID, webBaseURL)
	if err != nil {
		return nil, nil, err
	}
	hook := Webhook(*in)
	return &hook, effect, nil
}

// LoadDocumentInput loads everything an effect document is built from.
func LoadDocumentInput(ctx context.Context, db *gorm.DB, effectID uuid.UUID, webBaseURL string) (*DocumentInput, *effectors.Effect, error) {
	db = db.WithContext(ctx)
	var effect effectors.Effect
	if err := db.First(&effect, "id = ?", effectID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil, ErrEffectNotFound
		}
		return nil, nil, fmt.Errorf("load effect: %w", err)
	}
	var rule effectors.Rule
	if err := db.Unscoped().First(&rule, "id = ?", effect.RuleID).Error; err != nil {
		return nil, nil, fmt.Errorf("load rule: %w", err)
	}
	in := &DocumentInput{Effect: effect, Rule: rule, WebBaseURL: webBaseURL}
	var action effectors.RuleAction
	if err := db.Unscoped().Select("id", "max_repeats", "params").First(&action, "id = ?", effect.RuleActionID).Error; err != nil {
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil, fmt.Errorf("load rule action: %w", err)
		}
	} else {
		in.MaxRepeats = action.MaxRepeats
		if in.Params, err = effectors.DecodeParams(action.Params); err != nil {
			return nil, nil, fmt.Errorf("decode rule action params: %w", err)
		}
	}

	registered, err := rules.LookupEffectorAction(ctx, db, effect.AgentID, effect.EffectorAction, 0, time.Now())
	if err != nil {
		return nil, nil, err
	}
	if registered != nil {
		in.EffectType = registered.Action.Effect
	}

	var subjects []struct {
		SubjectID    uuid.UUID
		MatchedSince time.Time
		EnteredAt    *time.Time
		Document     datatypes.JSON
	}
	if err := db.Raw(`
		SELECT es.subject_id, es.matched_since, es.entered_at, m.document
		FROM ccf_effect_subjects es
		LEFT JOIN ccf_rule_subject_matches m ON m.rule_id = ? AND m.subject_id = es.subject_id
		WHERE es.effect_id = ? AND es.entered_at IS NOT NULL
		ORDER BY es.entered_at, es.subject_id`, effect.RuleID, effect.ID).Scan(&subjects).Error; err != nil {
		return nil, nil, fmt.Errorf("load effect subjects: %w", err)
	}
	for _, s := range subjects {
		matched := s.MatchedSince
		entry := SubjectEntry{ID: s.SubjectID.String(), MatchedSince: &matched, EnteredAt: s.EnteredAt}
		if len(s.Document) > 0 {
			entry.Document = json.RawMessage(s.Document)
			var titled struct {
				Title string `json:"title"`
			}
			if json.Unmarshal(s.Document, &titled) == nil {
				entry.Title = titled.Title
			}
		}
		in.Subjects = append(in.Subjects, entry)
	}

	in.Entered, in.Left, err = changesSince(db, &effect)
	if err != nil {
		return nil, nil, err
	}
	return in, &effect, nil
}

// ActedOn reports whether an applied status means the plugin acted on its generation, so it
// has that generation's changes: applied, waiting or dismissed. in-progress, failed and
// unknown don't: the agent may drop that generation for a newer one before the plugin applies
// it, or the plugin failed to.
func ActedOn(status string) bool {
	return status == types.EffectStatusApplied || status == types.EffectStatusWaiting || status == types.EffectStatusDismissed
}

// changesSince are the document's changes: the subjects that entered or left since the
// effect's ChangesFrom generation, the latest the agent reported acting on (applied, waiting
// or dismissed) since the effect last activated, or since that activation while it reported
// none; not just with the current generation. Deliveries skip generations (an updated
// generation is superseded, or coalesced with the next ones; the agent keeps only the newest
// generation it holds), and a delivery may fail, so a plugin acting on changes would otherwise
// miss the subjects of the generations it never acted on. entered lists only current
// subjects, and left none of them: a subject that left and entered again counts as entered,
// one that entered and left in between as left. A document of a generation the agent already
// acted on carries that generation's own changes. History is kept for Retention, so older
// generations' changes are no longer there.
func changesSince(db *gorm.DB, effect *effectors.Effect) (entered, left []string, err error) {
	from := int64(0)
	switch {
	case effect.ChangesFrom != nil:
		from = *effect.ChangesFrom
	case effect.AppliedGeneration != nil && effect.AppliedStatus != nil && ActedOn(*effect.AppliedStatus):
		// An effect from before ChangesFrom: its latest report, if it acted on it.
		from = *effect.AppliedGeneration
	}
	if from >= effect.Generation {
		from = effect.Generation - 1
	}
	// A subject that entered counts if it's in the effect now, one that left if it isn't.
	var rows []struct {
		Gone bool
		ID   string
	}
	if err := db.Raw(`
		WITH changed AS (
			SELECT false AS gone, x.id FROM ccf_effect_history h, jsonb_array_elements_text(CASE jsonb_typeof(h.entered) WHEN 'array' THEN h.entered ELSE '[]' END) AS x(id)
			WHERE h.effect_id = @effect AND h.generation > @from AND h.generation <= @to
			UNION
			SELECT true, x.id FROM ccf_effect_history h, jsonb_array_elements_text(CASE jsonb_typeof(h."left") WHEN 'array' THEN h."left" ELSE '[]' END) AS x(id)
			WHERE h.effect_id = @effect AND h.generation > @from AND h.generation <= @to
		)
		SELECT c.gone, c.id FROM changed c
		WHERE c.gone <> EXISTS (
			SELECT 1 FROM ccf_effect_subjects s WHERE s.effect_id = @effect AND s.subject_id = c.id::uuid AND s.entered_at IS NOT NULL)
		ORDER BY c.id`, sql.Named("effect", effect.ID), sql.Named("from", from), sql.Named("to", effect.Generation)).Scan(&rows).Error; err != nil {
		return nil, nil, fmt.Errorf("load effect changes: %w", err)
	}
	for _, r := range rows {
		if r.Gone {
			left = append(left, r.ID)
		} else {
			entered = append(entered, r.ID)
		}
	}
	return entered, left, nil
}
