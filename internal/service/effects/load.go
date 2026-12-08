package effects

import (
	"context"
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

	var history effectors.EffectHistory
	err = db.Where("effect_id = ? AND generation = ?", effect.ID, effect.Generation).Order("id DESC").First(&history).Error
	switch {
	case err == nil:
		in.Entered, in.Left = []string(history.Entered), []string(history.Left)
	case !errors.Is(err, gorm.ErrRecordNotFound):
		return nil, nil, fmt.Errorf("load effect history: %w", err)
	}
	return in, &effect, nil
}
