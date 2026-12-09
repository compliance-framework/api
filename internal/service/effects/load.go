package effects

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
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

// WebhookView is an effect's current webhook as the UI views it (LoadWebhookOf), trimmed to
// stay small however many subjects the effect has, with counts of what it leaves out.
type WebhookView struct {
	Hook   *types.EffectorWebhook
	Effect *effectors.Effect
	// SubjectsOmitted counts the entered subjects the document leaves out.
	SubjectsOmitted int64
	// EnteredTotal and LeftTotal count all of trigger.changes' entered and left subjects; the
	// document lists the first ViewChangesInline of each, by ID.
	EnteredTotal, LeftTotal int64
}

// ViewChangesInline is how many entered and how many left subjects the trigger.changes of a
// viewed document (LoadWebhookOf) and each generation of LoadHistory list.
const ViewChangesInline = 100

// LoadWebhookOf is LoadWebhook for a view of an effect too big to show whole: the document
// carries only the subjects of subjectIDs that have entered, and the first ViewChangesInline
// entered and left subjects of its changes (LoadChanges pages through them). Deliveries and
// the agent always get every subject and change.
func LoadWebhookOf(ctx context.Context, db *gorm.DB, effectID uuid.UUID, webBaseURL string, subjectIDs []uuid.UUID) (*WebhookView, error) {
	if subjectIDs == nil {
		subjectIDs = []uuid.UUID{}
	}
	in, effect, err := loadDocumentInput(ctx, db, effectID, webBaseURL, subjectIDs)
	if err != nil {
		return nil, err
	}
	db = db.WithContext(ctx)
	view := &WebhookView{Effect: effect}
	if in.Entered, in.Left, view.EnteredTotal, view.LeftTotal, err = firstChanges(db, effect, ViewChangesInline); err != nil {
		return nil, err
	}
	var entered int64
	if err := db.Model(&effectors.EffectSubject{}).Where("effect_id = ? AND entered_at IS NOT NULL", effectID).Count(&entered).Error; err != nil {
		return nil, fmt.Errorf("count effect subjects: %w", err)
	}
	view.SubjectsOmitted = max(entered-int64(len(in.Subjects)), 0)
	hook := Webhook(*in)
	view.Hook = &hook
	return view, nil
}

// LoadSubjects is one page of an effect's subjects, pending ones (no entered-at) included,
// oldest match first (matched-since, then id: the order the effect view lists them), each
// with the title, link and document the rule saw; total counts them all.
func LoadSubjects(ctx context.Context, db *gorm.DB, effectID uuid.UUID, webBaseURL string, limit, offset int) (page []types.EffectSubject, total int64, err error) {
	db = db.WithContext(ctx)
	var effect effectors.Effect
	if err := db.Select("id", "rule_id").First(&effect, "id = ?", effectID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, 0, ErrEffectNotFound
		}
		return nil, 0, fmt.Errorf("load effect: %w", err)
	}
	var rule effectors.Rule
	if err := db.Unscoped().Select("id", "source").First(&rule, "id = ?", effect.RuleID).Error; err != nil {
		return nil, 0, fmt.Errorf("load rule: %w", err)
	}
	if err := db.Model(&effectors.EffectSubject{}).Where("effect_id = ?", effectID).Count(&total).Error; err != nil {
		return nil, 0, fmt.Errorf("count effect subjects: %w", err)
	}
	// The page's rows first (a scan of idx_ccf_effect_subjects_order), then the documents of
	// that page only: joining before the limit read a document for every skipped row.
	var rows []subjectRow
	if err := db.Raw(`
		SELECT es.subject_id, es.matched_since, es.entered_at, m.document
		FROM (
			SELECT subject_id, matched_since, entered_at FROM ccf_effect_subjects
			WHERE effect_id = ? ORDER BY matched_since, subject_id LIMIT ? OFFSET ?
		) es
		LEFT JOIN ccf_rule_subject_matches m ON m.rule_id = ? AND m.subject_id = es.subject_id
		ORDER BY es.matched_since, es.subject_id`, effectID, limit, offset, effect.RuleID).Scan(&rows).Error; err != nil {
		return nil, 0, fmt.Errorf("load effect subjects: %w", err)
	}
	base := strings.TrimRight(webBaseURL, "/")
	page = make([]types.EffectSubject, 0, len(rows))
	for _, r := range rows {
		page = append(page, subjectOf(r.entry(), rule.Source, base))
	}
	return page, total, nil
}

// subjectRow is an effect subject with the document the rule saw (none when it no longer matches).
type subjectRow struct {
	SubjectID    uuid.UUID
	MatchedSince time.Time
	EnteredAt    *time.Time
	Document     datatypes.JSON
}

func (s subjectRow) entry() SubjectEntry {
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
	return entry
}

// LoadDocumentInput loads everything an effect document is built from.
func LoadDocumentInput(ctx context.Context, db *gorm.DB, effectID uuid.UUID, webBaseURL string) (*DocumentInput, *effectors.Effect, error) {
	return loadDocumentInput(ctx, db, effectID, webBaseURL, nil)
}

// loadDocumentInput loads an effect document's input. A non-nil only is a view
// (LoadWebhookOf): its subjects are limited to those, and its changes left to the caller.
func loadDocumentInput(ctx context.Context, db *gorm.DB, effectID uuid.UUID, webBaseURL string, only []uuid.UUID) (*DocumentInput, *effectors.Effect, error) {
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

	q, args := `
		SELECT es.subject_id, es.matched_since, es.entered_at, m.document
		FROM ccf_effect_subjects es
		LEFT JOIN ccf_rule_subject_matches m ON m.rule_id = ? AND m.subject_id = es.subject_id
		WHERE es.effect_id = ? AND es.entered_at IS NOT NULL`, []any{effect.RuleID, effect.ID}
	if only != nil {
		q, args = q+` AND es.subject_id IN ?`, append(args, only)
	}
	var subjects []subjectRow
	if err := db.Raw(q+` ORDER BY es.entered_at, es.subject_id`, args...).Scan(&subjects).Error; err != nil {
		return nil, nil, fmt.Errorf("load effect subjects: %w", err)
	}
	for _, s := range subjects {
		in.Subjects = append(in.Subjects, s.entry())
	}

	if only == nil {
		if in.Entered, in.Left, err = changesSince(db, &effect); err != nil {
			return nil, nil, err
		}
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
	var rows []changeRow
	if err := db.Raw(currentChanges+`SELECT gone, id FROM current ORDER BY id`, changesArgs(effect)...).Scan(&rows).Error; err != nil {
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

// changesStart is the generation an effect's changes count from (exclusive): its ChangesFrom,
// at most the generation before the current one.
func changesStart(effect *effectors.Effect) int64 {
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
	return from
}

// currentChanges is a WITH clause ending in `current (gone, id)`: the subjects that entered
// (gone false) or left (gone true) between generations @from and @to of @effect, a subject that
// entered counting if it's in the effect now and one that left if it isn't (changesSince).
const currentChanges = `
	WITH changed AS (
		SELECT false AS gone, x.id FROM ccf_effect_history h, jsonb_array_elements_text(CASE jsonb_typeof(h.entered) WHEN 'array' THEN h.entered ELSE '[]' END) AS x(id)
		WHERE h.effect_id = @effect AND h.generation > @from AND h.generation <= @to
		UNION
		SELECT true, x.id FROM ccf_effect_history h, jsonb_array_elements_text(CASE jsonb_typeof(h."left") WHEN 'array' THEN h."left" ELSE '[]' END) AS x(id)
		WHERE h.effect_id = @effect AND h.generation > @from AND h.generation <= @to
	), current AS (
		SELECT c.gone, c.id FROM changed c
		WHERE c.gone <> EXISTS (
			SELECT 1 FROM ccf_effect_subjects s WHERE s.effect_id = @effect AND s.subject_id = c.id::uuid AND s.entered_at IS NOT NULL)
	)
	`

// changesArgs are currentChanges' arguments for an effect's current document.
func changesArgs(effect *effectors.Effect) []any {
	return []any{sql.Named("effect", effect.ID), sql.Named("from", changesStart(effect)), sql.Named("to", effect.Generation)}
}

// changeRow is one subject of an effect's changes: entered, or left (Gone).
type changeRow struct {
	Gone bool
	ID   string
}
