package effects

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/google/uuid"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

// The UI's views of an effect page through its changes and history instead of listing them
// whole: an effect thousands of subjects entered has thousands of IDs in its document's
// trigger.changes and in the generation they entered with. Deliveries and the agent's routes
// always carry every change.

// ErrGenerationNotFound is returned for a generation the effect's history doesn't have (it
// never existed, or is older than the history kept).
var ErrGenerationNotFound = errors.New("generation not in the effect's history")

// Change is one subject of an effect's changes: it entered, or it left.
type Change struct {
	ID   string
	Left bool
}

// firstChanges are the first n entered and the first n left subjects of an effect's current
// changes (by ID, as changesSince lists them), and how many of each there are.
func firstChanges(db *gorm.DB, effect *effectors.Effect, n int) (entered, left []string, enteredTotal, leftTotal int64, err error) {
	var rows []struct {
		Gone  bool
		ID    string
		Total int64
	}
	args := append(changesArgs(effect), sql.Named("n", n))
	if err := db.Raw(currentChanges+`, ranked AS (
			SELECT gone, id, row_number() OVER (PARTITION BY gone ORDER BY id) AS i, count(*) OVER (PARTITION BY gone) AS total FROM current
		)
		SELECT gone, id, total FROM ranked WHERE i <= @n ORDER BY gone, id`, args...).Scan(&rows).Error; err != nil {
		return nil, nil, 0, 0, fmt.Errorf("load effect changes: %w", err)
	}
	for _, r := range rows {
		if r.Gone {
			left, leftTotal = append(left, r.ID), r.Total
		} else {
			entered, enteredTotal = append(entered, r.ID), r.Total
		}
	}
	return entered, left, enteredTotal, leftTotal, nil
}

// LoadChanges is one page of an effect's changes, entered subjects first, each kind by ID,
// and how many there are. generation nil: the changes of the effect's current document
// (trigger.changes, as delivered now); otherwise the subjects that entered or left with that
// generation (ErrGenerationNotFound when the history doesn't have it).
func LoadChanges(ctx context.Context, db *gorm.DB, effectID uuid.UUID, generation *int64, limit, offset int) (page []Change, total int64, err error) {
	db = db.WithContext(ctx)
	var effect effectors.Effect
	if err := db.Select("id", "generation", "changes_from", "applied_generation", "applied_status").First(&effect, "id = ?", effectID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, 0, ErrEffectNotFound
		}
		return nil, 0, fmt.Errorf("load effect: %w", err)
	}
	with, args := currentChanges, changesArgs(&effect)
	if generation != nil {
		var found bool
		if err := db.Raw(`SELECT EXISTS (SELECT 1 FROM ccf_effect_history WHERE effect_id = ? AND generation = ?)`, effectID, *generation).Scan(&found).Error; err != nil {
			return nil, 0, fmt.Errorf("look up generation: %w", err)
		}
		if !found {
			return nil, 0, ErrGenerationNotFound
		}
		with = `
			WITH current AS (
				SELECT false AS gone, x.id FROM ccf_effect_history h, jsonb_array_elements_text(CASE jsonb_typeof(h.entered) WHEN 'array' THEN h.entered ELSE '[]' END) AS x(id)
				WHERE h.effect_id = @effect AND h.generation = @generation
				UNION ALL
				SELECT true, x.id FROM ccf_effect_history h, jsonb_array_elements_text(CASE jsonb_typeof(h."left") WHEN 'array' THEN h."left" ELSE '[]' END) AS x(id)
				WHERE h.effect_id = @effect AND h.generation = @generation
			)
			`
		args = []any{sql.Named("effect", effectID), sql.Named("generation", *generation)}
	}
	if err := db.Raw(with+`SELECT count(*) FROM current`, args...).Scan(&total).Error; err != nil {
		return nil, 0, fmt.Errorf("count effect changes: %w", err)
	}
	var rows []changeRow
	args = append(args, sql.Named("limit", limit), sql.Named("offset", offset))
	if err := db.Raw(with+`SELECT gone, id FROM current ORDER BY gone, id LIMIT @limit OFFSET @offset`, args...).Scan(&rows).Error; err != nil {
		return nil, 0, fmt.Errorf("load effect changes: %w", err)
	}
	page = make([]Change, 0, len(rows))
	for _, r := range rows {
		page = append(page, Change{ID: r.ID, Left: r.Gone})
	}
	return page, total, nil
}

// HistoryEntry is one generation of an effect as the UI lists it: Entered and Left are the
// first ViewChangesInline subjects of each (by ID), EnteredTotal and LeftTotal count them all.
type HistoryEntry struct {
	Generation   int64
	Transition   string
	State        string
	RepeatCount  int
	At           time.Time
	Entered      datatypes.JSONSlice[string]
	Left         datatypes.JSONSlice[string]
	EnteredTotal int64
	LeftTotal    int64
}

// LoadHistory is one page of an effect's history, newest generation first, and how many
// generations it keeps. Each lists at most ViewChangesInline entered and left subjects;
// LoadChanges with the generation pages through the rest.
func LoadHistory(ctx context.Context, db *gorm.DB, effectID uuid.UUID, limit, offset int) (page []HistoryEntry, total int64, err error) {
	db = db.WithContext(ctx)
	if err := db.Model(&effectors.EffectHistory{}).Where("effect_id = ?", effectID).Count(&total).Error; err != nil {
		return nil, 0, fmt.Errorf("count effect history: %w", err)
	}
	// Each list is stored sorted (Machine.bump): its first n elements, in order, are kept.
	list := func(col string) string {
		arr := `CASE jsonb_typeof(h.` + col + `) WHEN 'array' THEN h.` + col + ` ELSE '[]' END`
		return `COALESCE((SELECT jsonb_agg(x.v ORDER BY x.i) FROM jsonb_array_elements(` + arr + `) WITH ORDINALITY AS x(v, i) WHERE x.i <= @n), '[]')`
	}
	length := func(col string) string {
		return `jsonb_array_length(CASE jsonb_typeof(h.` + col + `) WHEN 'array' THEN h.` + col + ` ELSE '[]' END)`
	}
	if err := db.Raw(`
		SELECT h.generation, h.transition, h.state, h.repeat_count, h.at,
			`+list("entered")+` AS entered, `+length("entered")+` AS entered_total,
			`+list(`"left"`)+` AS "left", `+length(`"left"`)+` AS left_total
		FROM ccf_effect_history h
		WHERE h.effect_id = @effect
		ORDER BY h.generation DESC, h.id DESC
		LIMIT @limit OFFSET @offset`, sql.Named("effect", effectID), sql.Named("n", ViewChangesInline),
		sql.Named("limit", limit), sql.Named("offset", offset)).Scan(&page).Error; err != nil {
		return nil, 0, fmt.Errorf("load effect history: %w", err)
	}
	return page, total, nil
}
