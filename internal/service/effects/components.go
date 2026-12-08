package effects

import (
	"context"
	"fmt"

	"github.com/compliance-framework/api/internal/service/outbox"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/google/uuid"
)

// ComponentsChanged re-evaluates the evidence streams whose latest evidence links one of the
// system components: their documents show each component's title and the labels of its
// defined component, so a change to either, or a deleted component, changes them. It pages
// through the streams as a backfill does and writes a subject-changed outbox row for each
// linked stream, a page per statement, so the dispatcher evaluates them as it does changed
// evidence (one evaluation per stream, after one already running). Nothing is done while no
// evidence rule is enabled: a rule enabled later is backfilled. It returns how many streams
// it asked to re-evaluate.
func (e *Engine) ComponentsChanged(ctx context.Context, componentIDs []uuid.UUID) (int, error) {
	if len(componentIDs) == 0 {
		return 0, nil
	}
	var enabled []uuid.UUID
	if err := e.db.WithContext(ctx).Model(&effectors.Rule{}).
		Where("source = ? AND enabled", effectors.SourceEvidence).Limit(1).Pluck("id", &enabled).Error; err != nil {
		return 0, fmt.Errorf("find enabled rules: %w", err)
	}
	if len(enabled) == 0 {
		return 0, nil
	}
	total := 0
	after := uuid.Nil
	for {
		page, err := rules.EvidenceStreamPage(ctx, e.db, after, backfillPageSize)
		if err != nil {
			return total, err
		}
		linked, err := rules.EvidenceStreamsLinking(ctx, e.db, page, componentIDs)
		if err != nil {
			return total, err
		}
		if err := outbox.SubjectsChanged(e.db.WithContext(ctx), effectors.SourceEvidence, linked, e.now()); err != nil {
			return total, err
		}
		total += len(linked)
		if len(page) < backfillPageSize {
			return total, nil
		}
		after = page[len(page)-1]
	}
}
