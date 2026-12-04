package rules

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

// EvidenceSubjectFor builds the subject document of one evidence stream as of now, or nil
// when the stream has no evidence.
func EvidenceSubjectFor(ctx context.Context, db *gorm.DB, streamID uuid.UUID, now time.Time) (*EvidenceSubject, error) {
	docs, err := EvidenceSubjects(ctx, db, []uuid.UUID{streamID}, now)
	if err != nil {
		return nil, err
	}
	return docs[streamID], nil
}

// EvidenceSubjects builds the subject documents of the given streams from each stream's
// latest evidence (greatest end) as of now, with a fixed number of queries: a stream whose
// latest evidence expired at or before now is expired. Streams without evidence are absent
// from the result.
func EvidenceSubjects(ctx context.Context, db *gorm.DB, streamIDs []uuid.UUID, now time.Time) (map[uuid.UUID]*EvidenceSubject, error) {
	out := make(map[uuid.UUID]*EvidenceSubject, len(streamIDs))
	if len(streamIDs) == 0 {
		return out, nil
	}
	db = db.WithContext(ctx)

	var latestIDs []uuid.UUID
	if err := db.Raw(`
		SELECT DISTINCT ON (uuid) id FROM evidences
		WHERE uuid IN ?
		ORDER BY uuid, "end" DESC, id`, streamIDs).Scan(&latestIDs).Error; err != nil {
		return nil, fmt.Errorf("latest evidence: %w", err)
	}
	if len(latestIDs) == 0 {
		return out, nil
	}

	var evidences []relational.Evidence
	if err := db.
		Preload("Labels").
		Preload("SubjectReferences").
		Preload("Components").
		Where("id IN ?", latestIDs).
		Find(&evidences).Error; err != nil {
		return nil, fmt.Errorf("load evidence: %w", err)
	}

	// Identity labels of every defined component the documents refer to: the defined
	// component behind a system component, or a subject that is a defined component.
	var definedIDs []uuid.UUID
	for _, ev := range evidences {
		for _, c := range ev.Components {
			if c.DefinedComponentID != nil {
				definedIDs = append(definedIDs, *c.DefinedComponentID)
			}
		}
		for _, ref := range ev.SubjectReferences {
			definedIDs = append(definedIDs, ref.SubjectUUID)
		}
	}
	identity, err := definedComponentLabels(db, definedIDs)
	if err != nil {
		return nil, err
	}

	for i := range evidences {
		doc := buildEvidenceSubject(&evidences[i], identity, now)
		out[evidences[i].UUID] = doc
	}
	return out, nil
}

func definedComponentLabels(db *gorm.DB, ids []uuid.UUID) (map[uuid.UUID]map[string]string, error) {
	out := map[uuid.UUID]map[string]string{}
	if len(ids) == 0 {
		return out, nil
	}
	var rows []struct {
		DefinedComponentID uuid.UUID
		Key                string
		Value              string
	}
	if err := db.Raw(`
		SELECT defined_component_id, key, value FROM component_definition_labels
		WHERE defined_component_id IN ?`, uniqueUUIDs(ids)).Scan(&rows).Error; err != nil {
		return nil, fmt.Errorf("component identity labels: %w", err)
	}
	for _, row := range rows {
		if out[row.DefinedComponentID] == nil {
			out[row.DefinedComponentID] = map[string]string{}
		}
		out[row.DefinedComponentID][row.Key] = row.Value
	}
	return out, nil
}

func buildEvidenceSubject(ev *relational.Evidence, identity map[uuid.UUID]map[string]string, now time.Time) *EvidenceSubject {
	state := ev.Status.Data().State
	doc := &EvidenceSubject{
		ID:             ev.UUID.String(),
		Title:          ev.Title,
		Status:         state,
		ReportedStatus: state,
		Labels:         map[string]string{},
		Start:          ev.Start.UTC(),
		End:            ev.End.UTC(),
		Subjects:       []EvidenceSubjectRef{},
		Components:     []EvidenceComponent{},
	}
	if ev.Expires != nil {
		doc.Expires = ev.Expires.UTC()
	}
	if doc.Expired(now) {
		doc.Status = StatusExpired
	}
	for _, l := range ev.Labels {
		doc.Labels[l.Name] = l.Value
	}

	refs := append([]relational.EvidenceSubjectReference{}, ev.SubjectReferences...)
	sort.SliceStable(refs, func(i, j int) bool {
		if refs[i].Priority != refs[j].Priority {
			return refs[i].Priority > refs[j].Priority
		}
		return refs[i].SubjectUUID.String() < refs[j].SubjectUUID.String()
	})
	seenComponents := map[string]struct{}{}
	for _, ref := range refs {
		s := EvidenceSubjectRef{
			ID:    ref.SubjectUUID.String(),
			Type:  ref.Type,
			Title: ref.Title,
			Props: []EvidenceProp{},
			Links: []EvidenceLink{},
		}
		for _, p := range ref.Props {
			s.Props = append(s.Props, EvidenceProp{Name: p.Name, Ns: p.Ns, Value: p.Value})
		}
		for _, l := range ref.Links {
			s.Links = append(s.Links, EvidenceLink{Href: l.Href, Rel: l.Rel})
		}
		doc.Subjects = append(doc.Subjects, s)

		// A subject that is a defined component is a component too, with its identity labels.
		if labels, ok := identity[ref.SubjectUUID]; ok {
			id := ref.SubjectUUID.String()
			if _, seen := seenComponents[id]; !seen {
				seenComponents[id] = struct{}{}
				doc.Components = append(doc.Components, EvidenceComponent{ID: id, Title: ref.Title, Labels: copyLabels(labels)})
			}
		}
	}

	components := append([]relational.SystemComponent{}, ev.Components...)
	sort.SliceStable(components, func(i, j int) bool { return components[i].ID.String() < components[j].ID.String() })
	for _, c := range components {
		if c.ID == nil {
			continue
		}
		id := c.ID.String()
		if _, seen := seenComponents[id]; seen {
			continue
		}
		seenComponents[id] = struct{}{}
		labels := map[string]string{}
		if c.DefinedComponentID != nil {
			labels = copyLabels(identity[*c.DefinedComponentID])
		}
		doc.Components = append(doc.Components, EvidenceComponent{ID: id, Title: c.Title, Labels: labels})
	}
	return doc
}

func copyLabels(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func uniqueUUIDs(ids []uuid.UUID) []uuid.UUID {
	seen := make(map[uuid.UUID]struct{}, len(ids))
	out := make([]uuid.UUID, 0, len(ids))
	for _, id := range ids {
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

// EvidenceStreamPage lists up to limit evidence stream IDs after `after` (keyset order), for
// backfills and previews that page through every subject of the source.
func EvidenceStreamPage(ctx context.Context, db *gorm.DB, after uuid.UUID, limit int) ([]uuid.UUID, error) {
	var ids []uuid.UUID
	if err := db.WithContext(ctx).Raw(`
		SELECT DISTINCT uuid FROM evidences
		WHERE uuid > ?
		ORDER BY uuid
		LIMIT ?`, after, limit).Scan(&ids).Error; err != nil {
		return nil, fmt.Errorf("list evidence streams: %w", err)
	}
	return ids, nil
}

// EvidenceStreamsLinking returns, in order, the streams of streamIDs whose latest evidence
// (greatest end, as EvidenceSubjects picks it) links one of the system components: the
// streams whose documents show them.
func EvidenceStreamsLinking(ctx context.Context, db *gorm.DB, streamIDs, componentIDs []uuid.UUID) ([]uuid.UUID, error) {
	if len(streamIDs) == 0 || len(componentIDs) == 0 {
		return nil, nil
	}
	var ids []uuid.UUID
	if err := db.WithContext(ctx).Raw(`
		SELECT l.uuid FROM (
			SELECT DISTINCT ON (uuid) id, uuid FROM evidences
			WHERE uuid IN ?
			ORDER BY uuid, "end" DESC, id
		) l
		WHERE EXISTS (
			SELECT 1 FROM evidence_components ec
			WHERE ec.evidence_id = l.id AND ec.system_component_id IN ?
		)
		ORDER BY l.uuid`, streamIDs, componentIDs).Scan(&ids).Error; err != nil {
		return nil, fmt.Errorf("streams linking components: %w", err)
	}
	return ids, nil
}

// LatestExpiry is when a stream's latest evidence expires: nil without evidence or expiry.
func LatestExpiry(ctx context.Context, db *gorm.DB, streamID uuid.UUID) (*time.Time, error) {
	var rows []struct{ Expires *time.Time }
	if err := db.WithContext(ctx).Raw(`
		SELECT expires FROM evidences WHERE uuid = ?
		ORDER BY "end" DESC, id LIMIT 1`, streamID).Scan(&rows).Error; err != nil {
		return nil, fmt.Errorf("latest evidence expiry: %w", err)
	}
	if len(rows) == 0 || rows[0].Expires == nil {
		return nil, nil
	}
	at := rows[0].Expires.UTC()
	return &at, nil
}
