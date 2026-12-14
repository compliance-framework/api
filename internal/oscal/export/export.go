// Package export produces complete OSCAL 1.1.3 documents that pass schema validation, for
// GET /api/oscal/{type}/{id}/export.
//
// Every exporter runs the same steps (see docs/oscal-validation.md):
//
//  1. Load the whole document with the exporter's own loader. The loaders are separate from
//     the /full handlers' preloads, which the UI depends on and which stay unchanged.
//  2. Marshal it with the model's existing MarshalOscal.
//  3. Fill in the fields OSCAL requires that CCF doesn't have, deriving them where CCF
//     knows the answer and adding marked placeholders where it doesn't.
//  4. Normalize: oscal-version is always 1.1.3, and every datetime is in UTC.
//  5. Prune every null and every empty array. Empty objects stay: "include-all": {} and
//     "as-is" carry meaning.
//  6. Validate against the 1.1.3 schema. A document that fails is returned as an
//     *InvalidError: stored content CCF accepted (an empty title, a document imported in
//     warn mode) or a CCF bug.
package export

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"time"

	"github.com/compliance-framework/api/internal/oscal/validation"
	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
)

// Document root keys, which are also the {type} of the export route's file names.
const (
	TypeCatalog                   = "catalog"
	TypeProfile                   = "profile"
	TypeComponentDefinition       = "component-definition"
	TypeSystemSecurityPlan        = "system-security-plan"
	TypeAssessmentPlan            = "assessment-plan"
	TypeAssessmentResults         = "assessment-results"
	TypePlanOfActionAndMilestones = "plan-of-action-and-milestones"
)

// Placeholder props mark values CCF made up so a draft exports as a valid document. Import
// removes objects that carry one.
const (
	PlaceholderNS    = "https://compliance-framework.github.io/ns/oscal"
	PlaceholderName  = "placeholder"
	PlaceholderValue = "true"
)

// DefaultVersion is metadata.version when the document has none and no revision has one.
const DefaultVersion = "1.0.0"

// ErrNotFound is returned when the document doesn't exist.
var ErrNotFound = errors.New("document not found")

// InvalidError is returned when the exported document fails schema validation. The route
// answers it with a 422 that lists the problems, so the user can fix the stored fields.
type InvalidError struct {
	Type     string
	ID       string
	Problems []validation.Problem
}

func (e *InvalidError) Error() string {
	return fmt.Sprintf("exported %s %s fails OSCAL %s validation with %d problem(s)", e.Type, e.ID, validation.Version, len(e.Problems))
}

// PlaceholderProp returns the prop that marks a placeholder.
func PlaceholderProp() oscalTypes_1_1_3.Property {
	return oscalTypes_1_1_3.Property{Name: PlaceholderName, Ns: PlaceholderNS, Value: PlaceholderValue}
}

// fillMetadata sets the metadata fields OSCAL requires that a document built in CCF may
// lack, and pins oscal-version to the version CCF's model is.
func fillMetadata(md *oscalTypes_1_1_3.Metadata, now time.Time) {
	md.OscalVersion = validation.Version
	if md.Version == "" {
		md.Version = latestRevisionVersion(md.Revisions)
	}
	if md.LastModified.IsZero() {
		// CCF's document tables have no updated_at, so fall back to when it was published,
		// then to the time of the export.
		if md.Published != nil && !md.Published.IsZero() {
			md.LastModified = *md.Published
		} else {
			md.LastModified = now
		}
	}
}

// latestRevisionVersion returns the version of the most recent revision that has one: the
// latest by last-modified (or published), and the last listed when revisions carry no
// dates. It returns DefaultVersion when no revision has a version.
func latestRevisionVersion(revisions *[]oscalTypes_1_1_3.RevisionHistoryEntry) string {
	if revisions == nil {
		return DefaultVersion
	}
	version := ""
	var latest time.Time
	for _, r := range *revisions {
		if r.Version == "" {
			continue
		}
		var at time.Time
		if r.LastModified != nil {
			at = *r.LastModified
		} else if r.Published != nil {
			at = *r.Published
		}
		if version == "" || !at.Before(latest) {
			version, latest = r.Version, at
		}
	}
	if version == "" {
		return DefaultVersion
	}
	return version
}

// finish runs the steps every exporter shares after filling: normalize, prune and validate.
// doc must be a pointer to the go-oscal document (e.g. *Catalog). It returns the document
// as indented JSON under its root key.
func finish(root, id string, doc any) ([]byte, error) {
	toUTC(reflect.ValueOf(doc))

	raw, err := json.Marshal(map[string]any{root: doc})
	if err != nil {
		return nil, fmt.Errorf("marshal %s %s: %w", root, id, err)
	}
	pruned, err := pruneDocument(raw)
	if err != nil {
		return nil, fmt.Errorf("prune %s %s: %w", root, id, err)
	}
	problems, err := validation.Validate(pruned)
	if err != nil {
		return nil, err
	}
	if len(problems) > 0 {
		return nil, &InvalidError{Type: root, ID: id, Problems: problems}
	}
	var out bytes.Buffer
	if err := json.Indent(&out, pruned, "", "  "); err != nil {
		return nil, fmt.Errorf("indent %s %s: %w", root, id, err)
	}
	return out.Bytes(), nil
}

var timeType = reflect.TypeOf(time.Time{})

// toUTC rewrites every time.Time reachable from v in UTC. go-oscal's types hold datetimes
// as time.Time, which marshal with their location's offset: values read from the database
// carry the server's time zone.
func toUTC(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if !v.IsNil() {
			toUTC(v.Elem())
		}
	case reflect.Struct:
		if v.Type() == timeType {
			if v.CanSet() {
				v.Set(reflect.ValueOf(v.Interface().(time.Time).UTC()))
			}
			return
		}
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				toUTC(v.Field(i))
			}
		}
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			toUTC(v.Index(i))
		}
	default:
	}
}

// pruneDocument removes every null and every empty array from a JSON document, children
// first, so an array whose items were all pruned goes too. Empty objects are kept.
// Every array in OSCAL JSON must have at least one item, so an empty array is never valid
// and dropping it never loses meaning.
func pruneDocument(doc []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	v, _ = prune(v)
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(out.Bytes(), "\n"), nil
}

// prune returns v without nulls and empty arrays, and whether v itself should be kept.
func prune(v any) (any, bool) {
	switch t := v.(type) {
	case nil:
		return nil, false
	case map[string]any:
		for k, child := range t {
			if pruned, keep := prune(child); keep {
				t[k] = pruned
			} else {
				delete(t, k)
			}
		}
		return t, true
	case []any:
		kept := t[:0]
		for _, item := range t {
			if pruned, keep := prune(item); keep {
				kept = append(kept, pruned)
			}
		}
		return kept, len(kept) > 0
	default:
		return v, true
	}
}
