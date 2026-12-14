// Package importer stores OSCAL documents. POST /api/oscal/import and `ccf oscal import`
// both call it, so a file imports the same way through either.
//
// Every import runs the same steps (see docs/oscal-validation.md, "Import pipeline"):
//
//  1. Parse the document into go-oscal's 1.1.3 types.
//  2. Validate it against the OSCAL 1.1.3 schema. In warn mode the problems are reported
//     and the import goes ahead; in enforce mode the document is rejected.
//  3. Remove what CCF's export made up so a draft would validate: objects marked as
//     placeholders, and the hrefs that point at them.
//  4. Store it.
//
// What an import does with a document whose UUID is already stored is up to the caller:
// see Existing. Replacing it is phase 5b of the plan.
package importer

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"go.uber.org/zap"
	"gorm.io/datatypes"
	"gorm.io/gorm"

	"github.com/compliance-framework/api/internal/config"
	"github.com/compliance-framework/api/internal/oscal/validation"
	"github.com/compliance-framework/api/internal/service/outbox"
	"github.com/compliance-framework/api/internal/service/relational"
)

// Existing is what an import does with a document whose UUID is already stored.
type Existing int

const (
	// KeepExisting writes nothing for a stored UUID: what POST /api/oscal/import has
	// always done.
	KeepExisting Existing = iota
	// UpdateExisting updates the stored document from the file: what `ccf oscal import`
	// has always done. Updates are additive: struct-based Updates skips zero values, so
	// columns OSCAL doesn't carry (a catalog's Active flag, say) stay, and rows and
	// values the file no longer has aren't deleted or cleared.
	UpdateExisting
)

// Options configure an Importer.
type Options struct {
	// Validation is config.OSCALImportValidationWarn (the default when empty) or
	// config.OSCALImportValidationEnforce.
	Validation string
	// Existing is what to do with a document whose UUID is already stored.
	Existing Existing
	// DomainEvents records, with an imported SSP, that its components changed
	// (config.EffectorDomainEvents).
	DomainEvents bool
	// SyncProfileControls rebuilds an imported profile's control pivot. It is required
	// to import profiles. Its failure doesn't fail the import: see
	// Result.ControlsUnresolved.
	SyncProfileControls func(db *gorm.DB, profileID uuid.UUID) error
	// Logger logs what an import works around, such as a profile whose controls can't
	// be resolved. Nil logs nothing.
	Logger *zap.SugaredLogger
}

// Importer stores OSCAL documents.
type Importer struct {
	db   *gorm.DB
	opts Options
}

// New returns an Importer that stores documents in db.
func New(db *gorm.DB, opts Options) *Importer {
	if opts.Logger == nil {
		opts.Logger = zap.NewNop().Sugar()
	}
	return &Importer{db: db, opts: opts}
}

// Result says what an import did with one document.
type Result struct {
	// Type is the document type's display name ("Catalog", "System Security Plan", ...),
	// empty when it couldn't be told.
	Type string
	// Title is the document's metadata title.
	Title string
	// UUID is the document's UUID.
	UUID string
	// Created is true when the document was new.
	Created bool
	// Written is false when the document was already stored and KeepExisting left it.
	Written bool
	// Problems are the ways the document fails OSCAL 1.1.3 schema validation, at most
	// validation.MaxProblems.
	Problems []validation.Problem
	// ControlsUnresolved is set for a profile whose imports CCF couldn't resolve to
	// stored catalogs (an href outside CCF, a catalog not imported yet). The profile is
	// stored, and lists no controls until they resolve.
	ControlsUnresolved bool
}

// Message is a one-line summary of a successful import.
func (r Result) Message() string {
	noun := nouns[r.Type]
	msg := "Successfully imported " + noun
	if !r.Written {
		// The import still succeeded: re-importing an unchanged file must not fail. Say
		// plainly that nothing was written, or the caller would think their edits landed.
		msg = fmt.Sprintf("%s %s already exists; nothing was written (import does not merge into an existing UUID)", capitalized(noun), r.UUID)
	}
	if r.ControlsUnresolved {
		msg += "; CCF couldn't resolve its imports to stored catalogs, so it lists no controls yet"
	}
	if len(r.Problems) > 0 {
		msg += fmt.Sprintf("; it fails OSCAL %s validation with %d problem(s)", validation.Version, len(r.Problems))
	}
	return msg
}

// Document type display names, as both importers have always reported them.
const (
	TypeCatalog                   = "Catalog"
	TypeComponentDefinition       = "Component Definition"
	TypeSystemSecurityPlan        = "System Security Plan"
	TypeAssessmentPlan            = "Assessment Plan"
	TypeAssessmentResults         = "Assessment Result"
	TypeProfile                   = "Profile"
	TypePlanOfActionAndMilestones = "Plan of Action and Milestones"
)

var nouns = map[string]string{
	TypeCatalog:                   "catalog",
	TypeComponentDefinition:       "component definition",
	TypeSystemSecurityPlan:        "system security plan",
	TypeAssessmentPlan:            "assessment plan",
	TypeAssessmentResults:         "assessment result",
	TypeProfile:                   "profile",
	TypePlanOfActionAndMilestones: "POA&M",
}

func capitalized(s string) string {
	if s == "" || s[0] < 'a' || s[0] > 'z' {
		return s
	}
	return string(s[0]-'a'+'A') + s[1:]
}

// InvalidError rejects a document that fails schema validation in enforce mode.
type InvalidError struct {
	Problems []validation.Problem
}

func (e *InvalidError) Error() string {
	return fmt.Sprintf("the document fails OSCAL %s validation with %d problem(s), and CCF_OSCAL_IMPORT_VALIDATION is %s",
		validation.Version, len(e.Problems), config.OSCALImportValidationEnforce)
}

// UnsupportedError is returned for a JSON document that holds no OSCAL document CCF stores.
type UnsupportedError struct {
	// Keys are the document's root keys.
	Keys []string
}

func (e *UnsupportedError) Error() string {
	if len(e.Keys) == 0 {
		return "failed to detect OSCAL document type"
	}
	return fmt.Sprintf("unsupported OSCAL document type: %s", e.Keys[0])
}

// DocumentError is a fault in the document itself, such as JSON that doesn't parse or a
// malformed UUID. Reason is written for whoever sent the document; Cause, if set, is the
// underlying error, for logs.
type DocumentError struct {
	Reason string
	Cause  error
}

func (e *DocumentError) Error() string {
	if e.Cause == nil {
		return e.Reason
	}
	return e.Reason + ": " + e.Cause.Error()
}

func (e *DocumentError) Unwrap() error { return e.Cause }

// ClientMessage says what went wrong with an import in words fit for whoever sent the
// document. Faults in the document are described; anything else is CCF's failure (a
// database error, say), and its details stay in the logs.
func ClientMessage(err error) string {
	var (
		doc         *DocumentError
		invalid     *InvalidError
		unsupported *UnsupportedError
	)
	switch {
	case errors.As(err, &doc):
		return doc.Reason
	case errors.As(err, &invalid), errors.As(err, &unsupported):
		return err.Error()
	default:
		return "internal error"
	}
}

// document is a file's root: one of these is set.
type document struct {
	Catalog                   *oscalTypes_1_1_3.Catalog                   `json:"catalog"`
	Profile                   *oscalTypes_1_1_3.Profile                   `json:"profile"`
	ComponentDefinition       *oscalTypes_1_1_3.ComponentDefinition       `json:"component-definition"`
	SystemSecurityPlan        *oscalTypes_1_1_3.SystemSecurityPlan        `json:"system-security-plan"`
	AssessmentPlan            *oscalTypes_1_1_3.AssessmentPlan            `json:"assessment-plan"`
	AssessmentResults         *oscalTypes_1_1_3.AssessmentResults         `json:"assessment-results"`
	PlanOfActionAndMilestones *oscalTypes_1_1_3.PlanOfActionAndMilestones `json:"plan-of-action-and-milestones"`
}

// types lists the display names of the documents set.
func (d *document) types() []string {
	var out []string
	for typ, set := range map[string]bool{
		TypeCatalog:                   d.Catalog != nil,
		TypeProfile:                   d.Profile != nil,
		TypeComponentDefinition:       d.ComponentDefinition != nil,
		TypeSystemSecurityPlan:        d.SystemSecurityPlan != nil,
		TypeAssessmentPlan:            d.AssessmentPlan != nil,
		TypeAssessmentResults:         d.AssessmentResults != nil,
		TypePlanOfActionAndMilestones: d.PlanOfActionAndMilestones != nil,
	} {
		if set {
			out = append(out, typ)
		}
	}
	return out
}

// Import parses, validates and stores one OSCAL JSON document. The Result carries the
// validation problems even when the import fails. A document rejected in enforce mode
// returns an *InvalidError, and a document of no type CCF stores an *UnsupportedError.
func (i *Importer) Import(data []byte) (res Result, err error) {
	// The relational layer parses UUIDs with uuid.MustParse, so a malformed UUID panics.
	// Fail this document instead of the caller.
	defer func() {
		if r := recover(); r != nil {
			err = &DocumentError{
				Reason: "the document holds a value CCF can't store, such as a malformed UUID",
				Cause:  fmt.Errorf("panic: %v", r),
			}
		}
	}()

	var doc document
	if err := json.Unmarshal(data, &doc); err != nil {
		return res, &DocumentError{Reason: "failed to parse JSON: " + err.Error()}
	}

	switch types := doc.types(); len(types) {
	case 0:
		return res, unsupported(data)
	case 1:
		res.Type = types[0]
	default:
		return res, &DocumentError{Reason: "a file must hold exactly one OSCAL document"}
	}

	res.Problems, err = validation.Validate(data)
	if err != nil {
		return res, err
	}
	if len(res.Problems) > 0 && i.opts.Validation == config.OSCALImportValidationEnforce {
		return res, &InvalidError{Problems: res.Problems}
	}

	stripped, err := removePlaceholders(data)
	if err != nil {
		return res, &DocumentError{Reason: "failed to parse JSON", Cause: err}
	}
	if !bytes.Equal(stripped, data) {
		doc = document{}
		if err := json.Unmarshal(stripped, &doc); err != nil {
			return res, &DocumentError{Reason: "failed to parse JSON", Cause: err}
		}
	}

	switch {
	case doc.Catalog != nil:
		def := &relational.Catalog{}
		def.UnmarshalOscal(*doc.Catalog)
		err = i.store(&res, TypeCatalog, doc.Catalog.UUID, def.Metadata.Title, def, nil)
	case doc.ComponentDefinition != nil:
		def := &relational.ComponentDefinition{}
		def.UnmarshalOscal(*doc.ComponentDefinition)
		err = i.store(&res, TypeComponentDefinition, doc.ComponentDefinition.UUID, def.Metadata.Title, def, nil)
	case doc.SystemSecurityPlan != nil:
		def := &relational.SystemSecurityPlan{}
		def.UnmarshalOscal(*doc.SystemSecurityPlan)
		// Import is the one write path into the SSP tree that doesn't go through the
		// by-component routes, so check the implementation statuses they check.
		if err := validateImplementationStatuses(def); err != nil {
			return res, &DocumentError{Reason: err.Error()}
		}
		err = i.store(&res, TypeSystemSecurityPlan, doc.SystemSecurityPlan.UUID, def.Metadata.Title, def, func(tx *gorm.DB, id uuid.UUID) error {
			return i.componentsChanged(tx, id, def)
		})
	case doc.AssessmentPlan != nil:
		def := &relational.AssessmentPlan{}
		def.UnmarshalOscal(*doc.AssessmentPlan)
		// UnmarshalOscal, which the UI's create and update routes share, leaves the
		// back-matter out; an import stores it.
		if doc.AssessmentPlan.BackMatter != nil {
			def.BackMatter = (&relational.BackMatter{}).UnmarshalOscal(*doc.AssessmentPlan.BackMatter)
		}
		err = i.store(&res, TypeAssessmentPlan, doc.AssessmentPlan.UUID, def.Metadata.Title, def, nil)
	case doc.AssessmentResults != nil:
		def := &relational.AssessmentResult{}
		def.UnmarshalOscal(*doc.AssessmentResults)
		// As for assessment plans, an import stores the back-matter UnmarshalOscal leaves out.
		if doc.AssessmentResults.BackMatter != nil {
			def.BackMatter = (&relational.BackMatter{}).UnmarshalOscal(*doc.AssessmentResults.BackMatter)
		}
		err = i.store(&res, TypeAssessmentResults, doc.AssessmentResults.UUID, def.Metadata.Title, def, nil)
	case doc.Profile != nil:
		err = i.importProfile(&res, doc.Profile)
	case doc.PlanOfActionAndMilestones != nil:
		def := &relational.PlanOfActionAndMilestones{}
		def.UnmarshalOscal(*doc.PlanOfActionAndMilestones)
		err = i.store(&res, TypePlanOfActionAndMilestones, doc.PlanOfActionAndMilestones.UUID, def.Metadata.Title, def, nil)
	}
	return res, err
}

func (i *Importer) importProfile(res *Result, profile *oscalTypes_1_1_3.Profile) error {
	if i.opts.SyncProfileControls == nil {
		return errors.New("importing a profile needs SyncProfileControls")
	}
	def := &relational.Profile{}
	def.UnmarshalOscal(*profile)
	if err := i.store(res, TypeProfile, profile.UUID, def.Metadata.Title, def, nil); err != nil {
		return err
	}
	// Resolving the profile's controls is best effort: a valid profile can import
	// catalogs CCF doesn't hold. Store it anyway, as OSCAL allows.
	if err := i.opts.SyncProfileControls(i.db, uuid.MustParse(profile.UUID)); err != nil {
		res.ControlsUnresolved = true
		i.opts.Logger.Warnw("Imported a profile whose controls can't be resolved", "profile", profile.UUID, "error", err)
	}
	return nil
}

// unsupported describes a JSON document with no OSCAL document CCF stores.
func unsupported(data []byte) error {
	var root map[string]json.RawMessage
	if err := json.NewDecoder(bytes.NewReader(data)).Decode(&root); err != nil {
		return &UnsupportedError{}
	}
	keys := make([]string, 0, len(root))
	for k := range root {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return &UnsupportedError{Keys: keys}
}

// store writes a document, and runs after in the same transaction when it wrote one.
func (i *Importer) store(res *Result, typ, rawID, title string, def any, after func(tx *gorm.DB, id uuid.UUID) error) error {
	res.Type, res.Title, res.UUID = typ, title, rawID
	id, err := uuid.Parse(rawID)
	if err != nil {
		return &DocumentError{Reason: fmt.Sprintf("invalid %s uuid %q", nouns[typ], rawID)}
	}
	return i.db.Transaction(func(tx *gorm.DB) error {
		var count int64
		if err := tx.Model(def).Where("id = ?", id).Count(&count).Error; err != nil {
			return err
		}
		switch {
		case count == 0:
			if err := tx.Create(def).Error; err != nil {
				return err
			}
			res.Created, res.Written = true, true
		case i.opts.Existing == UpdateExisting:
			reuseSingletonAssociations(tx, id, def)
			if err := tx.Session(&gorm.Session{FullSaveAssociations: true}).Updates(def).Error; err != nil {
				return err
			}
			res.Written = true
		default:
			return nil
		}
		if after != nil {
			return after(tx, id)
		}
		return nil
	})
}

// componentsChanged records that an imported SSP's components changed: an import can
// rename them, change their defined components, or bring back components that evidence
// still links, and evidence subject documents show them (outbox.ComponentsChanged).
func (i *Importer) componentsChanged(tx *gorm.DB, sspID uuid.UUID, ssp *relational.SystemSecurityPlan) error {
	if !i.opts.DomainEvents {
		return nil
	}
	ids := make([]uuid.UUID, 0, len(ssp.SystemImplementation.Components))
	for _, c := range ssp.SystemImplementation.Components {
		if c.ID != nil {
			ids = append(ids, *c.ID)
		}
	}
	return outbox.ComponentsChanged(tx, sspID, ids)
}

// reuseSingletonAssociations points has-one association rows that carry no stable OSCAL
// identifier of their own (metadata, back-matter: their ids are DB-generated) at the
// existing rows for this document, so an update modifies them in place. Without this,
// every re-import would insert a duplicate metadata or back-matter row next to the old one.
func reuseSingletonAssociations(db *gorm.DB, parentID uuid.UUID, def any) {
	reuseMetadata := func(parentType string, meta *relational.Metadata) {
		var existing relational.Metadata
		if err := db.Select("id").
			First(&existing, "parent_id = ? AND parent_type = ?", parentID.String(), parentType).
			Error; err == nil {
			meta.ID = existing.ID
		}
	}
	reuseBackMatter := func(parentType string, bm *relational.BackMatter) {
		if bm == nil {
			return
		}
		var existing relational.BackMatter
		if err := db.Select("id").
			First(&existing, "parent_id = ? AND parent_type = ?", parentID.String(), parentType).
			Error; err == nil {
			bm.ID = existing.ID
		}
	}

	switch d := def.(type) {
	case *relational.Catalog:
		reuseMetadata("catalogs", &d.Metadata)
		reuseBackMatter("catalogs", d.BackMatter)
	case *relational.ComponentDefinition:
		reuseMetadata("component_definitions", &d.Metadata)
		reuseBackMatter("component_definitions", &d.BackMatter)
	case *relational.SystemSecurityPlan:
		reuseMetadata("system_security_plans", &d.Metadata)
		reuseBackMatter("system_security_plans", d.BackMatter)
	case *relational.AssessmentPlan:
		reuseMetadata("assessment_plans", &d.Metadata)
		reuseBackMatter("assessment_plans", d.BackMatter)
	case *relational.AssessmentResult:
		reuseMetadata("assessment_results", &d.Metadata)
		reuseBackMatter("assessment_results", d.BackMatter)
	case *relational.Profile:
		reuseMetadata("profiles", &d.Metadata)
		reuseBackMatter("profiles", d.BackMatter)
	case *relational.PlanOfActionAndMilestones:
		reuseMetadata("plan_of_action_and_milestones", &d.Metadata)
		reuseBackMatter("plan_of_action_and_milestones", &d.BackMatter)
	}
}

// validateImplementationStatuses checks every by-component's implementation status, at
// both anchoring levels, as the by-component routes do.
func validateImplementationStatuses(ssp *relational.SystemSecurityPlan) error {
	check := func(bc *relational.ByComponent) error {
		if bc.ImplementationStatus == (datatypes.JSONType[relational.ImplementationStatus]{}) {
			return nil
		}
		status := bc.ImplementationStatus.Data()
		return status.Validate()
	}
	for _, requirement := range ssp.ControlImplementation.ImplementedRequirements {
		for j := range requirement.ByComponents {
			if err := check(&requirement.ByComponents[j]); err != nil {
				return fmt.Errorf("control %q: %w", requirement.ControlId, err)
			}
		}
		for _, statement := range requirement.Statements {
			for k := range statement.ByComponents {
				if err := check(&statement.ByComponents[k]); err != nil {
					return fmt.Errorf("control %q statement %q: %w", requirement.ControlId, statement.StatementId, err)
				}
			}
		}
	}
	return nil
}
