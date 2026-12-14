package export

import (
	"context"
	"fmt"
	"time"

	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/compliance-framework/api/internal/service/relational"
)

// assessmentPaths collects the preload paths of an assessment document: plain are single
// objects (and the parties of responsible roles, which belong to the metadata), ordered
// are arrays, loaded in insert order.
type assessmentPaths struct {
	plain, ordered []string
	// selections are the include-subjects and exclude-subjects lists, loaded in insert
	// order and filtered on their selection.
	selections []selectionPath
}

// selectionPath is a subject list and the selection that puts a row in it.
type selectionPath struct {
	path, selection string
}

// preload preloads the document's metadata, back-matter and a's paths.
func (a *assessmentPaths) preload(db *gorm.DB) *gorm.DB {
	db = preloadDocument(db, a.plain, a.ordered)
	for _, s := range a.selections {
		db = db.Preload(s.path, func(tx *gorm.DB) *gorm.DB {
			// Rows stored before the selection was kept have none, and both lists read
			// them, as they always have.
			return inInsertOrder(tx).Where("selection IN ?", []string{"", s.selection})
		})
	}
	return db
}

// withRoles adds the responsible roles (or parties) field of p in insert order, and their
// parties.
func (a *assessmentPaths) withRoles(p, field string) {
	a.ordered = append(a.ordered, p+"."+field)
	a.plain = append(a.plain, p+"."+field+".Parties")
}

// reviewedControls adds a reviewed-controls object at p: its control and objective
// selections and the controls and objectives they pick.
func (a *assessmentPaths) reviewedControls(p string) {
	a.plain = append(a.plain, p)
	a.ordered = append(a.ordered,
		p+".ControlSelections",
		p+".ControlSelections.IncludeControls",
		p+".ControlSelections.IncludeControls.Statements",
		p+".ControlSelections.ExcludeControls",
		p+".ControlSelections.ExcludeControls.Statements",
		p+".ControlObjectiveSelections",
		p+".ControlObjectiveSelections.IncludeObjectives",
		p+".ControlObjectiveSelections.ExcludeObjectives",
	)
}

// subjects adds a list of assessment subjects at p, with the subjects they include and
// exclude. Both lists hang off the same foreign key, so each reads only its own rows.
func (a *assessmentPaths) subjects(p string) {
	a.ordered = append(a.ordered, p)
	a.selections = append(a.selections,
		selectionPath{p + ".IncludeSubjects", relational.SubjectSelectionInclude},
		selectionPath{p + ".ExcludeSubjects", relational.SubjectSelectionExclude},
	)
}

// localDefinitions adds the local definitions at p: components, inventory items, users,
// objectives and methods, and activities with their steps.
func (a *assessmentPaths) localDefinitions(p string) {
	a.plain = append(a.plain, p)
	a.ordered = append(a.ordered,
		p+".Components",
		p+".InventoryItems",
		p+".InventoryItems.ImplementedComponents",
		p+".Users",
		p+".Users.AuthorizedPrivileges",
		p+".ObjectivesAndMethods",
		p+".Activities",
		p+".Activities.Steps",
	)
	a.withRoles(p+".Components", "ResponsibleRoles")
	a.withRoles(p+".Activities", "ResponsibleRoles")
	a.withRoles(p+".Activities.Steps", "ResponsibleRoles")
	a.reviewedControls(p + ".Activities.RelatedControls")
	a.reviewedControls(p + ".Activities.Steps.ReviewedControls")
}

// tasks adds a list of tasks at p, without their sub-tasks.
func (a *assessmentPaths) tasks(p string) {
	a.ordered = append(a.ordered, p, p+".Dependencies", p+".AssociatedActivities")
	a.plain = append(a.plain, p+".AssociatedActivities.Activity")
	a.withRoles(p+".AssociatedActivities", "ResponsibleRoles")
	a.withRoles(p, "ResponsibleRole")
	a.subjects(p + ".AssociatedActivities.Subjects")
	a.subjects(p + ".Subjects")
}

// nested returns field, field.field, ... down to depth levels.
func nested(field string, depth int) []string {
	out := make([]string, depth)
	for i := range out {
		out[i] = field
		if i > 0 {
			out[i] = out[i-1] + "." + field
		}
	}
	return out
}

// assessmentPlanPaths are the preload paths of an assessment plan whose tasks nest
// taskDepth levels deep and whose terms-and-conditions parts nest partDepth levels deep.
func assessmentPlanPaths(taskDepth, partDepth int) assessmentPaths {
	var a assessmentPaths
	a.reviewedControls("ReviewedControls")
	a.subjects("AssessmentSubjects")
	a.localDefinitions("LocalDefinitions")
	a.plain = append(a.plain, "AssessmentAssets", "TermsAndConditions")
	a.ordered = append(a.ordered,
		"AssessmentAssets.Components",
		"AssessmentAssets.AssessmentPlatforms",
		"AssessmentAssets.AssessmentPlatforms.UsesComponents",
	)
	a.withRoles("AssessmentAssets.Components", "ResponsibleRoles")
	a.withRoles("AssessmentAssets.AssessmentPlatforms.UsesComponents", "ResponsibleParties")
	for _, p := range nested("Tasks", taskDepth) {
		a.tasks(p)
	}
	for _, p := range nested("Parts", partDepth) {
		a.ordered = append(a.ordered, "TermsAndConditions."+p)
	}
	return a
}

// maxNestingDepth caps the levels the depth queries follow, so a cycle in stored data
// can't loop.
const maxNestingDepth = 64

// Tasks nest through task_tasks and terms-and-conditions parts through
// assessment_part_id, to any depth. GORM preloads a fixed number of levels, so these
// recursive queries say how many an assessment plan has.
const (
	taskDepthQuery = `
WITH RECURSIVE t(id, depth) AS (
  SELECT id, 1 FROM tasks WHERE CAST(parent_id AS text) = CAST(? AS text) AND parent_type = 'assessment_plans'
  UNION ALL
  SELECT task_tasks.child_task_id, t.depth + 1 FROM task_tasks JOIN t ON CAST(task_tasks.parent_task_id AS text) = CAST(t.id AS text) WHERE t.depth < ?
) SELECT COALESCE(MAX(depth), 0) FROM t`
	termsPartDepthQuery = `
WITH RECURSIVE p(id, depth) AS (
  SELECT terms_and_conditions_parts.assessment_part_id, 1 FROM terms_and_conditions_parts
  JOIN terms_and_conditions ON CAST(terms_and_conditions.id AS text) = CAST(terms_and_conditions_parts.terms_and_conditions_id AS text)
  WHERE CAST(terms_and_conditions.assessment_plan_id AS text) = CAST(? AS text)
  UNION ALL
  SELECT assessment_parts.id, p.depth + 1 FROM assessment_parts JOIN p ON CAST(assessment_parts.assessment_part_id AS text) = CAST(p.id AS text) WHERE p.depth < ?
) SELECT COALESCE(MAX(depth), 0) FROM p`
)

// nestingDepth runs one of the depth queries for the document id.
func nestingDepth(db *gorm.DB, query string, id uuid.UUID) (int, error) {
	var depth int
	err := db.Raw(query, id, maxNestingDepth).Scan(&depth).Error
	return depth, err
}

// AssessmentPlan exports the assessment plan id as a complete OSCAL assessment plan
// document.
func AssessmentPlan(ctx context.Context, db *gorm.DB, id uuid.UUID) ([]byte, error) {
	db = db.WithContext(ctx)

	taskDepth, err := nestingDepth(db, taskDepthQuery, id)
	if err != nil {
		return nil, fmt.Errorf("load the task depth of %s %s: %w", TypeAssessmentPlan, id, err)
	}
	partDepth, err := nestingDepth(db, termsPartDepthQuery, id)
	if err != nil {
		return nil, fmt.Errorf("load the terms-and-conditions depth of %s %s: %w", TypeAssessmentPlan, id, err)
	}
	paths := assessmentPlanPaths(taskDepth, partDepth)
	var plan relational.AssessmentPlan
	if err := first(paths.preload(db), &plan, TypeAssessmentPlan, id); err != nil {
		return nil, err
	}

	doc := plan.MarshalOscal()
	// MarshalOscal leaves the back-matter out. /full, which uses it, stays as it is.
	if plan.BackMatter != nil {
		doc.BackMatter = plan.BackMatter.MarshalOscal()
	}
	doc.LocalDefinitions = nonEmpty(doc.LocalDefinitions) // MarshalOscal always returns one
	if plan.TermsAndConditions != nil && doc.TermsAndConditions != nil && doc.TermsAndConditions.Parts != nil {
		dropGeneratedPartUUIDs(plan.TermsAndConditions.Parts, *doc.TermsAndConditions.Parts)
	}
	fillMetadata(&doc.Metadata, time.Now())
	fillAssessmentPlan(doc, id)
	return finish(TypeAssessmentPlan, id.String(), doc)
}

// fillAssessmentPlan sets the fields OSCAL requires that an assessment plan built in CCF may
// lack. CCF doesn't link an assessment plan to one of its SSPs, so a missing import-ssp
// can only point at a placeholder.
func fillAssessmentPlan(doc *oscalTypes_1_1_3.AssessmentPlan, id uuid.UUID) {
	if doc.ImportSsp.Href == "" {
		doc.ImportSsp.Href = "#" + addPlaceholderResource(&doc.BackMatter, placeholderUUID("ap-import-ssp", id),
			"Placeholder system security plan",
			"The assessment plan imports no system security plan in CCF. OSCAL requires import-ssp, so CCF added this placeholder.")
	}
	fillControlSelections(&doc.ReviewedControls)
}

// fillControlSelections gives reviewed controls with no control selection the one OSCAL
// requires: include-all, marked as a placeholder.
func fillControlSelections(rc *oscalTypes_1_1_3.ReviewedControls) {
	if len(rc.ControlSelections) > 0 {
		return
	}
	rc.ControlSelections = []oscalTypes_1_1_3.AssessedControls{{
		IncludeAll: &oscalTypes_1_1_3.IncludeAll{},
		Props:      &[]oscalTypes_1_1_3.Property{PlaceholderProp()},
	}}
}

// addPlaceholderResource adds a back-matter resource marked as a placeholder and returns
// its UUID.
func addPlaceholderResource(backMatter **oscalTypes_1_1_3.BackMatter, resourceID, title, description string) string {
	addResource(backMatter, oscalTypes_1_1_3.Resource{
		UUID:        resourceID,
		Title:       title,
		Description: description,
		Props:       &[]oscalTypes_1_1_3.Property{PlaceholderProp()},
	})
	return resourceID
}

// dropGeneratedPartUUIDs leaves out the uuid of each part the document gave none: CCF
// generated it as the row's key. /full, which uses MarshalOscal, keeps showing it.
func dropGeneratedPartUUIDs(stored []relational.AssessmentPart, parts []oscalTypes_1_1_3.AssessmentPart) {
	for i := range min(len(stored), len(parts)) {
		if stored[i].UUIDGenerated {
			parts[i].UUID = ""
		}
		if parts[i].Parts != nil {
			dropGeneratedPartUUIDs(stored[i].Parts, *parts[i].Parts)
		}
	}
}
