package relational

import (
	"fmt"

	"gorm.io/gorm"
)

// InsertOrderColumn numbers rows as they are inserted, on the tables whose rows are items of
// an OSCAL array but have no position of their own: catalog groups and controls,
// back-matter resources, a profile's imports and modifications, a component definition's
// components, capabilities and control implementations, and an SSP's diagrams, users,
// components, inventory items, leveraged authorizations and control implementation tree,
// an assessment plan's tasks, subjects, local definitions, assets, reviewed controls and
// terms-and-conditions parts, and assessment results' results, attestations, log entries,
// observations, findings and risks. Ordering siblings by it gives them back in the order they were
// imported or created. Physical row order doesn't: Postgres puts new rows wherever a page
// has room.
//
// The column is not a field of the models. GORM never writes it, so inserts take the
// sequence's next value, and the models stay portable to the SQLite unit tests, where an
// auto-increment field would replace their composite primary keys.
const InsertOrderColumn = "seq"

var insertOrderTables = []string{
	"groups",
	"controls",
	"back_matter_resources",
	// profiles
	"imports",
	"select_control_by_ids",
	"parameter_settings",
	"alterations",
	"additions",
	// component definitions
	"defined_components",
	"capabilities",
	"control_implementation_sets",
	"implemented_requirement_control_implementations",
	"control_statement_implementations",
	"responsible_roles",
	// system security plans
	"diagrams",
	"system_users",
	"authorized_privileges",
	"leveraged_authorizations",
	"system_components",
	"inventory_items",
	"implemented_components",
	"implemented_requirements",
	"statements",
	"by_components",
	"provided_control_implementations",
	"control_implementation_responsibilities",
	"inherited_control_implementations",
	"satisfied_control_implementation_responsibilities",
	// assessment plans
	"tasks",
	"task_dependencies",
	"associated_activities",
	"assessment_subjects",
	"select_subject_by_ids",
	"local_objectives",
	"activities",
	"steps",
	"control_selections",
	"assessed_controls_select_control_by_ids",
	"control_objective_selections",
	"select_objective_by_ids",
	"assessment_platforms",
	"uses_components",
	"responsible_parties",
	"assessment_parts",
	// assessment results
	"results",
	"attestations",
	"assessment_log_entries",
	"observations",
	"findings",
	"risks",
}

// MigrateInsertOrder adds InsertOrderColumn to the tables that need it. It is a no-op once
// the column exists: the check runs before ALTER TABLE, which would otherwise take an
// ACCESS EXCLUSIVE lock on every boot. Adding the column numbers existing rows in physical
// order, the best order they have. Postgres only.
func MigrateInsertOrder(db *gorm.DB) error {
	if db.Name() != "postgres" {
		return nil
	}
	for _, table := range insertOrderTables {
		if err := db.Exec(fmt.Sprintf(`
			DO $$
			BEGIN
			  IF NOT EXISTS (
			    SELECT 1 FROM information_schema.columns
			    WHERE table_schema = current_schema()
			      AND table_name = '%[1]s'
			      AND column_name = '%[2]s'
			  ) THEN
			    ALTER TABLE %[1]s ADD COLUMN %[2]s bigserial NOT NULL;
			  END IF;
			END $$;
		`, table, InsertOrderColumn)).Error; err != nil {
			return fmt.Errorf("add %s.%s: %w", table, InsertOrderColumn, err)
		}
	}
	return nil
}
