package relational

import (
	"fmt"
	"strings"

	"gorm.io/gorm"
)

// InsertOrderColumn numbers rows as they are inserted, on the tables whose rows are items of
// an OSCAL array but have no position of their own: catalog groups and controls,
// back-matter resources, a profile's imports and modifications, a component definition's
// components, capabilities and control implementations, and an SSP's diagrams, users,
// components, inventory items, leveraged authorizations and control implementation tree,
// an assessment plan's tasks, subjects, local definitions, assets, reviewed controls and
// terms-and-conditions parts, and assessment results' results, attestations, log entries
// with their logged-by and related tasks, observations, findings and risks, and a POA&M's items. Ordering siblings by it gives them back in the order they were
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
	"logged_bies",
	"related_tasks",
	"observations",
	"findings",
	"risks",
	// plan of action and milestones
	"poam_items",
}

// MigrateInsertOrder adds InsertOrderColumn to the tables that need it, in one statement:
// it reads the catalogue once and alters only the tables that lack the column, so it is a
// no-op once every table has it and takes no ACCESS EXCLUSIVE lock on boot. Adding the
// column numbers existing rows in physical order, the best order they have. A listed table
// that doesn't exist fails the migration. Postgres only.
//
// One round trip matters: every integration test recreates the schema and runs this, and a
// statement per table made the handler tests time out.
func MigrateInsertOrder(db *gorm.DB) error {
	if db.Name() != "postgres" {
		return nil
	}
	quoted := make([]string, len(insertOrderTables))
	for i, table := range insertOrderTables {
		quoted[i] = "'" + table + "'"
	}
	if err := db.Exec(fmt.Sprintf(`
		DO $$
		DECLARE
		  t text;
		BEGIN
		  FOR t IN
		    SELECT wanted.name
		    FROM unnest(ARRAY[%[1]s]::text[]) WITH ORDINALITY AS wanted(name, pos)
		    WHERE NOT EXISTS (
		      SELECT 1
		      FROM pg_attribute a
		      JOIN pg_class c ON c.oid = a.attrelid
		      WHERE c.relnamespace = current_schema()::regnamespace
		        AND c.relname = wanted.name
		        AND a.attname = '%[2]s'
		        AND NOT a.attisdropped
		    )
		    ORDER BY wanted.pos
		  LOOP
		    EXECUTE format('ALTER TABLE %%I ADD COLUMN %%I bigserial NOT NULL', t, '%[2]s');
		  END LOOP;
		END $$;
	`, strings.Join(quoted, ", "), InsertOrderColumn)).Error; err != nil {
		return fmt.Errorf("add %s: %w", InsertOrderColumn, err)
	}
	return nil
}
