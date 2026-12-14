//go:build integration

package tests

import (
	"strings"

	"github.com/compliance-framework/api/internal/service"
	"github.com/compliance-framework/api/internal/service/relational"
	effectorsrel "github.com/compliance-framework/api/internal/service/relational/effectors"
	poamrel "github.com/compliance-framework/api/internal/service/relational/poam"
	riskrel "github.com/compliance-framework/api/internal/service/relational/risks"
	suggestionrel "github.com/compliance-framework/api/internal/service/relational/suggestions"
	templaterel "github.com/compliance-framework/api/internal/service/relational/templates"
	"gorm.io/gorm"
)

type TestMigrator struct {
	db *gorm.DB

	// clean is the fingerprint of the schema as the last Down and Up left it, and tables
	// the tables that Up created. While the schema still matches, Refresh empties those
	// tables instead of rebuilding them.
	clean  string
	tables []string
}

func NewTestMigrator(db *gorm.DB) *TestMigrator {
	return &TestMigrator{
		db: db,
	}
}

// Refresh gives a test an empty schema and the dummy user. Rebuilding the schema costs
// several hundred DDL statements, and every integration test refreshes, so while the
// schema is exactly what the last rebuild left (same tables, columns, defaults, indexes,
// constraints and triggers) Refresh truncates the tables instead. A test that changed the schema
// gets a full Down and Up on the next Refresh, as before.
func (t *TestMigrator) Refresh() error {
	if err := t.reset(); err != nil {
		return err
	}
	return t.CreateUser()
}

func (t *TestMigrator) reset() error {
	if t.db.Name() == "postgres" && t.clean != "" {
		fingerprint, err := t.fingerprint()
		if err != nil {
			return err
		}
		// Without CASCADE, a kept table referencing these fails the truncation instead
		// of losing its rows; the full rebuild below handles it as before.
		if fingerprint == t.clean &&
			t.db.Exec("TRUNCATE "+strings.Join(t.tables, ", ")+" RESTART IDENTITY").Error == nil {
			return nil
		}
	}

	if err := t.Down(); err != nil {
		return err
	}
	if t.db.Name() != "postgres" {
		return t.Up()
	}
	// Down leaves alone the tables it doesn't list, such as River's, and so do the
	// truncations: only the tables Up creates are emptied.
	kept, err := t.tableNames()
	if err != nil {
		return err
	}
	if err := t.Up(); err != nil {
		return err
	}
	created, err := t.tableNames()
	if err != nil {
		return err
	}
	fingerprint, err := t.fingerprint()
	if err != nil {
		return err
	}
	survived := make(map[string]bool, len(kept))
	for _, table := range kept {
		survived[table] = true
	}
	t.tables = t.tables[:0]
	for _, table := range created {
		if !survived[table] {
			t.tables = append(t.tables, table)
		}
	}
	t.clean = fingerprint
	if len(t.tables) == 0 {
		t.clean = ""
	}
	return nil
}

func (t *TestMigrator) tableNames() ([]string, error) {
	var tables []string
	err := t.db.Raw(`
		SELECT quote_ident(relname) FROM pg_class
		WHERE relnamespace = current_schema()::regnamespace AND relkind IN ('r', 'p')
		ORDER BY relname
	`).Scan(&tables).Error
	return tables, err
}

// fingerprint hashes the definition of every table in the current schema: its columns in
// order with their types, nullability and defaults, its indexes, constraints and triggers.
func (t *TestMigrator) fingerprint() (string, error) {
	var fingerprint string
	err := t.db.Raw(`
		SELECT md5(coalesce(string_agg(def, E'\n' ORDER BY def), ''))
		FROM (
		  SELECT format('col %s %s %s %s %s %s', c.relname, a.attnum, a.attname,
		                format_type(a.atttypid, a.atttypmod), a.attnotnull,
		                pg_get_expr(d.adbin, d.adrelid)) AS def
		  FROM pg_class c
		  JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
		  LEFT JOIN pg_attrdef d ON d.adrelid = c.oid AND d.adnum = a.attnum
		  WHERE c.relnamespace = current_schema()::regnamespace AND c.relkind IN ('r', 'p')
		  UNION ALL
		  SELECT 'idx ' || pg_get_indexdef(i.indexrelid)
		  FROM pg_index i
		  JOIN pg_class c ON c.oid = i.indrelid
		  WHERE c.relnamespace = current_schema()::regnamespace
		  UNION ALL
		  SELECT format('con %s %s %s', conrelid::regclass, conname, pg_get_constraintdef(oid))
		  FROM pg_constraint
		  WHERE connamespace = current_schema()::regnamespace
		  UNION ALL
		  SELECT 'trg ' || pg_get_triggerdef(tg.oid)
		  FROM pg_trigger tg
		  JOIN pg_class c ON c.oid = tg.tgrelid
		  WHERE c.relnamespace = current_schema()::regnamespace AND NOT tg.tgisinternal
		) defs
	`).Scan(&fingerprint).Error
	return fingerprint, err
}

func (t *TestMigrator) Up() error {
	if err := t.db.AutoMigrate(
		&relational.ResponsiblePartyParties{},
		&relational.Location{},
		&relational.Party{},
		&relational.BackMatterResource{},
		&relational.BackMatter{},
		&relational.Role{},
		&relational.Revision{},
		&relational.ResponsibleParty{},
		&relational.ResponsibleRole{},
		&relational.Action{},
		&relational.Metadata{},
		&relational.Group{},
		&relational.Control{},
		&relational.Catalog{},
		&relational.ControlLink{},
		&relational.ControlStatementImplementation{},
		&relational.ImplementedRequirementControlImplementation{},
		&relational.ControlImplementationSet{},
		&relational.ComponentDefinition{},
		&relational.Capability{},
		&relational.DefinedComponent{},
		&relational.Diagram{},
		&relational.DataFlow{},
		&relational.NetworkArchitecture{},
		&relational.AuthorizationBoundary{},
		&relational.InformationType{},
		&relational.SystemInformation{},
		&relational.SystemCharacteristics{},
		&relational.AuthorizedPrivilege{},
		&relational.SystemUser{},
		&relational.LeveragedAuthorization{},
		&relational.SystemComponent{},
		&relational.ImplementedComponent{},
		&relational.InventoryItem{},
		&relational.SystemImplementation{},
		&relational.ControlImplementationResponsibility{},
		&relational.ProvidedControlImplementation{},
		&relational.SatisfiedControlImplementationResponsibility{},
		&relational.Export{},
		&relational.InheritedControlImplementation{},
		&relational.ByComponent{},
		&relational.Statement{},
		&relational.ImplementedRequirement{},
		&relational.ControlImplementation{},
		&relational.SystemSecurityPlan{},
		&relational.SSPExportOffering{},
		&relational.SSPExportOfferingItem{},
		&relational.SSPExportOfferingAllowedDownstream{},
		&relational.SSPLeverageLink{},
		&relational.AuthorizationBoundary{},
		&relational.NetworkArchitecture{},
		&relational.DataFlow{},
		&relational.Diagram{},

		&relational.AssessmentPlan{},
		&relational.TermsAndConditions{},
		&relational.AssessmentPart{},
		&relational.LocalDefinitions{},
		&relational.LocalObjective{},
		&relational.Task{},
		&relational.TaskDependency{},
		&relational.AssessmentAsset{},
		&relational.AssessmentPlatform{},
		&relational.UsesComponent{},
		&relational.AssessmentSubject{},
		&relational.SelectSubjectById{},
		&relational.AssociatedActivity{},
		&relational.Activity{},
		&relational.Step{},
		&relational.ReviewedControls{},
		&relational.ControlSelection{},
		&relational.ControlObjectiveSelection{},
		&relational.SelectObjectiveById{},

		// POAM entities
		&relational.PlanOfActionAndMilestones{},
		&relational.PlanOfActionAndMilestonesLocalDefinitions{},
		&relational.PoamItem{},
		&relational.Risk{},
		&relational.Observation{},
		&relational.Finding{},
		&riskrel.Risk{},
		&riskrel.RiskScore{},
		&riskrel.RiskEvent{},
		&riskrel.RiskReview{},
		&riskrel.RiskEvidenceLink{},
		&riskrel.RiskControlLink{},
		&riskrel.RiskComponentLink{},
		&riskrel.RiskResponsibilityLink{},
		&riskrel.RiskSubjectLink{},
		&riskrel.RiskOwnerAssignment{},
		&riskrel.RiskThreatRef{},
		&riskrel.RiskRemediationTemplate{},
		&riskrel.RiskRemediationTask{},
		&riskrel.AssessmentSubjectLabel{},
		&riskrel.InventoryItemLabel{},
		&riskrel.SystemComponentLabel{},
		&riskrel.ComponentDefinitionLabel{},
		&templaterel.RiskTemplate{},
		&templaterel.RiskTemplateThreatRef{},
		&templaterel.RiskTemplateLabelSchemaField{},
		&templaterel.RemediationTemplate{},
		&templaterel.RemediationTask{},
		&templaterel.SubjectTemplate{},
		&templaterel.SubjectTemplateSelectorLabel{},
		&templaterel.SubjectTemplateLabelSchemaField{},
		&templaterel.AssessmentSubjectIdentity{},
		&templaterel.SystemComponentIdentity{},
		&templaterel.ComponentDefinitionIdentity{},

		&relational.Profile{},
		&relational.Import{},
		&relational.Merge{},
		&relational.Modify{},
		&relational.ParameterSetting{},
		&relational.Alteration{},
		&relational.Addition{},
		&relational.SelectControlById{},
		&relational.ResponsibleRole{},
		&relational.AssessmentResult{},
		&relational.Activity{},
		&relational.Step{},
		&relational.Task{},
		&relational.AssessedControlsSelectControlById{},
		&relational.Result{},
		&relational.AssessmentLog{},
		&relational.AssessmentLogEntry{},
		&relational.LoggedBy{},
		&relational.RelatedTask{},
		&relational.IdentifiedSubject{},
		&relational.Attestation{},
		&relational.Agent{},
		&relational.AgentServiceAccountKey{},
		&relational.AgentAuthEvent{},
		&relational.AgentConfigRevision{},
		&relational.AgentInstance{},
		&relational.SSOUserLink{},
		&relational.SlackLinkAttempt{},
		&relational.SlackUserLink{},
		&relational.User{},
		&relational.UserGroup{},
		&relational.UserGroupMembership{},
		&relational.SSOGroupMapping{},
		&relational.CCFRoleAssignment{},
		&relational.UserNotificationSubscription{},
		&relational.SystemNotificationDestination{},

		&service.Heartbeat{},
		&poamrel.PoamItem{},
		&poamrel.PoamItemMilestone{},
		&poamrel.PoamItemRiskLink{},
		&poamrel.PoamItemEvidenceLink{},
		&poamrel.PoamItemControlLink{},
		&poamrel.PoamItemFindingLink{},
		&relational.Evidence{},
		&relational.Artifact{},
		&relational.EvidenceBatch{},
		&relational.EvidenceBatchItem{},
		&relational.EvidenceSubjectReference{},
		&relational.Labels{},
		&relational.SelectSubjectById{},
		&relational.Filter{},
		&relational.FilterResponsibility{},
		&relational.SSPScopeSettings{},
		&relational.SSPScopeEntry{},
		&relational.SSPScopeException{},
		&relational.SSPScopePolicyFilter{},
		&relational.SSPTemplate{},
		&relational.SSPTemplateInstance{},
		&suggestionrel.DashboardSuggestionRun{},
		&suggestionrel.DashboardSuggestionRunCell{},
		&suggestionrel.DashboardSuggestion{},
		&suggestionrel.DashboardSuggestionControlResult{},
		&suggestionrel.DashboardSuggestionEvent{},
		&relational.Step{},
	); err != nil {
		return err
	}
	if err := t.db.AutoMigrate(effectorsrel.Models()...); err != nil {
		return err
	}
	if err := effectorsrel.EnsureIndexes(t.db); err != nil {
		return err
	}
	if err := riskrel.EnsureIndexes(t.db); err != nil {
		return err
	}
	if err := relational.EnsureSSPConstraints(t.db); err != nil {
		return err
	}

	// Add unique constraints for idempotent operations (matching production migration)
	if t.db.Name() == "postgres" {
		// Partial unique index for system_components
		if err := t.db.Exec(`
			CREATE UNIQUE INDEX IF NOT EXISTS idx_system_components_unique_impl_defined
			ON system_components (system_implementation_id, defined_component_id)
			WHERE defined_component_id IS NOT NULL
		`).Error; err != nil {
			return err
		}

		// Align join-table control_catalog_id columns to uuid (matching production migration
		// in service.MigrateUpWithConfig) so integration tests exercise the same uuid join path.
		if err := t.db.Exec(`
			DO $$
			BEGIN
			  IF EXISTS (
			    SELECT 1 FROM information_schema.columns
			    WHERE table_name = 'filter_controls'
			      AND column_name = 'control_catalog_id'
			      AND data_type = 'text'
			  ) THEN
			    ALTER TABLE filter_controls
			      ALTER COLUMN control_catalog_id TYPE uuid
			      USING NULLIF(control_catalog_id, '')::uuid;
			  END IF;
			END $$;
		`).Error; err != nil {
			return err
		}

		if err := t.db.Exec(`
			DO $$
			BEGIN
			  IF EXISTS (
			    SELECT 1 FROM information_schema.columns
			    WHERE table_name = 'profile_controls'
			      AND column_name = 'control_catalog_id'
			      AND data_type = 'text'
			  ) THEN
			    ALTER TABLE profile_controls
			      ALTER COLUMN control_catalog_id TYPE uuid
			      USING NULLIF(control_catalog_id, '')::uuid;
			  END IF;
			END $$;
		`).Error; err != nil {
			return err
		}

		if err := t.db.Exec(`
			DO $$
			BEGIN
			  IF EXISTS (
			    SELECT 1 FROM information_schema.columns
			    WHERE table_name = 'filters'
			      AND column_name = 'ssp_id'
			  ) AND NOT EXISTS (
			    SELECT 1 FROM pg_constraint
			    WHERE conname = 'fk_filters_system_security_plan'
			  ) THEN
			    ALTER TABLE filters
			      ADD CONSTRAINT fk_filters_system_security_plan
			      FOREIGN KEY (ssp_id)
			      REFERENCES system_security_plans(id)
			      ON DELETE CASCADE;
			  END IF;
			END $$;
		`).Error; err != nil {
			return err
		}

		if err := t.db.Exec(`
			DO $$
			BEGIN
			  IF EXISTS (
			    SELECT 1 FROM information_schema.columns
			    WHERE table_name = 'dashboard_suggestion_run_cells'
			      AND column_name = 'run_id'
			  ) AND NOT EXISTS (
			    SELECT 1 FROM pg_constraint
			    WHERE conname = 'fk_dashboard_suggestion_run_cells_run'
			  ) THEN
			    ALTER TABLE dashboard_suggestion_run_cells
			      ADD CONSTRAINT fk_dashboard_suggestion_run_cells_run
			      FOREIGN KEY (run_id)
			      REFERENCES dashboard_suggestion_runs(id)
			      ON DELETE CASCADE;
			  END IF;
			END $$;
		`).Error; err != nil {
			return err
		}

		if err := t.db.Exec(`
			DO $$
			BEGIN
			  IF EXISTS (
			    SELECT 1 FROM information_schema.columns
			    WHERE table_name = 'dashboard_suggestions'
			      AND column_name = 'run_id'
			  ) AND NOT EXISTS (
			    SELECT 1 FROM pg_constraint
			    WHERE conname = 'fk_dashboard_suggestions_run'
			  ) THEN
			    ALTER TABLE dashboard_suggestions
			      ADD CONSTRAINT fk_dashboard_suggestions_run
			      FOREIGN KEY (run_id)
			      REFERENCES dashboard_suggestion_runs(id)
			      ON DELETE CASCADE;
			  END IF;
			END $$;
		`).Error; err != nil {
			return err
		}

		if err := t.db.Exec(`
			DO $$
			BEGIN
			  IF EXISTS (
			    SELECT 1 FROM information_schema.columns
			    WHERE table_name = 'dashboard_suggestion_control_results'
			      AND column_name = 'run_id'
			  ) AND NOT EXISTS (
			    SELECT 1 FROM pg_constraint
			    WHERE conname = 'fk_dashboard_suggestion_control_results_run'
			  ) THEN
			    ALTER TABLE dashboard_suggestion_control_results
			      ADD CONSTRAINT fk_dashboard_suggestion_control_results_run
			      FOREIGN KEY (run_id)
			      REFERENCES dashboard_suggestion_runs(id)
			      ON DELETE CASCADE;
			  END IF;
			END $$;
		`).Error; err != nil {
			return err
		}

		if err := t.db.Exec(`
			CREATE UNIQUE INDEX IF NOT EXISTS idx_dashboard_suggestion_control_results_unique_run_control
			ON dashboard_suggestion_control_results (run_id, control_catalog_id, control_id)
		`).Error; err != nil {
			return err
		}

		if err := t.db.Exec(`
			CREATE UNIQUE INDEX IF NOT EXISTS idx_dashboard_suggestions_unique_pending
			ON dashboard_suggestions (ssp_id, control_catalog_id, control_id, label_set_hash)
			WHERE status = 'pending'
		`).Error; err != nil {
			return err
		}

		if err := t.db.Exec(`
			CREATE UNIQUE INDEX IF NOT EXISTS idx_dashboard_suggestions_unique_pending_filter_labels
			ON dashboard_suggestions (ssp_id, control_catalog_id, control_id, proposed_filter_label_set)
			WHERE status = 'pending'
			  AND proposed_filter_label_set IS NOT NULL
			  AND proposed_filter_label_set <> 'null'::jsonb
		`).Error; err != nil {
			return err
		}

		if err := t.db.Exec(`
			CREATE UNIQUE INDEX IF NOT EXISTS idx_dashboard_suggestion_runs_unique_active
			ON dashboard_suggestion_runs (ssp_id)
			WHERE status IN ('pending', 'running')
		`).Error; err != nil {
			return err
		}

		if err := relational.MigrateInsertOrder(t.db); err != nil {
			return err
		}
	}

	return nil
}

func (t *TestMigrator) Down() error {
	if err := t.db.Migrator().DropTable(effectorsrel.ModelsReversed()...); err != nil {
		return err
	}
	return t.db.Migrator().DropTable(
		&relational.Location{},
		&relational.Party{},
		&relational.BackMatterResource{},
		&relational.BackMatter{},
		&relational.Role{},
		&relational.Revision{},
		&relational.Control{},
		&relational.Group{},
		&relational.ResponsibleParty{},
		&relational.Action{},
		&relational.Metadata{},
		&relational.Catalog{},
		&relational.ControlStatementImplementation{},
		&relational.ImplementedRequirementControlImplementation{},
		&relational.ControlImplementationSet{},
		&relational.ComponentDefinition{},
		&relational.Capability{},
		&relational.DefinedComponent{},
		&relational.Diagram{},
		&relational.DataFlow{},
		&relational.NetworkArchitecture{},
		&relational.AuthorizationBoundary{},
		&relational.InformationType{},
		&relational.SystemInformation{},
		&relational.SystemCharacteristics{},
		&relational.AuthorizedPrivilege{},
		&relational.AuthorizationBoundary{},
		&relational.NetworkArchitecture{},
		&relational.DataFlow{},
		&relational.SystemUser{},
		&relational.LeveragedAuthorization{},
		&relational.SystemComponent{},
		&relational.ImplementedComponent{},
		&relational.InventoryItem{},
		&relational.SystemImplementation{},
		&relational.ControlImplementationResponsibility{},
		&relational.ProvidedControlImplementation{},
		&relational.SatisfiedControlImplementationResponsibility{},
		&relational.Export{},
		&relational.InheritedControlImplementation{},
		&relational.ByComponent{},
		&relational.Statement{},
		&relational.ImplementedRequirement{},
		&relational.ControlImplementation{},
		&relational.SSPLeverageLink{},
		&relational.SSPExportOfferingAllowedDownstream{},
		&relational.SSPExportOfferingItem{},
		&relational.SSPExportOffering{},
		&relational.SystemSecurityPlan{},
		"metadata_responsible_parties",
		"party_locations",
		"party_member_of_organisations",
		"responsible_party_parties",
		"action_responsible_parties",
		"capability_control_implementation_sets",
		"defined_components_control_implementation_sets",
		&relational.AssessmentPlan{},
		&relational.TermsAndConditions{},
		&relational.AssessmentPart{},
		&relational.LocalDefinitions{},
		&relational.LocalObjective{},
		&relational.Task{},
		&relational.TaskDependency{},
		&relational.AssessmentAsset{},
		&relational.AssessmentPlatform{},
		&relational.UsesComponent{},
		&relational.AssessmentSubject{},
		&relational.SelectSubjectById{},
		&relational.AssociatedActivity{},
		&relational.Activity{},
		&relational.Step{},
		&relational.ReviewedControls{},
		&relational.ControlSelection{},
		&relational.ControlObjectiveSelection{},
		&relational.SelectObjectiveById{},
		"assessment_asset_components",
		"assessment_plan_assessment_subjects",
		"associated_activity_subjects",
		"local_definition_activities",
		"local_definition_components",
		"local_definition_inventory_items",
		"local_definition_objectives",
		"local_definition_users",
		"metadata_parties",
		"metadata_roles",
		"metadata_locations",
		"responsible_role_parties",
		"responsible_roles",
		"task_subjects",
		"task_tasks",
		"uses_component_responsible_parties",
		"result_observations",
		"result_findings",
		"result_risks",
		"control_selection_assessed_controls_included",
		"control_selection_assessed_controls_excluded",
		&poamrel.PoamItemFindingLink{},
		&poamrel.PoamItemControlLink{},
		&poamrel.PoamItemEvidenceLink{},
		&poamrel.PoamItemRiskLink{},
		&poamrel.PoamItemMilestone{},
		&poamrel.PoamItem{},
		&relational.Profile{},
		&relational.Import{},
		&relational.Merge{},
		&relational.Modify{},
		&relational.ParameterSetting{},
		&relational.Alteration{},
		&relational.Addition{},
		&relational.SelectControlById{},
		&relational.AssessmentResult{},
		&relational.Activity{},
		&relational.Step{},
		&relational.Task{},
		&relational.AssessedControlsSelectControlById{},
		&relational.Result{},
		&relational.AssessmentLog{},
		&relational.AssessmentLogEntry{},
		&relational.LoggedBy{},
		&relational.RelatedTask{},
		&relational.IdentifiedSubject{},
		"related_task_responsible_parties",
		"related_task_subjects",
		"identified_subject_subjects",
		"assessed_controls_select_control_by_id_statements",

		&relational.PlanOfActionAndMilestones{},
		&relational.PlanOfActionAndMilestonesLocalDefinitions{},
		&relational.PoamItem{},
		&relational.Risk{},
		&relational.Observation{},
		&relational.Finding{},
		&riskrel.Risk{},
		&riskrel.RiskScore{},
		&riskrel.RiskEvent{},
		&riskrel.RiskReview{},
		&riskrel.RiskEvidenceLink{},
		&riskrel.RiskControlLink{},
		&riskrel.RiskComponentLink{},
		&riskrel.RiskResponsibilityLink{},
		&riskrel.RiskSubjectLink{},
		&riskrel.RiskOwnerAssignment{},
		&riskrel.RiskThreatRef{},
		&riskrel.RiskRemediationTask{},
		&riskrel.RiskRemediationTemplate{},
		&riskrel.AssessmentSubjectLabel{},
		&riskrel.InventoryItemLabel{},
		&riskrel.SystemComponentLabel{},
		&riskrel.ComponentDefinitionLabel{},
		&templaterel.RiskTemplate{},
		&templaterel.RiskTemplateThreatRef{},
		&templaterel.RiskTemplateLabelSchemaField{},
		&templaterel.RemediationTemplate{},
		&templaterel.RemediationTask{},
		&templaterel.AssessmentSubjectIdentity{},
		&templaterel.SystemComponentIdentity{},
		&templaterel.ComponentDefinitionIdentity{},
		&templaterel.SubjectTemplateSelectorLabel{},
		&templaterel.SubjectTemplateLabelSchemaField{},
		&templaterel.SubjectTemplate{},
		"finding_related_observations",
		"finding_related_risks",
		"poam_item_related_observations",
		"poam_item_related_findings",
		"poam_item_related_risks",
		"poam_observations",
		"poam_findings",
		"poam_risks",

		&relational.AgentInstance{},
		&relational.AgentConfigRevision{},
		&relational.AgentAuthEvent{},
		&relational.AgentServiceAccountKey{},
		&relational.Agent{},
		&relational.SSOUserLink{},
		&relational.SlackLinkAttempt{},
		&relational.SlackUserLink{},
		&relational.CCFRoleAssignment{},
		&relational.SSOGroupMapping{},
		&relational.UserGroupMembership{},
		&relational.UserGroup{},
		&relational.User{},
		&relational.UserNotificationSubscription{},
		&relational.SystemNotificationDestination{},

		&service.Heartbeat{},
		&relational.EvidenceSubjectReference{},
		&relational.EvidenceBatchItem{},
		&relational.EvidenceBatch{},
		&relational.Evidence{},
		&relational.Artifact{},
		"evidence_activities",
		"evidence_components",
		"evidence_inventory_items",
		"evidence_labels",
		"evidence_subjects",
		&relational.Labels{},
		&suggestionrel.DashboardSuggestionEvent{},
		&suggestionrel.DashboardSuggestionControlResult{},
		&suggestionrel.DashboardSuggestion{},
		&suggestionrel.DashboardSuggestionRunCell{},
		&suggestionrel.DashboardSuggestionRun{},
		&relational.FilterResponsibility{},
		&relational.SSPTemplateInstance{},
		&relational.SSPTemplate{},
		&relational.SSPScopeSettings{},
		&relational.SSPScopeEntry{},
		&relational.SSPScopeException{},
		&relational.SSPScopePolicyFilter{},
		&relational.Filter{},
	)
}

func (t *TestMigrator) CreateUser() error {
	user := &relational.User{
		Email:     "dummy@example.com",
		FirstName: "Dummy",
		LastName:  "User",
	}
	user.SetPassword("Pa55w0rd")
	return t.db.Create(user).Error
}
