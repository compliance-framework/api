package export

import (
	"context"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/compliance-framework/api/internal/service/relational"
)

// componentDefinitionOrderedPreloads load everything a component definition holds besides
// its metadata and back-matter, in insert order; componentDefinitionPreloads add the
// parties of every responsible role, which /full leaves out.
var (
	componentDefinitionOrderedPreloads = []string{
		"Components",
		"Components.ResponsibleRoles",
		"Components.ControlImplementations",
		"Components.ControlImplementations.ImplementedRequirements",
		"Components.ControlImplementations.ImplementedRequirements.ResponsibleRoles",
		"Components.ControlImplementations.ImplementedRequirements.Statements",
		"Components.ControlImplementations.ImplementedRequirements.Statements.ResponsibleRoles",
		"Capabilities",
		"Capabilities.ControlImplementations",
		"Capabilities.ControlImplementations.ImplementedRequirements",
		"Capabilities.ControlImplementations.ImplementedRequirements.ResponsibleRoles",
		"Capabilities.ControlImplementations.ImplementedRequirements.Statements",
		"Capabilities.ControlImplementations.ImplementedRequirements.Statements.ResponsibleRoles",
	}
	componentDefinitionPreloads = []string{
		"Components.ResponsibleRoles.Parties",
		"Components.ControlImplementations.ImplementedRequirements.ResponsibleRoles.Parties",
		"Components.ControlImplementations.ImplementedRequirements.Statements.ResponsibleRoles.Parties",
		"Capabilities.ControlImplementations.ImplementedRequirements.ResponsibleRoles.Parties",
		"Capabilities.ControlImplementations.ImplementedRequirements.Statements.ResponsibleRoles.Parties",
	}
)

// ComponentDefinition exports the component definition id as a complete OSCAL component
// definition document.
func ComponentDefinition(ctx context.Context, db *gorm.DB, id uuid.UUID) ([]byte, error) {
	db = db.WithContext(ctx)

	var def relational.ComponentDefinition
	if err := first(preloadDocument(db, componentDefinitionPreloads, componentDefinitionOrderedPreloads), &def, TypeComponentDefinition, id); err != nil {
		return nil, err
	}

	doc := def.MarshalOscal()
	fillMetadata(&doc.Metadata, time.Now())
	return finish(TypeComponentDefinition, id.String(), doc)
}
