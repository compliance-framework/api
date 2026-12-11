package export

import (
	"errors"
	"fmt"
	"slices"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/compliance-framework/api/internal/service/relational"
)

// documentPreloads load a document's whole metadata tree and its back-matter. Only the SSP's
// /full handler loads the metadata tree today; every other /full drops roles, parties,
// locations and responsible parties.
var documentPreloads = []string{
	"Metadata",
	"Metadata.Revisions",
	"Metadata.Roles",
	"Metadata.Parties",
	"Metadata.Parties.Locations",
	"Metadata.Parties.MemberOfOrganizations",
	"Metadata.ResponsibleParties",
	"Metadata.ResponsibleParties.Parties",
	"Metadata.Locations",
	"Metadata.Actions",
	"Metadata.Actions.ResponsibleParties",
	"Metadata.Actions.ResponsibleParties.Parties",
	"BackMatter",
}

// documentOrderedPreloads are documentPreloads whose rows are ordered by
// relational.InsertOrderColumn.
var documentOrderedPreloads = []string{
	"BackMatter.Resources",
}

func inInsertOrder(db *gorm.DB) *gorm.DB {
	return db.Order(relational.InsertOrderColumn)
}

// preloadDocument preloads the metadata tree and back-matter, then the type's own paths.
// Rows of the inOrder paths come back in the order they were inserted: their tables have
// relational.InsertOrderColumn.
func preloadDocument(db *gorm.DB, typePaths, inOrder []string) *gorm.DB {
	for _, p := range slices.Concat(documentPreloads, typePaths) {
		db = db.Preload(p)
	}
	for _, p := range slices.Concat(documentOrderedPreloads, inOrder) {
		db = db.Preload(p, inInsertOrder)
	}
	return db
}

// first loads one document root by ID, translating a missing row into ErrNotFound.
func first(db *gorm.DB, dest any, typ string, id uuid.UUID) error {
	if err := db.First(dest, "id = ?", id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return fmt.Errorf("%s %s: %w", typ, id, ErrNotFound)
		}
		return fmt.Errorf("load %s %s: %w", typ, id, err)
	}
	return nil
}
