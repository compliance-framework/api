package export

import (
	"context"
	"errors"
	"fmt"
	"time"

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

// preload adds paths, then back-matter resources in the order they were inserted.
func preload(db *gorm.DB, paths []string) *gorm.DB {
	for _, p := range paths {
		db = db.Preload(p)
	}
	return db.Preload("BackMatter.Resources", func(db *gorm.DB) *gorm.DB { return db.Order(relational.InsertOrderColumn) })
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

// Catalog exports the catalog id as a complete OSCAL catalog document.
func Catalog(ctx context.Context, db *gorm.DB, id uuid.UUID) ([]byte, error) {
	db = db.WithContext(ctx)

	var catalog relational.Catalog
	if err := first(preload(db, documentPreloads), &catalog, TypeCatalog, id); err != nil {
		return nil, err
	}
	groups, controls, err := loadCatalogTree(db, id)
	if err != nil {
		return nil, err
	}
	catalog.Groups, catalog.Controls = buildCatalogTree(groups, controls)

	doc := catalog.MarshalOscal()
	fillMetadata(&doc.Metadata, time.Now())
	return finish(TypeCatalog, id.String(), doc)
}

// loadCatalogTree reads every group and control of a catalog, whatever its depth, in two
// queries, in the order they were inserted (relational.InsertOrderColumn). Physical row
// order isn't insertion order, and an index scan on the (catalog_id, id) key would sort
// siblings by id.
func loadCatalogTree(db *gorm.DB, catalogID uuid.UUID) ([]relational.Group, []relational.Control, error) {
	var groups []relational.Group
	if err := db.Where("catalog_id = ?", catalogID).Order(relational.InsertOrderColumn).Find(&groups).Error; err != nil {
		return nil, nil, fmt.Errorf("load groups of catalog %s: %w", catalogID, err)
	}
	var controls []relational.Control
	if err := db.Where("catalog_id = ?", catalogID).Order(relational.InsertOrderColumn).Find(&controls).Error; err != nil {
		return nil, nil, fmt.Errorf("load controls of catalog %s: %w", catalogID, err)
	}
	return groups, controls, nil
}

// Polymorphic parent types of catalog groups and controls. Top-level rows have no parent.
const (
	parentGroups   = "groups"
	parentControls = "controls"
)

type parentKey struct {
	typ string // "" for the catalog itself
	id  string
}

func parentOf(parentType, parentID *string) parentKey {
	if parentType == nil || parentID == nil {
		return parentKey{}
	}
	return parentKey{typ: *parentType, id: *parentID}
}

// buildCatalogTree nests groups and controls under their parent, keeping each parent's
// children in the order given. It returns the catalog's top-level groups and controls.
// /full joins children on catalog_id, which repeats nested items at the top level; this
// follows parent_type and parent_id instead.
func buildCatalogTree(groups []relational.Group, controls []relational.Control) ([]relational.Group, []relational.Control) {
	groupsOf := map[parentKey][]relational.Group{}
	for _, g := range groups {
		k := parentOf(g.ParentType, g.ParentID)
		groupsOf[k] = append(groupsOf[k], g)
	}
	controlsOf := map[parentKey][]relational.Control{}
	for _, c := range controls {
		k := parentOf(c.ParentType, c.ParentID)
		controlsOf[k] = append(controlsOf[k], c)
	}

	// Each parent's children are taken once, so a row that names itself or an ancestor as
	// its parent can't loop forever.
	takeGroups := func(k parentKey) []relational.Group {
		children := groupsOf[k]
		delete(groupsOf, k)
		return children
	}
	takeControls := func(k parentKey) []relational.Control {
		children := controlsOf[k]
		delete(controlsOf, k)
		return children
	}

	var nestControls func([]relational.Control) []relational.Control
	nestControls = func(list []relational.Control) []relational.Control {
		for i := range list {
			list[i].Controls = nestControls(takeControls(parentKey{typ: parentControls, id: list[i].ID}))
		}
		return list
	}
	var nestGroups func([]relational.Group) []relational.Group
	nestGroups = func(list []relational.Group) []relational.Group {
		for i := range list {
			k := parentKey{typ: parentGroups, id: list[i].ID}
			list[i].Groups = nestGroups(takeGroups(k))
			list[i].Controls = nestControls(takeControls(k))
		}
		return list
	}

	top := parentKey{}
	return nestGroups(takeGroups(top)), nestControls(takeControls(top))
}
