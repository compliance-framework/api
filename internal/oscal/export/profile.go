package export

import (
	"context"
	"time"

	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/compliance-framework/api/internal/service/relational"
)

// profilePreloads and profileOrderedPreloads load everything a profile document holds
// besides its metadata and back-matter; the second are arrays kept in insert order.
var (
	profilePreloads        = []string{"Merge", "Modify"}
	profileOrderedPreloads = []string{
		"Imports",
		"Imports.IncludeControls",
		"Imports.ExcludeControls",
		"Modify.SetParameters",
		"Modify.Alters",
		"Modify.Alters.Adds",
	}
)

// placeholderNamespace derives the UUIDs of placeholder objects from the document's UUID,
// so exporting the same draft twice gives the same document.
var placeholderNamespace = uuid.MustParse("6f3c2a4e-0c55-4b8e-9b5e-2f0d1c3b7a91")

// Profile exports the profile id as a complete OSCAL profile document.
func Profile(ctx context.Context, db *gorm.DB, id uuid.UUID) ([]byte, error) {
	db = db.WithContext(ctx)

	var profile relational.Profile
	if err := first(preloadDocument(db, profilePreloads, profileOrderedPreloads), &profile, TypeProfile, id); err != nil {
		return nil, err
	}

	doc := profile.MarshalOscal()
	fillMetadata(&doc.Metadata, time.Now())
	fillProfileImports(doc, id)
	return finish(TypeProfile, id.String(), doc)
}

// fillProfileImports gives a profile that imports nothing the one import OSCAL requires.
// CCF has no true value for it, so the import points at a back-matter resource marked as a
// placeholder, which import removes again.
func fillProfileImports(doc *oscalTypes_1_1_3.Profile, id uuid.UUID) {
	if len(doc.Imports) > 0 {
		return
	}
	resourceID := uuid.NewSHA1(placeholderNamespace, []byte("profile-import:"+id.String())).String()
	doc.Imports = []oscalTypes_1_1_3.Import{{
		Href:       "#" + resourceID,
		IncludeAll: &oscalTypes_1_1_3.IncludeAll{},
	}}
	if doc.BackMatter == nil {
		doc.BackMatter = &oscalTypes_1_1_3.BackMatter{}
	}
	var resources []oscalTypes_1_1_3.Resource
	if doc.BackMatter.Resources != nil {
		resources = *doc.BackMatter.Resources
	}
	resources = append(resources, oscalTypes_1_1_3.Resource{
		UUID:        resourceID,
		Title:       "Placeholder import",
		Description: "The profile imports nothing in CCF. OSCAL requires at least one import, so CCF added this placeholder.",
		Props:       &[]oscalTypes_1_1_3.Property{PlaceholderProp()},
	})
	doc.BackMatter.Resources = &resources
}
