package export

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"time"

	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/compliance-framework/api/internal/service/relational"
)

// Values the SSP fill-in uses (see "Filling in required fields" in docs/oscal-validation.md).
const (
	// SystemIDTypeUUID is the identifier-type of the system-id CCF derives from the SSP's UUID.
	SystemIDTypeUUID = "https://ietf.org/rfc/rfc4122"
	// StatusNotSet is status.remarks when CCF sets a missing status.state to "other".
	StatusNotSet = "Not set in CCF"
	// PlaceholderControlID is the control-id of the placeholder implemented requirement when
	// no attached profile has a control.
	PlaceholderControlID = "placeholder"
	// CCFOSCALMediaType marks a back-matter link to another document stored in CCF, by
	// "#<uuid>". Profiles link their catalogs the same way.
	CCFOSCALMediaType = "application/ccf+oscal+json"
)

// sspPreloads and sspOrderedPreloads load everything an SSP holds besides its metadata and
// back-matter; the second are arrays kept in insert order. They follow /full's preloads,
// which already load the whole SSP, but load every implemented requirement: /full keeps only
// those of the attached profiles' controls.
var sspPreloads, sspOrderedPreloads = sspPaths()

func sspPaths() (plain, ordered []string) {
	plain = []string{
		"Profiles",
		"SystemCharacteristics",
		"SystemCharacteristics.AuthorizationBoundary",
		"SystemCharacteristics.NetworkArchitecture",
		"SystemCharacteristics.DataFlow",
		"SystemImplementation",
		"ControlImplementation",
	}
	ordered = []string{
		"SystemCharacteristics.AuthorizationBoundary.Diagrams",
		"SystemCharacteristics.NetworkArchitecture.Diagrams",
		"SystemCharacteristics.DataFlow.Diagrams",
		"SystemImplementation.Users",
		"SystemImplementation.Users.AuthorizedPrivileges",
		"SystemImplementation.LeveragedAuthorizations",
		"SystemImplementation.InventoryItems",
		"SystemImplementation.InventoryItems.ImplementedComponents",
	}
	// withRoles adds each path and its responsible roles in insert order, and the roles'
	// parties.
	withRoles := func(paths ...string) {
		for _, p := range paths {
			ordered = append(ordered, p, p+".ResponsibleRoles")
			plain = append(plain, p+".ResponsibleRoles.Parties")
		}
	}
	withRoles("SystemImplementation.Components")
	requirements := "ControlImplementation.ImplementedRequirements"
	statements := requirements + ".Statements"
	withRoles(requirements, statements)
	for _, parent := range []string{requirements, statements} {
		byComponents := parent + ".ByComponents"
		plain = append(plain, byComponents+".Export")
		withRoles(
			byComponents,
			byComponents+".Export.Provided",
			byComponents+".Export.Responsibilities",
			byComponents+".Inherited",
			byComponents+".Satisfied",
		)
	}
	return plain, ordered
}

// SystemSecurityPlan exports the SSP id as a complete OSCAL system security plan document.
func SystemSecurityPlan(ctx context.Context, db *gorm.DB, id uuid.UUID) ([]byte, error) {
	db = db.WithContext(ctx)

	var ssp relational.SystemSecurityPlan
	if err := first(preloadDocument(db, sspPreloads, sspOrderedPreloads), &ssp, TypeSystemSecurityPlan, id); err != nil {
		return nil, err
	}
	profiles := make([]string, len(ssp.Profiles))
	for i, p := range ssp.Profiles {
		profiles[i] = p.ID.String()
	}
	slices.Sort(profiles)

	// Date-only fields (date-authorized) are stored as timestamps at UTC midnight and
	// formatted by MarshalOscal, so they must be in UTC before it runs, or a server west of
	// UTC exports the day before.
	toUTC(reflect.ValueOf(&ssp))
	doc := ssp.MarshalOscal()
	fillMetadata(&doc.Metadata, time.Now())
	controlID := ""
	if len(doc.ControlImplementation.ImplementedRequirements) == 0 {
		var err error
		if controlID, err = firstProfileControl(db, profiles); err != nil {
			return nil, err
		}
	}
	fillSystemSecurityPlan(doc, id, profiles, controlID)
	return finish(TypeSystemSecurityPlan, id.String(), doc)
}

// firstProfileControl returns the first control of the attached profiles in catalog order
// (the order controls were imported or created in), or "" when they have none.
func firstProfileControl(db *gorm.DB, profiles []string) (string, error) {
	if len(profiles) == 0 {
		return "", nil
	}
	var ids []string
	if err := db.Table("profile_controls").
		Joins("JOIN controls ON controls.catalog_id = profile_controls.control_catalog_id AND controls.id = profile_controls.control_id").
		Where("profile_controls.profile_id IN ?", profiles).
		Order("controls."+relational.InsertOrderColumn).
		Limit(1).
		Pluck("profile_controls.control_id", &ids).Error; err != nil {
		return "", fmt.Errorf("load the first control of profiles %v: %w", profiles, err)
	}
	if len(ids) == 0 {
		return "", nil
	}
	return ids[0], nil
}

// placeholderUUID derives the UUID of a placeholder (or derived) object from the
// document's UUID, so exporting the same draft twice gives the same document.
func placeholderUUID(kind string, id uuid.UUID) string {
	return uuid.NewSHA1(placeholderNamespace, []byte(kind+":"+id.String())).String()
}

// fillSystemSecurityPlan sets the fields OSCAL requires that an SSP built in CCF may lack.
// profiles are the UUIDs of the attached profiles, sorted; controlID is the first control
// of the attached profiles ("" for none), used only when there is no implemented
// requirement.
func fillSystemSecurityPlan(doc *oscalTypes_1_1_3.SystemSecurityPlan, id uuid.UUID, profiles []string, controlID string) {
	placeholder := func() *[]oscalTypes_1_1_3.Property {
		return &[]oscalTypes_1_1_3.Property{PlaceholderProp()}
	}

	if doc.ImportProfile.Href == "" {
		doc.ImportProfile.Href = "#" + addImportProfileResource(doc, id, profiles)
	}

	sc := &doc.SystemCharacteristics
	if sc.SystemName == "" {
		sc.SystemName = doc.Metadata.Title
	}
	if len(sc.SystemIds) == 0 {
		sc.SystemIds = []oscalTypes_1_1_3.SystemId{{IdentifierType: SystemIDTypeUUID, ID: id.String()}}
	}
	if sc.Status.State == "" {
		sc.Status.State = "other"
		if sc.Status.Remarks == "" {
			sc.Status.Remarks = StatusNotSet
		}
	}
	if len(sc.SystemInformation.InformationTypes) == 0 {
		sc.SystemInformation.InformationTypes = []oscalTypes_1_1_3.InformationType{{
			UUID:        placeholderUUID("ssp-information-type", id),
			Title:       "Unspecified",
			Description: "No information types are recorded in CCF. OSCAL requires at least one, so CCF added this placeholder.",
			Props:       placeholder(),
		}}
	}

	si := &doc.SystemImplementation
	if len(si.Users) == 0 {
		si.Users = []oscalTypes_1_1_3.SystemUser{{
			UUID:        placeholderUUID("ssp-user", id),
			Title:       "Unspecified",
			Description: "No users are recorded in CCF. OSCAL requires at least one, so CCF added this placeholder.",
			Props:       placeholder(),
		}}
	}
	if len(si.Components) == 0 {
		si.Components = []oscalTypes_1_1_3.SystemComponent{{
			UUID:        placeholderUUID("ssp-component", id),
			Type:        "this-system",
			Title:       sc.SystemName,
			Description: sc.Description,
			Status:      componentStatus(sc.Status),
			Props:       placeholder(),
		}}
	}

	ci := &doc.ControlImplementation
	if len(ci.ImplementedRequirements) == 0 {
		if controlID == "" {
			controlID = PlaceholderControlID
		}
		ci.ImplementedRequirements = []oscalTypes_1_1_3.ImplementedRequirement{{
			UUID:      placeholderUUID("ssp-implemented-requirement", id),
			ControlId: controlID,
			Props:     placeholder(),
		}}
	}
}

// componentStatus gives the this-system placeholder component the system's status. A
// component's status has no under-major-modification, so that one becomes "other".
func componentStatus(status oscalTypes_1_1_3.Status) oscalTypes_1_1_3.SystemComponentStatus {
	switch status.State {
	case "operational", "under-development", "disposition", "other":
		return oscalTypes_1_1_3.SystemComponentStatus(status)
	default:
		return oscalTypes_1_1_3.SystemComponentStatus{State: "other", Remarks: "The system is " + status.State + "."}
	}
}

// addImportProfileResource adds the back-matter resource import-profile points at and
// returns its UUID. With attached profiles, the resource links each of them, the way
// profiles link their catalogs. With none, CCF has no true value: the resource is marked
// as a placeholder, which import removes again.
func addImportProfileResource(doc *oscalTypes_1_1_3.SystemSecurityPlan, id uuid.UUID, profiles []string) string {
	resource := oscalTypes_1_1_3.Resource{UUID: placeholderUUID("ssp-import-profile", id)}
	if len(profiles) == 0 {
		resource.Title = "Placeholder profile"
		resource.Description = "No profile is attached to the system in CCF. OSCAL requires import-profile, so CCF added this placeholder."
		resource.Props = &[]oscalTypes_1_1_3.Property{PlaceholderProp()}
	} else {
		resource.Title = "Profiles attached in CCF"
		links := make([]oscalTypes_1_1_3.ResourceLink, len(profiles))
		for i, p := range profiles {
			links[i] = oscalTypes_1_1_3.ResourceLink{Href: "#" + p, MediaType: CCFOSCALMediaType}
		}
		resource.Rlinks = &links
	}
	addResource(&doc.BackMatter, resource)
	return resource.UUID
}
