package importer

import (
	"errors"
	"fmt"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"gorm.io/datatypes"

	"github.com/compliance-framework/api/internal/oscal/validation"
	"github.com/compliance-framework/api/internal/service/relational"
)

func implementationStatus(state string) datatypes.JSONType[relational.ImplementationStatus] {
	return datatypes.NewJSONType(relational.ImplementationStatus{
		State: relational.ImplementationStatusState(state),
	})
}

// TestValidateImplementationStatuses: an import checks every by-component's
// implementation-status, at both anchoring levels, as the by-component routes do.
func TestValidateImplementationStatuses(t *testing.T) {
	newSSP := func(requirementStatus, statementStatus string) *relational.SystemSecurityPlan {
		requirement := relational.ImplementedRequirement{ControlId: "ac-2"}

		if requirementStatus != "" {
			requirement.ByComponents = []relational.ByComponent{{
				ComponentUUID:        uuid.New(),
				ImplementationStatus: implementationStatus(requirementStatus),
			}}
		}
		if statementStatus != "" {
			requirement.Statements = []relational.Statement{{
				StatementId: "ac-2_smt.a",
				ByComponents: []relational.ByComponent{{
					ComponentUUID:        uuid.New(),
					ImplementationStatus: implementationStatus(statementStatus),
				}},
			}}
		}

		return &relational.SystemSecurityPlan{
			ControlImplementation: relational.ControlImplementation{
				ImplementedRequirements: []relational.ImplementedRequirement{requirement},
			},
		}
	}

	require.NoError(t, validateImplementationStatuses(newSSP("implemented", "partial")))

	// An SSP with no implementation-status at all is fine — the field is optional.
	require.NoError(t, validateImplementationStatuses(newSSP("", "")))

	err := validateImplementationStatuses(newSSP("totally-made-up", ""))
	require.ErrorContains(t, err, "ac-2")
	require.ErrorContains(t, err, "totally-made-up")

	err = validateImplementationStatuses(newSSP("", "not-a-state"))
	require.ErrorContains(t, err, "ac-2_smt.a")
	require.ErrorContains(t, err, "not-a-state")
}

// TestValidateImplementationStatusesAcceptsEveryValidState guards the enum the import
// depends on.
func TestValidateImplementationStatusesAcceptsEveryValidState(t *testing.T) {
	for _, state := range relational.ValidImplementationStatusStates() {
		ssp := &relational.SystemSecurityPlan{
			ControlImplementation: relational.ControlImplementation{
				ImplementedRequirements: []relational.ImplementedRequirement{{
					ControlId: "ac-2",
					ByComponents: []relational.ByComponent{{
						ComponentUUID:        uuid.New(),
						ImplementationStatus: implementationStatus(string(state)),
					}},
				}},
			},
		}
		require.NoErrorf(t, validateImplementationStatuses(ssp), "state %q must be accepted", state)
	}
}

// Documents that hold no single OSCAL document fail before anything is stored.
func TestImportRejectsWhatItCannotStore(t *testing.T) {
	imp := New(nil, Options{})

	_, err := imp.Import([]byte(`{"mapping-collection": {}}`))
	var unsupported *UnsupportedError
	require.ErrorAs(t, err, &unsupported)
	require.EqualError(t, err, "unsupported OSCAL document type: mapping-collection")

	_, err = imp.Import([]byte(`not json`))
	require.ErrorContains(t, err, "failed to parse JSON")

	res, err := imp.Import([]byte(`{"catalog": {}, "profile": {}}`))
	require.EqualError(t, err, "a file must hold exactly one OSCAL document")
	require.Empty(t, res.Problems)
}

func TestResultMessage(t *testing.T) {
	require.Equal(t, "Successfully imported POA&M", Result{Type: TypePlanOfActionAndMilestones, Written: true}.Message())
	require.Equal(t, "Catalog 7d0c already exists; nothing was written (import does not merge into an existing UUID)",
		Result{Type: TypeCatalog, UUID: "7d0c"}.Message())
	require.Equal(t, "Successfully imported profile; it fails OSCAL 1.1.3 validation with 2 problem(s)",
		Result{Type: TypeProfile, Written: true, Problems: make([]validation.Problem, 2)}.Message())
}

// Faults in the document are described to the caller; CCF's own failures aren't.
func TestClientMessage(t *testing.T) {
	require.Equal(t, "invalid catalog uuid", ClientMessage(fmt.Errorf("wrapped: %w", &DocumentError{Reason: "invalid catalog uuid", Cause: errors.New("pq: secret detail")})))
	require.Equal(t, "unsupported OSCAL document type: x", ClientMessage(&UnsupportedError{Keys: []string{"x"}}))
	require.Contains(t, ClientMessage(&InvalidError{Problems: make([]validation.Problem, 1)}), "1 problem(s)")
	require.Equal(t, "internal error", ClientMessage(errors.New("pq: relation does not exist")))
}

func TestResultMessageForUnresolvedProfile(t *testing.T) {
	require.Equal(t, "Successfully imported profile; CCF couldn't resolve its imports to stored catalogs, so it lists no controls yet",
		Result{Type: TypeProfile, Written: true, ControlsUnresolved: true}.Message())
}
