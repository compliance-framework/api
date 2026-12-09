package handler

import (
	"errors"
	"fmt"
	"testing"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// asDuplicateName maps a unique violation of the rule name index, wrapped or not, to the 422
// on name; any other error, another constraint's violation included, is returned unchanged.
func TestAsDuplicateName(t *testing.T) {
	nameIndex := &pgconn.PgError{Code: "23505", ConstraintName: effectors.RuleNameIndex}
	for _, err := range []error{nameIndex, fmt.Errorf("create rule: %w", nameIndex)} {
		var dup *duplicateNameError
		require.ErrorAs(t, asDuplicateName(err, "Notify owners"), &dup)
		assert.Equal(t, `a rule named "Notify owners" already exists`, dup.Error())
	}

	for _, err := range []error{
		&pgconn.PgError{Code: "23505", ConstraintName: "ccf_rules_pkey"},
		&pgconn.PgError{Code: "23503", ConstraintName: effectors.RuleNameIndex},
		errors.New("connection reset"),
	} {
		assert.Same(t, err, asDuplicateName(err, "Notify owners"))
	}
	assert.NoError(t, asDuplicateName(nil, "Notify owners"))
}
