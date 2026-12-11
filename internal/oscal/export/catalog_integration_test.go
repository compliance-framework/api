//go:build integration

package export

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/suite"

	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/tests"
	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
)

func TestCatalogExport(t *testing.T) {
	suite.Run(t, new(CatalogExportSuite))
}

type CatalogExportSuite struct {
	tests.IntegrationTestSuite
}

func (s *CatalogExportSuite) SetupTest() {
	s.Require().NoError(s.Migrator.Refresh())
}

func (s *CatalogExportSuite) controlIDs(id uuid.UUID) []string {
	out, err := Catalog(context.Background(), s.DB, id)
	s.Require().NoError(err)
	var doc struct {
		Catalog oscalTypes_1_1_3.Catalog `json:"catalog"`
	}
	s.Require().NoError(json.Unmarshal(out, &doc))
	ids := []string{}
	if doc.Catalog.Controls != nil {
		for _, c := range *doc.Catalog.Controls {
			ids = append(ids, c.ID)
		}
	}
	return ids
}

// TestSiblingsKeepInsertOrder: physical row order changes when a row is updated, and
// Postgres fills free space in earlier pages, so the export orders siblings by when they
// were inserted, not by where they sit.
func (s *CatalogExportSuite) TestSiblingsKeepInsertOrder() {
	id := uuid.New()
	controls := []oscalTypes_1_1_3.Control{}
	want := []string{}
	for _, cid := range []string{"z-1", "a-10", "m-2", "a-1", "b"} {
		controls = append(controls, oscalTypes_1_1_3.Control{ID: cid, Title: cid})
		want = append(want, cid)
	}
	catalog := &relational.Catalog{}
	catalog.UnmarshalOscal(oscalTypes_1_1_3.Catalog{
		UUID:     id.String(),
		Metadata: oscalTypes_1_1_3.Metadata{Title: "Order"},
		Controls: &controls,
	})
	s.Require().NoError(s.DB.Create(catalog).Error)
	s.Equal(want, s.controlIDs(id))

	// An update writes a new row version elsewhere in the table.
	s.Require().NoError(s.DB.Exec(`UPDATE controls SET title = 'edited' WHERE catalog_id = ? AND id = 'z-1'`, id).Error)
	s.Equal(want, s.controlIDs(id))
}

// TestMigrateInsertOrder: the migration is a no-op once the column exists, and numbers
// existing rows when it adds the column.
func (s *CatalogExportSuite) TestMigrateInsertOrder() {
	s.Require().NoError(relational.MigrateInsertOrder(s.DB))

	id := uuid.New()
	s.Require().NoError(s.DB.Exec(`ALTER TABLE controls DROP COLUMN ` + relational.InsertOrderColumn).Error)
	s.Require().NoError(s.DB.Exec(`INSERT INTO controls (catalog_id, id, title) VALUES (?, 'b', 'b'), (?, 'a', 'a')`, id, id).Error)
	s.Require().NoError(relational.MigrateInsertOrder(s.DB))
	s.Require().NoError(relational.MigrateInsertOrder(s.DB))

	var seqs []int64
	s.Require().NoError(s.DB.Raw(`SELECT `+relational.InsertOrderColumn+` FROM controls WHERE catalog_id = ? ORDER BY id`, id).Scan(&seqs).Error)
	s.Require().Len(seqs, 2)
	s.NotZero(seqs[0])
	s.NotEqual(seqs[0], seqs[1])
}
