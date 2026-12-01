//go:build integration

package worker

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/compliance-framework/api/internal/service/effector"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivermigrate"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

// newTestRiver migrates River into the test database and returns a pool and an insert-only
// client that knows the given workers' kinds.
func newTestRiver(t *testing.T, db *gorm.DB, workers *river.Workers) (*pgxpool.Pool, *river.Client[pgx.Tx]) {
	t.Helper()
	ctx := context.Background()
	dialector, ok := db.Dialector.(*postgres.Dialector)
	require.True(t, ok)
	pool, err := pgxpool.New(ctx, dialector.DSN)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	migrator, err := rivermigrate.New(riverpgxv5.New(pool), &rivermigrate.Config{})
	require.NoError(t, err)
	_, err = migrator.Migrate(ctx, rivermigrate.DirectionUp, &rivermigrate.MigrateOpts{})
	require.NoError(t, err)

	client, err := river.NewClient(riverpgxv5.New(pool), &river.Config{Workers: workers})
	require.NoError(t, err)
	return pool, client
}

// newTestSigner returns a signer over a freshly generated key.
func newTestSigner(t *testing.T) *effector.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	return effector.NewSigner(priv, nil)
}

// newTestDeliverer returns a deliverer signing with a fresh key.
func newTestDeliverer(t *testing.T, db *gorm.DB, webBaseURL string) *effector.Deliverer {
	t.Helper()
	return effector.NewDeliverer(db, effector.NewClient(newTestSigner(t), 0), webBaseURL, nil)
}
