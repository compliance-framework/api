//go:build integration

package worker

import (
	"context"
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/config"
	"github.com/compliance-framework/api/internal/service/effector"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"gorm.io/gorm"
)

// StartEffectorsForTest runs the effector rule engine on a River client against db (River
// migrated in), as the worker service does with effectors on, and returns a Service whose
// EffectsEngine and EffectorJobs are what cmd/run.go hands the API. The client stops when
// the test ends. For tests outside the package (the end-to-end test through the routes).
func StartEffectorsForTest(t *testing.T, db *gorm.DB, cfg *config.Config, signer *effector.Signer) *Service {
	t.Helper()
	logger := zap.NewNop().Sugar()
	workers := river.NewWorkers()
	pool, _ := newTestRiver(t, db, river.NewWorkers())
	rt, err := newEffectorRuntime(workers, db, pool, cfg, signer, logger)
	require.NoError(t, err)
	riverCfg := river.Config{
		Queues:            map[string]river.QueueConfig{river.QueueDefault: {MaxWorkers: 1}, "scheduler": {MaxWorkers: 1}},
		Workers:           workers,
		PeriodicJobs:      rt.periodic,
		FetchPollInterval: 50 * time.Millisecond,
		FetchCooldown:     20 * time.Millisecond,
	}
	addEffectorQueues(&riverCfg, cfg.Effector)
	client, err := river.NewClient(riverpgxv5.New(pool), &riverCfg)
	require.NoError(t, err)
	rt.scheduler.client = client
	require.NoError(t, client.Start(context.Background()))
	t.Cleanup(func() { _ = client.Stop(context.Background()) })
	return &Service{db: db, effectorRT: rt}
}
