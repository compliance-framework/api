package worker

import (
	"testing"

	"github.com/compliance-framework/api/internal/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

// warnIfPoolTooSmall warns once the rule engine's workers (rules + backfill + the sweep) could
// hold every connection of the pool, and stays silent below that.
func TestWarnIfPoolTooSmall(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlDB.Close() })
	warnings := func(pool int, cfg *config.EffectorConfig) int {
		sqlDB.SetMaxOpenConns(pool)
		core, logs := observer.New(zapcore.WarnLevel)
		warnIfPoolTooSmall(db, cfg, zap.New(core).Sugar())
		return logs.Len()
	}

	assert.Equal(t, 0, warnings(config.DefaultDBMaxOpenConns, nil), "the defaults use 23 of 50")
	assert.Equal(t, 0, warnings(24, nil), "23 needed, 24 open")
	assert.Equal(t, 1, warnings(23, nil), "at the threshold")
	assert.Equal(t, 1, warnings(50, &config.EffectorConfig{RulesWorkers: 47, BackfillWorkers: 2}), "47 + 2 + 1 = 50")
	assert.Equal(t, 0, warnings(50, &config.EffectorConfig{RulesWorkers: 46, BackfillWorkers: 2}))
}
