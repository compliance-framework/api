package config

import (
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoadDBPoolConfigDefaults(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)

	cfg, err := LoadDBPoolConfig()
	require.NoError(t, err)

	assert.Equal(t, 50, cfg.MaxOpenConns)
	assert.Equal(t, 25, cfg.MaxIdleConns)
	assert.NoError(t, cfg.Validate())
}

func TestLoadDBPoolConfigOverrides(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	viper.Set("db_max_open_conns", "120")
	viper.Set("db_max_idle_conns", 0)

	cfg, err := LoadDBPoolConfig()
	require.NoError(t, err)

	assert.Equal(t, 120, cfg.MaxOpenConns)
	assert.Equal(t, 0, cfg.MaxIdleConns)
	assert.NoError(t, cfg.Validate())
}

// Lowering only the open count starts: an unset idle count follows it. An explicit idle count
// above it is still refused.
func TestDBPoolConfigIdleFollowsALowerOpenCount(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	viper.Set("db_max_open_conns", "20")

	cfg, err := LoadDBPoolConfig()
	require.NoError(t, err)
	assert.Equal(t, &DBPoolConfig{MaxOpenConns: 20, MaxIdleConns: 20}, cfg)
	assert.NoError(t, cfg.Validate())

	viper.Set("db_max_idle_conns", "25")
	cfg, err = LoadDBPoolConfig()
	require.NoError(t, err)
	assert.ErrorContains(t, cfg.Validate(), "CCF_DB_MAX_IDLE_CONNS")
}

// A value that isn't an integer fails the load instead of reading as 0.
func TestLoadDBPoolConfigRejectsNonIntegers(t *testing.T) {
	for _, tc := range []struct{ key, env, value string }{
		{"db_max_open_conns", "CCF_DB_MAX_OPEN_CONNS", "fifty"},
		{"db_max_idle_conns", "CCF_DB_MAX_IDLE_CONNS", "2O"},
		{"db_max_idle_conns", "CCF_DB_MAX_IDLE_CONNS", "2.5"},
	} {
		viper.Reset()
		viper.Set(tc.key, tc.value)
		_, err := LoadDBPoolConfig()
		assert.ErrorContains(t, err, tc.env, "%s=%s", tc.env, tc.value)
	}
	viper.Reset()
}

func TestDBPoolConfigRejectsOutOfRange(t *testing.T) {
	for _, tc := range []struct {
		open, idle int
		want       string
	}{
		{0, 0, "CCF_DB_MAX_OPEN_CONNS"},
		{-1, 0, "CCF_DB_MAX_OPEN_CONNS"},
		{10, -1, "CCF_DB_MAX_IDLE_CONNS"},
		{10, 11, "CCF_DB_MAX_IDLE_CONNS"},
	} {
		cfg := &DBPoolConfig{MaxOpenConns: tc.open, MaxIdleConns: tc.idle}
		assert.ErrorContains(t, cfg.Validate(), tc.want, "open=%d idle=%d", tc.open, tc.idle)
	}
}

func TestDBPoolConfigNil(t *testing.T) {
	var cfg *DBPoolConfig
	assert.NoError(t, cfg.Validate())
	assert.Equal(t, DefaultDBPoolConfig(), cfg.OrDefault())
}
