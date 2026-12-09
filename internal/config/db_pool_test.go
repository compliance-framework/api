package config

import (
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
)

func TestLoadDBPoolConfigDefaults(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)

	cfg := LoadDBPoolConfig()

	assert.Equal(t, 50, cfg.MaxOpenConns)
	assert.Equal(t, 25, cfg.MaxIdleConns)
	assert.NoError(t, cfg.Validate())
}

func TestLoadDBPoolConfigOverrides(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	viper.Set("db_max_open_conns", "120")
	viper.Set("db_max_idle_conns", 0)

	cfg := LoadDBPoolConfig()

	assert.Equal(t, 120, cfg.MaxOpenConns)
	assert.Equal(t, 0, cfg.MaxIdleConns)
	assert.NoError(t, cfg.Validate())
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
