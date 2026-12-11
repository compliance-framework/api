package config

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/spf13/viper"
)

// Default sizes of the API's database pool (GORM), per process.
const (
	DefaultDBMaxOpenConns = 50
	DefaultDBMaxIdleConns = 25
)

// DBPoolConfig sizes the API's database pool (GORM). HTTP requests and the background workers
// (the rule engine's evaluations and backfills each hold one connection for their transaction)
// share it; River's own pool is separate.
type DBPoolConfig struct {
	// MaxOpenConns is the most connections the pool opens. CCF_DB_MAX_OPEN_CONNS, default 50.
	MaxOpenConns int `json:"maxOpenConns"`
	// MaxIdleConns is the most idle connections the pool keeps open for reuse (at most
	// MaxOpenConns). CCF_DB_MAX_IDLE_CONNS, default min(25, MaxOpenConns).
	MaxIdleConns int `json:"maxIdleConns"`
}

// DefaultDBPoolConfig is the pool the API used before it was configurable.
func DefaultDBPoolConfig() *DBPoolConfig {
	return &DBPoolConfig{MaxOpenConns: DefaultDBMaxOpenConns, MaxIdleConns: DefaultDBMaxIdleConns}
}

// LoadDBPoolConfig reads CCF_DB_MAX_OPEN_CONNS and CCF_DB_MAX_IDLE_CONNS. An unset open count
// keeps its default (50); an unset idle count is min(25, open), so lowering only the open count
// still starts. A set value that isn't an integer is an error; one out of range is taken as
// is, and Validate rejects it.
func LoadDBPoolConfig() (*DBPoolConfig, error) {
	cfg := DefaultDBPoolConfig()
	open, set, err := intSetting("db_max_open_conns", "CCF_DB_MAX_OPEN_CONNS")
	if err != nil {
		return nil, err
	}
	if set {
		cfg.MaxOpenConns = open
	}
	idle, set, err := intSetting("db_max_idle_conns", "CCF_DB_MAX_IDLE_CONNS")
	if err != nil {
		return nil, err
	}
	if set {
		cfg.MaxIdleConns = idle
	} else {
		cfg.MaxIdleConns = min(DefaultDBMaxIdleConns, cfg.MaxOpenConns)
	}
	return cfg, nil
}

// intSetting reads an integer setting strictly: set reports whether key is set, and a set
// value that isn't an integer is an error naming env (viper.GetInt would read it as 0).
func intSetting(key, env string) (n int, set bool, err error) {
	if !viper.IsSet(key) {
		return 0, false, nil
	}
	raw := strings.TrimSpace(stripQuotes(viper.GetString(key)))
	n, err = strconv.Atoi(raw)
	if err != nil {
		return 0, true, fmt.Errorf("%s must be an integer, got %q", env, raw)
	}
	return n, true, nil
}

// Validate rejects a pool without connections (MaxOpenConns below 1), a negative
// MaxIdleConns, or more idle connections than open ones.
func (c *DBPoolConfig) Validate() error {
	if c == nil {
		return nil
	}
	if c.MaxOpenConns < 1 {
		return fmt.Errorf("CCF_DB_MAX_OPEN_CONNS must be greater than 0, got %d", c.MaxOpenConns)
	}
	if c.MaxIdleConns < 0 || c.MaxIdleConns > c.MaxOpenConns {
		return fmt.Errorf("CCF_DB_MAX_IDLE_CONNS must be between 0 and CCF_DB_MAX_OPEN_CONNS (%d), got %d", c.MaxOpenConns, c.MaxIdleConns)
	}
	return nil
}

// OrDefault is c, or the default pool when c is nil (a config built in code).
func (c *DBPoolConfig) OrDefault() *DBPoolConfig {
	if c == nil {
		return DefaultDBPoolConfig()
	}
	return c
}
