package config

import (
	"fmt"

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
	// MaxOpenConns). CCF_DB_MAX_IDLE_CONNS, default 25.
	MaxIdleConns int `json:"maxIdleConns"`
}

// DefaultDBPoolConfig is the pool the API used before it was configurable.
func DefaultDBPoolConfig() *DBPoolConfig {
	return &DBPoolConfig{MaxOpenConns: DefaultDBMaxOpenConns, MaxIdleConns: DefaultDBMaxIdleConns}
}

// LoadDBPoolConfig reads CCF_DB_MAX_OPEN_CONNS and CCF_DB_MAX_IDLE_CONNS; an unset one keeps
// its default. A set one is taken as is: Validate rejects it if out of range.
func LoadDBPoolConfig() *DBPoolConfig {
	cfg := DefaultDBPoolConfig()
	if viper.IsSet("db_max_open_conns") {
		cfg.MaxOpenConns = viper.GetInt("db_max_open_conns")
	}
	if viper.IsSet("db_max_idle_conns") {
		cfg.MaxIdleConns = viper.GetInt("db_max_idle_conns")
	}
	return cfg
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
