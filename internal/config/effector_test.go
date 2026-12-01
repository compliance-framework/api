package config

import (
	"testing"
	"time"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
)

func TestLoadEffectorConfigDefaults(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)

	cfg := LoadEffectorConfig()

	assert.Equal(t, DefaultEffectorConfig(), cfg)
	assert.False(t, cfg.Enabled())
	assert.Equal(t, uint64(100000), cfg.CostLimit())
	assert.Equal(t, 10*time.Second, cfg.DeliveryTimeout)
}

func TestLoadEffectorConfigOverrides(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	viper.Set("effector_signing_key", "/keys/current.pem")
	viper.Set("effector_signing_key_next", "'/keys/next.pem'")
	viper.Set("effector_allow_insecure_webhooks", true)
	viper.Set("effector_cel_cost_limit", 5000)
	viper.Set("effector_delivery_timeout", "3s")

	cfg := LoadEffectorConfig()

	assert.True(t, cfg.Enabled())
	assert.Equal(t, "/keys/current.pem", cfg.SigningKeyPath)
	assert.Equal(t, "/keys/next.pem", cfg.SigningKeyNextPath)
	assert.True(t, cfg.AllowInsecureWebhooks)
	assert.Equal(t, uint64(5000), cfg.CostLimit())
	assert.Equal(t, 3*time.Second, cfg.DeliveryTimeout)
}

func TestEffectorConfigNil(t *testing.T) {
	var cfg *EffectorConfig
	assert.False(t, cfg.Enabled())
	assert.Equal(t, DefaultCELCostLimit, cfg.CostLimit())
}
