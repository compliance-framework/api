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
	assert.Equal(t, 20, cfg.RulesQueueWorkers())
	assert.Equal(t, 2, cfg.BackfillQueueWorkers())
	assert.Equal(t, 10, cfg.DeliveryQueueWorkers())
	assert.Equal(t, 2*time.Second, cfg.UpdateDebounce)
	assert.NoError(t, cfg.Validate())
}

func TestLoadEffectorConfigOverrides(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	viper.Set("effector_signing_key", "/keys/current.pem")
	viper.Set("effector_signing_key_next", "'/keys/next.pem'")
	viper.Set("effector_allow_insecure_webhooks", true)
	viper.Set("effector_cel_cost_limit", 5000)
	viper.Set("effector_delivery_timeout", "3s")
	viper.Set("effector_rules_workers", "40")
	viper.Set("effector_backfill_workers", 1)
	viper.Set("effector_delivery_workers", 5)
	viper.Set("effector_update_debounce", "500ms")

	cfg := LoadEffectorConfig()

	assert.True(t, cfg.Enabled())
	assert.Equal(t, "/keys/current.pem", cfg.SigningKeyPath)
	assert.Equal(t, "/keys/next.pem", cfg.SigningKeyNextPath)
	assert.True(t, cfg.AllowInsecureWebhooks)
	assert.Equal(t, uint64(5000), cfg.CostLimit())
	assert.Equal(t, 3*time.Second, cfg.DeliveryTimeout)
	assert.Equal(t, 40, cfg.RulesQueueWorkers())
	assert.Equal(t, 1, cfg.BackfillQueueWorkers())
	assert.Equal(t, 5, cfg.DeliveryQueueWorkers())
	assert.Equal(t, 500*time.Millisecond, cfg.UpdateDebounce)
	assert.NoError(t, cfg.Validate())
}

func TestEffectorUpdateDebounce(t *testing.T) {
	t.Cleanup(viper.Reset)
	viper.Reset()
	viper.Set("effector_update_debounce", "0s")
	cfg := LoadEffectorConfig()
	assert.Zero(t, cfg.UpdateDebounce, "0 turns coalescing off")
	assert.NoError(t, cfg.Validate())

	viper.Set("effector_update_debounce", "-1s")
	assert.ErrorContains(t, LoadEffectorConfig().Validate(), "CCF_EFFECTOR_UPDATE_DEBOUNCE")

	// Not a duration: refused, not read as 0 (off), 2ns or 1m.
	for _, raw := range []string{"abc", "2", "1m30"} {
		viper.Set("effector_update_debounce", raw)
		assert.ErrorContains(t, LoadEffectorConfig().Validate(), "CCF_EFFECTOR_UPDATE_DEBOUNCE", raw)
	}
}

func TestEffectorConfigRejectsWorkerCountsBelowOne(t *testing.T) {
	t.Cleanup(viper.Reset)
	for key, env := range map[string]string{
		"effector_rules_workers":    "CCF_EFFECTOR_RULES_WORKERS",
		"effector_backfill_workers": "CCF_EFFECTOR_BACKFILL_WORKERS",
		"effector_delivery_workers": "CCF_EFFECTOR_DELIVERY_WORKERS",
	} {
		for _, n := range []int{0, -3} {
			viper.Reset()
			viper.Set(key, n)
			assert.ErrorContains(t, LoadEffectorConfig().Validate(), env, "%s=%d", env, n)
		}
	}
}

// A worker count that isn't an integer fails validation instead of reading as 0.
func TestEffectorConfigRejectsNonIntegerWorkerCounts(t *testing.T) {
	t.Cleanup(viper.Reset)
	for key, env := range map[string]string{
		"effector_rules_workers":    "CCF_EFFECTOR_RULES_WORKERS",
		"effector_backfill_workers": "CCF_EFFECTOR_BACKFILL_WORKERS",
		"effector_delivery_workers": "CCF_EFFECTOR_DELIVERY_WORKERS",
	} {
		viper.Reset()
		viper.Set(key, "twenty")
		assert.ErrorContains(t, LoadEffectorConfig().Validate(), env)
	}
}

func TestEffectorConfigNil(t *testing.T) {
	var cfg *EffectorConfig
	assert.False(t, cfg.Enabled())
	assert.Equal(t, DefaultCELCostLimit, cfg.CostLimit())
	assert.NoError(t, cfg.Validate())
	assert.Equal(t, DefaultEffectorRulesWorkers, cfg.RulesQueueWorkers())
	// A config built in code without worker counts uses the defaults.
	assert.Equal(t, DefaultEffectorBackfillWorkers, (&EffectorConfig{}).BackfillQueueWorkers())
	assert.Equal(t, DefaultEffectorDeliveryWorkers, (&EffectorConfig{}).DeliveryQueueWorkers())
}
