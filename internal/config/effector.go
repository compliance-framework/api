package config

import (
	"time"

	"github.com/spf13/viper"
)

// EffectorConfig controls rules, effects and delivery to effectors (docs/effectors).
type EffectorConfig struct {
	// SigningKeyPath is the Ed25519 private key (PEM) deliveries are signed with.
	// Effectors are disabled without it. CCF_EFFECTOR_SIGNING_KEY.
	SigningKeyPath string `json:"signingKeyPath"`
	// SigningKeyNextPath is the next key during a rotation. CCF_EFFECTOR_SIGNING_KEY_NEXT.
	SigningKeyNextPath string `json:"signingKeyNextPath"`
	// AllowInsecureWebhooks allows http base URLs (local development).
	// CCF_EFFECTOR_ALLOW_INSECURE_WEBHOOKS, default false.
	AllowInsecureWebhooks bool `json:"allowInsecureWebhooks"`
	// CELCostLimit bounds the estimated and the runtime cost of one rule expression.
	// CCF_EFFECTOR_CEL_COST_LIMIT, default 100000.
	CELCostLimit uint64 `json:"celCostLimit"`
	// DeliveryTimeout bounds one webhook delivery. CCF_EFFECTOR_DELIVERY_TIMEOUT, default 10s.
	DeliveryTimeout time.Duration `json:"deliveryTimeout"`
}

// DefaultCELCostLimit is the default CCF_EFFECTOR_CEL_COST_LIMIT.
const DefaultCELCostLimit uint64 = 100000

// DefaultEffectorConfig returns the defaults.
func DefaultEffectorConfig() *EffectorConfig {
	return &EffectorConfig{
		CELCostLimit:    DefaultCELCostLimit,
		DeliveryTimeout: 10 * time.Second,
	}
}

// LoadEffectorConfig reads the CCF_EFFECTOR_* settings, falling back to the default for any
// value that is unset or not positive.
func LoadEffectorConfig() *EffectorConfig {
	cfg := DefaultEffectorConfig()
	cfg.SigningKeyPath = stripQuotes(viper.GetString("effector_signing_key"))
	cfg.SigningKeyNextPath = stripQuotes(viper.GetString("effector_signing_key_next"))
	cfg.AllowInsecureWebhooks = viper.GetBool("effector_allow_insecure_webhooks")
	if n := viper.GetUint64("effector_cel_cost_limit"); n > 0 {
		cfg.CELCostLimit = n
	}
	if d := viper.GetDuration("effector_delivery_timeout"); d > 0 {
		cfg.DeliveryTimeout = d
	}
	return cfg
}

// Enabled reports whether effectors are on: a signing key is configured. Without one the
// API doesn't record domain events or run the rule engine.
func (c *EffectorConfig) Enabled() bool {
	return c != nil && c.SigningKeyPath != ""
}

// CostLimit is the CEL cost limit, defaulted when the config is nil or unset.
func (c *EffectorConfig) CostLimit() uint64 {
	if c == nil || c.CELCostLimit == 0 {
		return DefaultCELCostLimit
	}
	return c.CELCostLimit
}

// EffectorDomainEvents reports whether evidence writes record domain events for the rule
// engine: only when something dispatches them (effectors on and the worker service running).
func (c *Config) EffectorDomainEvents() bool {
	return c != nil && c.Effector.Enabled() && c.Worker != nil && c.Worker.Enabled
}
