package config

import (
	"errors"
	"fmt"
	"strings"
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
	// RulesWorkers is how many evaluations of changed subjects (and expiries) a replica runs at
	// once: the rules queue's workers. CCF_EFFECTOR_RULES_WORKERS, default 20.
	RulesWorkers int `json:"rulesWorkers"`
	// BackfillWorkers is how many backfills (a rule against every subject) and component
	// re-evaluations a replica runs at once, on their own queue so live evaluations never wait
	// behind them. CCF_EFFECTOR_BACKFILL_WORKERS, default 2.
	BackfillWorkers int `json:"backfillWorkers"`
	// DeliveryWorkers is how many effect deliveries, ticks and verifications a replica runs at
	// once: the effects queue's workers. CCF_EFFECTOR_DELIVERY_WORKERS, default 10.
	DeliveryWorkers int `json:"deliveryWorkers"`
	// UpdateDebounce coalesces the deliveries of an effect's updated generations: the first
	// update is delivered this long after it, together with every update meanwhile, as one
	// delivery of the latest generation. Other transitions are delivered at once. 0 delivers
	// every update at once. CCF_EFFECTOR_UPDATE_DEBOUNCE, default 2s.
	UpdateDebounce time.Duration `json:"updateDebounce"`

	// loadErr is a setting LoadEffectorConfig couldn't parse; Validate returns it.
	loadErr error
}

// Default queue workers of the rule engine, per replica.
const (
	DefaultEffectorRulesWorkers    = 20
	DefaultEffectorBackfillWorkers = 2
	DefaultEffectorDeliveryWorkers = 10
)

// DefaultEffectorUpdateDebounce is the default CCF_EFFECTOR_UPDATE_DEBOUNCE.
const DefaultEffectorUpdateDebounce = 2 * time.Second

// DefaultCELCostLimit is the default CCF_EFFECTOR_CEL_COST_LIMIT.
const DefaultCELCostLimit uint64 = 100000

// DefaultEffectorConfig returns the defaults.
func DefaultEffectorConfig() *EffectorConfig {
	return &EffectorConfig{
		CELCostLimit:    DefaultCELCostLimit,
		DeliveryTimeout: 10 * time.Second,
		RulesWorkers:    DefaultEffectorRulesWorkers,
		BackfillWorkers: DefaultEffectorBackfillWorkers,
		DeliveryWorkers: DefaultEffectorDeliveryWorkers,
		UpdateDebounce:  DefaultEffectorUpdateDebounce,
	}
}

// LoadEffectorConfig reads the CCF_EFFECTOR_* settings, falling back to the default for any
// value that is unset or not positive. The worker counts and the update debounce are taken as
// set: Validate rejects a worker count that isn't an integer or isn't positive, and a debounce
// that isn't a duration (with a unit: 2s, 500ms) or is negative.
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
	var errs []error
	for _, w := range []struct {
		key, env string
		n        *int
	}{
		{"effector_rules_workers", "CCF_EFFECTOR_RULES_WORKERS", &cfg.RulesWorkers},
		{"effector_backfill_workers", "CCF_EFFECTOR_BACKFILL_WORKERS", &cfg.BackfillWorkers},
		{"effector_delivery_workers", "CCF_EFFECTOR_DELIVERY_WORKERS", &cfg.DeliveryWorkers},
	} {
		n, set, err := intSetting(w.key, w.env)
		if err != nil {
			errs = append(errs, err)
		} else if set {
			*w.n = n
		}
	}
	if viper.IsSet("effector_update_debounce") {
		// Parsed strictly: viper.GetDuration reads "abc" as 0 (off) and "2" as 2ns.
		raw := strings.TrimSpace(stripQuotes(viper.GetString("effector_update_debounce")))
		if d, err := time.ParseDuration(raw); err != nil {
			errs = append(errs, fmt.Errorf("CCF_EFFECTOR_UPDATE_DEBOUNCE must be a duration such as 2s (0 turns it off), got %q", raw))
		} else {
			cfg.UpdateDebounce = d
		}
	}
	cfg.loadErr = errors.Join(errs...)
	return cfg
}

// Validate rejects worker counts that aren't integers (as set) or aren't positive (a queue
// needs at least one worker), and a negative update debounce.
func (c *EffectorConfig) Validate() error {
	if c == nil {
		return nil
	}
	if c.loadErr != nil {
		return c.loadErr
	}
	if c.UpdateDebounce < 0 {
		return fmt.Errorf("CCF_EFFECTOR_UPDATE_DEBOUNCE must be 0 (off) or more, got %s", c.UpdateDebounce)
	}
	for name, n := range map[string]int{
		"CCF_EFFECTOR_RULES_WORKERS":    c.RulesWorkers,
		"CCF_EFFECTOR_BACKFILL_WORKERS": c.BackfillWorkers,
		"CCF_EFFECTOR_DELIVERY_WORKERS": c.DeliveryWorkers,
	} {
		if n <= 0 {
			return fmt.Errorf("%s must be greater than 0, got %d", name, n)
		}
	}
	return nil
}

// RulesQueueWorkers is RulesWorkers, defaulted when the config is nil or the value unset.
func (c *EffectorConfig) RulesQueueWorkers() int {
	if c == nil {
		return DefaultEffectorRulesWorkers
	}
	return positiveOr(c.RulesWorkers, DefaultEffectorRulesWorkers)
}

// BackfillQueueWorkers is BackfillWorkers, defaulted when the config is nil or the value unset.
func (c *EffectorConfig) BackfillQueueWorkers() int {
	if c == nil {
		return DefaultEffectorBackfillWorkers
	}
	return positiveOr(c.BackfillWorkers, DefaultEffectorBackfillWorkers)
}

// DeliveryQueueWorkers is DeliveryWorkers, defaulted when the config is nil or the value unset.
func (c *EffectorConfig) DeliveryQueueWorkers() int {
	if c == nil {
		return DefaultEffectorDeliveryWorkers
	}
	return positiveOr(c.DeliveryWorkers, DefaultEffectorDeliveryWorkers)
}

func positiveOr(n, def int) int {
	if n <= 0 {
		return def
	}
	return n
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
