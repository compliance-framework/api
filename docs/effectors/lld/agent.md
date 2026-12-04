# LLD: Agent (phase 1)

Low-level design for the `compliance-framework/agent` changes in phase 1: running effector
plugins next to collector plugins. It implements [effector interface](../effector-interface.md)
and [plugin runtime](../plugin-runtime.md); where they disagree with this LLD, they win.

## Scope

| In phase 1 | Not in phase 1 |
| --- | --- |
| `plugins.<p>.type`, `actions`, the `effector` block, validation | `HandleExternal` routing and `/ext/…` (no phase 1 plugin needs provider webhooks) |
| Long-lived, supervised effector plugin processes | `ListTargets`, published targets |
| The listener: `/v1/webhook`, `/healthz`, `/readyz`, `/metrics` | Observations and context calls in `EffectorHelper` (stubs returning `Unimplemented`) |
| Registration, verification answer, effects fetch at startup, status reports, heartbeat block | Leader election, multiple replicas |
| Per-effect ordering, retries, timeouts, `on_stale: keep` (staleness tracked, no effect changes) | `on_stale` behaviours other than `keep` (future work) |
| Remote config classification of effector fields, re-register on overlay apply | |
| The `effector` Go package plugin authors import, and a `validate` subcommand | |

## Dependencies

The agent imports `github.com/compliance-framework/api` (currently `v0.21.0`). Phase 1 needs
the API stack's public packages ([API LLD](api.md#prs)): `pkg/agentconfig` (config model and
classification), `pkg/effector/targets` (grammar), and the `sdk` effector client.

Phase 1 is built on forks and never merged ([implementation order](implementation-order.md)),
so the first agent PR adds a **fork-only** `replace github.com/compliance-framework/api =>
github.com/gusfcarvalho/api <pseudo-version>` pointing at the API stack's top commit. Upstream
`AGENTS.md` forbids committing `replace`; it would be dropped before anything goes upstream.

## Configuration

The config model lives in the API's `pkg/agentconfig`, so the agent and the API's remote config
preview agree. New fields (snake_case, like the rest):

```go
type Plugin struct {
    // existing fields …
    Type             string                  `mapstructure:"type"`              // "", "collector", "effector"
    Actions          map[string]Action       `mapstructure:"actions"`
    ReconcileInterval string                 `mapstructure:"reconcile_interval"`
    TargetsRefresh   string                  `mapstructure:"targets_refresh"`
    OnStale          string                  `mapstructure:"on_stale"`
    ApplyTimeout     string                  `mapstructure:"apply_timeout"`
    ReconcileTimeout string                  `mapstructure:"reconcile_timeout"`
    MaxConcurrency   int                     `mapstructure:"max_concurrency"`
}

type Action struct {
    Description    string         `mapstructure:"description"`
    Effect         string         `mapstructure:"effect"`
    Targets        ActionTargets  `mapstructure:"targets"`
    RuleKinds      []string       `mapstructure:"rule_kinds"`
    OnClear        string         `mapstructure:"on_clear"`
    OnStale        string         `mapstructure:"on_stale"`
    TargetsRefresh string         `mapstructure:"targets_refresh"`
    PublishTargets bool           `mapstructure:"publish_targets"`
    Config         map[string]any `mapstructure:"config"`
}

type ActionTargets struct {
    Include []string `mapstructure:"include"`
    Exclude []string `mapstructure:"exclude"`
}

type Effector struct { // top-level `effector`
    Listen     string           `mapstructure:"listen"`
    PublicURL  string           `mapstructure:"public_url"`
    TLS        *EffectorTLS     `mapstructure:"tls"`
    StaleAfter string           `mapstructure:"stale_after"`
    Defaults   EffectorDefaults `mapstructure:"defaults"`
}
```

Validation (in `pkg/agentconfig`, run by the agent at startup and on overlay apply):

- `type` is empty, `collector` or `effector`.
- Effector plugins: `actions` non-empty; `schedule`, `policies`, `policy_data`,
  `policy_behavior` absent. Collector plugins: no `actions` or effector-only fields.
- Action names match `^[a-z0-9][a-z0-9-]{0,62}$` (viper lowercases keys and treats dots as
  separators) and are unique across the agent's plugins.
- Target patterns parse with `pkg/effector/targets`.
- Durations parse with `time.ParseDuration`.
- An enabled effector plugin requires the `effector` block and `daemon: true`.
- `${env:NAME}` placeholders resolve in `plugins.*.actions.*.config` with the same rules as
  `plugins.*.config`. Action config is `map[string]any` (JSON-like), unlike plugin config's
  `map[string]string`.

## Code layout

| Path | Contents |
| --- | --- |
| `effector/` (new, public) | What plugin authors import: `proto/effector.proto` and generated code, the go-plugin glue (`EffectorGRPCPlugin`, `PluginMap` key `effector`, shared `HandshakeConfig`), `Serve(impl)`, the `EffectorHelper` client |
| `internal/effector/` (new) | The runtime below |
| `cmd/agent.go` | Starts the runtime when any effector plugin is enabled; the scheduler skips `type: effector` plugins |
| `cmd/validate.go` (new) | `ccf-agent validate --config …`: load, validate, start plugins, `Describe`/`Configure`/`ValidateAction`, stop |

## Runtime (`internal/effector`)

| Component | Does |
| --- | --- |
| `Supervisor` | One long-lived process per enabled effector plugin, dispensed as `effector`. Restarts with backoff (1s → 1m), then `Configure`, `ValidateAction`, replay, `Reconcile` |
| `Registry` | The agent's actions: name → plugin, effect, include/exclude matchers, config |
| `Store` | In-memory effects: ID → latest document, held generation |
| `Queue` | Per-effect serialization, newest generation wins, `max_concurrency` per plugin, retries with backoff (30s doubling, up to 1h) |
| `Receiver` | `net/http` server on `effector.listen` (TLS optional): `POST /v1/webhook`, `GET /healthz`, `GET /readyz`, `GET /metrics` |
| `Verifier` | Standard Webhooks `v1a` (Ed25519) against the delivery keys; 5-minute timestamp window; `webhook-id` LRU for 10 minutes; `agent-id` must be the agent's own (`421 wrong-recipient`) |
| `Registrar` | Registration after startup and after each applied config change; delivery keys refresh from registration (`delivery-keys`) and heartbeat (`delivery_keys`) responses |
| `Reporter` | Forwards `Result`s and `ReportStatus` calls to `PUT /api/agent/effects/{id}/status`, dropping reports for older generations |
| `Reconciler` | Timer per plugin (`reconcile_interval`), skipped while that plugin has calls in flight |
| `Staleness` | Tracks the last successful API call; past `stale_after` the agent is stale (log and metric). Phase 1 has only `on_stale: keep`, so staleness changes no effect: the API may still reach the agent through webhooks. Other `on_stale` behaviours are future work |
| `Metrics` | `prometheus/client_golang` (new dependency): the metrics in [plugin runtime](../plugin-runtime.md#the-listener) |

### Webhook handling

1. Read the body (limit 10 MiB), verify the signature and timestamp, reject repeats.
2. `effector.verify`: answer the challenge (`200 {"challenge": …}`).
3. `effect.apply` / `effect.clear`: check the action is in the `Registry` (`410` otherwise),
   the target matches its include/exclude (`403 target-not-allowed`), its value matches the
   scheme's `value_pattern` (`403 target-value-invalid`), its `scheme` and `value` agree with
   its `identity` (`403 target-mismatch`), the generation isn't lower than the held
   one (`409`). Store, enqueue, answer `202`.
4. `503` while shutting down or while the owning plugin is restarting.

### Calls into plugins

`Apply` for transitions `activated`, `updated`, `repeated`, `finished`, `redelivered`; `Clear`
for `cleared`, `disabled`, `removed`. Timeouts from plugin config (defaults in
[plugin runtime](../plugin-runtime.md#timeouts)); a timeout is a `failed` result.

### Startup order

As in [plugin runtime](../plugin-runtime.md#startup): plugins → register → fetch all effects →
apply/clear what's behind → `Reconcile` → ready.

### Heartbeat

The existing heartbeat cron (`setupHeartbeatCron`) adds the `effector` block
(`registration_revision`) when effector plugins are enabled, using the new SDK method that
returns the response. Its `delivery_keys` replace the Verifier's keys. The agent fetches its
effects at startup only: the heartbeat never triggers a fetch, and the API recovers missed
deliveries ([recovery](../wire-interface.md#recovery)).

### Remote configuration

Classification of effector fields is in `pkg/agentconfig`
([effector interface](../effector-interface.md#remote-configuration)). On an applied overlay,
the runtime diffs effector plugins: changed source or config → drain and restart that plugin;
changed actions only → `ValidateAction` and `Registry` update; then re-register.

## Testing

- Unit: config validation table tests, Verifier against vectors produced by the API's signer,
  Queue ordering (newest wins, per-effect serialization, concurrency cap), Staleness.
- A fake effector plugin binary (`internal/effector/testdata/fakeplugin`) that records calls,
  used for Supervisor restart, timeouts and replay tests.
- An integration test against a fake API (`httptest`) for registration, fetch, status
  forwarding, heartbeat delivery keys.
- `make reviewable` and the existing golden config tests (`cmd/config_golden_test.go`) updated.

## PRs

One stack in the `gusfcarvalho/agent` fork, never merged.

1. Fork-only `replace` to the API stack's top; config fields and validation wiring (from
   `pkg/agentconfig`); scheduler skips effector plugins; `daemon` check.
2. `effector/` public package: proto, go-plugin glue, `Serve`, helper client. The Slack plugin
   builds against it through a `replace` to this stack's top.
3. Runtime core: Supervisor, Registry, Store, Queue, calls, timeouts, retries.
4. Listener: Receiver, Verifier, `/healthz`, `/readyz`, `/metrics`.
5. API integration: Registrar, effects fetch, Reporter, heartbeat block, startup order,
   Staleness.
6. Remote config apply for effector plugins; `validate` subcommand; docs
   (`docs/configuration.md`, README).
