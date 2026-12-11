# Operations

Running effectors in production: what fails and how, what to watch, how this relates to the
existing notification system, and the order to build it in.

## Failure modes

| Failure | What happens | Visible as |
| --- | --- | --- |
| Effector unreachable | Deliveries retry for 24h, then each generation is recorded as undelivered and the agent's effector turns `failing`. Whatever was applied last stays in place: a block stays, a cleared effect stays cleared. A person re-sends the failed deliveries; a restart fetches every effect | Effect `delivery-failed`; instance `stale`, then `offline`; admins notified |
| Effector loses the API | The agent's own calls to the API fail; past `stale_after` it counts as stale. Webhooks from the API may still arrive and are handled. `on_stale` is `keep` only in phase 1, so effects stay as they are; other behaviours are future work | Host logs and the stale metric; the API sees missed heartbeats |
| Missed or reordered webhooks | Each webhook carries the whole document, and older generations are dropped. A delivery that doesn't arrive is retried for 24h, then recorded as undelivered for a person to re-send ([recovery](wire-interface.md#recovery)). The agent fetches its effects at startup only | Effect `delivery-failed` |
| Agent answers a delivery without taking it (`401`, `421 wrong-recipient`, `400`, `413`, `422`, `431`, a redirect or any other `4xx` but `403`, `410` and `429`) | Not retried: recorded as undelivered with the agent's answer, for a person to re-send after fixing the cause. On `401` and `421` the agent's effector turns `failing`: every delivery to it would fail the same way | Effect `delivery-failed` with the agent's answer; agent effector `failing` |
| Plugin crash | The agent restarts it and replays the current effect document for each of its effects | Plugin restart count |
| Provider rejects a call (rate limit, permission) | Plugin reports `failed`; the agent retries with backoff | Effect `failed` with the provider's message |
| Effector action removed (config change) | Rule actions using it become `degraded`; effects are kept and redelivered when the action returns or the rule action is pointed at another effector. A delivery the agent answers `410` is held by the agent, which applies it when a config change registers the action again; it isn't recorded as undelivered | Rule shows a degraded action |
| Rule flaps | Rate limit per rule and target; any effect that flaps stops being redelivered | Rule paused for that target; admins notified |
| A human rejects a plugin's result in the provider | Effect `dismissed`, not retried | Decision queue item |
| API down | Nothing new is evaluated or delivered; agents keep the last state in memory and answer provider events from it | API health |

## What to watch

**API:**

- Effects by state and by applied status, per rule and per effector.
- Desired vs applied lag: time between a generation being created and reported `applied`.
- Delivery attempts, failures and retries pending, per effector.
- Outbox depth and dispatch lag (time from a domain event to its effects).
- Rules paused by rate limiting; flapping effects.
- Effects in `waiting` and for how long (remediations stuck on a review).

**Agent** (Prometheus metrics, for its effector side):

- Deliveries received, rejected (by reason: signature, unknown action, target mismatch, stale generation).
- Plugin calls by plugin, method and result; latency.
- Effects held in memory per plugin; time since the startup fetch from the API.

The UI shows desired vs applied per effect. That's the first place to look when someone asks
"why is this still blocked?".

## High availability

v1 supports **one replica** per agent with effector plugins. The agent keeps no effector
state of its own, so a restart only needs a fetch and a `Reconcile`. More replicas come with
leader election in v2; v1 builds no multi-pod machinery (no change feed). See
[multiple instances](effector-interface.md#multiple-instances).

For regions or separate failure domains, run several agents with the same effector actions;
each rule action names the agent it uses.

Agent-wide leader election (a lease held in the CCF API, with fencing) is a v2 goal. It would
also stop several collector pods from sending the same evidence. See
[effector interface](effector-interface.md#later-v2-leader-election).

## Throughput and sizing

The API runs the rule engine on River queues in every replica with the worker service on.
Each queue's workers are per replica:

| Queue | Runs | Workers | Setting |
| --- | --- | --- | --- |
| `rules` | Evaluations of changed subjects (`rules.evaluate-subject`), expiries, outbox dispatch | 20 | `CCF_EFFECTOR_RULES_WORKERS` |
| `rules-backfill` | Backfills of new or changed rules and rule actions (`rules.backfill`), component changes (`rules.components-changed`): each walks every evidence stream | 2 | `CCF_EFFECTOR_BACKFILL_WORKERS` |
| `rules-sweep` | The now sweep (`rules.sweep`), every minute | 1 | none |
| `effects` | Deliveries (`effects.deliver`, and `effects.deliver-latest`, which ends an effect's update debounce), ticks, verifications | 10 | `CCF_EFFECTOR_DELIVERY_WORKERS` |

Each worker setting must be an integer greater than 0; the API refuses to start otherwise.

`CCF_EFFECTOR_UPDATE_DEBOUNCE` (2s; 0 turns it off; a duration with a unit, such as `500ms`, or the API refuses to start) coalesces an effect's `updated`
deliveries: the first is sent that long after it, as the effect's latest generation, with
every update meanwhile, so an effect that thousands of subjects enter in a few minutes sends a
delivery every couple of seconds rather than one per subject (each carries every subject, so
those deliveries were large and kept agents busy). Every other transition is sent at once.
History keeps every generation.

- **Live evaluation throughput.** An evaluation takes about 20ms whatever the number of rules.
  A River queue fetches at most as many jobs as it has free workers per fetch, and waits a
  cooldown between fetches, so the cooldown caps throughput at workers ÷ cooldown. The
  `rules` queue fetches every 10ms (River's default is 100ms, which with 5 workers capped a
  replica at 50 evaluations a second). Add replicas, or workers, for more.
- **Backfills don't delay live evaluations.** A new rule's backfill takes minutes on a large
  corpus (one transaction per stream). On their own queue, backfills of many new rules queue
  behind each other, not in front of a failing stream's evaluation. Backfill jobs enqueued on
  the `rules` queue by an older API still run there after an upgrade.
- **Database connections.** Each running evaluation, backfill and sweep holds one connection
  of the API's database pool for its transaction; HTTP requests and the other queues share
  that pool. It opens at most `CCF_DB_MAX_OPEN_CONNS` connections per replica (default 50)
  and keeps up to `CCF_DB_MAX_IDLE_CONNS` idle for reuse (unset: the lower of 25 and
  `CCF_DB_MAX_OPEN_CONNS`, so lowering only the open count is enough; set above the open
  count, the API refuses to start). Keep
  `CCF_EFFECTOR_RULES_WORKERS` + `CCF_EFFECTOR_BACKFILL_WORKERS` + 1 well below
  `CCF_DB_MAX_OPEN_CONNS` (the defaults use 23 of 50): raising the workers usually means
  raising the pool too, within what Postgres allows (`max_connections` across every
  replica). The worker service logs a warning at start when the workers could take the whole
  pool. Deliveries hold a
  connection only for their short queries, not while waiting for the agent. River's own pool
  (10 connections) fetches and completes jobs and runs the outbox dispatch.

## Deployment

- No new deployable: effectors are agents. The agent's Helm chart gets **opt-in** values for
  the `effector` block, effector plugins and the listener's Service/Ingress. Nothing changes
  for an existing install until they're turned on.
- Customers who want credentials kept away from the API cluster run the agent in their own
  environment, as they already do for collection.
- A new `ccf-agent validate` subcommand in CI catches config errors before deployment.

## Retention

| Data | Kept |
| --- | --- |
| Rules, rule actions, and each effect's **current** state (generation, desired state, last applied status and refs) | As long as the rule action and the effect exist |
| Effect **history** (past generations and transitions), **deliveries** (webhook attempts) and decided **observations** | **24 hours**, then pruned by a periodic River job |
| **Inactive effects** whose clear the agent applied (no longer held) | **24 hours** after they last changed; created again if they match again |
| **Removed or cleared effects not applied yet** (still held), with their deleted rule action and rule | Until the agent applies the clear, or the agent is deleted |
| Effector **registrations** (instances and their effector actions) | As long as the agent instance retention (`CCF_AGENT_INSTANCE_RETENTION`, 720h) since the instance was last seen. An instance registering again while it's pruned keeps its registration |

The effect views show the last 24 hours of history and deliveries. That's enough to debug
"why is this still blocked?"; it isn't a long-term audit log.

## Relationship to notifications

| | Notifications (existing) | Rules with a `notify` action (new) |
| --- | --- | --- |
| Triggered by | Workflow and system events: task assigned, digests, workflow execution failed, POA&M due | A rule on evidence, risk, workflow, SSP or catalog state or events |
| Configured by | Each user (subscriptions) and admins (system destinations) | Rule admins |
| Delivered by | The API (email, Slack) | An effector plugin |
| Resolves when fixed | No | Yes, for state rules |

They coexist, and **nothing migrates**. Existing notifications stay exactly as they are.
Effectors only add new, rule-driven notifications.

## Phasing

```mermaid
flowchart LR
  P1["Phase 1<br/>Evidence source, end to end"] --> P2["Phase 2<br/>More sources<br/>(mostly API)"]
  P2 --> P3["Phase 3<br/>More effect types<br/>(mostly plugins)"]
```

| Phase | API | Agent and plugins | Delivers |
| --- | --- | --- | --- |
| 1 | Outbox; CEL environment and validation; the **evidence** source; rules and effects routes and their permissions; registration (with instance rows), verification, delivery, and the heartbeat response; effector actions; preview; retention | `type: effector` plugins as long-lived processes, `effector` block and listener (webhooks, health, readiness, metrics), config validation and remote config classification, plugin contract; the **Slack** plugin (`notify`) to prove it, and the effector plugin template | Evidence rules, end to end. The "evidence failed → Slack" request |
| 2 | **Risk**, **workflow** (`workflow-execution`, `workflow-step`), **SSP**, **catalog** (with stored versions), **control** and **profile** sources: subject documents, producers, events, and as many derived and aggregate fields as possible | — | Rules on every source |
| 3 | What new effect types need from the API: observations, decisions and exceptions; the context route; published targets | Plugins for more effect types (for example `block`, `remediate-propose`, `remediate-apply`); external ingress (`HandleExternal`) and `ListTargets` in the agent | More effect types |

Each phase includes the UI (rule builder, effect views) in the `ui` repository.

## Implementation map

Following the repository's conventions (`AGENTS.md`):

| Change | Where |
| --- | --- |
| New models: `AgentEffector` (per agent: admin-set base URL, verification status), `AgentEffectorInstance` (per instance: registered actions, revision), `EffectorAction`, `Rule`, `RuleAction`, `Effect`, `EffectHistory`, `EffectDelivery`, `EffectObservation`, `DomainEvent` | `internal/service/relational/…`, added to both AutoMigrate lists (`internal/service/migrator.go`, `internal/tests/migrate.go`) |
| New authz resources and actions: `rule` (`read`, `create`, `update`, `delete`), `effect` (`decide`); agent effector routes reuse `agent:sync` | `internal/authz/pdp.go`, `internal/authz/manifest.yaml`, Cedar policies only |
| Effector routes under `/api/agent/` with the existing agent JWT middleware (strict, like config sync) | `internal/api/handler/api.go` |
| Routes (with swag annotations, then `make swag`) | `internal/api/handler/rules.go`, `effects.go`, `effector.go`, registered in `api.go` |
| CEL environment per source (declared subject and event types, member functions), served by `GET /api/rules/sources`; new dependency `cel-go` | `internal/service/rules/` |
| River jobs: `domain-events.dispatch`, `rules.evaluate`, `rules.sweep`, `effects.deliver`, `effects.prune` (24-hour retention), `ssp.recompute` | `internal/service/worker/` |
| Producers writing domain events | evidence ingest, risk service, workflow services, catalog handlers |
| Shared config model: `effector` block, plugin `type`, `actions`, and their remote config classification | `pkg/agentconfig` (public: the agent imports it; backwards compatible, rc tag, then bump the agent) |
| Delivery signing key settings `CCF_EFFECTOR_SIGNING_KEY` and `CCF_EFFECTOR_SIGNING_KEY_NEXT` (one key pair for the API), and `CCF_EFFECTOR_ALLOW_INSECURE_WEBHOOKS` for local development | `internal/config/`, listed in `.env.example` |
| Rule engine queue sizes `CCF_EFFECTOR_RULES_WORKERS`, `CCF_EFFECTOR_BACKFILL_WORKERS` and `CCF_EFFECTOR_DELIVERY_WORKERS`, the database pool they draw on, `CCF_DB_MAX_OPEN_CONNS` and `CCF_DB_MAX_IDLE_CONNS`, and the update debounce `CCF_EFFECTOR_UPDATE_DEBOUNCE` ([throughput and sizing](#throughput-and-sizing)) | `internal/config/effector.go`, `internal/config/db_pool.go`, `internal/service/worker/effectors_runtime.go`, `internal/service/connector.go`, listed in `.env.example` |
| Every replica that serves rule writes runs the rule engine: effectors on (`CCF_EFFECTOR_SIGNING_KEY`) and `CCF_WORKER_ENABLED`. Elsewhere, rule and rule action writes, and an agent delete that would delete rules, answer `503`; reads and previews still work | `internal/api/handler/rules.go` (`requireEngine`), `agents.go` |
| Heartbeat: an `effector` block in the request and a response body (today it answers `201` with none) | `internal/api/handler/heartbeat.go` |
| Go client for the effector routes, and a new heartbeat method that returns the response (the existing `Create` keeps discarding it) | `sdk/` (public, so backwards compatible) |
| Effector registration upserts `AgentInstance` rows, and fails at the instance cap instead of skipping | `internal/service/relational/agentcfg/` |
| Target pattern grammar, shared with the agent | a new public package, for example `pkg/effector/targets` |
| Agent: plugin `type`, effector plugin runtime ([plugin runtime](plugin-runtime.md)), listener and metrics, registration, `validate` subcommand | `compliance-framework/agent`, separate PR after the API's rc |

## Decisions

1. **Retention:** effect history, deliveries and decided observations are kept 24 hours.
2. **Helm:** effector settings in the agent chart are opt-in.
3. **Notifications:** nothing migrates; effectors only add new notifications.
4. **Phases:** evidence first, end to end; then the other sources (mostly API); then more
   effect types (mostly plugins).

## Open questions

None at the moment.
