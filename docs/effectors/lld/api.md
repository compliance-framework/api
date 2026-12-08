# LLD: API (phase 1)

Low-level design for the `compliance-framework/api` changes in phase 1. The design it implements
is in [../README.md](../README.md); this document says where the code goes, what it looks like,
and how it's split into PRs. Where this LLD and a design doc disagree, the design doc wins and
this LLD gets fixed.

## Phase 1 scope

The objective: evidence that's `not-satisfied`, selected by its labels, triggers a Slack
notification whose destination comes from label values (for example a DM to the user named in
`owner`), and clears when the evidence passes.

| In phase 1 | Not in phase 1 |
| --- | --- |
| The `evidence` source, **state rules** (`when`) only | Event rules (`on`/`if`), every other source, derived fields, `matches_filter`, `filter.changed` |
| `for`, `delay`, `repeat`, `max_repeats`, `finished` | Observations, exceptions, decisions |
| Rules and rule actions (resources), preview, enable/disable | The context route, published targets |
| Effects, history and deliveries (24h retention), redeliver | Multi-instance machinery (one replica per agent) |
| Agent effector registration, verification, heartbeat block and response, effects list, status reports | |
| Delivery signing, retries | |
| Public contracts: `pkg/effector/targets`, `pkg/agentconfig`, `sdk` | |

## Packages

| Package | Contents |
| --- | --- |
| `pkg/effector/targets` (new, public) | Identity parsing, the [target pattern grammar](../effector-interface.md#target-pattern-grammar), `value-pattern` checks, base-URL normalisation. Imported by the agent |
| `pkg/agentconfig` (public) | `effector` block, plugin `type`, `actions`, validation, remote-config classification, `overridable_action_config_flags` |
| `sdk` (public) | Effector client methods and a heartbeat method that returns the response |
| `internal/service/relational/effectors` (new) | GORM models below |
| `internal/service/rules` (new) | CEL environment, evidence subject document builder, compiler, evaluator, error recording |
| `internal/service/effects` (new) | Effect state machine, per-subject timing, generations, history |
| `internal/service/effector` (new) | Registration, verification, signing keys, delivery client, heartbeat |
| `internal/service/outbox` (new) | `domain_events` writer and dispatcher |
| `internal/service/worker` | New River jobs (below) |
| `internal/api/handler` | `rules.go`, `effects.go`, `effector_admin.go`, `effector_agent.go` |
| `internal/config` | `effector.go` (settings below) |

## Data model

All tables get the `ccf_` prefix used elsewhere. Every model goes into both AutoMigrate lists
(`internal/service/migrator.go`, `internal/tests/migrate.go`).

### `DomainEvent` (`ccf_domain_events`)

| Column | Type | Notes |
| --- | --- | --- |
| `id` | bigserial | Ordering |
| `source` | text | `evidence` in phase 1; `engine` for the engine's own jobs |
| `kind` | text | `subject-changed`; for `engine`: `effect.tick`, `effect.deliver`, `rule.backfill`, `subject.expiry`, `components.changed` |
| `subject_id` | uuid | Evidence stream UUID; for `engine`: the effect, rule, stream, or the component (the SSP for several) |
| `occurred_at` | timestamptz | |
| `payload` | jsonb null | `engine` rows: the job's other arguments (`at`, `generation`, `rule_action_id`, `component_ids`) |
| `processed_at` | timestamptz null | Set by the dispatcher; index on `(processed_at) WHERE processed_at IS NULL` |

### `Rule` (`ccf_rules`)

| Column | Type | Notes |
| --- | --- | --- |
| `id` | uuid | |
| `name`, `description` | text | |
| `source` | text | `evidence` |
| `kind` | text | `state` |
| `when_expr` | text | CEL |
| `for_seconds` | int | Default 0 |
| `enabled` | bool | |
| `created_by`, `updated_by` | uuid | Audit only |
| `created_at`, `updated_at` | timestamptz | |

### `RuleAction` (`ccf_rule_actions`)

| Column | Type | Notes |
| --- | --- | --- |
| `id` | uuid | Stable; effects are keyed by it |
| `rule_id` | uuid | FK, cascade |
| `agent_id` | uuid | FK to `ccf_agents` |
| `effector_action` | text | Action name on that agent |
| `target_identity` | text null | Fixed target |
| `target_expr` | text null | CEL; exactly one of the two is set |
| `delay_seconds`, `repeat_seconds` | int | 0 = none |
| `max_repeats` | int | 0 = unlimited |
| `status` | text | `ok` / `degraded` |

### `RuleSubjectMatch` (`ccf_rule_subject_matches`)

Per (rule, subject) timing, so `for` is per subject.

| Column | Type | Notes |
| --- | --- | --- |
| `rule_id`, `subject_id` | uuid | Primary key |
| `matched_since` | timestamptz | When `when` started holding |
| `document` | jsonb | The subject document last evaluated (shown in previews and effects) |
| `now_dependent` | bool | The result depends on `now` (partial evaluation undetermined): `rules.sweep` re-evaluates it |

### `RuleSubjectWatch` (`ccf_rule_subject_watches`)

Subjects that don't match a rule whose `when` references `now`, but whose result depends on
it, so they may start matching without a write. `rules.sweep` re-evaluates them.

| Column | Type | Notes |
| --- | --- | --- |
| `rule_id`, `subject_id` | uuid | Primary key |
| `updated_at` | timestamptz | |

### `Effect` (`ccf_effects`)

| Column | Type | Notes |
| --- | --- | --- |
| `id` | uuid | |
| `rule_action_id` | uuid | FK, cascade |
| `target_identity` | text | Unique with `rule_action_id` |
| `state` | text | `pending`, `active`, `finished`, `inactive` |
| `generation` | bigint | Increments on each delivered transition |
| `transition` | text | Latest |
| `repeat_count` | int | Reset to 0 when a subject enters |
| `active_since`, `last_repeat_at` | timestamptz null | |
| `applied_generation` | bigint null | |
| `applied_status` | text null | `in-progress`, `waiting`, `applied`, `failed`, `dismissed`: only what the agent reported |
| `applied_message` | text null | |
| `applied_links`, `applied_refs` | jsonb | `refs` merged key by key ([status](../wire-interface.md#status)) |
| `applied_at` | timestamptz null | |
| `undelivered_generation`, `undelivered_at`, `undelivered_reason` | bigint, timestamptz, text null | A generation whose delivery gave up after 24h, or that the agent answered without taking it (every answer but `2xx`, `409`, `403`, `410`, `429` and `5xx`), when and why. Not a report: cleared by the agent's report of it (or a later one), or a successful delivery of it or a later generation |
| `held` | bool | Whether it's in the agent's held set ([what the agent holds](../wire-interface.md#what-the-agent-holds)) |

### `EffectSubject` (`ccf_effect_subjects`)

| Column | Type | Notes |
| --- | --- | --- |
| `effect_id`, `subject_id` | uuid | Primary key |
| `matched_since`, `entered_at` | timestamptz | |

### `EffectHistory`, `EffectDelivery`, `RuleError`

| Model | Columns | Retention |
| --- | --- | --- |
| `EffectHistory` (`ccf_effect_history`) | effect, generation, transition, state, subjects entered/left, at | 24h |
| `EffectDelivery` (`ccf_effect_deliveries`) | effect, generation, webhook ID, attempt, status code, error, at | 24h |
| `RuleError` (`ccf_rule_errors`) | rule, rule action (null for `when`), subject, expression, error, count, first/last seen | Upserted per (rule, action, subject); kept while the rule exists |

### `AgentEffector`, `AgentEffectorInstance`, `EffectorAction`

| Model | Columns |
| --- | --- |
| `AgentEffector` (`ccf_agent_effectors`) | `agent_id` (PK), `base_url`, `status` (`not-set`, `pending-verify`, `ready`, `failing`), `verified_at`, `verified_kid` |
| `AgentEffectorInstance` (`ccf_agent_effector_instances`) | `agent_id`, `instance_id` (PK pair), `revision`, `body_digest`, `version`, `registered_at`, `heartbeat_at` |
| `EffectorAction` (`ccf_effector_actions`) | `agent_id`, `instance_id`, `name`, `plugin`, `effect`, `rule_kinds`, `targets` (jsonb include/exclude), `target_schemes` (jsonb), `on_clear`, `description` |

## Evidence source

### Subject document builder

`rules.EvidenceSubject(ctx, tx, streamID) (map[string]any, error)` loads the stream's latest
evidence (greatest `end`) with labels, subject references and components, and builds the
document from [triggers.md](../triggers.md#evidence) (`id`, `title`, `status`, `labels`,
`start`, `end`, `expires`, `subjects`, `components`). Field names in CEL are snake_case.

### CEL environment

- `cel.NewEnv` with `subject` declared as a CEL object type generated from a Go struct
  (`ext.NativeTypes`) or a map type with declared fields. `now` as `google.protobuf.Timestamp`.
- Extensions: `ext.Strings()`, `ext.Lists()`, `ext.Math()`.
- Cost: `cel.CostLimit` from config (default 100000), static estimate checked on save.
- Compiled programs cached per (rule ID, updated_at) in an LRU.
- `GET /api/rules/sources` serializes the declarations (field, type, description).

### Producer

In `EvidenceService.Create`'s transaction (`internal/service/relational/evidence/service.go`),
write `DomainEvent{source: evidence, kind: subject-changed, subject_id: stream UUID}` after the
evidence row. The batch worker (`internal/service/worker/evidence_batch_worker.go`) goes
through `Create` per item, so it gets this too. A chunk may write several rows for one
stream; the dispatcher deduplicates. Workflow evidence (`internal/workflow/evidence.go`)
doesn't go through `Create`; it writes the same row in its own transaction.

The engine's own jobs use the outbox too: every transaction that decides a tick, a delivery
or a backfill (evaluation, tick, rule change, redeliver) writes a row with source `engine`,
kind `effect.tick` / `effect.deliver` / `rule.backfill` and the job's arguments as `payload`.
After commit it enqueues the jobs directly and marks the rows processed; if that fails (or
the process dies), the dispatcher enqueues them. A new generation is never left without a
durable delivery.

## Evaluation

### Dispatcher

- River periodic job `domain-events.dispatch`, every 2s: in one transaction, select up to 500
  unprocessed rows `FOR UPDATE SKIP LOCKED`, group by (source, subject), enqueue one
  `rules.evaluate-subject` job per distinct subject, and the job of each `engine` row, and set
  `processed_at`. Engine rows with the same job (a tick of one effect at one time, a delivery
  of one generation; every transaction that settles an effect writes its next tick) are one
  job: River's unique insert fails the whole batch when two of its jobs share a key.
- `rules.evaluate-subject` is unique by args while available, scheduled, retryable or
  running (River requires running), so a burst of changes is one queued evaluation. When the
  duplicate is a **running** evaluation, which may have read the subject before the change,
  the subject's newest row stays unprocessed and the next dispatch enqueues it. Up to 20
  attempts.
- `domain-events.prune` daily: delete processed rows older than 24h.

### `rules.evaluate-subject(source, subject_id)`

For every enabled rule of the source:

1. Build the subject document once (shared across rules).
2. Evaluate `when` with `now` = job time. An evaluation error counts as `false` and upserts a
   `RuleError`.
3. Update `RuleSubjectMatch`: insert on first match (`matched_since = now`), delete on no
   match.
4. For each rule action: evaluate the target (fixed, or `target_expr`; errors → `RuleError`,
   no target). Validate each identity against the action's registered schemes, value pattern
   and target grammar; skip invalid ones with a `RuleError`.
5. Hand the result to `effects.Reconcile(ruleAction, subject, targets, matchedSince)`.

### Effect state machine (`effects.Reconcile`)

Per (rule action, target), in one transaction with `SELECT … FOR UPDATE` on the effect:

- A subject **enters** when `now >= matched_since + for + delay`. If it isn't there yet,
  schedule `effects.tick(effect, at)` for that time (River `ScheduledAt`), and keep the effect
  `pending`.
- Entering: `inactive/pending → active` (`activated`) or `active → active` (`updated`), or
  `finished → active` (`activated`). Every entry resets `repeat_count` to 0.
- A subject **leaves** when it stops matching: `updated` while others remain (also on a
  finished effect, which stays finished with its repeat count), `cleared` when none do.
- `repeat`: `effects.tick` at `last entry or repeat + repeat`. The repeat that reaches
  `max_repeats` is delivered as `finished` (with `repeat_count` = `max_repeats`) instead of
  `repeated`; no more ticks.
- Evaluations and backfills take a share lock on each rule row (`SELECT … FOR SHARE`) before
  the subject lock, and only evaluate rules still enabled and not deleted. Disabling or
  deleting a rule updates its row, so it serializes with them: no evaluation re-activates
  effects of a rule after its disable or delete.
- An evaluation then evaluates every rule (writing nothing), and locks the keys of every
  effect it can touch (the subject's current effects and the targets') in one go, before
  writing: each key hashes to one of 256 lock stripes (`pg_advisory_xact_lock`), taken in
  ascending order. A transaction holds at most 256 of these locks however many effects it
  touches (Postgres's lock table is shared and sized at startup), keys sharing a stripe only
  serialize, and the single acquisition in one global order keeps reconciles of different
  subjects that share an effect from deadlocking over its row. A target resolves to at most
  1000 identities per subject; more is the target's error.
- Each delivered transition: `generation + 1`, a history row, and an `effects.deliver` job.
- Rule disabled: every non-inactive effect gets `disabled`; the rule isn't evaluated.
- Rule action deleted or repointed: its effects get `removed` (on the old agent).

### Timers and backfill

- `effects.tick(effect_id, at)` re-runs the state machine for that effect at a scheduled time
  (rounded up to the second). A tick that runs before `at` snoozes until then rather than
  re-scheduling an identical tick that uniqueness would drop.
- `rules.backfill(rule_id)`: on rule create, enable, or trigger change, pages through every
  evidence stream (500 per page) and runs step 2 onwards. Rule action create/change runs the
  same for that action only. The job carries the id of the outbox row that asked for it and is
  unique by its arguments, so a row enqueued after commit and again by the dispatcher (before
  it was marked processed) is one backfill.
- `rules.components-changed(component_ids)`: from a `components.changed` row, written by the
  writers of system components that evidence documents show (component PUT and DELETE, SSP
  DELETE, `oscal import`; [triggers](../triggers.md#pipeline)). Pages through every evidence
  stream (500 per page) and writes a `subject-changed` row for each one whose latest evidence
  links one of the components, so the dispatcher evaluates them. Unique by its arguments like
  `rules.backfill`; nothing while no evidence rule is enabled.
- `rules.sweep` every minute, on its own `rules-sweep` queue (one worker): for rules whose
  `when` references `now`, re-evaluate (against those rules only) subjects whose partial
  evaluation with `now` unknown was undetermined: matches flagged `now_dependent` in
  `RuleSubjectMatch`, and subjects that don't match yet in `RuleSubjectWatch`. Rules with a
  queued or running `rules.backfill` are skipped.

## Delivery

### Signing

- `effector.Signer` loads `CCF_EFFECTOR_SIGNING_KEY` (PEM, Ed25519) and, if set,
  `CCF_EFFECTOR_SIGNING_KEY_NEXT`. `kid` = first 16 hex chars of SHA-256 of the public key.
- Standard Webhooks `v1a` signature over `{webhook-id}.{webhook-timestamp}.{body}`.

### `effects.deliver(effect_id, generation)`

- Skip if the effect's generation moved on (a newer job exists).
- Build the effect document **now** ([wire-interface](../wire-interface.md#the-effect-document)),
  POST to `{base_url}/v1/webhook` with a 10s timeout. Not sent while the agent's effector status
  isn't `ready`; the job snoozes instead.
- Responses as in [wire-interface](../wire-interface.md#responses-and-retries). River retry
  policy: exponential with jitter, capped at 1h between attempts, giving up after 24h → the
  generation is recorded as undelivered (`undelivered_*`); the applied report is left alone.
  An answer that ends the delivery without delivering it (`401`, `421`, `400`, `413`, `422`,
  `431`, anything else but `2xx`, `409`, `403`, `410`) is recorded the same way, not retried.
  A `410` degrades the rule action only: the agent holds that delivery and applies it when
  the action is registered again.
- `EffectDelivery` row per attempt.

### `effector.verify(agent_id)`

Sends `effector.verify` to `{base_url}/v1/webhook`, expects the challenge back. On success:
status `ready`, `verified_kid`. Retries with backoff; also enqueued from registration and
heartbeat while `pending-verify`.

## Agent-facing routes

All on the existing strict agent JWT middleware (as config sync), guarded by `agent:sync`.

| Route | Handler |
| --- | --- |
| `PUT /api/agent/instances/{instanceId}/effector` | Validate body (grammar, schemes, value patterns compile as RE2, rule kinds, `on-clear`, unique names); compare normalized `base-url`; upsert `AgentInstance` (failing with `409` at the instance cap) and `AgentEffectorInstance`; replace its `EffectorAction` rows; re-check rule actions → `ok`/`degraded`; enqueue `effector.verify` if needed. Returns `{revision, delivery-keys}` |
| `GET /api/agent/effects` | Held effects of the calling agent, paged (`cursor`), documents built now |
| `GET /api/agent/effects/{id}` | One effect |
| `PUT /api/agent/effects/{id}/status` | `409` on lower generation; merge `refs`; replace `links` if present; update `held` (drop finished/cleared/occurred once applied) |
| `POST /api/agent/heartbeat` | Existing handler: if the request is agent-authenticated and has `effector`, record the instance's heartbeat, re-check rule actions, enqueue `effector.verify` if needed, answer `201` with `{"effector": {"delivery_keys": […]}}`. An older agent's `held_digest` is ignored; there's no `resync` (agents fetch at startup only) |

## User and admin routes

| Route | Guard |
| --- | --- |
| `PUT`, `GET /api/admin/agents/{id}/effector` | `admin:manage` / `agent:read` |
| `GET /api/effector-actions` | `rule:read` |
| `GET /api/rules/sources` | `rule:read` |
| `POST /api/rules/preview` | `rule:read` |
| `GET` (paginated: `page`, `limit`), `POST /api/rules`; `GET`, `PUT`, `DELETE /api/rules/{id}`; `PUT /api/rules/{id}/enabled` | `rule:read` / `rule:create` / `rule:update` / `rule:delete` |
| `POST /api/rules/{id}/actions`; `GET`, `PUT`, `DELETE /api/rules/{id}/actions/{actionId}` | `rule:update` |
| `GET /api/rules/{id}/effects` (paginated: `page`, `limit`), `GET /api/effects/{id}`, `…/history`, `…/deliveries` | `rule:read` |
| `POST /api/effects/{id}/redeliver` | `rule:update` |

Create and update also require type-level `read` on the source's authz resource (`evidence`).
Responses use `GenericDataResponse[T]`, kebab-case JSON. Label maps and subject documents are
returned as-is. Every handler gets swag annotations; run `make swag`.

`DELETE /api/admin/agents/{id}`: answer `409` with the rules using the agent unless
`?confirm=delete-rules`; then delete those rules (clearing their other effects first). The
delete locks the agent's row first and lists its rules in the same transaction; a rule or
rule action save that sets an agent share-locks that row in its own transaction (before the
rule's rows) and fails `422` if the agent is gone, so no rule is left on a deleted agent. A
deactivated agent can still be saved by its ID, as validation accepts it.

A rule or rule action save locks the rule's row in its transaction (after the agents, before
the rule's actions) and judges the change against the rule as it is then, not as the route
loaded it: a save that waited for the rule's delete answers `404` and writes nothing, and one
that waited for an enable applies its change to effects as on an enabled rule.

## Authz

- `internal/authz/pdp.go`: resource `rule` with actions `read`, `create`, `update`, `delete`.
- `internal/authz/manifest.yaml`: the resource and actions; `manifest_test.go` passes.
- Default Cedar policies: admins get `rule:*`.

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `CCF_EFFECTOR_SIGNING_KEY` | — | Ed25519 private key file. Effectors are disabled without it |
| `CCF_EFFECTOR_SIGNING_KEY_NEXT` | — | Next key during rotation |
| `CCF_EFFECTOR_ALLOW_INSECURE_WEBHOOKS` | `false` | Allow `http` base URLs (local dev) |
| `CCF_EFFECTOR_CEL_COST_LIMIT` | `100000` | |
| `CCF_EFFECTOR_DELIVERY_TIMEOUT` | `10s` | |

All listed in `.env.example`.

## Testing

- Unit: target grammar (table tests from the doc's examples), URL normalisation, CEL compile
  and evaluate with error cases, effect state machine (per-subject entry, `for`/`delay`,
  repeat reset, `finished`, clear, disable), refs merge, signer against a Standard Webhooks
  verifier.
- Integration (`//go:build integration`): ingest evidence → outbox → evaluation → effect →
  delivery to an `httptest` server that verifies the signature, status report → held set,
  evidence passes → clear. Registration and verify. Heartbeat delivery keys. Permanent refusals and re-sends recorded as
  undelivered. Retention prune.
- `go vet -tags integration ./...` after shared helper changes.

## PRs

One stack in the `gusfcarvalho/api` fork, never merged
([implementation order](implementation-order.md)). The contracts come first, because the
agent's stack depends on them through a `replace` to this stack's top commit.

Contracts:

1. `pkg/effector/targets`: grammar, identity, URL normalisation.
2. `pkg/agentconfig`: `effector` block, plugin `type`, `actions`, validation, classification,
   `overridable_action_config_flags`, placeholder resolution in action config.
3. `sdk`: effector client (register, list effects, report status) and heartbeat with response.

Engine and routes:

4. Docs: the design and these LLDs under `docs/effectors/`.
5. Models, migrations, config, authz resource.
6. Outbox: producer in evidence create, dispatcher, prune.
7. CEL environment, evidence subject builder, `GET /api/rules/sources`.
8. Rules and rule actions routes, validation, preview, `RuleError`.
9. Effect state machine, timers, backfill, history.
10. Signing, verification, delivery job.
11. Agent routes: registration, effects, status, heartbeat extension.
12. Admin routes: agent effector, delete with confirm, redeliver, retention job.
