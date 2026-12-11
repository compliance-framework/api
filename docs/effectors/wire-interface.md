# Wire interface

The protocol between the API and effectors, in both directions. An effector is a CCF agent
running effector plugins, so this is what the **agent** implements; plugins never see it (they
see the [effector interface](effector-interface.md)).

```mermaid
flowchart LR
  API["CCF API"] -->|"webhooks: effector.verify,<br/>effect.apply, effect.clear"| EF["Agent (effector plugins)"]
  EF -->|"REST: token, registration, heartbeat,<br/>effects list, status, observations, context"| API
```

- **API → agent:** signed webhooks that tell the agent something changed. Each carries a
  whole document, so no follow-up call is needed.
- **Agent → API:** REST calls with the agent's JWT, to register, report and pull. They sit
  under `/api/agent/`, next to the agent's existing routes (heartbeat, config sync).

All bodies are JSON with kebab-case keys, except the heartbeat's effector block, which follows
the heartbeat's snake_case. Which messages carry the `ccf-effector-protocol: 1` header, and who
reads it, is under [versioning](#versioning).

## Authentication

Effectors are agents, so they use the agent token they already have. The exchange is unchanged:

```http
POST /api/auth/agent/token
content-type: application/x-www-form-urlencoded

client_id=…&client_secret=…
```

The JWT identifies the agent. Effector routes accept agent JWTs only (never a user token or
an anonymous caller, even with public agent endpoints on). The effects routes additionally
require the instance to have registered effector actions. An agent only sees and reports on
effects for its own actions.

## Registration

```mermaid
sequenceDiagram
  autonumber
  actor Admin
  participant API as CCF API
  participant EF as Agent

  Admin->>API: PUT /api/admin/agents/{id}/effector {base-url}
  Note over API: status = pending-verify (no instance yet)
  Note over EF: Agent starts, already authenticated<br/>(existing agent token)
  EF->>API: PUT /api/agent/instances/{instanceId}/effector
  API->>API: base URL matches? upsert the instance, store its actions
  API-->>EF: 200 {revision, delivery-keys}
  API->>EF: effector.verify {challenge} (to base-url + /v1/webhook)
  EF-->>API: 200 {challenge}
  API->>API: agent effector status = ready
  EF->>API: GET /api/agent/effects (all pages, at startup only)
  loop every heartbeat interval
    EF->>API: POST /api/agent/heartbeat (effector block)
    API-->>EF: 201 {effector: {delivery_keys}}
  end
```

v1 assumes **one replica** per agent with effector plugins
([multiple instances](effector-interface.md#multiple-instances)).

### The base URL belongs to the agent, and the admin sets it

The address deliveries go to is a property of the **agent**, set by an admin, not by whichever
instance registers first or last. It's a **base URL**; the agent serves fixed paths under it:

| Path | Used for |
| --- | --- |
| `{base-url}/v1/webhook` | Deliveries from the API (`effector.verify`, `effect.apply`, `effect.clear`) |
| `{base-url}/ext/{plugin}/…` | Provider webhooks routed to a plugin |
| `{base-url}/healthz`, `{base-url}/readyz` | Health and readiness ([plugin runtime](plugin-runtime.md#the-listener)) |

- `PUT /api/admin/agents/{id}/effector` with `{"base-url": "https://…"}` sets it (`https`
  only, unless the API runs with `CCF_EFFECTOR_ALLOW_INSECURE_WEBHOOKS=true`). The admin can
  set it before any agent is deployed. Changing it resets the agent to `pending-verify`.
- An instance registration carries its `public_url` as `base-url`. The two are compared after
  normalisation: scheme and host lowercased, default port (`:443`, `:80`) removed, trailing
  slash removed, no query or fragment allowed. A different URL, or none set by the admin yet,
  gets `409`. The instance's actions are stored anyway (so the admin sees them), but nothing
  is delivered until the URL is set and verified.

So a leaked agent key can register a fake instance, but it can't redirect deliveries: only an
admin can change where they go.

### `effector.verify`

Verification is **per agent**, and needs a running agent to answer it. The API sends a
challenge to `{base-url}/v1/webhook` when an instance registers with a matching URL while the
agent is `pending-verify` (the URL was just set or changed, or a new signing key came into
use). Until it's answered, the API retries with backoff after each later registration or
heartbeat. The agent is already authenticated by then: it uses its existing agent token, so
there's no extra login step for effectors.

```json
{ "type": "effector.verify", "agent-id": "5d0c…", "challenge": "q8Xc…" }
```

The agent answers `200 {"challenge": "q8Xc…"}`. Until it does, the agent's effector status is
`pending-verify` and nothing is delivered. Instance health is separate and unchanged: an
instance is fresh or stale by the API's existing `InstanceStaleAfter` setting.

### `PUT /api/agent/instances/{instanceId}/effector`

`instanceId` is the agent's existing instance ID. An instance registers when it starts with at
least one effector plugin enabled, and again after every applied configuration change.
Registration is idempotent: the same body returns the same revision.

Registration **upserts the instance's `AgentInstance` row**. Today that row is only created by
heartbeats that carry a `config_digest`, which an agent with `remote_config.mode: off` never
sends (`internal/service/relational/agentcfg/service.go`). An effector must have an instance
row whatever its remote config mode. At the per-agent instance cap, registration fails with
`409` and a reason, instead of silently not creating the row as heartbeats do today.

```json
{
  "version": "1.9.0",
  "base-url": "https://agent-platform.acme.internal",
  "plugins": [
    { "name": "github-checks", "version": "1.0.0", "digest": "sha256:9f2c…" },
    { "name": "slack", "version": "1.0.0", "digest": "sha256:41ab…" }
  ],
  "actions": [
    {
      "name": "block-prs",
      "description": "Required check that fails while the rule is active",
      "plugin": "github-checks",
      "effect": "block",
      "rule-kinds": ["state"],
      "targets": { "include": ["github-repo:github.com/acme/*"], "exclude": [] },
      "target-schemes": [
        {
          "name": "github-repo",
          "value-pattern": "^github\\.com/[^/]+/[^/]+$",
          "description": "Repository as host/owner/name",
          "example": "github.com/acme/repo-1"
        }
      ],
      "on-clear": "revert",
      "publish-targets": false,
      "supports-exceptions": true,
      "observations": [{ "type": "change-claims-remediation", "kind": "exception-request" }]
    },
    {
      "name": "notify-platform",
      "description": "Short alert to platform channels",
      "plugin": "slack",
      "effect": "notify",
      "rule-kinds": ["state", "event"],
      "targets": { "include": ["slack-channel:#platform", "slack-channel:#platform-*"], "exclude": ["slack-channel:#platform-exec"] },
      "target-schemes": [
        { "name": "slack-channel", "value-pattern": "^#[a-z0-9_-]+$", "description": "Channel name", "example": "#platform" }
      ],
      "on-clear": "resolve",
      "publish-targets": true,
      "supports-exceptions": false,
      "observations": [],
      "params": {
        "schema": { "type": "object", "properties": { "layout": { "type": "string", "enum": ["short", "detailed"], "default": "detailed" } } },
        "defaults": { "layout": "short" },
        "locked": ["layout"]
      }
    }
  ]
}
```

`actions` are the effector actions from the agent's config
([effector interface](effector-interface.md#effector-actions)), already validated by their
plugins. Their `config` is never sent here: the API only learns what an action is and where it
may act (the agent's config report, when enabled, carries the masked config separately).
Target patterns follow the [target pattern grammar](effector-interface.md#target-pattern-grammar).

| Response | Meaning |
| --- | --- |
| `200` | `{revision, delivery-keys: [{kid, alg: "Ed25519", public-key, status: current \| next}]}` |
| `400` | Malformed body, or a NUL character in an action other than in a `description` (its identifiers, patterns, `params.schema`, `params.defaults` or `params.locked`): Postgres can't store one. The field errors name the path, e.g. `actions[0].params.defaults.layout`. A NUL in `version` or a `description` is dropped, and invalid UTF-8 or an unpaired surrogate escape (`\ud800`) in `params.schema` is stored as U+FFFD |
| `409` | `base-url` differs from the agent's, the admin hasn't set one yet, or the agent is at its instance cap |
| `422` | A malformed effect label, an empty or unknown rule kind (only `state`, `event`), an `on-clear` other than `revert`, `resolve`, `none`, a duplicate action name, a malformed target pattern, a target pattern using a scheme not in `target-schemes`, an invalid `value-pattern`, a `params.schema` outside the [supported subset](action-parameters.md#the-parameter-schema), `params.defaults` that don't match it |
| `403` | The agent is disabled |
| `401` | The agent was deleted, as for any request of a deleted agent. A registration racing the agent's delete either completes first (the delete then removes it) or fails this way, storing nothing |

### The agent's actions

The agent's actions are the ones its fresh instance last registered. A rule action is
`degraded` when no fresh instance of the agent registers its action. A delivery that reaches
an agent without the action gets `410`, and the rule action turns `degraded`. The agent holds
that delivery and applies it when a config change registers the action again, so it isn't
recorded as undelivered.

### Heartbeat

The existing `POST /api/agent/heartbeat` gets an `effector` block in its request, and, for the
first time, a response body. Both use the heartbeat's existing conventions (snake_case, the
instance ID as a UUID). The block is only honored on heartbeats authenticated with an agent
JWT; an anonymous heartbeat (public agent endpoints on) never carries effector state.

```json
{
  "effector": {
    "registration_revision": 3
  }
}
```

- The block records the instance's heartbeat (a fresh instance keeps its rule actions `ok`),
  and sends `effector.verify` again while the agent is `pending-verify` or was verified with
  a signing key that is no longer current.
- The response, `201` with a body for agents that send an `effector` block, carries the
  signing keys: `{"effector": {"delivery_keys": [{kid, alg, public_key, status}]}}`.
- The heartbeat doesn't compare what the agent holds. The agent fetches its effects at
  startup only, and missed deliveries are the API's to recover
  ([recovery](#recovery)). A `held_digest` that older agents send is ignored, and the
  response has no `resync`, so an older agent that reads it gets `false`. The SDK has
  neither field.

Agents that don't send an `effector` block still get `201` with no body. The SDK's `Create`
discards the response (`sdk/heartbeat.go`); a separate method returns it, so older agents
build unchanged.

### What the agent holds

`GET /api/agent/effects` returns **effects**, not rules, and not a log of events. Each effect
is the current desired state of one rule action on one target: the agent doesn't need the
rules, only what they currently want done. What caused each effect is inside it:

- `trigger.subjects`: the subjects that currently make it hold (for example the failing
  evidence streams), each with the document the rule saw.
- `trigger.event`: for an event rule, the event that fired it.
- `transition` and `generation`: the latest change, not every change.

It isn't a job queue: a state effect that changed three times while an agent was down comes
back once, at its latest generation. Event effects are the closest thing to jobs (one per
occurrence, held until the agent reports a final status). The full history of every effect
(every generation, delivery and status) stays in the API, for people to read.

The set an agent holds, and that `GET /api/agent/effects` returns, is bounded:

| Effect | Held while |
| --- | --- |
| State effect, active | It's active |
| State effect, finished | Until the agent reports the `finished` delivery (or a later `updated` while finished) as applied. Then it's dropped; the API still keeps it until it clears |
| State effect, inactive | Until the agent reports its `cleared` (or `disabled`, `removed`) as applied. Then it's dropped from the set. An effect a subject matches again inside `for` or `delay` is still inactive to the agent (the API's `pending`, no new generation): the same report drops it |
| Event effect (`occurred`) | Until the agent reports a final status (`applied`, `failed`, `dismissed`). Then it's dropped |

A target with no effect is **inactive**. Plugins must treat it that way (for example, a
blocking plugin posts a passing check on a target it has no effect for), so the set doesn't
grow with every target that was ever matched. History stays in the API.

## Webhooks (API → effector)

| Event | Sent when | Body |
| --- | --- | --- |
| `effector.verify` | The admin set or changed the agent's URL, or a new signing key came into use | challenge |
| `effect.apply` | A state effect turned active, changed while active, reached its `repeat` interval, ran out of repeats (`finished`), or was redelivered; an event effect occurred | effect document |
| `effect.clear` | A state effect turned inactive, its rule was disabled, or its action or rule was deleted | effect document |

There's no resync: the agent fetches its effects at startup only, and the API recovers
deliveries that didn't arrive ([recovery](#recovery)).

### Headers and signing

[Standard Webhooks](https://www.standardwebhooks.com/) with asymmetric signatures:

```http
POST https://agent-platform.acme.internal/v1/webhook
webhook-id: dlv_01JDX7K9Q2
webhook-timestamp: 1764500000
webhook-signature: v1a,MEUCIQD…
ccf-effector-protocol: 1
content-type: application/json
```

- `v1a` is Ed25519 over `{webhook-id}.{webhook-timestamp}.{body}`.
- **One key pair for the whole API**, not one per agent. The private key is a file named by
  `CCF_EFFECTOR_SIGNING_KEY`. Agents only ever receive public keys, in registration
  (`delivery-keys`) and heartbeat (`delivery_keys`) responses, each identified by `kid` (a
  hash of the public key).
- **Rotation:** the operator configures the next key as `CCF_EFFECTOR_SIGNING_KEY_NEXT`. The
  API then publishes it as `next` while still signing with the current one, so every agent
  learns it within a heartbeat. When the operator promotes it (it becomes
  `CCF_EFFECTOR_SIGNING_KEY`), the API signs with it, re-verifies each agent's URL, and keeps
  publishing the old public key as accepted for an overlap period.
- **Every body names its recipient** in `agent-id`, the agent's ID, inside the signed bytes.
  All agents trust the same key, so a signature alone doesn't say which agent a delivery is
  for: without `agent-id`, a delivery captured at one agent would verify at another.
- The agent rejects timestamps more than 5 minutes off, `webhook-id`s it has seen, and a body
  whose `agent-id` isn't its own (`421 wrong-recipient`).

### The effect document

```json
{
  "type": "effect.apply",
  "agent-id": "5d0c…",
  "effect": {
    "id": "eff_7f3c",
    "generation": 42,
    "transition": "activated",
    "state": "active",
    "active-since": "2026-11-30T09:12:00Z",
    "rule": { "id": "rul_19a2", "name": "Repos keep branch protection", "kind": "state" },
    "action": {
      "rule-action-id": "act_55d1",
      "effector-action": "apply-branch-baseline",
      "effect": "remediate-apply",
      "params": {}
    },
    "target": {
      "identity": "github-repo:github.com/acme/repo-1",
      "scheme": "github-repo",
      "value": "github.com/acme/repo-1"
    },
    "trigger": {
      "source": "evidence",
      "subjects": [
        {
          "id": "4d1a…",
          "title": "Branch protection on main",
          "matched-since": "2026-11-30T08:40:00Z",
          "entered-at": "2026-11-30T09:12:00Z",
          "url": "https://ccf.acme/evidence/history/4d1a…",
          "document": { "status": "not-satisfied", "labels": { "team": "platform" } }
        }
      ],
      "changes": { "entered": ["4d1a…"], "left": [] },
      "event": null
    },
    "exceptions": [],
    "applied": {
      "generation": 41,
      "status": "applied",
      "links": [{ "rel": "settings", "href": "https://github.com/acme/repo-1/settings/branches", "title": "Branch protection" }],
      "refs": { "changed-fields": ["required-reviews"] }
    },
    "links": { "ui": "https://ccf.acme/admin/rules/rul_19a2/effects/eff_7f3c" }
  }
}
```

| Field | Notes |
| --- | --- |
| `transition` | `activated`, `updated`, `repeated` (the rule action's `repeat` elapsed; `repeat-count` says which), `finished` (the last repeat: `repeat-count` = `max_repeats`; or the API gave up retrying a failed delivery. No more repeats until the condition changes or the action's repeats are raised; after giving up, also once a `redelivered` generation is reported `applied` or `waiting`. Not sent while a `dismissed` report has stopped the repeats), `redelivered` (apply the same content again: an admin asked, or the API is retrying a delivery whose last report was `failed` or never arrived, when a repeat was due; retries back off, `min(repeat × 2^(n-1), max(repeat, 1h))`, and after `max(max_repeats, 3)` in a row the API stops and delivers `finished` instead. A `waiting` result is never retried, a `dismissed` one is neither retried nor repeated (the next due repeat delivers nothing, and no further repeats or retries go out until the condition clears and fires again; real changes and human actions are still delivered, see [`dismissed`](#status)), and `in-progress` is waited on for `max(repeat, 1h)` after the report, then retried as if `failed`. [Repeats count applied deliveries](user-interface.md#repeats-count-applied-deliveries)), `cleared`, `disabled` (the rule was disabled), `removed` (action, rule or agent deleted), `occurred` (event rule) |
| `state` | `active`, `finished`, `inactive`, `occurred` |
| `trigger.subjects` | What caused this effect, for this target, now. For state rules, every subject that has entered it. Each has its `id`, `matched-since` (when it started matching), `entered-at` (when it counted, after `for` and `delay`), `url` (evidence subjects: the stream's history page in the UI, `/evidence/history/{id}`, since `id` is the stream UUID and not an evidence record id), and `document`, the subject document the rule's expressions were evaluated against (the source's schema, kebab-case) |
| `trigger.changes` | State rules: the subject IDs that `entered` or `left` since the latest generation the agent reported acting on (`applied`, `waiting` or `dismissed`) since the effect last activated, or since that activation when it reported acting on none of its generations. A later `in-progress`, `failed` or `unknown` report doesn't move that start, so the changes of a delivery that failed are sent again; a new activation doesn't carry the changes of the one before. A generation the agent already acted on carries its own changes. Generations older than the 24h of history kept no longer contribute. Not only this generation's: `updated` deliveries are coalesced and a newer generation supersedes an older one, here and in the agent, so a plugin sees the changes of generations it never got. `entered` lists only subjects in `trigger.subjects`, `left` none of them; a subject that left and entered again in between is in `entered`, one that entered and left is in `left` (a plugin may not have seen it). Lets a plugin act per subject (edit one message, resolve another) |
| `trigger.event` | Event rules only: `{type, occurred-at, document}`, where `document` is the event document the rule's `if` saw |
| `exceptions` | Accepted exceptions: `{kind, ref, expires, risk-id?, poam-id?}` |
| `applied` | What the agent last reported for this effect: generation, status, `links` and `refs`. The API is the only store of plugin state, so this is how a plugin gets its refs (a message ID, a check run ID) back after a restart |
| `target` | `identity` as the rule produced it, split into `scheme` and `value` |
| `action.effector-action` | The effector action to run. The effector looks up its plugin and config locally; neither is in the document |
| `action.params` | The rule action's parameters, only what the rule set. The agent merges them with the schema and operator defaults and applies the operator's locks ([action parameters](action-parameters.md#how-parameters-reach-the-plugin)) |

The document is self-contained so the effector can act without calling back. A plugin that
needs more detail than the document carries calls the context route.

The API **builds the document when it sends it**, not when the generation is created, so
`applied` always carries the latest status, links and refs the agent reported, even for a
generation created before that report arrived.

### Responses and retries

| Effector response | API does |
| --- | --- |
| `2xx` | Delivered. The result comes later through the status route |
| `409` | The effector already has a higher generation for this effect: delivered, nothing to do |
| `429`, `5xx`, timeout (10s), transport error | Retry with exponential backoff and jitter for up to 24h; then recorded as undelivered, and the agent's effector turns `failing` |
| `401` | Signature rejected: the agent can't take any delivery. Recorded as undelivered, with the agent's answer, no retries; the agent's effector turns `failing` |
| `421` | The delivery names another agent (`wrong-recipient`): the agent's URL reaches the wrong agent, so no delivery to it can succeed. Recorded as undelivered, with the agent's answer, no retries; the agent's effector turns `failing`, like a `401` |
| `400`, `413`, `422`, `431` | The agent can't take this delivery: a malformed body or another `ccf-effector-protocol` (`400`), a body over its 10 MiB cap (`413`), an unknown event type (`422`), headers too large (`431`). Recorded as undelivered, with the agent's answer, no retries. The agent's status doesn't change |
| `410` | The agent doesn't have the effector action: the rule action turns `degraded`, no retries. Not recorded as undelivered: the agent holds the delivery and applies it (and reports it) when a config change registers the action again, which also turns the rule action `ok` |
| `403` | The agent refused the target (`target-not-allowed`, `target-value-invalid`, `target-mismatch`): recorded as an error of the rule action for the effect's subjects, no retries. The agent's status doesn't change. `target-mismatch` means `target.scheme` or `target.value` disagrees with `target.identity`: the agent's allowlist checks the identity while plugins act on scheme and value, so it refuses the pair. The API always builds them from one identity, so only a document built by something else (or a faulty API) gets it |
| Anything else (`3xx`, since redirects aren't followed; `404`, `405`, any other `4xx`) | Recorded as undelivered, with the agent's answer, no retries. The agent's status doesn't change |

- The agent applies at most one generation per effect at a time, and drops a generation
  older than one it already holds, so the newest always wins
  ([plugin runtime](plugin-runtime.md#concurrency-and-ordering)).
- The API sends only an effect's latest generation: a delivery whose generation was superseded
  before it went out is dropped. `updated` generations are coalesced per effect: the first is
  sent `CCF_EFFECTOR_UPDATE_DEBOUNCE` (2s) after it was created, as the effect's latest
  generation, so a burst of subjects entering or leaving is one delivery. Every other
  transition is sent at once. `trigger.changes` covers the generations in between.
- At least once: the same generation may arrive twice. The effector deduplicates by
  `webhook-id` and generation.

### Recovery

The agent fetches its effects at startup only. After that it learns of changes only through
deliveries, so recovering one that didn't arrive is the API's job:

1. **Retries.** A transport error, timeout, `429` or `5xx` is retried for up to 24h. A
   delivery to an agent whose effector isn't verified (`not-set`, `pending-verify`) waits for
   the same 24h; a `failing` agent still gets deliveries.
2. **Recorded failures.** Every answer that ends a delivery without delivering it records the
   generation as undelivered: the effect shows `delivery-failed`, with why (the agent's
   answer, bounded, or that the API gave up). That is the 24h give-up, and every answer
   except `2xx`, `409`, `403`, `410`, `429` and `5xx`: `401`, `421`, `400`, `413`, `422`,
   `431`, and anything else. It's not a report: the effect's `applied` block stays what the
   agent last reported. The agent's report of that generation, or a later successful
   delivery, clears it.
   - Handled otherwise: `409` counts as delivered; `403` is recorded against the rule action
     (its target), not the effect, since re-sending it to the same target can't succeed;
     `410` degrades the rule action, and the agent holds the delivery and applies it when
     the action is registered again.
   - The agent turns `failing` on the give-up, `401` and `421`, which affect every delivery
     to it, and turns `ready` again on its next successful delivery.
3. **Re-send** (`POST /api/effects/{id}/redeliver`), by a person who sees the failure:
   - When the effect's latest generation is undelivered, it sends **that generation** again,
     whatever the effect's state, so a lost `cleared` can be re-sent too. No new generation:
     the agent never accepted it, so it isn't a duplicate. If the agent fetched it at a
     restart meanwhile, it already holds that generation and doesn't apply it twice, which
     is harmless.
   - Otherwise, for an active or finished effect, it creates a new generation with transition
     `redelivered` and the same content, so the plugin applies it again: the same generation
     would be dropped as already applied. Any other effect answers `409`.
4. **Restart.** An agent that starts fetches every effect it holds and applies those whose
   `applied.generation` is behind their `generation`.

## Effector → API

All routes take the agent's JWT. An agent only sees and reports on effects it owns.

| Route | Purpose |
| --- | --- |
| `PUT /api/agent/instances/{instanceId}/effector` | Register ([above](#registration)) |
| `POST /api/agent/heartbeat` | Heartbeat ([above](#heartbeat)) |
| `GET /api/agent/effects?plugin=&state=&cursor=` | Page through the **held** set of owned effects ([What the agent holds](#what-the-agent-holds)): active, finished until applied, cleared until applied. Same document as webhooks. `state` filters by the state the documents show (`active`, `finished`, `inactive`, `occurred`; `inactive` includes effects pending again); any other value, or a `plugin` that isn't printable UTF-8, is a 422 |
| `PUT /api/agent/instances/{instanceId}/targets` | Publish listed targets for actions with `publish-targets` ([below](#published-targets)) |
| `GET /api/agent/effects/{effectId}` | One effect, current generation |
| `PUT /api/agent/effects/{effectId}/status` | Report applied state |
| `POST /api/agent/effects/{effectId}/observations` | Report something for a human or the API to decide |
| `GET /api/agent/effects/{effectId}/context` | Extra detail for the effect's subjects |

### Status

```json
{
  "generation": 42,
  "status": "waiting",
  "message": "Pull request opened; waiting for review and merge",
  "links": [
    { "rel": "pull-request", "href": "https://github.com/acme/infra/pull/91", "title": "Fix bucket encryption (acme/infra#91)" },
    { "rel": "repository", "href": "https://github.com/acme/infra", "title": "acme/infra" }
  ],
  "refs": { "pr-number": 91 },
  "observed-at": "2026-11-30T09:12:04Z"
}
```

| `status` | Meaning |
| --- | --- |
| `in-progress` | The plugin is still working on it (writing a change, calling the provider). For an action with `repeat`, the API waits for the next report up to `max(repeat, 1h)` after this one, then treats the effect as `failed` and retries it |
| `waiting` | The plugin is done; the result now waits for a person in the provider (a pull request to review and merge, a change to approve, a ticket to pick up). The effect stays active until the trigger stops holding, for example when the next collection sees the merged change applied |
| `applied` | The provider reflects this generation |
| `failed` | Couldn't apply. `message` says why; the agent retries according to its own policy. For an action with `repeat`, the API also retries it as `redelivered` when the next repeat is due (see `transition` above) |
| `dismissed` | A human rejected the result in the provider (closed the pull request). Not retried, and not a repeat: for an action with `repeat`, the next due repeat delivers nothing (no `finished`, no new generation), and the API sends no further repeats or retries for that instance until the condition clears and fires again. The effect stays `active` (or `finished`) and its `dismissed` status stays visible. The API still delivers real changes and explicit human actions: `updated` when a subject enters or leaves (`activated` when one enters a finished effect; an entering subject also resumes the repeats), a person's Redeliver, and the `redelivered` a params change sends. Once such a delivery is reported, its status replaces `dismissed` |

A plugin can move an effect from `in-progress` to `waiting` to `applied` (or `dismissed`) within
one generation. What each report does to the stored values:

| Field | On each report |
| --- | --- |
| `status`, `message` | Replaced |
| `refs` | **Merged key by key**: keys in the report overwrite stored ones, keys it doesn't mention are kept, and a key set to `null` is removed. A report without `refs` keeps them all, so a later `in-progress` doesn't wipe a stored message ID |
| `links` | Replaced when the report has `links`; kept when it doesn't |
| `observed-at` | When the plugin saw this status, by the agent's clock; shown as the effect's applied-at. Optional: without it, applied-at is the time of the report. Stored in UTC; outside the years 1 to 9999 in UTC (an offset can push `9999-12-31T23:59:59-01:00` there) it's a 400. More than 5 minutes ahead of the API's clock it's ignored, as clock skew |

Refs and links survive across generations too, until the plugin changes them.

**`links`** are for people: where to see what the plugin did. Each has a `rel` (a short kind,
such as `message`, `pull-request`, `repository`, `settings`, `ticket`), an `href` and a
`title`. The effect view shows them as clickable links, without CCF knowing anything about the
plugin. They're kept with the effect and sent back in its `applied` block, like `refs`.
**`refs`** stay for the plugin's own state (IDs it needs later) and aren't shown as links.
`href` must be `https` and each link needs a `rel`. A link that breaks either rule is dropped
and the rest of the report is kept: the stored `message` ends with "dropped N invalid links",
so one bad link doesn't cost the effect its status.

`409` if `generation` is lower than one already reported. `404` if the effector doesn't own
the effect. `400` if `refs` hold a NUL character (Postgres can't store one in jsonb); a NUL in
`message` or in a link's `rel` or `title` is dropped, so the status is still recorded.

### Published targets

For effector actions with `publish-targets: true`
([effector interface](effector-interface.md#published-targets)). The body replaces what the
API stored for those actions:

```json
{
  "listed-at": "2026-11-30T09:00:00Z",
  "actions": [
    {
      "name": "notify-platform",
      "truncated": false,
      "targets": [
        { "identity": "slack-channel:#platform", "label": "platform (412 members)" },
        { "identity": "slack-channel:#platform-alerts", "label": "platform-alerts (38 members)" }
      ]
    }
  ]
}
```

`422` if an action isn't registered, doesn't have `publish-targets`, or lists an identity
outside its `targets` patterns. `413` above the size limit.

### Observations

An observation is something the plugin saw that a person should decide on. The API only
understands its **kind**. The **type** is the plugin's own label, shown to people.

| `kind` | Meaning | Possible decisions |
| --- | --- | --- |
| `exception-request` | The plugin asks for an exception for `ref` (an identifier in the provider) | Accept (adds an exception to the effect, with an expiry), reject |
| `dismissed` | A human rejected the plugin's result in the provider | Acknowledge, open a risk |
| `notice` | Something worth recording, nothing to change | Acknowledge, open a risk |

```json
{
  "kind": "exception-request",
  "type": "change-claims-remediation",
  "generation": 42,
  "ref": "acme/repo-1#91",
  "summary": "Change says it remediates POAM-123",
  "data": { "claims": ["poam:2b7e…"] },
  "observed-at": "2026-11-30T10:01:00Z"
}
```

Effector actions declare the observation types they may send, with their kind, at
registration. Unknown types get `422`. Decisions are made by people in the API
([user interface](user-interface.md#exceptions-and-decisions)). An accepted
`exception-request` adds `{ref, expires, …}` to the effect's `exceptions`, and a new
generation is delivered. What the plugin does with an exception is up to the plugin.

### Context

`GET /api/agent/effects/{effectId}/context` returns, for the effect's **current
subjects only**: the evidence (including the policy output and the input digest), the
controls linked to it with their statement text, and any linked risks or POA&M items. It's
paginated, with a size limit per subject. An effector can't use it to read anything outside
its own effects.

## Versioning

- `ccf-effector-protocol: 1` is sent:
  - by the API on every delivery, and on the responses of the agent's effector routes
    (registration, effects, status);
  - by the agent on its requests to those routes (the SDK's effector client), but not on its
    heartbeat, and on its answers to deliveries.
- The API never reads it. The agent refuses a delivery whose header has another value with
  `400 unsupported-protocol`; a delivery without it is accepted.
- Additive changes (new fields, new event types) keep version 1. Effectors must ignore
  unknown fields and answer `422` to unknown event types.
- A breaking change gets version 2, and how the two sides agree on it is designed then:
  nothing negotiates a version today.

## Decisions

1. **Webhooks only.** No pull mode for deliveries: the API has to reach the agent's URL.
2. **The agent caps a delivery at 10 MiB** and answers a larger one `413 too-large`, which the
   API records as undelivered. The API doesn't cap documents: they carry every current
   subject. Revisit if sizes become a problem in practice.
3. **Own signing key.** Deliveries are signed with a dedicated Ed25519 key pair, one for the
   whole API, not the API's JWT signing key and not one per agent.
4. **One replica in v1.** No change feed, no "as of a token" digest, no retryable `410`;
   multiple instances wait for leader election in v2.

## Open questions

None at the moment.
