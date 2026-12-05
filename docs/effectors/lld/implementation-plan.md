# Implementation plan (upstream)

The phase 1 + 1b proof of concept is done and stopped. This plan turns it into reviewed PRs on
the `compliance-framework` repositories. The PoC code is the reference implementation:
`gusfcarvalho/{api,agent,ui}` and `effector-slack-notify` / `effector-github-settings` on
branch `effectors-phase1` (local clones in `~/repos/cs/ccf/effectors-poc/`). Port it, don't
redesign it, except where [PoC follow-ups](poc-followups.md) say to fix something.

## Rules for every PR

- **Under 1000 counted lines** (ccf-review `CORE-SIZE-001`: added + removed, tests included,
  generated files excluded: `docs/docs.go`, `docs/swagger.*`, `*.pb.go`, lock files).
- **Implementation and its tests in the same PR.** When one package can't be split below the
  limit without separating code from its tests, the PR takes the `size-exception` label and its
  body says why ("one package: X and its tests"). Exceptions planned below are marked **SE**.
- Each PR builds and passes the repo's gate on its own branch (`make reviewable` in api; the
  equivalent elsewhere). New code is unreachable until its route or config lands, so partial
  stacks are safe to merge in order.
- **lisa authors every PR as `ccf-lisa[bot]`** (App auth); no `gh stack rebase/sync/push` and
  no pushes under a personal login. `gh stack link` only, for the stack metadata. Each PR is
  reviewed with `/ccf-review:review`.
- Conventional commit titles; PR bodies link this plan and the LLD section they implement.

## PoC follow-ups folded in

| Follow-up | Done in |
| --- | --- |
| 4 (finished + left delivers `updated`), 5 (bind `CCF_EFFECTOR_*`) | Ported as-is (api effects, api config) |
| 6 (`params` in `agentconfig.Action`) | api `pkg/agentconfig` gets `Params`, accepted and classified in the overlay check; the agent drops the `config._params` workaround |
| 7 (lowercased config keys) | Plugin rule documented in the plugin contract: parameter names are lowercase snake_case; agent keeps keys as read |
| 8 (status report rejected whole on one bad link) | api drops invalid links from a report, keeps the status, and appends "dropped N invalid links" to the message |
| 2 (Slack posting by `#name`) | Not ported: the plugin resolves names (needs `channels:read`, `groups:read`, `im:write`) |
| 3 (stale refs: `channel_not_found`) | Slack plugin re-posts when the stored conversation is gone |
| 1 (GitHub collector `null` lists) | Separate fix PR on `plugin-github-repositories`, outside this plan's stacks |
| 9 (silent streams) | Decided: a stream expires when its latest evidence expires. api #627 (`status` `expired`, `reported_status`, an evaluation at `expires`) |
| 10–11 (per-subject repeats, generation churn) | Open questions, not implemented |
| `/admin/rules` effect link, finished + raised `max_repeats` (12) | Ported (link). Decided: raising repeats resumes finished effects, api #628 |

## Order and dependencies

```mermaid
flowchart LR
  A1["api stack 1<br/>docs + public packages + models"] --> A2["api stack 2<br/>engine + delivery"]
  A2 --> A3["api stack 3<br/>routes"]
  A3 --> RC1(["api rc tag"])
  RC1 --> B["agent stack"]
  B --> RC2(["agent rc tag"])
  RC2 --> P1["effector-slack-notify"]
  RC2 --> P2["effector-github-settings"]
  A3 --> C["ui stack"]
```

The agent imports `pkg/agentconfig`, `pkg/effector/*` and `sdk` from the api, so it needs an
api release candidate (cut by the `cut-prerelease` workflow, not by hand). Plugins need an
agent rc. The UI only needs the api routes merged. The api stacks are one GitHub stack built
in three lisa runs.

**Build everything before releasing (user, 2026-12-01).** The agent and plugin stacks don't wait for the rcs: their first PR adds `replace … => ../api` (and `../agent` for plugins), so a checkout of every repository side by side, each at its stack top, builds and runs end to end like the PoC. Their CI fails on module resolution until the release, which is accepted. Each of those stacks ends with one PR that removes the `replace` and requires the rc (api `v0.23.0-rc1`, agent `v0.10.0-rc1`), which goes green once the rc exists. Merging and releasing start only after that whole set is built and validated locally.

## api (one gh stack, ~30 PRs)

Counted lines are the PoC's (code + tests), rounded; lisa re-checks each PR.

### Stack 1: docs, public packages, models

| # | PR | Contents | ~Lines |
| --- | --- | --- | --- |
| 1 | `docs(effectors): design` | README, user-interface, triggers, events-and-states | SE (prose) ~1900 |
| 2 | `docs(effectors): interfaces` | wire-interface, effector-interface, plugin-runtime, action-parameters, plugins, security, operations | SE (prose) ~1500 |
| 3 | `docs(effectors): phase 1 LLDs` | lld/* (api, agent, ui, slack, github-settings, implementation order, this plan, PoC follow-ups) | SE (prose) ~1100 |
| 4 | `feat(effector): target identities and pattern grammar` | `pkg/effector/targets` + tests | ~690 |
| 5 | `feat(effector): params schema subset` | `pkg/effector/params` schema parsing, form hints + tests | ~650 |
| 6 | `feat(effector): params validation, locks and merge` | `pkg/effector/params` values, locks, merge + tests | ~500 |
| 7 | `feat(agentconfig): effector block and plugin types` | `pkg/agentconfig`: `type`, `effector` block, validation + tests | ~800 |
| 8a | `feat(agentconfig): effector actions and targets` (#599) | actions, targets, `overridable_action_config_flags`, action config env refs and redaction, overlay classification + tests | 995 |
| 8b | `feat(agentconfig): effector action params` (#600) | `params` (follow-up 6), accepted and classified in the overlay check + tests | 234 |
| 9 | `feat(sdk): effector types and client` | `sdk/types`, `sdk` effector client + tests | ~930 |
| 10 | `feat(effectors): models and migrations` | `internal/service/relational/effectors`, both AutoMigrate lists, `internal/tests` | ~660 |
| 11 | `feat(effectors): config and domain event outbox` | `internal/config` (bound env vars), `.env.example`, `internal/service/outbox`, `cmd` | ~380 |

### Stack 2: engine and delivery

As built (#605–#618); counted lines are the PRs'.

| # | PR | Contents | Lines |
| --- | --- | --- | --- |
| 12 | `feat(rules): CEL environment and compile checks` (#605) | evidence subject document, CEL env, cost limit, guard warnings, `Sources()` + tests | 918 |
| 13a | `feat(rules): evaluation, targets and errors` (#606) | subject documents from evidence, evaluate-subject, target checks, recorded evaluation errors + tests | 742 |
| 13b | `feat(rules): preview` (#607) | rule preview, bounded, writes nothing + tests | 348 |
| 14 | `feat(effects): effect document and signing` (#608) | document builder (incl. `action.params`, `/admin/rules` link), Standard Webhooks signer + tests | 782 |
| 15a | `feat(effects): engine jobs through the outbox` (#609) | tick and deliver job args, `Outcome` persisted to the outbox in the transaction and flushed after commit + tests | 364 |
| 15b | `feat(effects): state machine` (#610) | `machine.go`, the engine's evaluation and ticks + integration tests (activated/updated/repeated/finished/cleared, finished + left) | SE (one package: machine and tests) 1120 |
| 16a | `feat(effects): timers, backfill and prune` (#611) | backfill, now sweep, retention + tests | 555 |
| 16b | `feat(effects): rule and rule action changes` (#612) | rule lifecycle (apply, clear, redeliver) and backfill jobs + tests | 558 |
| 17a | `feat(effector): registration` (#613) | registration (actions, params, degraded rule actions) + tests | 895 |
| 17b | `feat(effector): base URL verification` (#614) | delivery client (no redirects), `effector.verify` + tests | 344 |
| 18 | `feat(effector): webhook delivery` (#615) | `effects.deliver`, retries, give-up + tests | 524 |
| 19 | `feat(effector): status reports and held set` (#616) | status merge (refs, links; follow-up 8), held set, heartbeat + tests | 634 |
| 20a | `feat(worker): effector job workers` (#617) | River workers and the scheduler, not registered + tests | 961 |
| 20b | `feat(worker): run the effector rule engine` (#618) | workers, queues and periodic jobs registered; evidence producers write the outbox + tests | 464 |

Stack 2 leaves to stack 3 what only the routes use: `ResolveAgent`, `ClearErrors`,
`SupportsKind`, duration parsing; the admin `SetBaseURL`, `View`, `RequestResync`,
`RulesUsingAgent`, `DeleteAgentEffector` and `CheckBaseURL`; `Jobs.EnqueueEffectDeliver`; the
worker accessors `EffectsEngine()` and `EffectorJobs()`; and the heartbeat handler's
`{"effector": {resync, delivery_keys}}` answer.

### Stack 3: routes

As built (#619–#626), then two decided follow-ups (#627, #628) and this plan refresh; counted
lines are the PRs'.

| # | PR | Contents | Lines |
| --- | --- | --- | --- |
| 21 | `feat(api): agent-facing effector routes` (#619) | registration, held effects, status reports, the heartbeat's `effector` answer + tests | 749 |
| 22a | `feat(rules): agent references, rule kinds and durations` (#620) | `ResolveAgent`, `SupportsKind`, `ClearErrors`, rule durations + tests | 225 |
| 22b | `feat(api): create and read rules` (#621) | `POST`/`GET /api/rules/{id}`, authz resource `rule` + manifest + tests | 999 |
| 22c | `feat(api): change rules and rule actions` (#622) | list, update, enable, delete; rule action routes, each through the rule lifecycle + tests | 810 |
| 23 | `feat(api): rule sources, preview and effector actions` (#623) | `/api/rules/sources`, `/api/rules/preview`, `/api/effector-actions` + tests | 701 |
| 24 | `feat(api): effect views and redeliver` (#624) | effect list, detail (document, history, deliveries), redeliver + tests | 674 |
| 25 | `feat(api): agent effector admin` (#625) | base URL, view, resync, agent delete with its rules + tests | 786 |
| 26 | `test(effectors): end to end through the routes` (#626) | the PoC's end-to-end test through the routes | 391 |
| 27 | `feat(rules): expired evidence streams` (#627) | follow-up 9: `expired` status and `reported_status`, `rules.evaluate-expiry` (one per stream) + tests, docs | 776 |
| 28 | `feat(effects): resume reminders when repeats are raised` (#628) | raised `repeat`/`max_repeats` resume finished effects + tests, docs | 230 |
| 29 | `docs(effectors): refresh the implementation plan` | this table | — |

Swagger is regenerated in each route PR (generated, not counted), so the planned swagger-only
PR isn't needed. Numbers follow the branch names (`effectors/21-…` to `effectors/29-…`).

The tables record what each PR built. Follow-ups decided on 2026-12-04, stacked on #632,
removed the heartbeat's held-set comparison and `resync`, and the admin resync route: agents
fetch their effects at startup only, and the API recovers missed deliveries
([recovery](../wire-interface.md#recovery)). Agent PR 4 below no longer needs the held set or
resync.

## agent (one gh stack, ~9 PRs, after the api rc)

| # | PR | Contents | ~Lines |
| --- | --- | --- | --- |
| 1 | `feat(effector): plugin contract and SDK` | proto (generated, not counted), `effector` package (Serve, Params helpers) + tests | ~740 |
| 2 | `feat(effector): plugin supervisor` | long-lived processes, restart with backoff, Describe/Configure/ValidateAction + tests | ~900 |
| 3 | `feat(effector): listener and webhook verification` | `/v1/webhook`, `/healthz`, `/readyz`, signature/timestamp/generation checks + tests | ~900 |
| 4 | `feat(effector): registration, fetch and heartbeat` | register, effects fetch, held set, resync + tests | ~850 |
| 5 | `feat(effector): delivery queue` | per-effect ordering, newest-generation-wins, concurrency, retries, timeouts + tests | ~950 |
| 6 | `feat(effector): params merge and locks` | agentconfig `Params` (no `_params`), merge, re-lock, invalid → failed + tests | ~700 |
| 7 | `feat(effector): reconcile, startup and config changes` | startup order, reconcile, overlay re-registration + tests | ~900 |
| 8 | `feat(effector): metrics and on_stale` | Prometheus metrics, staleness tracking (log and metric; `on_stale: keep` only, so no effect changes; other behaviours are future work) + tests | ~600 |
| 9 | `feat(cmd): effector mode` | `cmd` wiring, daemon-only check, docs/configuration.md + tests | ~800 |

## Plugins (new repositories, after the agent rc)

Both need a repository under `compliance-framework` created by a person first (and CI/release
from `plugin-template`). Until then lisa can't open PRs for them.

| Repository | PRs |
| --- | --- |
| `effector-slack-notify` | 1 scaffold + manifest + config; 2 directory (targets, caches; names resolved); 3 messages + templates (params, sandbox); 4 runtime (apply/clear/converge, per-subject, re-post on `channel_not_found`); 5 README + release. ~5 PRs, each <1000 |
| `effector-github-settings` | 1 scaffold + params; 2 GitHub client + plan; 3 apply/clear/reconcile + README. ~3 PRs |

## ui (one gh stack, ~10 PRs, after api stack 3 merges)

| # | PR | Contents | ~Lines |
| --- | --- | --- | --- |
| 1 | `feat(effectors): types, API client and key-case exemptions` | `src/types`, composables, `caseKeys` stop paths + tests | ~900 |
| 2 | `feat(effectors): CEL editor` | CodeMirror CEL language + completion + tests | ~640 |
| 3 | `feat(effectors): agent effector settings` | base URL, registered actions per agent + tests | ~800 |
| 4 | `feat(effectors): rules list and detail` | list, detail, action list (params read-only) + tests | ~900 |
| 5 | `feat(effectors): rule editor trigger` | trigger form, preview + tests | ~900 |
| 6 | `feat(effectors): rule action form and target editor` | scheme dropdown from accepted schemes, client checks + tests | ~950 |
| 7 | `feat(effectors): params form` | schema-driven form, panels per transition, order/depends-on + tests | SE (one component family and tests) ~1300 |
| 8 | `feat(effectors): effects view` | effect page, history, deliveries + tests | ~900 |
| 9 | `feat(effectors): routes and navigation` | router, admin nav + tests | ~300 |

## Needs a person

- Create `compliance-framework/effector-slack-notify` and `compliance-framework/effector-github-settings`.
- Cut the api rc after api stack 3 merges, and the agent rc after the agent stack merges (the
  `cut-prerelease` workflow).
- A Slack test app for the plugin's e2e (the sandbox one works).
