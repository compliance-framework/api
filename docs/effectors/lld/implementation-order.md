# Implementation order (phase 1, on forks)

The order to build phase 1 in, and how it's run. The per-repo designs are the LLDs:
[API](api.md), [agent](agent.md), [effector-slack-notify](effector-slack-notify.md),
[UI](ui.md).

Phase 1 is built **on personal forks, as one PR stack per repository that is never merged**,
and validated in a **throwaway local setup**.

## Where the code goes

| Repository | Fork / repo | Stack |
| --- | --- | --- |
| api | `gusfcarvalho/api` (fork of `compliance-framework/api`) | All 12 PRs of the [API LLD](api.md#prs) as one stack, in order |
| agent | `gusfcarvalho/agent` (fork) | The 6 PRs of the [agent LLD](agent.md#prs) as one stack |
| effector-slack-notify | `gusfcarvalho/effector-slack-notify` (new, private) | The plugin, built locally only ([Slack LLD](effector-slack-notify.md#repository)) |
| ui | `gusfcarvalho/ui` (fork) | The 6 PRs of the [UI LLD](ui.md#prs) as one stack |

- PRs are opened **inside each fork**: the bottom PR targets the fork's `main`, each next PR
  targets the previous PR's branch. Stacks are linked with `gh stack link`.
- **Nothing is merged**, upstream or in the forks. There are no rc tags and no releases.

## Cross-repo dependencies without merges

Go modules can't see unmerged code, so the downstream stacks point at the upstream stack's
**top commit** through a `replace` directive:

| Repository | `go.mod` |
| --- | --- |
| agent | `replace github.com/compliance-framework/api => github.com/gusfcarvalho/api <pseudo-version of the API stack's top commit>` |
| effector-slack-notify | `replace github.com/compliance-framework/agent => github.com/gusfcarvalho/agent <pseudo-version of the agent stack's top commit>` |

- The `replace` lives in the **bottom PR** of the stack, marked fork-only (upstream
  `AGENTS.md` forbids committing `replace`). It would be dropped before anything goes upstream.
- When the upstream stack changes, the pseudo-version is bumped in that bottom PR.
- The `api` and `agent` forks are public, so the Go proxy can fetch them. The plugin repo is
  private, but nothing depends on it as a module.

## Order

One step at a time, one implementing agent at a time.

```mermaid
flowchart LR
  A["1. API stack<br/>gusfcarvalho/api"] --> B["2. Agent stack<br/>gusfcarvalho/agent<br/>(replace → API top)"]
  B --> C["3. Slack plugin<br/>gusfcarvalho/effector-slack-notify<br/>(replace → agent top)"]
  A --> D["4. UI stack<br/>gusfcarvalho/ui"]
  A --> E["5. Throwaway local setup"]
  B --> E
  C --> E
  D --> E
```

| Step | What | Done when |
| --- | --- | --- |
| 1 | API stack, PRs 1–12 | Every PR reviewed and its findings addressed; `make reviewable` and the integration tests pass at the top |
| 2 | Agent stack, PRs 1–6 | Same; `make reviewable` passes at the top |
| 3 | Slack plugin: code, tests, `make build` producing a local binary. No CI, goreleaser or OCI publishing | Reviewed; tests pass; binary builds |
| 4 | UI stack, PRs 1–6 | Reviewed; `make reviewable` and `npm run build` pass at the top |
| 5 | Throwaway local setup and the scenario below | The scenario passes |

## Phase 1b: action parameters (on the same forks)

Added after trying phase 1 ([action parameters](../action-parameters.md)). One commit series
per repository, on `effectors-phase1`, in this order:

| Step | Repository | What |
| --- | --- | --- |
| 1 | api | `params_schema` subset validator (shared public package, used by the agent too); registration stores each action's `params` (schema, defaults, locked); rule actions get `params`, checked on save (`422` with paths); effect document `action.params`; changing `params` redelivers the action's effects; a rule action whose `params` stop matching turns `degraded`; the action listing the UI uses returns `params` and the accepted target schemes |
| 2 | agent | `Capability.params_schema` and `EffectRequest.params` in the proto; validate schema subset, `params.defaults` and `params.locked` at startup; register them; merge and lock on delivery, `422` on invalid |
| 3 | effector-slack-notify | The [parameter schema](effector-slack-notify.md#rule-parameters-phase-1b), `text/template` rendering with the standard variables, neutral default wording |
| 4 | ui | Target scheme dropdown narrowed by the chosen action; a form built from the action's parameter schema (enums as dropdowns, toggles, template text areas with variables, locked fields read-only with the operator's value) |

## Throwaway local setup (step 5)

A directory outside the repositories, for example `~/repos/cs/ccf/effector-sandbox/`, that can
be deleted afterwards:

| Piece | How |
| --- | --- |
| Postgres | `postgres:17.5` container |
| API | Image built locally from `gusfcarvalho/api` at the stack top (`docker build`), with a generated Ed25519 key (`openssl genpkey -algorithm ed25519`) as `CCF_EFFECTOR_SIGNING_KEY` and `CCF_EFFECTOR_ALLOW_INSECURE_WEBHOOKS=true` |
| UI | Image built locally from `gusfcarvalho/ui` at the stack top, pointed at the API |
| Agent | Built from `gusfcarvalho/agent` at the stack top and run on the host (or in a container), with an `effector` block (`public_url` reachable from the API container) and the Slack plugin as a **local source** (the path to the locally built binary) |
| Slack | A test workspace's bot token in a local `.env` |

A `docker-compose.yml` and a `.env` in that directory wire it up. Tearing it down:
`docker compose down -v` and delete the directory.

### Scenario

1. Admin creates an agent and key, sets its effector base URL.
2. The agent starts with the Slack plugin and actions `notify-channel` (`slack-channel:#ccf-*`)
   and `notify-owner` (`slack-username:*`); it registers and gets verified.
3. A rule on `evidence`: `when: "owner" in subject.labels && subject.status == "not-satisfied"`,
   `for: 1m`, with an action `notify-owner` targeting
   `'"slack-username:" + subject.labels["owner"]'`, `repeat: 1h`, `max_repeats: 3`.
4. Post failing evidence with `owner: <a real Slack username>` on two streams: the owner gets two DMs,
   one per stream.
5. One stream passes: only its message is resolved.
6. Repeats appear as thread replies; after three, a "no more reminders" reply.
7. The other stream passes: its message is resolved, the effect clears.
8. Evidence without `owner`: no DM and no expression error (the guard covers it). A copy of the
   rule without the guard shows errors on the rule.
9. Disable the rule: open messages are resolved, effects show `disabled`.

## How each step is run

- **Implementation:** a `/lisa:lisa` agent per step, with the step's LLD and the design docs as
  the spec, working in the fork.
- **Review:** `/ccf-review:review` on every PR, then lisa addresses the findings. Nothing is
  merged, so a PR is done when its review has no open findings.
- **Checks:** GitHub Actions on the forks stay as GitHub sets them for new forks (disabled), so
  fork workflows don't try to publish images. The gate is the local `make reviewable` (plus
  integration tests for the API) at each PR, run by the implementing agent and checked in
  review.
- **No questions mid-flow.** Decisions within the design are made as they come and noted on the
  PR. Questions are collected and asked at the end. Only a real blocker stops the flow.

## Things that need a person

| When | What |
| --- | --- |
| Before step 5 | A Slack test app with the [bot scopes](effector-slack-notify.md#configuration) and its bot token |

**lisa authentication (decided).** lisa runs with your own `gh` login on these forks; the
`ccf-lisa[bot]` App isn't used. PRs are authored by you, so `/ccf-review:review` posts comment
reviews instead of approvals (GitHub doesn't allow approving your own PRs). Since nothing is
merged, a PR is done when its review has no open findings.
