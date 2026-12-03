# LLD: UI (phase 1)

Low-level design for the `compliance-framework/ui` changes in phase 1: managing rules and their
actions, seeing effects, and setting up an agent as an effector. It follows the UI repo's
`AGENTS.md` (Vue 3 `<script setup lang="ts">`, PrimeVue through Volt, Tailwind with `dark:`
variants, `PageCard`, the axios client in `src/composables/axios/`). The routes it uses are in
the [API LLD](api.md#user-and-admin-routes); the user-facing behaviour is in
[user interface](../user-interface.md).

## Scope

| In phase 1 | Not in phase 1 |
| --- | --- |
| Rules list, rule editor (evidence source, `when`, `for`), rule actions | Event rules, other sources |
| Preview panel, expression errors on the rule | Decision queue (observations) |
| Rule detail: effects per target; effect detail: subjects, status, links, history, deliveries (24h) | Published-target dropdowns (free text with format hints instead) |
| Agent detail: an **Effector** tab (base URL, verification status, instances, registered actions, resync) | |

## Routes and navigation

| Path | View | Permission |
| --- | --- | --- |
| `/admin/rules` | `views/admin/RulesView.vue` | `rule:read` |
| `/admin/rules/new` | `views/admin/RuleEditView.vue` | `rule:create` |
| `/admin/rules/:id` | `views/admin/RuleDetailView.vue` | `rule:read` |
| `/admin/rules/:id/edit` | `views/admin/RuleEditView.vue` | `rule:update` |
| `/admin/rules/:id/effects/:effectId` | `views/admin/EffectDetailView.vue` | `rule:read` |

Add `RULE` to `RESOURCES` in `src/constants/permissions.ts`, the routes to
`src/router/index.ts` with `meta.permission`, and an admin navigation entry "Rules".

The agent page (`views/admin/AgentsView.vue`) gets a fourth tab, **Effector**, shown with
`agent:read`; editing the base URL needs `admin:manage` (`isAdmin`).

## Types and API client

- Types in `src/types/effectors.ts`: `Rule`, `RuleAction`, `RuleSource` (from
  `/api/rules/sources`), `RulePreview`, `RuleError`, `Effect`, `EffectSubject`,
  `EffectHistoryEntry`, `EffectDelivery`, `EffectorAction`, `AgentEffector`,
  `AgentEffectorInstance`.
- Composables in `src/composables/effectors/` using `useDataApi`:
  `useRules`, `useRuleActions`, `useRulePreview`, `useRuleSources`, `useEffects`,
  `useEffectorActions`, `useAgentEffector`.
- **Key casing.** These API routes use kebab-case JSON:
  - Requests: use `decamelizeKeys` as `transformRequest` (it produces kebab-case, which is
    right here).
  - Responses: label maps, subject `document`s, `refs` and expression strings must keep their
    keys. Pass `camelcaseStopPaths` for `data.trigger.subjects.document` (per item),
    `data.applied.refs`, `data.subjects.document` in previews, and `data.labels` wherever
    labels appear. Add a spec per composable that checks a label like `team_owner` survives.

## Components (`src/components/effectors/`)

| Component | Does |
| --- | --- |
| `RuleList.vue` | Table: name, source, enabled, active effects count, errors count, updated. Toggle enabled (with a confirm that disabling clears effects) |
| `RuleForm.vue` | Name, description, source (only `evidence` in phase 1), `when` editor, `for` (duration input) |
| `CelEditor.vue` | `CodeEditor` with a new `cel` language mode (CodeMirror stream highlighting: identifiers, strings, numbers, operators) and completion from the source's declarations (`subject.` → fields, `subject.labels[` → no keys, functions from the CEL extensions). Shows save-time errors (line, column) as CodeMirror diagnostics |
| `RuleActionList.vue` | The rule's actions with status (`ok`/`degraded`), add/edit/delete (each its own request, since actions are resources) |
| `RuleActionForm.vue` | Agent and effector action pickers (from `/api/effector-actions`, grouped by agent, showing effect and rule kinds); target mode: fixed identity (a scheme dropdown from the action's `accepted-schemes`, so a rule can't pick a scheme its action would reject, and a value input with the scheme's format and example and the action's include patterns as hints, checked against `value-pattern` client-side) or expression (`CelEditor`); `delay`, `repeat`, `max_repeats`; the parameters form below |
| `RuleActionParams.vue` | The action's parameters form, generated from its `params` schema (one panel per transition, the operator's defaults shown and locked fields read-only), with the API's `422` field paths shown next to each field ([implementation order, phase 1b](implementation-order.md#phase-1b-action-parameters-on-the-same-forks)) |
| `RulePreview.vue` | Calls `/api/rules/preview` on demand: matching subjects, resolved targets per action (invalid ones flagged), expression errors (with `error-count`, and "N more" when `errors-truncated`), effector status |
| `RuleErrors.vue` | Expression errors from the rule: subject, expression, error, count, last seen |
| `EffectTable.vue` | Effects of a rule: target, state, applied status and age, subjects count, generation vs applied generation |
| `EffectDetail.vue` | Subjects (title, matched since, entered at, link to evidence), status and message, links (rendered as external links), refs (raw JSON, collapsed), history and deliveries (last 24h), Redeliver button (`rule:update`) |
| `AgentEffectorTab.vue` | Base URL form (no client-side scheme check: the API validates the base URL, `https` unless `CCF_EFFECTOR_ALLOW_INSECURE_WEBHOOKS`, and its `422` is shown inline on the field), status chip (`not-set`, `pending-verify`, `ready`, `failing`), instances (fresh/stale, version, last heartbeat), registered actions (name, plugin, effect, rule kinds, include/exclude), rules using the agent, Resync button |

Duration inputs accept Go-style durations (`15m`, `24h`, `168h`), matching the API.

## Behaviour notes

- Saving a rule: `POST/PUT /api/rules`, then the action requests. Errors (`422` field errors,
  `403` for missing source read) are shown inline next to the field.
- Deleting an agent from `AgentsView`: handle the `409` listing rules that would be deleted,
  show them in a confirm dialog, and retry with `?confirm=delete-rules`.
- Labels whose names start with `_` are shown in effect subjects (don't reuse `LabelList.vue`,
  which hides them).

## Testing

Vitest specs per component and composable, mocking `@/composables/axios`:

- composables send kebab-case and keep label keys;
- `RuleActionForm` validates identities against `value-pattern` and switches target modes;
- `CelEditor` completion lists fields from a source declaration;
- `AgentEffectorTab` handles each status and the base URL form;
- the agent delete flow with the `409`.

`make reviewable` and `npm run build` pass.

## PRs

One stack in the `gusfcarvalho/ui` fork, never merged.

1. Types, composables, permissions constant, routes and navigation (views as placeholders).
2. `CelEditor` (CEL mode and completion).
3. Rules list and rule editor with actions.
4. Preview and rule errors.
5. Rule detail and effect detail.
6. Agent Effector tab and the delete-with-rules flow.
