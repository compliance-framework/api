# Triggers

How the API decides that a rule's actions should run. The rule document users write is in
[user interface](user-interface.md); what gets sent to effectors is in
[wire interface](wire-interface.md).

## Principle: the API exposes data, rules decide

The API has no use-case-specific rule options. Each **source** exposes a typed **subject**
document, and event sources also expose typed **event** documents. Rules filter them with **CEL** expressions. A new use
case needs, at most, a new field on a subject or event, which every rule can then use. It
never needs a new rule option.

```yaml
trigger:
  source: catalog
  on: [catalog.control.changed]
  if: >
    subject.id == "3f1d6c2a-…" &&             # the NIST 800-53 catalog (IDs are UUIDs)
    size(event.control.used_by_ssps) > 0      # only controls an SSP uses
```

## Two kinds of rule

| | State rule | Event rule |
| --- | --- | --- |
| Written as | `when: <CEL → bool>` over `subject` | `on: [event types]` and optional `if: <CEL → bool>` over `subject` and `event` |
| Question | "Is this true right now?" | "Did this just happen?" |
| Effect lifecycle | `inactive` → `pending` → `active` → `inactive`, repeatedly | `occurred`, once per occurrence |
| Undo | Yes: the effector action's `on-clear` | No |
| Re-evaluated | Whenever a subject of the source changes, and on timers | Never |
| Created with existing data | Evaluated against every current subject immediately | Starts from now; no backfill |

```mermaid
stateDiagram-v2
  direction LR
  state "State rule effect" as S {
    [*] --> inactive
    inactive --> pending: a subject matches
    pending --> inactive: no subject matches any more
    pending --> active: a subject entered (matched for for + delay)
    active --> active: a subject entered or left, exceptions changed, or repeat elapsed
    active --> finished: last repeat (max_repeats), or gave up retrying
    active --> active: repeat due after a dismissed report (nothing delivered, repeats stop)
    finished --> active: a new subject entered (repeat count reset)
    finished --> active: next repeat after repeats raised, or after a redelivery of a gave-up effect is applied or waiting (repeated, repeat count kept)
    finished --> finished: a subject left, others still match (updated, no repeats)
    finished --> finished: next repeat after repeats raised reaches the new max_repeats (finished)
    finished --> inactive: no subject matches
    active --> inactive: no subject matches
  }
  state "Event rule effect" as E {
    [*] --> occurred: event type matches and if holds
    occurred --> [*]: delivered and applied
  }
```

Every change to a state effect (on, off, or a change in the subjects that caused it)
increments its **generation**. `pending` is internal to the API and is never delivered.
Raising a finished effect's repeats delivers nothing, and it stays `finished` until its next
repeat: delivered as `repeated`, which makes it `active` again, or as `finished` (it stays
`finished`) when that repeat reaches the new `max_repeats`.

## The expression language

Conditions and targets are [CEL](https://cel.dev) expressions, evaluated with `cel-go`.

| Why CEL | |
| --- | --- |
| Type-checked | Each source declares its subject and event types. A typo (`subject.staus`) is a `422` when the rule is saved, not a silent "never matches" |
| Bounded | Not Turing-complete; cel-go estimates cost statically and enforces a limit at runtime. A rule can't hang the engine |
| Partial evaluation | The engine can tell which subjects depend on `now` and schedule them, instead of sweeping everything (see [Timers](#timers)) |
| Known | Same language as Kubernetes admission policies and Google APIs. The UI can still offer forms that write CEL |

Variables available to expressions:

| Variable | Type | In |
| --- | --- | --- |
| `subject` | The source's subject type | `when`, `if`, target expressions |
| `event` | The event type of the matched event | `if`, target expressions of event rules |
| `now` | `timestamp` | everywhere |

Functions: the CEL standard library, plus the `strings`, `lists` and `math` extensions.
Sources can add **member functions** for data that's too expensive to put in every subject
document (for example `subject.matches_filter(id)` on evidence). They're part of the
source's schema like fields are.

Field names in expressions are snake_case (`used_by_ssps`), because CEL identifiers can't
contain `-`. The same fields are kebab-case when they appear in JSON (`used-by-ssps`).

### Validation on save

Errors at evaluation time (a missing map key, for example) are handled separately: they count
as no match and are kept visible on the rule
([user interface](user-interface.md#when-an-expression-fails)).

1. Compile and type-check against the source's declared types. `when` and `if` must return
   `bool`; target expressions must return `string` or `list(string)`.
2. Estimate the cost. Over the limit → `422` with the estimate.
3. `on` lists only event types the source declares.
4. Warn (not reject) about map lookups with a literal key that nothing guards with `key in
   map` or `has(map.key)`. A target expression runs only for subjects the rule's condition
   holds for, so the guards `&&`-joined at the top of `when` (state rules) or `if` (event
   rules) count for it; guards under `||`, `!` or a ternary don't. A guard and a lookup match
   only on the same variable: a macro's iteration variable (even one named `subject`) is
   never guarded by a guard on `subject`.

Errors come back with the expression, line and column.

## Subject documents

`subject` is **not** a database model like `relational.Evidence` or `SystemSecurityPlan`. It's
a **subject document**: a read-only projection, defined per source, that's part of the
rules contract.

| | GORM model | Subject document |
| --- | --- | --- |
| Shape | Whatever the database needs; changes with migrations | Declared per source as CEL types; versioned; additive changes only |
| Relations | Lazy or preloaded associations, any depth, polymorphic | Only the relations the schema lists, as **flat summaries** (`{id, title, labels}`), never the related object itself |
| Size | Unbounded (an SSP's full OSCAL tree) | Only the declared fields. Lists are **complete** for evaluation (an SSP's `controls` has every control), so `size()` and `exists()` are exact. Effect documents carry the same, uncapped |
| Built | By the ORM, per query | By the source's **document builder**, once per change, then evaluated by every rule of that source |

What that means in practice:

- **One subject = one thing the engine evaluates on its own.** For `evidence` it's one
  stream; for `ssp` one SSP; for `catalog` one catalog.
- **No implicit loading.** If a field isn't in the schema, an expression can't reach it,
  and nothing is loaded "just in case". A rule can't walk from a catalog into all its
  controls and their SSPs.
- **No polymorphism in expressions.** Every field has one declared type. Mixed relations (for
  example OSCAL subjects of different types) use one common shape with a `type` field.
- **Expensive data is precomputed or explicit.** Derived fields (an SSP's control posture)
  come from projections that their own jobs keep up to date ([Cascades](#cascades)). Lookups
  that are too costly to put in every document are member functions with a declared cost
  (`subject.matches_filter(id)`).

- **Deleted subjects.** For a `*.deleted` event, `subject` is the document as it was just
  before the deletion. The producer builds it inside the deleting transaction, because the
  rows are gone afterwards.

### When a subject counts as changed

A subject **changes** when any field of its document changes. For evidence that includes
`end`, so every collection run changes its stream. Every change re-evaluates the source's
state rules for that subject, so rules over any field (`end`, `expires`, `labels`) stay
correct.

Re-evaluating isn't the same as delivering. An effect gets a new generation (`updated`) only
when **which subjects match** it changes, or its exceptions change, not when other fields of
a matching subject change. An hourly collection of a still-failing stream re-evaluates the rule
and delivers nothing. The effect document's subject snapshots refresh with the next delivery.

### Filters

`subject.matches_filter(id)` is evaluated live against the filter's current definition. There's
no cache to go stale. Filter membership can change without any evidence write (someone edits
the filter, or a scope-following filter is rewritten when its SSP's scope changes), so a filter
change is a producer too: it writes `filter.changed`, and the engine re-evaluates every rule
whose expressions reference that filter ID, over the streams the filter matches before or after
the change. Rules that build the filter ID dynamically can't be tracked this way, so the
validator only accepts a literal ID in `matches_filter`.

### Rules over all controls

So for "a rule over all controls of a catalog": the `catalog` source can't express it,
because its subject is the catalog. Rules that need one evaluation per control need a source
whose subject is a control (`control`, with fields such as `catalog_id`, `used_by_ssps`). That
would be a new source, not a bigger catalog document. See open questions.

## Sources

The tables below are **illustrative**. The authoritative schema is served by
`GET /api/rules/sources` (CEL type declarations plus a description per field), so the UI and
validation always use the same definition. Adding a field is a non-breaking change.

### `evidence`

Subject: an evidence **stream** (all evidence sharing a stream UUID), as of its latest evidence.

| Field | Type | Notes |
| --- | --- | --- |
| `id`, `title` | string | |
| `status` | string | OSCAL objective status of the latest evidence (`satisfied`, `not-satisfied`, or another state the plugin reports), or `expired` once that evidence has expired (`now` is at or past `expires`). An expired stream stays expired until new evidence arrives, which gives it back its own status |
| `reported_status` | string | OSCAL objective status the latest evidence reported, also after it expired. `subject.status == "expired" && subject.reported_status == "not-satisfied"` is a stream that stopped reporting while failing. In JSON (subject documents in previews and effect documents) the field is `reported-status` |
| `labels` | map(string, string) | |
| `start`, `end` | timestamp | Of the latest evidence |
| `expires` | timestamp, optional | When the latest evidence expires: from then on `status` is `expired`. Ingest gives evidence without one `end` + `CCF_EVIDENCE_DEFAULT_EXPIRY_MONTHS` (1 by default); streams without `expires` keep their last status |
| `subjects` | list(Subject) | `{id, type, title, props: list({name, ns?, value}), links: list({href, rel?})}`. No identity field: targets are built from these, see [user interface](user-interface.md#targets) |
| `components` | list(Component) | `{id, title, labels: map(string, string)}`. A component's identity in CCF is its set of identity labels |
| `matches_filter(id)` | bool | The stream's latest evidence matches the saved filter, evaluated live ([Filters](#filters)). `id` must be a literal |

Events: `evidence.stream-started`, `evidence.status-changed` (`event.from`, `event.to`). All events and states, and how each is computed: [events and states](events-and-states.md#evidence).

### `risk`

| Field | Type | Notes |
| --- | --- | --- |
| `id`, `title`, `status` | string | `open`, `investigating`, `mitigating-planned`, `mitigating-implemented`, `risk-accepted`, `remediated`, `closed` |
| `likelihood`, `impact` | string, optional | Risk levels |
| `score` | int, optional | `likelihood × impact` ranks (1–25), absent when either is unset |
| `ssp` | `{id, title}` | |
| `template_id` | string, optional | |
| `labels` | map(string, string) | |
| `review_deadline` | timestamp, optional | |
| `owners` | list(Party) | `{kind: user \| group, id, email?, slack_user_id?}`. `slack_user_id` comes from the user's linked Slack account |
| `components`, `subjects` | lists | As on evidence |
| `controls` | list(`{catalog_id, control_id}`) | |

Events: `risk.created`, `risk.status-changed` (`event.from`, `event.to`), `risk.accepted`,
`risk.reviewed`, `risk.score-changed`, `risk.deleted`.
All events and states, and how each is computed: [events and states](events-and-states.md#risk).

### `workflow-execution` and `workflow-step`

| Source | Subject fields |
| --- | --- |
| `workflow-execution` | `id`, `definition {id, name}`, `ssp {id, title}?`, `status` (`pending`, `in_progress`, `overdue`, `completed`, `failed`, `cancelled`), `started_at`, `due_at?` |
| `workflow-step` | `id`, `name`, `status` (`pending`, `blocked`, `in_progress`, `overdue`, `completed`, `failed`, `skipped`, `cancelled`), `due_at?`, `assignee {kind: user \| group \| email, id?, email?, slack_user_id?}`, `execution` (the execution's fields) |

Events: `workflow.execution.status-changed`, `workflow.step.status-changed`,
`workflow.step.assigned`, `workflow.step.reassigned`. All events and states, and how each is computed: [events and states](events-and-states.md#workflow-execution-and-workflow-step).

### `ssp`

| Field | Type | Notes |
| --- | --- | --- |
| `id`, `title` | string | |
| `labels` | map(string, string) | |
| `components` | list(Component) | As on evidence |
| `contacts` | list(`{role, email, slack_user_id?}`) | Parties with responsible roles |
| `controls` | list(`{catalog_id, control_id, posture, implementation_status}`) | Every control in the SSP's profiles (an SSP can have several). `posture` from the lineage posture ladder: `satisfied`, `not-satisfied`, `inherited`, `not-applicable`, `planned`, `attention`. Controls outside the profiles aren't listed, so `out-of-scope` never appears. Computed by a derived job, see [Cascades](#cascades) |
| `posture_counts` | map(string, int) | Controls per posture |

Events: `ssp.control.posture-changed` (`event.control_id`, `event.from`, `event.to`),
`ssp.changed` (`event.changed_fields`). All events and states, and how each is computed: [events and states](events-and-states.md#ssp).

### `catalog`

| Field | Type |
| --- | --- |
| `id`, `title` | string |
| `active` | bool |

Events, with `event.control = {id, title, group_id?, parent_id?, used_by_ssps: list(string)}`
where relevant: `catalog.created`, `catalog.deleted`, `catalog.activated`,
`catalog.deactivated`, `catalog.control.added`, `catalog.control.changed`
(`event.changed_fields`), `catalog.control.removed`. How control changes are computed (a
diff by control ID on every catalog write): [events and states](events-and-states.md#catalog).

A catalog has no state worth a state rule, so it only supports event rules. Per-control
events still carry the control (`event.control`), so "react when any used control changes"
works without loading the catalog's controls.

Catalogs get **versions** in phase 2: each imported or edited revision is stored, so
`event.changed_fields` comes from comparing two stored revisions and an effect can link to
what changed.

### Phase 2: `control` and `profile`

Two more sources come in phase 2, detailed then:

| Source | Subject | Why |
| --- | --- | --- |
| `control` | One control of a catalog: `catalog_id`, `control_id`, `title`, `class`, `used_by_ssps`, and its posture in each SSP that uses it | State rules that run once per control ("any control not satisfied in more than two SSPs"), which the `catalog` source can't express |
| `profile` | One profile: its imported catalogs, selected controls, the SSPs that use it, and aggregates over them | Alerts on a baseline as a whole, and profile changes as events |

### Derived fields

**Phase 1 has no derived fields.** The evidence source only exposes what's stored with the
evidence (plus `matches_filter`). In phase 2, the `ssp`, `risk`, `catalog`, `control` and
`profile` sources get **as many derived and aggregate fields as possible**, because they're
what people want to alert on: SSP control posture and posture counts, an SSP's or profile's
total open risk score, how many SSPs use a control, how many of a profile's controls are
satisfied. Each is computed by its own derived job ([cascades](#cascades)).

## Pipeline

```mermaid
flowchart LR
  subgraph TX["Same DB transaction as the change"]
    P["Producer<br/>(ingest, risk service,<br/>workflow, catalog handler)"] --> O[("domain_events<br/>outbox")]
  end
  O --> D["dispatch job<br/>(River)"]
  D --> M["Rules for this source"]
  M -->|"state rule"| SE["Evaluate when<br/>for the changed subject,<br/>regroup by target"]
  M -->|"event rule"| EV["Evaluate if,<br/>create occurrence effects"]
  SE --> DIFF["Diff effects:<br/>changed → generation + 1"]
  DIFF --> DL["effects.deliver"]
  EV --> DL
  TM["Timers<br/>for, delay, now-dependent subjects,<br/>exception expiry"] --> SE
```

1. **Producers write a domain event in the same transaction** as the change (an outbox
   table). Two kinds: `<source>.subject-changed` (a subject's document changed, with its ID)
   for state rules, and the source's typed events for event rules. A crash can't lose an
   event or deliver one for a rolled-back change. Producers don't know about rules.
2. A **dispatch job** reads the outbox and loads the rules for that source.
3. **State rules** evaluate `when` for the changed subject only, then evaluate the target
   expression and regroup subjects by target. An effect is (rule action, target), so a
   change to one subject can activate, update or clear the effect of the target it maps to.
4. **Event rules** evaluate `if` and the target expression, then create one effect per
   (rule action, target, occurrence), in state `occurred`.
5. Changed effects get generation + 1 and a delivery job.

Rules are never evaluated in the request that made the change. Batch evidence ingest writes
one `subject-changed` row per stream it touched, not one per evidence item.

What writes `subject-changed` for `evidence`:

- Evidence ingest, single or batch: the stream it wrote.
- **System component changes**, because a stream's document shows the components its latest
  evidence links (`components[].title`, and the labels of each one's defined component). These
  writers record one `components.changed` row with the components, in their own transaction:
  - `PUT .../system-implementation/components/{id}`, when the title or the defined component
    changes;
  - `DELETE .../system-implementation/components/{id}` (the evidence keeps its link, but the
    component drops out of the document);
  - `DELETE /api/oscal/system-security-plans/{id}` (all its components);
  - `oscal import` of an SSP, new or again (all its components).

  The dispatcher turns that row into a `rules.components-changed` job. The job pages through
  the streams as a backfill does and writes a `subject-changed` row for each stream whose latest
  evidence links one of the components, so a component linked to thousands of streams costs one
  row in the request. Nothing is expanded while no evidence rule is enabled. Writes that can't
  change an existing component's title or defined component don't record it: creating a
  component, and `PUT .../system-implementation` (it adds components but doesn't update
  existing ones).
- Writes are recorded only where the rule engine runs (effectors on and the worker service
  enabled).

### Timers

Some conditions change without any write: anything comparing to `now`, a `for` period, an
action's `delay`, an exception's expiry.

- `for`, `delay`, `repeat`, exception expiry and evidence `expires` have known times, so the
  engine schedules a River job at that time (`ScheduledAt`). For `expires` it's one
  `rules.evaluate-expiry` job per stream, asked for whenever the stream is evaluated before
  it expires: it runs at the earliest expiry asked for (up to a second late) and, if newer
  evidence expires later, waits for that instead. When it runs at or past the latest evidence's `expires`, it
  evaluates the stream, which is now `expired`.
- For `now` in expressions, the engine evaluates `when` with `now` as an **unknown** (cel-go
  partial evaluation). Subjects whose result doesn't depend on `now` need no timer. For the
  others, the engine adds them to a time-dependent set that a sweep re-evaluates (default
  every minute). Only those subjects are swept, not the whole source. A `when` that reads
  `now` and errors for a subject is no match, but the subject is in the set too: as time
  passes, the expression may stop erroring (`now > subject.end + duration("24h") ||
  subject.labels["severity"] == "high"` on a stream without the label). A subject whose
  evaluation fails is recorded as an error of its rules and the sweep goes on with the next
  one, so one bad subject never stops the others from being swept.

### Cascades

Some subject fields are derived: an SSP's `controls[].posture` depends on evidence, risks and
control links. A **derived job** recomputes them and writes `ssp.subject-changed` (and
`ssp.changed`) into the same outbox:

```mermaid
flowchart LR
  EV["evidence.subject-changed"] --> R1["evidence rules"]
  EV --> SSPJ["ssp.recompute<br/>(SSPs whose scope matches)"]
  RK["risk.subject-changed"] --> SSPJ
  CL["control link or implementation edited"] --> SSPJ
  SSPJ --> SS["ssp.subject-changed"] --> R2["ssp rules"]
```

A cascade is one level deep by construction: effects never write domain events directly.

### Loops

Effectors never produce evidence ([effector interface](effector-interface.md#no-evidence-from-effectors)),
so a rule can't feed itself directly. The remaining loop is the intended one: a remediation
changes the system, and the next collection observes it. When that misbehaves (a fix that
doesn't stick, a condition that flaps), two guards apply:

- Each rule has a rate limit on effect activations per target (default: 10 per hour). Over
  the limit, the rule is paused for that target and admins are notified.
- An effect that goes active → inactive → active more than N times in a window is marked
  `flapping` and stops being redelivered until someone looks.

## Grouping and deduplication

An effect is delivered when its generation changes, and only then. Being active doesn't
cause deliveries; transitions do:

| Transition | Happens when | Delivered |
| --- | --- | --- |
| `activated` | The first subject **entered**: it matched for `for`, plus the rule action's `delay` | Once |
| `updated` | A subject entered or left, or the exceptions changed, while active; or a subject left a finished effect while others still match (it stays finished) | A generation per change; deliveries coalesced per effect: the first update is delivered `CCF_EFFECTOR_UPDATE_DEBOUNCE` (2s) after it, as the latest generation, with every update meanwhile ([operations](operations.md#throughput-and-sizing)). A subject entering resets the repeat count |
| `repeated` | The rule action's `repeat` interval passed since the last entry or repeat, and the agent reported the last delivery `applied` or `waiting` | Once per interval, before the last repeat |
| `finished` | The last repeat: the `max_repeats`th interval passed and the condition still holds. Delivered instead of that `repeated`, with `repeat-count` = `max_repeats`. Also delivered when the effect gives up retrying (`max(max_repeats, 3)` retries in a row; it resumes once a redelivery of it is reported `applied` or `waiting`). Not delivered while a `dismissed` report has stopped the repeats: the due repeat delivers nothing, and the API sends no further repeats or retries for that instance until the condition clears and fires again (its `dismissed` status stays visible). It still delivers `updated` when a subject enters or leaves (an entering subject also resumes the repeats), a person's Redeliver, and the `redelivered` a params change sends; once such a delivery is reported, its status replaces `dismissed` ([repeats count applied deliveries](user-interface.md#repeats-count-applied-deliveries)) | Once. Raising the action's repeats resumes a finished effect: its next repeat is delivered as `repeated` (active again), or `finished` if it reaches the new `max_repeats` ([how often an action fires](user-interface.md#how-often-an-action-fires)) |
| `redelivered` | An admin asked to apply it again, and its latest generation was delivered (an undelivered one is re-sent as is, [recovery](wire-interface.md#recovery)); or a repeat was due while the last delivery didn't take (reported `failed`, undelivered, or unreported, or an `in-progress` report older than `max(repeat, 1h)`; a newer `in-progress` waits instead): a retry that doesn't count toward `max_repeats` ([repeats count applied deliveries](user-interface.md#repeats-count-applied-deliveries)) | Once per request. Retries back off (`min(repeat × 2^(n-1), max(repeat, 1h))`), at most `max(max_repeats, 3)` in a row, then the effect gives up as `finished` |
| `cleared` | No subject holds any more | Once |
| `disabled` | The rule was disabled | Once (as `effect.clear`) |

A rule whose condition keeps holding produces one `activated` delivery, plus one `repeated`
delivery per interval if it has `repeat`. It never produces a second `activated` while the
effect is active. The effector drops any generation it has already applied, so retries and
duplicate webhooks don't repeat the action either.

Only `updated` deliveries wait. Every other transition is delivered at once, and a waiting
update is then dropped: the newer document has the current subjects and every change since
the generation the agent last acted on. History keeps every
generation with the subjects that entered or left with it. A delivered document's
`trigger.changes` covers every generation since the one the agent last acted on (`applied`,
`waiting` or `dismissed`) in the current activation, or since the activation if it acted on
none, so nothing a plugin acts on is lost when generations are skipped or a delivery fails
([the effect document](wire-interface.md#the-effect-document)).

- **State rules:** one effect per (rule action, target). The effect lists every subject
  that has entered it for that target, and clears only when none match. Each subject is
  timed on its own: it **enters** once it has matched for `for` plus the action's `delay`,
  and **leaves** when it stops matching. Deliveries say which subjects entered and left, so
  a plugin can act per subject ([user interface](user-interface.md#targets)).
- **Repeat count:** one per effect, counted from the last entry. A subject entering resets it
  to 0; repeats aren't counted per subject.
- **Event rules:** one effect per (rule action, target, occurrence). Batching occurrences
  into one effect isn't in v1; it can be added later if one-per-occurrence turns out too
  noisy.
- **Ordering:** each effect's generations are strictly increasing; nothing is promised
  across effects.

## Performance

- Expressions are compiled once when the rule is saved and cached per rule.
- Only the changed subject is evaluated, not the whole source. Backfill on rule creation
  streams through the source's subjects in a background job; a subject that fails to
  evaluate is recorded as the rule's error and the backfill goes on, so it completes.
- Backfills and `rules.components-changed` (both walk every stream) run on their own queue,
  `rules-backfill`, so evaluations of changed subjects never wait behind them. They lock the
  rule, then the subject, as live evaluations do. Queue sizes are settings
  ([operations](operations.md#throughput-and-sizing)).
- Expensive data is behind member functions (`matches_filter`) or derived fields computed
  by their own jobs (SSP posture), so expressions only pay for what they use. The cost
  estimate accounts for them.
- A subject entering or leaving an effect costs the same whatever the effect's size: the
  state machine updates only the pending subjects that are due and reads whether any subject
  has entered and the earliest pending match from indexes, without loading the effect's
  subjects.
- Viewing an effect doesn't load all its subjects: `GET /api/effects/{id}` and each effect of
  `GET /api/rules/{id}/effects` list the first 100, and `GET /api/effects/{id}/subjects` pages
  through the rest, reading the documents of that page only. Its document's
  `trigger.changes` and each generation of `GET /api/effects/{id}/history` (itself paged)
  list the first 100 entered and left subjects, with totals, and
  `GET /api/effects/{id}/changes` pages through them. Deliveries and the agent's routes
  always carry every subject and change.
- Dispatch is debounced per (rule, subject): bursts for the same subject fold into one
  evaluation.
- `POST /api/rules/preview` reports how many subjects match and how long evaluation took.

## Alternatives considered

**Typed selectors per source.** Instead of CEL, each source gets a namespaced, typed
selector block:

```yaml
select:
  catalog:
    catalog-ids: [nist-800-53-r5]
    only-used: true
  # or
  ssp:
    ssp-ids: [repo-1-ssp]
    controls-failing: [SA-11, SI-2]
```

| | Typed selectors | CEL |
| --- | --- | --- |
| UI | Forms map 1:1 to fields | Needs an expression editor, or forms that generate CEL |
| Expressiveness | Only what someone added a field for | Any condition over the exposed data |
| API surface per use case | A new field per need (`only-used`, `review-overdue`, …) | None; at most a new data field |
| Indexing | Easy to index fixed fields | Needs care: only the changed subject is evaluated, so less of a problem |

If typed selectors were chosen, every field must sit under its source's namespace
(`select.catalog.*`, `select.ssp.*`) so the shape stays uniform and validation is per
source. CEL is recommended because it removes per-use-case API surface entirely, which is
the point of this section.

**Rego.** CCF already runs Rego (OPA) for policies and playback. It could express these
conditions too, but it's heavier for one-line boolean filters, harder to type-check against
a declared schema, and mixing rule conditions with compliance policies would blur what a
policy is.

## Decisions

1. **Outbox.** Producers write domain events to a `domain_events` table in their own
   transaction. Enqueuing River jobs directly isn't an option: River's `InsertTx` needs a pgx
   transaction, which isn't reachable from inside a GORM transaction (see the note in
   `internal/service/relational/evidence/service.go`).
2. **CEL**, with `cel-go` as a new dependency.
3. **CEL field naming.** Expressions use snake_case, JSON stays kebab-case.
4. **Catalog versions** in phase 2.
5. **`control` and `profile` sources** in phase 2.
6. **Derived fields.** None in phase 1. In phase 2, as many as possible for SSPs, risks,
   catalogs, controls and profiles.
7. **Evidence events.** `evidence.status-changed` (and `evidence.stream-started`) only. An
   event per collection run would be too noisy.
8. **Workflow sources aren't designed around notifications.** Workflows already notify
   people, so the workflow sources were added for acting on other systems: triggering an
   external process when an execution completes, or sending its results somewhere. Nothing
   stops a rule from notifying with them, for example people who aren't CCF users.

## Open questions

None at the moment.
