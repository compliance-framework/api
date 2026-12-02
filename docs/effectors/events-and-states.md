# Events and states reference

Every state a rule can test and every event a rule can react to, with **how the API
computes it** and where in the code it comes from. [Triggers](triggers.md) explains how
rules use them; this document is the list.

Status: **proposal**. Phase 1 needs only the evidence source; the other sources come in
phase 2 ([phasing](operations.md#phasing)). Items marked *later* aren't needed in either.

## Summary

| Source | States (for `when`) | Events (for `on`) |
| --- | --- | --- |
| `evidence` | `status` | `evidence.stream-started`, `evidence.status-changed` |
| `risk` | `status`, `score`, `review_deadline` | `risk.created`, `risk.status-changed`, `risk.accepted`, `risk.reviewed`, `risk.score-changed`, `risk.deleted`; *later*: link events |
| `workflow-execution` | `status` | `workflow.execution.status-changed` |
| `workflow-step` | `status`, `assignee` | `workflow.step.status-changed`, `workflow.step.assigned`, `workflow.step.reassigned` |
| `ssp` | `controls[].posture`, `controls[].implementation_status`, `posture_counts` | `ssp.control.posture-changed`, `ssp.changed` |
| `catalog` | `active` (no state rules) | `catalog.created`, `catalog.deleted`, `catalog.activated`, `catalog.deactivated`, `catalog.control.added`, `catalog.control.changed`, `catalog.control.removed` |

## How producers emit

Every event below is written by its **producer**, in the same transaction as the change,
into the outbox ([pipeline](triggers.md#pipeline)). Two producers aren't sources of their own: filter
changes write `filter.changed` so rules that use `matches_filter` re-evaluate
([filters](triggers.md#filters)), and the SSP recompute job writes the derived SSP events. Each producer also writes a
`<source>.subject-changed` notice, which is what makes state rules re-evaluate. Producers
are the places in the code where the change already happens; the table under each source
names them.

Every event document has these fields, plus the source-specific ones:

| Field | Type | Meaning |
| --- | --- | --- |
| `type` | string | For example `risk.status-changed` |
| `occurred_at` | timestamp | When the change was committed |
| `actor` | `{kind: user \| agent \| effector \| system, id?}` | Who caused it, when known |
| `subject_id` | string | The subject the event is about |

`from`/`to` events are only emitted when the value actually changed. Writing the same
status again emits nothing.

## `evidence`

**Subject:** an evidence stream (all evidence with the same stream UUID), represented by its
latest evidence, the one with the greatest `end`.

### States

| Field | Values | Computed from |
| --- | --- | --- |
| `status` | `satisfied`, `not-satisfied`, `expired` | `Status.Data().State` (OSCAL objective status) of the stream's latest evidence, or `expired` when that evidence has an `expires` and the evaluation time is at or past it |
| `reported_status` | `satisfied`, `not-satisfied` | `Status.Data().State` of the stream's latest evidence, expired or not |
| `expires` | timestamp, optional | The latest evidence's `expires` |
| `end` | timestamp | The latest evidence's `end`. `now - subject.end` is how long since the stream last reported |

**Expired streams.** Once a stream's latest evidence has expired, its status is `expired`:
the evidence is no longer worth what it said, so rules on `status == "not-satisfied"` stop
matching it and its effects clear (or update) as usual, while rules on `status == "expired"`
can act on it. Nothing is stored: the subject document is computed as of each evaluation, and
the engine schedules an evaluation of the stream at its `expires`
([timers](triggers.md#timers)). New evidence gives the stream back its own status (or keeps
it expired, if it arrives already expired). Ingest gives evidence without `expires` a default
one (`end` plus `CCF_EVIDENCE_DEFAULT_EXPIRY_MONTHS`, 1 by default), so a stream that stops
reporting expires a month after its last evidence unless its plugin sets a shorter `expires`.
A stream whose evidence has no `expires` at all never expires and keeps its last status;
rules can still compare `end` with `now` for those.

### Events

| Event | Emitted when | How it's computed | Event fields |
| --- | --- | --- | --- |
| `evidence.stream-started` | The first evidence of a stream is stored | Ingest finds no previous evidence for the stream UUID | `status` |
| `evidence.status-changed` | A stream's latest status differs from the previous latest | Ingest reads the stream's current latest status before inserting. If the new evidence becomes the latest (greater `end`) and its status differs, emit | `from`, `to` |

Evidence that arrives late (an `end` older than the current latest) doesn't change the
latest, so it emits nothing.

**Producers:** single ingest (`POST /api/evidence`) and the batch ingest worker
(`internal/service/worker/evidence_batch_worker.go`). A batch emits at most one event per
stream: the first `from` and the last `to`, and nothing if they're equal. Every ingest also
writes `evidence.subject-changed` for each stream it touched, since `end` changes on every run
([when a subject counts as changed](triggers.md#when-a-subject-counts-as-changed)).

## `risk`

**Subject:** a risk.

### States

| Field | Values | Computed from |
| --- | --- | --- |
| `status` | `open`, `investigating`, `mitigating-planned`, `mitigating-implemented`, `risk-accepted`, `remediated`, `closed` | `Risk.Status` (`internal/service/relational/risks/models.go`) |
| `likelihood`, `impact` | risk level, optional | `Risk.Likelihood`, `Risk.Impact` |
| `score` | int, optional | `NumericalRiskScore` (`risks/scores.go`): likelihood rank × impact rank, 1–25. Absent when either is unset |
| `review_deadline` | timestamp, optional | `Risk.ReviewDeadline` |

### Events

Risks already keep an event log, the `risk_events` table. Most rule events correspond to a
`risk_events` type, and are written to the outbox **next to** that row, by the same code. The
writers of `risk_events` today are `RiskService.logRiskEvent` and `logRiskEventWithSnapshot`,
the leverage drift handlers (`emitLeverageDriftRiskEvent`), and the risk-evidence worker
(`internal/service/worker/risk_evidence_worker.go`). All of them have to write the outbox row
too; a shared helper keeps that in one place.

`risk.deleted` is the exception: deleting a risk writes a score snapshot but no `risk_events`
row, and the risk's event rows are deleted with it. `RiskService.Delete` writes
`risk.deleted` to the outbox itself, with the risk's last subject document, before the rows go.

| Event | Corresponding `risk_events` type | Event fields |
| --- | --- | --- |
| `risk.created` | `created` | `status` |
| `risk.status-changed` | `status_changed` | `from`, `to` |
| `risk.accepted` | `accepted` | `accepted_until?`, `justification?` |
| `risk.reviewed` | `reviewed` | `next_review_deadline?` |
| `risk.score-changed` | `score_updated`, `score_reassessed` | `from`, `to` |
| `risk.deleted` | none (written by `RiskService.Delete`) | — (`subject` is the risk as it was) |
| *later* `risk.linked`, `risk.unlinked` | `evidence_linked`, `control_linked`, `component_linked`, `subject_linked`, `threat_linked` and their `*_unlinked` | `kind` (evidence, control, …), `id` |

`last_seen`, `remediation_created` and `threat_updated` aren't exposed in v1.

## `workflow-execution` and `workflow-step`

**Subjects:** a workflow execution; a step execution (which also carries its execution's
fields as `subject.execution`).

### States

| Source | Field | Values | Computed from |
| --- | --- | --- | --- |
| `workflow-execution` | `status` | `pending`, `in_progress`, `overdue`, `completed`, `failed`, `cancelled` | `WorkflowExecution.Status` |
| `workflow-step` | `status` | `pending`, `blocked`, `in_progress`, `overdue`, `completed`, `failed`, `skipped`, `cancelled` | `StepExecution.Status`. `cancelled` is set when the execution is cancelled (`Manager.CancelExecution`) |
| `workflow-step` | `assignee` | `{kind: user \| group \| email, id?, email?, slack_user_id?}` | The step's assignment; `slack_user_id` from the user's linked Slack account |

`overdue` is already a stored status, set by the overdue checker (`internal/workflow/overdue.go`),
so rules don't need to compute it.

### Events

| Event | Emitted when | Event fields |
| --- | --- | --- |
| `workflow.execution.status-changed` | An execution's status changes | `from`, `to` |
| `workflow.step.status-changed` | A step's status changes | `from`, `to`, `reason?` (for `failed`) |
| `workflow.step.assigned` | A step gets its first assignee | `assignee` |
| `workflow.step.reassigned` | A step's assignee changes | `from`, `to` |

**Producers:** status changes go through `WorkflowExecutionService.UpdateStatus` and
`StepExecutionService.UpdateStatus`, and the helpers that use them (`Start`, `Complete`,
`Fail`, `Block`, `Unblock`), plus `BulkFailWithTx`, cancellation (`Manager.CancelExecution`,
which also cancels steps) and the overdue checker. Assignment goes
through `StepExecutionService.AssignTo` and `ReassignWithTx`. Emitting in those few methods
covers every path.

## `ssp`

**Subject:** an SSP. Its control fields are **derived**: no single write changes them, so a
derived job computes them ([cascades](triggers.md#cascades)).

### States

| Field | Values | Computed from |
| --- | --- | --- |
| `controls[]` | one entry per control in the SSP's profiles | The SSP's profiles, resolved (an SSP can import several) |
| `controls[].posture` | `satisfied`, `not-satisfied`, `inherited`, `not-applicable`, `planned`, `attention` | The lineage posture ladder (constants in `internal/api/handler/lineage.go`), minus `out-of-scope`, since controls outside the profiles aren't listed: decisive evidence wins (`not-satisfied` over `satisfied`); otherwise the implementation status decides (`not-applicable`, `planned`, or `attention` when nothing explains the gap). `inherited` when a leveraged authorization covers it |
| `controls[].implementation_status` | OSCAL implementation status, when uniform across the control's components | The same input the lineage view uses |
| `posture_counts` | `map(string, int)`, keyed by posture | Counts over `controls`. Always has every posture as a key (0 when none), so expressions can index it safely. Rules compute ratios themselves, for example `posture_counts["satisfied"] * 100 / size(subject.controls)` |

The ladder has to move from the lineage handler into a service, so the HTTP view and the
derived job use one definition.

### Events

| Event | Emitted when | How it's computed | Event fields |
| --- | --- | --- | --- |
| `ssp.control.posture-changed` | One control's posture changed | `ssp.recompute` compares each control's new posture with the stored projection | `control_id`, `catalog_id`, `from`, `to` |
| `ssp.changed` | Any field of the SSP's subject document changed | `ssp.recompute` compares the new document with the stored projection | `changed_fields` (top-level field names) |

**Producer:** the `ssp.recompute` job. It runs for an SSP when anything its posture depends
on changes: evidence matching the SSP's scope or filters, its risks, its implemented
requirements, its profile, control links, leveraged authorizations. It stores the projection
it computed, so the next run can diff against it.

## `catalog`

**Subject:** a catalog. A catalog has no failing or passing state, so it only supports event
rules.

### States

| Field | Values | Computed from |
| --- | --- | --- |
| `active` | bool | `Catalog.Active` |

### Events

| Event | Emitted when | Event fields |
| --- | --- | --- |
| `catalog.created` | A catalog is created or imported for the first time | — |
| `catalog.deleted` | A catalog is deleted | — |
| `catalog.activated`, `catalog.deactivated` | `active` changes | — |
| `catalog.control.added` | A control ID exists after the change and didn't before | `control` |
| `catalog.control.changed` | A control ID exists before and after, and its content differs | `control`, `changed_fields` |
| `catalog.control.removed` | A control ID existed before and doesn't after | `control` (as it was) |

`control` is `{id, title, group_id?, parent_id?, used_by_ssps: list(string)}`.

**How control changes are computed.** Catalog writes can touch one control
(`POST`/`PUT /api/oscal/catalogs/{id}/controls/...`) or the whole catalog
(`PUT /api/oscal/catalogs/{id}`, `oscal import` from the CLI). All of them go through one
**diff** in the same transaction:

```mermaid
flowchart LR
  B["Load the catalog's controls<br/>before the write"] --> W["Apply the write"]
  W --> A["Load the controls after"]
  A --> D{"Match by control ID"}
  D -->|"only after"| AD["catalog.control.added"]
  D -->|"only before"| RM["catalog.control.removed"]
  D -->|"both, canonical form differs"| CH["catalog.control.changed<br/>changed_fields"]
  D -->|"both, same"| NO["nothing"]
```

- Controls are compared in a **canonical form**: OSCAL JSON with sorted keys and without
  fields that change on every save (internal IDs, timestamps).
- `changed_fields` lists the top-level OSCAL control fields that differ: `title`, `class`,
  `params`, `props`, `links`, `parts`, `controls` (sub-controls), plus `group` when the control
  moved.
- A renamed control ID is a `removed` plus an `added`: the ID is the only identity a control
  has.
- `used_by_ssps` is computed when the event is emitted: SSPs whose resolved profiles include
  the control.

Replacing a large catalog can emit thousands of `catalog.control.*` events, and v1 has no
event batching: an event rule fires once per control. Rules should narrow with `if` (for
example only controls used by an SSP).

**Producers:** the catalog write handlers (`internal/api/handler/oscal/catalogs.go`: catalog,
group and control create, update, delete and activation) and the `oscal import` command.

## Decisions

1. **Catalog versions** in phase 2: `catalog.control.changed` compares stored revisions.
2. **`control` and `profile` sources** in phase 2 ([triggers](triggers.md#phase-2-control-and-profile)).

## Open questions

1. **Late evidence.** Should evidence with an older `end` than the current latest ever
   change the stream's state (for example when the latest was recorded by mistake)?
2. **Risk link events.** Are `risk.linked` / `risk.unlinked` needed in v1?
3. **SSP recompute scope.** Recomputing an SSP's posture on every matching evidence change
   could be expensive for large SSPs. Debounce per SSP (for example at most once a minute)?
4. **Catalog canonical form.** Which fields are volatile and excluded from the diff? This
   needs a look at what catalog updates rewrite today.
