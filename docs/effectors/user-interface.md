# User interface

What people do through the API: set up agents as effectors, write rules, see what the rules did,
and decide on exceptions. The UI is a client of these routes. The protocol between the API
and effectors is in [wire interface](wire-interface.md); how the API evaluates triggers is in
[triggers](triggers.md).

Throughout, an **effector** is a CCF agent that runs effector plugins. Rules name it by its
agent name.

## Rules don't belong to SSPs

A rule is a top-level resource. An SSP is **one of five things a rule can watch**, not the
container every rule lives in. The simplest rule has nothing to do with SSPs:

> *When* evidence about branch protection is failing, have the `platform-github` effector
> *apply the branch baseline* to the repository the evidence is about.

```mermaid
flowchart LR
  subgraph Rule
    direction LR
    T["Trigger<br/>source + CEL condition,<br/>or event types + CEL filter"] --> A1["Action<br/>effector platform-github<br/>action apply-branch-baseline<br/>target: the evidence's repo"]
    T --> A2["Action<br/>effector platform-notify<br/>action notify-platform<br/>target: #platform"]
  end
```

## Who does what

| Role | Does | Permission (Cedar) |
| --- | --- | --- |
| Admin | Creates and deletes agents and their keys, sets an agent's webhook URL, sees the effector actions agents offer and their health | `admin:manage` for changes (as agent create, update, delete and keys are guarded today), `agent:read` to view |
| Agent operator | Decides what an agent can do as an effector: its effector plugins and **effector actions**, in the agent's config (file, or a remote overlay the agent accepts) | Access to the agent's deployment, or `agent:configure` for overlays |
| Rule admin | Creates, edits, disables and deletes rules. Rules are an admin activity with their own permissions | `rule:create`, `rule:update`, `rule:delete`, **plus** permission on the subjects the rule watches (see [Permissions](#permissions)) |
| Approver | Decides on observations that effectors report, such as exception requests | `effect:decide` |
| Viewer | Sees rules, effects, deliveries | `rule:read` |

## Turning an agent into an effector

An effector is a CCF **agent** that runs effector plugins
([effector interface](effector-interface.md)). There's nothing separate to register: the
admin creates an agent and its key as today, **sets the URL the API should deliver to**, and
the agent's operator adds effector plugins and their actions to its config. An agent can run
collector plugins too.

```mermaid
sequenceDiagram
  autonumber
  actor Admin
  participant API as CCF API
  participant AG as Agent

  Admin->>API: POST /api/admin/agents {name: platform-github}
  Admin->>API: POST /api/admin/agents/{id}/keys
  API-->>Admin: client_id, client_secret (shown once)
  Admin->>API: PUT /api/admin/agents/{id}/effector {webhook-url}
  Admin->>AG: Deploy with key + config (effector plugins, credentials, effector actions)
  API->>AG: effector.verify (to the URL)
  AG->>API: Registers its instance and effector actions (wire interface)
  Admin->>API: GET /api/admin/agents/{id}/effector
  API-->>Admin: instances, webhook status, effector actions
```

What the admin sees for an agent's effector side:

| Field | Example |
| --- | --- |
| Agent | `platform-github` (`5d0c…`; rules store the ID) |
| Webhook | `https://agent-platform.acme.internal/v1/webhook`: `not-set` · `pending-verify` · `ready` · `failing` (deliveries failing) |
| Instances | `3c9e…` (v1.9.0, fresh, last seen 12s ago). Fresh or stale by the API's existing `InstanceStaleAfter` |
| Effector actions | `apply-branch-baseline` (`remediate-apply` on `github.com/acme/*`), `block-prs` (`block` on `github.com/acme/*`) |
| Used by | 14 rule actions in 9 rules (2 degraded) |
| Deliveries | 99.8% delivered in 24h, 3 pending |

Effector actions can't be added or edited from the rule pages. They come from the agent's
configuration ([effector interface](effector-interface.md#effector-actions)): its file, or a
remote configuration overlay within what the agent's `remote_config` allows. The rule
builder shows them read-only.

**Rules store the agent's ID.** Agent names aren't unique (the `ccf_agents.name` column has
no unique index, and agents are soft-deleted), so a rule can't rely on a name. A rule may give
`effector.agent` as a name on input; the API resolves it to the ID if exactly one active agent
has that name (`422` if none or several) and stores the ID. Responses show both. Renaming an
agent therefore doesn't affect its rules.

**Deleting an agent deletes every rule that uses it.** Before deleting, the API lists those
rules and the admin has to confirm:

1. `DELETE /api/admin/agents/{id}` on an agent used by rules answers `409` with the rules
   that will be deleted.
2. `DELETE /api/admin/agents/{id}?confirm=delete-rules` deletes the agent and those rules.
   A deleted rule's effects on *other* agents are cleared first (they get `effect.clear`
   with transition `removed`). The deleted agent's own effects are dropped: it can no longer
   be reached or trusted.

## Anatomy of a rule

A rule has a **name**, unique among rules (compared trimmed and ignoring case; a deleted
rule's name can be reused), a **trigger** (when) and one or more **actions** (do): a rule is
created with at least one, and its last action can't be removed (disable or delete the rule
instead). Rules come in two kinds:
a **state rule** uses `when:` and its effects turn on and off; an **event rule** uses `on:`
and each occurrence fires once. Conditions and targets are [CEL](https://cel.dev)
expressions over the source's subject and event documents. There are no use-case-specific
rule options ([triggers](triggers.md#principle-the-api-exposes-data-rules-decide)). Shown as
YAML for readability; the API takes JSON with the same (kebab-case) keys.

**State rule** (`when`):

```yaml
name: Repos keep branch protection
description: Re-apply the baseline when branch protection evidence fails
enabled: true

trigger:
  source: evidence            # evidence | risk | workflow-execution | workflow-step | ssp | catalog
  when: >                     # CEL → bool, over `subject`
    subject.matches_filter("7c1e…") &&
    subject.status == "not-satisfied"
  for: 30m                    # must hold this long first

actions:
  - effector:
      agent: platform-github            # the agent whose effector actions run this
      action: apply-branch-baseline     # which of its effector actions it runs
    target:
      expr: >                           # CEL → string or list(string), per matching subject
        "github-repo:github.com/" + subject.labels["organization"] + "/" + subject.labels["repository"]

  - effector:
      agent: platform-notify
      action: notify-platform
    target:
      identity: slack-channel:#platform  # a fixed target
```

**Event rule** (`on`):

```yaml
name: Propose policy updates when NIST controls change
enabled: true

trigger:
  source: catalog
  on:                         # event types; each occurrence fires the actions once
    - catalog.control.changed
    - catalog.control.removed
  if: >                       # optional CEL → bool, over `subject` and `event`
    subject.id == "3f1d6c2a-…" &&   # the NIST 800-53 catalog; IDs are UUIDs
    size(event.control.used_by_ssps) > 0

actions:
  - effector:
      agent: platform-github
      action: propose-policy-update     # an action that proposes a change
    target:
      identity: github-repo:github.com/acme/policies

  - effector:
      agent: platform-notify
      action: notify-grc
    target:
      identity: slack-channel:#grc
```

### Trigger

| Field | Meaning |
| --- | --- |
| `source` | Which kind of subject the rule watches: `evidence`, `risk`, `workflow-execution`, `workflow-step`, `ssp`, `catalog` |
| `when` | **State rule**: CEL returning `bool` over `subject`. Effects turn on while it holds and off when it stops |
| `on` | **Event rule**: one or more event types the source declares |
| `if` | Event rules only, optional: CEL returning `bool` over `subject` and `event` |
| `for` | State rules only: how long `when` must hold for **a subject** before that subject counts. Each subject is timed on its own, so one flapping stream doesn't disturb the others. Absorbs flapping |

A rule has either `when` or `on`, never both.

**What `subject` is.** It's the source's **subject document**, not a database model: with
`source: evidence` it's one evidence stream as the evidence source defines it; with
`source: ssp` it's one SSP. It contains exactly the fields its schema declares. Related
objects appear only as flat, size-limited summaries, and nothing else is loaded. A rule
can't walk from a catalog into all its controls, because the catalog's subject doesn't
contain them; per-control rules would need a source whose subject is a control
([subject documents](triggers.md#subject-documents)). The schemas are served by
`GET /api/rules/sources`; [triggers](triggers.md#sources) has the full list.

Some conditions, written out:

| Intent | Source | Expression |
| --- | --- | --- |
| Evidence failing for one team | `evidence` | `when: subject.labels["team"] == "payments" && subject.status == "not-satisfied"` |
| Evidence past its expiry | `evidence` | `when: has(subject.expires) && subject.expires < now` |
| High risks past review | `risk` | `when: has(subject.score) && subject.score >= 15 && subject.status in ["open", "investigating"] && has(subject.review_deadline) && subject.review_deadline < now` |
| A workflow execution completed | `workflow-execution` | `on: [workflow.execution.status-changed]`, `if: event.to == "completed"` |
| Named controls failing on an SSP | `ssp` | `when: subject.controls.exists(c, c.control_id in ["SA-11", "SI-2"] && c.posture == "not-satisfied")` |
| Under 80% of controls satisfied | `ssp` | `when: subject.posture_counts["satisfied"] * 100 < 80 * size(subject.controls)` |
| A risk was accepted | `risk` | `on: [risk.accepted]`, `if: has(subject.score) && subject.score >= 10` |

### Actions

A rule action names **one effector** and **one of that effector's actions**, plus a target:

| Field | Meaning |
| --- | --- |
| `id` | Assigned by the API when the action is created, and never changes. Effects are keyed by it ([below](#rule-actions-are-resources)) |
| `effector.agent` | The agent (with effector plugins) that receives this action's effects: its ID, or a name that exactly one active agent has. Stored as the ID. Required |
| `effector.action` | The effector action to run. It must be one that agent registered. Required |
| `target` | What to act on. See [Targets](#targets). Must be within the targets the effector action allows |
| `delay` | State rules only: how long a subject must have counted (after `for`) before it counts for this action too. Per subject and target, like `for`. Gives escalation: notify now, block after 7 days |
| `repeat` | State rules only, optional: while the effect stays active, deliver it again at this interval (`24h`). The plugin decides what a repeat means: a reminder message, re-asserting a block, retrying a fix |
| `max_repeats` | Optional, with `repeat`: stop repeating after this many repeats. The effect becomes `finished` ([below](#how-often-an-action-fires)) |
| `params` | Optional: values for the parameters the effector action's plugin declares and its operator doesn't lock (wording, layout, what to do on each transition). Checked against the registered schema on save ([action parameters](action-parameters.md)) |

*How* to act is split. The effector action, defined in the agent's config by its operator,
owns which plugin, its credentials and settings, the allowed targets, whether to revert on
clear, and which parameters rules may change. The rule owns *when* and *how often* (`for`,
`delay`, `repeat`), *which effector action*, *on what*, and the **parameters** the operator
leaves open: what a message says, its layout, what to do on each transition
([action parameters](action-parameters.md)).

### How often an action fires

An effect is sent to the effector when it **changes**, not because it's active. Once `for`
has elapsed, the effect is `activated` and delivered once. It isn't delivered again while it
stays active unless:

| What happens | Transition | Delivered |
| --- | --- | --- |
| The subjects or exceptions behind it change | `updated` | Once per change |
| `repeat` elapses | `repeated` | Once per interval, until the last repeat |
| The last repeat (`max_repeats`) is reached | `finished` | Once, instead of that repeat |
| `when` stops holding | `cleared` | Once |
| An admin redelivers it, and its latest generation was delivered | `redelivered` | Once per request |
| `repeat` elapses but the last delivery didn't take (`failed`, or no report) | `redelivered` | Backing off, at most `max(max_repeats, 3)` times in a row; then `finished` ([below](#repeats-count-applied-deliveries)) |

Every delivery carries a new generation, and the effector drops generations it has already
applied, so retries and duplicate webhooks can't fire an action twice. If the condition
clears and holds again later, that's a new activation (after `for` again).

So "notify, and notify again every 24h until fixed" is one rule action with `repeat: 24h`,
not a second action.

**Finished, not cleared.** With `max_repeats: 10`, the tenth repeat is itself delivered as
`finished` (with `repeat-count` 10), not as a tenth `repeated` followed by a separate
`finished` one interval later: the condition still holds, but the rule stops acting on it.
That covers subjects that never change again, for example evidence from a stream that
stopped reporting. A finished effect:

- gets one `finished` delivery, the last repeat, so the plugin can act once more and say
  it's the last (for example "still failing, repeat 10 of 10, no more reminders") instead of
  resolving anything;
- stays `finished` while the same subjects keep matching;
- **triggers again on a new condition**: if a new subject enters it, it's active again, with
  its repeat count back to 0;
- clears as usual if nothing matches any more (a block is still lifted when the problem is
  fixed);
- **resumes when its repeats are raised**: after changing the action's `repeat` or
  `max_repeats` so that the effect has repeats left (`max_repeats` above its repeat count, or
  removed), its next repeat comes one `repeat` after the last one (at once if that time has
  passed) and is delivered as `repeated`, active again with its repeat count kept, or as
  `finished` if it reaches the new `max_repeats`. Nothing is delivered at the moment of the
  change, and the effect stays `finished` until that repeat: its state only changes with a
  delivery.

Lowering `max_repeats` to or below an active effect's repeat count doesn't deliver anything
either: its next repeat is delivered as `finished`, with the repeat count it reached.

#### Repeats count applied deliveries

A repeat only counts toward `max_repeats` when the delivery before it **took**. When a repeat
is due, the API looks at the agent's report of the effect's current generation:

| Report of the current generation | The due repeat |
| --- | --- |
| `applied` or `waiting` | Counts: delivered as `repeated` (or `finished` at `max_repeats`) |
| `dismissed` (a person rejected the result in the provider) | **Stops the repeats**: nothing is delivered or counted, and the effect stays `active` (or `finished`, for a resumed one), its `dismissed` status still shown. The API sends no further repeats or retries for it (raising the action's repeats or a redelivery doesn't resume them) until the condition clears and fires again. It still delivers real changes and explicit human actions: `updated` when a subject enters or leaves (`activated` when one enters a finished effect), a person's Redeliver, and the `redelivered` a params change sends; once such a delivery is reported, its status replaces `dismissed`. A subject entering also resets the stop, and the effect repeats as usual |
| `in-progress`, reported within `max(repeat, 1h)` | Waits for the next report: nothing is delivered or counted, and the repeat stays due. The API looks again one `repeat` interval later |
| `in-progress`, reported longer ago than `max(repeat, 1h)` | Taken as `failed` (plugins may crash mid-work): a **retry**, as below, that counts toward giving up |
| `failed` (a Slack user that doesn't exist), `unknown`, or none yet (including a delivery that failed for good) | A **retry**: a new generation delivered as `redelivered` (the same content), with the repeat count and the state unchanged |

**Retries back off and stop.** Consecutive retries wait longer each time: the n-th waits
`min(repeat × 2^(n-1), max(repeat, 1h))` after the delivery before it. With `repeat: 10m`
that's 10m, 20m, 40m, then 1h; with `repeat: 24h` every retry waits 24h. After
`max(max_repeats, 3)` consecutive retries (3 when `max_repeats` is unset), the effect
**gives up**: instead of another retry it's delivered as `finished` and stays finished, its
failed report kept, so the UI shows a finished effect whose last delivery failed. Any
counted repeat, a dismissed report, a new activation, a subject entering or a clear resets the retries. A
finished effect that gave up resumes when the agent reports a redelivery of it `applied` or
`waiting` (the delivery took, as for counting repeats) (an admin's redeliver, or the one a
params change sends, once the target is fixed): its retries
reset and its next repeat comes one `repeat` after the last one (at once if that time has
passed), counted as usual. It also resumes if its action's `max_repeats` is raised above its
retries ([above](#how-often-an-action-fires)), or a new subject enters it. The `finished`
delivery that gave up being applied doesn't resume it.

The effect stays `active` (or `finished`, for a resumed one) while it retries; the repeats
after a delivery that took count as usual. So a failing effect doesn't end `finished` with its
reminders used up while it never reached anyone, and a target that fails for good (a deleted
user, an archived repository) stops costing deliveries. An action without `repeat` isn't
retried this way.

No source has to define when its subjects are "alive", so this works the same for evidence,
risks, workflows and every other source.

**One repeat count per effect, reset by a new match.** Repeats count from the last time a
subject entered the effect. When a new subject enters, the count goes back to 0. The old
match's remaining repeats are discarded; they aren't kept alongside a new sequence. For
example, with `max_repeats: 10`: two repeats have run for stream A, then stream B also
matches for Alice. The effect is `updated`, the count restarts, and up to 10 more repeats
follow, each covering A and B. It's never 10 repeats for B plus the 8 left for A.

"Notify now, block after a week" is two rule actions, the second with `delay: 7d`.

Timing lives in the rule rather than in the effector action because it's the same for every
plugin, the API is what keeps time, and it shows in the effect's history. The effector action
only says what an activation, update, repeat or clear looks like in its provider.

### Rule actions are resources

A rule's actions are **resources of their own**, with stable IDs, under the rule:

| Route | Does |
| --- | --- |
| `POST /api/rules/{id}/actions` | Add an action; the API assigns its ID |
| `GET`, `PUT`, `DELETE /api/rules/{id}/actions/{actionId}` | Read, change or remove one action |

`GET /api/rules/{id}` still returns the actions inline, for reading. Because effects are keyed
by (action ID, target), what happens to them on an edit is well defined:

| Edit | Effects |
| --- | --- |
| The rule's name or description | Nothing |
| The rule's trigger (`when`, `on`, `if`, `for`) | The rule is re-evaluated; effects are diffed by (action ID, target). Unchanged effects keep their state and generation, so nothing is resolved and re-posted. Subjects still inside `for` (not entered yet) are dropped at once and added back, with the time they started matching, if they still match: until the re-evaluation reaches them, none enters on the old condition |
| An action's target, `delay`, `repeat` or `max_repeats` | That action is re-evaluated and its effects diffed the same way (a target change drops the subjects not entered yet, as for a trigger change). Raised repeats also resume its finished effects that have repeats left ([above](#how-often-an-action-fires)) |
| An action's agent or effector action | Its effects are cleared on the old agent (transition `removed`), and the action is evaluated from scratch on the new one |
| Deleting an action | Its effects are cleared (`removed`). A rule's last action can't be deleted (`422`) |

### Effector actions: where the "how" lives

An effector action is a named, operator-defined thing an agent can do with one of its
effector plugins. It's **not** created from the rule pages: it's part of the agent's
configuration, under the plugin, next to the plugin credentials
([effector interface](effector-interface.md#effector-actions) has the full format). For
example:

```yaml
# agent config, on the agent host (see effector interface for the full format)
plugins:
  github-settings-fixer:
    type: effector
    source: ghcr.io/acme/effector-github-settings:1.0.0
    config: { … }                        # plugin config: credentials
    actions:
      apply-branch-baseline:
        description: Re-apply Acme's branch protection baseline
        effect: remediate-apply         # a label the plugin declares
        targets:
          include: ["github-repo:github.com/acme/*"]
        config: { … }                    # action config: plugin-specific, validated at startup

  slack:
    type: effector
    source: ghcr.io/acme/effector-slack:1.0.0
    config: { … }
    actions:
      notify-platform:
        description: Short alert to platform channels
        effect: notify
        targets:
          include: ["slack-channel:#platform", "slack-channel:#platform-*"]
        config: { template: short }
```

Where each field comes from:

| Field | Written by | Allowed values come from |
| --- | --- | --- |
| `plugins.<p>` (`type: effector`) | The operator | Effector plugins loaded by this agent |
| `effect` | The operator | One of the effect types the plugin's manifest (`Describe()`) declares; the agent refuses the config otherwise |
| `targets.include`, `targets.exclude` | The operator | An allowlist of patterns over the target schemes the plugin declares |
| `config` | The operator | The plugin's config schema, checked by `ValidateAction()` |
| `params.defaults`, `params.locked` | The operator | The plugin's parameter schema ([action parameters](action-parameters.md#operator-controls)) |

The effector registers its actions with the API: name, description, effect type,
allowed targets (with each scheme's value format), and the rule kinds it supports. **The config itself never leaves the
effector.** The API stores the action's name and properties and shows them read-only in the
rule builder.

This answers both "where does the config come from" and "how is it validated":

| Concern | Answer |
| --- | --- |
| Who writes the config | The agent's operator, who also holds the provider credentials and knows the provider |
| Where it's validated | By the plugin, when the agent starts or applies an overlay (`ccf-agent validate` in CI). An invalid action stops the agent from starting, or the overlay is rejected, so invalid config can't reach a rule |
| What the API validates | That the agent exists and registered the named action, that the target is within the action's targets, and that the action registered the rule's kind (state or event) |
| Changing the "how" | Change the agent's config (file or overlay). Every rule using that action picks it up |

A rule admin can tweak an action per rule (a different Slack wording for one rule) through
its **parameters**, as far as the plugin declares them and the operator leaves them unlocked
([action parameters](action-parameters.md)). Anything else needs another effector action.

### One action, one effector, one webhook

Effectors don't subscribe to rules or compete for them. **The API delivers each rule
action's effects only to the effector that action names.** With five effectors running:

```mermaid
flowchart LR
  R["Rule: repos keep branch protection"]
  R --> A1["Action 1<br/>platform-github / apply-branch-baseline"]
  R --> A2["Action 2<br/>platform-notify / notify-platform"]
  A1 -->|"effects for action 1 only"| E1["platform-github"]
  A2 -->|"effects for action 2 only"| E2["platform-notify"]
  E3["eu-github"]
  E4["security-aws"]
  E5["sandbox"]
```

- `eu-github` gets nothing, even if it also registered an `apply-branch-baseline` action.
  Action names are per effector.
- One effect = one (rule action, target) = one effector = one webhook stream. The same
  effect is never sent to two effectors.
- An effector with several instances receives each delivery once, at its registered URL
  ([operations](operations.md#high-availability)).
- To act on two effectors (Slack in two workspaces), add two rule actions.

If the named effector is offline, or re-registers without the action, the rule action turns
`degraded` and nothing else picks it up. An admin can edit the rule to point the action at another
effector that registered a compatible action.

### Which effector actions fit which rules

Each effector action registers the rule kinds it supports, `state`, `event` or both, as its
plugin declares them for that effect ([effect types](effector-interface.md#effect-types)). A
rule can only use actions that registered its kind. The API has no built-in table of effect
types. For example, a plugin's `block` effect would register `state` only, since in an event
rule nothing would ever unblock it.

## Targets

A target is an **identity**: `scheme:value`, for example `github-repo:github.com/acme/repo-1`
or `slack-channel:#platform`. A rule action's `target` has exactly one of:

| Field | Meaning |
| --- | --- |
| `identity` | A fixed identity |
| `expr` | CEL returning `string` or `list(string)`, evaluated for each matching subject with the same variables as the trigger (`subject`, `event`, `now`) |

```yaml
# Fixed
target: { identity: slack-channel:#platform }

# Built from the evidence's labels
target:
  expr: '"github-repo:github.com/" + subject.labels["organization"] + "/" + subject.labels["repository"]'

# Built from the evidence's components (a component's identity in CCF is its identity labels)
target:
  expr: >
    subject.components
      .filter(c, "repository" in c.labels)
      .map(c, "github-repo:github.com/acme/" + c.labels["repository"])

# People: a risk's owners, by their linked Slack account
target:
  expr: subject.owners.filter(o, has(o.slack_user_id)).map(o, "slack-user:" + o.slack_user_id)
```

Derived targets are what make SSP-free rules work: "fix *the repo this evidence is about*".
Nothing about targets is source-specific: the expression reads whatever the source's subject
exposes.

**Mapping is the rule admin's job.** CCF stores no `scheme:value` identities: evidence
subjects have IDs, types, titles, props and links, and a component's identity is a set of
labels. Even if it stored one, it couldn't assume it's what a given plugin expects. The rule
admin builds the target the effector action needs from labels, props or other subject fields,
including any transformation, in the target expression. The scheme's published format
([below](#who-validates-a-target)) tells them what that is, and the API checks the result
against it.

### Picking a fixed target

Picking the effector action first narrows the target **scheme** to a dropdown of the schemes
that action accepts (declared by its plugin and present in its `targets.include`), so a rule
can't pick a scheme its action would reject ([action parameters](action-parameters.md#targets-in-the-rule-builder)).
For the value of a fixed `identity`, the rule builder offers a **dropdown** when it can, and
free text otherwise:

- **Published targets.** An effector action can publish the targets its plugin can list
  (the Slack channels the bot is in, the repositories the GitHub App can see), filtered by
  the action's `targets` patterns. The effector refreshes the list periodically. Publishing
  is opt-in per action, because it sends the names to the API
  ([effector interface](effector-interface.md#published-targets)).
- **Free text**, always allowed, checked against the scheme's format. A target that isn't
  in the published list yet (a channel created a minute ago) still works.

`GET /api/effector-actions/{agent}/{action}/targets?q=` serves the dropdown from what the
API has stored, so it works while the agent is offline. Each entry has an `identity` and a
`label` (for example the channel's display name).

### Who validates a target

Producing the right format is the rule admin's job, but they don't have to guess it: the
plugin publishes it. Each
target **scheme** a plugin supports comes with a value format (a regular expression), a
description and an example, and the effector registers them with each action. If a plugin
identified channels by number, its scheme would say so (`^[0-9]+$`, "numeric channel ID",
example `slack-channel-id:4211`), and the rule builder shows that next to the target field.

| Check | Where | When | On failure |
| --- | --- | --- | --- |
| `scheme:value` syntax | API | Rule save (fixed identity, or an expression that depends on neither `subject` nor `now`: a constant, evaluated once), each evaluation (expressions) | `422`, or the target is skipped with a warning on the effect |
| Value matches the scheme's format | API, using the format the effector registered | Same | Same |
| Identity matches the effector action's `targets` patterns | API | Same | Same |
| Same checks again | Agent | Each delivery | `403`, reported |
| The target exists and is usable (the channel exists, the bot is in it) | Plugin | Apply | Status `failed` with the plugin's message, shown on the effect |

Only the last check needs the provider, so it's the only one a rule admin finds out about
after saving. `POST /api/rules/preview` shows each resolved target with the format checks
applied.

**Fan-out and grouping:** a rule produces **one effect per (rule action, target)**. If three
failing evidence streams all resolve to `github-repo:github.com/acme/repo-1`, the effect for
that repo lists all three as its subjects, and it clears when the last of them passes. A block
stays in place until all three are fixed, and a fix runs once for the repo.

**Subjects are still handled one by one.** Inside an effect, each subject has its own timing
(`for`, `delay`) and its own entry and exit, and every delivery says which subjects entered or
left. A plugin can therefore act per subject when that makes sense for its provider. For
example, a Slack plugin can post **one message per stream**: when Alice's stream A and stream B
both fail, the effect for `slack-user:…alice` lists both, and the plugin keeps two messages,
each edited or resolved on its own as A or B changes. How a plugin uses this is up to the
plugin; the effect only guarantees the per-subject information.

For event rules, each occurrence gets its own effect: one effect per (rule action, target,
occurrence).

## When an expression fails

An expression can fail at evaluation time even though it type-checked: a label the subject
doesn't have (`subject.labels["owner"]`), a division by zero, a list index out of range.

- **A failing `when` or `if` counts as no match** for that subject. It never activates an
  effect, and if it fails on a subject that was matching, that subject stops matching.
- **A failing target expression produces no target** for that subject, so no effect is
  created for it. The same goes for an identity the effector action can't accept, or one
  longer than 1024 bytes (an effect's key can't hold more). A target expression that
  resolves to more than 1000 distinct identities for one subject fails the same way: the
  action has no target for that subject, and the error says how many it resolved to.
- **One rule's failure never stops another's.** When the database rejects what a rule's
  evaluation of a subject would store (a data error), only that rule's changes for the
  subject are undone and the failure is recorded on the rule (with its SQLSTATE; the API log
  has the details). The subject's other rules are still evaluated.
- **Every failure is counted and kept visible**, per rule and per rule action: the subject,
  the expression, the error and when it last happened. The rule view shows them, and
  `POST /api/rules/preview` shows them for the current subjects, so a rule that silently
  matches nothing, or loses a DM because a label is missing, is visible.
- The validator **warns** about unguarded map lookups when the rule is saved, and suggests a
  guard (`"owner" in subject.labels && …`). A target expression only runs for subjects the
  rule's condition holds for, so the condition's guards count for it: with `when:
  '"owner" in subject.labels && …'`, the target `"slack-username:" + subject.labels["owner"]`
  doesn't warn. Only guards that hold whenever the condition is true count: guards joined
  with `&&` at the top of `when` (state rules) or `if` (event rules), not ones under `||`, `!`
  or a ternary. They guard the real `subject`, never a macro's variable: in
  `subject.components.map(c, c.labels["owner"])` the lookup still warns, even when the
  variable is itself named `subject`.

## Examples

**The feature request: evidence failed → Slack.**

```yaml
trigger:
  source: evidence
  when: subject.labels["team"] == "payments" && subject.status == "not-satisfied"
  for: 15m
actions:
  - effector: { agent: platform-notify, action: notify-payments }
    target: { identity: slack-channel:#payments-alerts }
```

**SSP posture blocks changes to one of its components.**

```yaml
trigger:
  source: ssp
  when: >
    subject.id == "9a4e01b7-…" &&   # the Repo-1 SSP
    subject.controls.exists(c, c.control_id in ["SA-11", "SI-2"] && c.posture == "not-satisfied")
actions:
  - effector: { agent: platform-notify, action: notify-owners }
    target: { expr: 'subject.contacts.filter(c, has(c.slack_user_id)).map(c, "slack-user:" + c.slack_user_id)' }
  - effector: { agent: platform-github, action: block-prs }
    target: { identity: github-repo:github.com/acme/repo-1 }
    delay: 24h
```

**Risk: high risks past their review deadline notify their owners, and again every day until
they're reviewed.**

```yaml
trigger:
  source: risk
  when: >
    has(subject.score) && subject.score >= 15 &&
    subject.status in ["open", "investigating"] &&
    has(subject.review_deadline) && subject.review_deadline < now
actions:
  - effector: { agent: platform-notify, action: notify-owners }
    target: { expr: 'subject.owners.filter(o, has(o.slack_user_id)).map(o, "slack-user:" + o.slack_user_id)' }
    repeat: 24h
    max_repeats: 10
```

**Workflow: when a quarterly access review completes, hand its results to another system.**
Workflows already notify CCF users, so this is the kind of use the workflow sources were added
for. Notifying is still possible, for example people outside CCF.

```yaml
trigger:
  source: workflow-execution
  on: [workflow.execution.status-changed]
  if: subject.definition.name == "quarterly-access-review" && event.to == "completed"
actions:
  - effector: { agent: grc-bridge, action: send-review-results }   # e.g. a plugin-declared `dispatch` effect
    target: { identity: grc-system:access-reviews }
```

**Risk event: tell GRC whenever a risk is accepted.**

```yaml
trigger:
  source: risk
  on: [risk.accepted]
  if: has(subject.score) && subject.score >= 10
actions:
  - effector: { agent: platform-notify, action: notify-grc }
    target: { identity: slack-channel:#grc }
```

## Creating a rule

The rule builder is data-driven: it asks the API what triggers exist and which effector
actions can be used, instead of hard-coding them.

```mermaid
flowchart TD
  S1["GET /api/rules/sources<br/>per source: subject and event types<br/>(CEL declarations), event names"] --> S2["User writes when, or on + if<br/>(editor with completion, or forms that write CEL)"]
  S2 --> S3["GET /api/effector-actions?kind=state&target-scheme=github-repo<br/>(effector, action) pairs that fit this rule"]
  S3 --> S4["User picks effector + action for each rule action,<br/>then a fixed identity or a target expression"]
  S4 --> S5["POST /api/rules/preview"]
  S5 --> S6{"Preview OK?<br/>matches now, resolved targets,<br/>effector ready"}
  S6 -- "no: 422 with reasons" --> S4
  S6 -- yes --> S7["POST /api/rules"]
  S7 --> S8["Effects created (inactive);<br/>rule evaluated immediately"]
```

`POST /api/rules/preview` evaluates the rule without saving it and returns:

- the subjects that match **now** (for example 4 failing evidence streams);
- the targets those resolve to, per rule action (for example
  `github-repo:github.com/acme/repo-1`, `github-repo:github.com/acme/repo-7`), and any that
  fall outside the effector action's targets;
- expression cost estimates, and how long evaluation took;
- each named effector's status;
- evaluation errors (the first 100), with `error-count`, every error counted, and
  `errors-truncated` when some aren't listed;
- warnings, such as target expressions that returned nothing for some subjects.

Validation on save (`422` with field errors):

| Check | Example error |
| --- | --- |
| Expressions compile and type-check against the source's declared types | `when` line 1, col 9: undefined field `staus` |
| `when` and `if` return `bool`; target expressions return `string` or `list(string)` | target expression returns `map`, expected `list(string)` |
| Expression cost is under the limit | Estimated cost 1.2M exceeds 100k |
| An expression is at most 8192 characters (Unicode code points), on save and in preview | the expression is 9000 characters long; at most 8192 are allowed |
| The source supports the rule kind and event types | `catalog` has no state (`when`) rules; `ssp` has no event `ssp.deleted` |
| The agent exists and registered the named action | No agent named `platform-gihub` |
| It registered the named action | `platform-notify` has no action `apply-branch-baseline` |
| The action registered the rule's kind | `block-prs` only registered `state` rules |
| A fixed `identity` matches its scheme's format | `slack-channel-id:general` must match `^[0-9]+$` (numeric channel ID) |
| A fixed `identity` is within the action's targets | `slack-channel:#random` isn't allowed by `notify-platform` |
| A fixed `identity` is at most 1024 bytes | the identity is 3012 bytes long; at most 1024 are allowed |
| `delay` and `repeat` are only used on state rules | `repeat` needs a state rule |
| `max_repeats` is only used with `repeat` | `max_repeats` needs `repeat` |
| `for`, `delay` and `repeat` are at most 3650 days each | invalid duration "87601h": at most 3650d |
| Map lookups in expressions are guarded (a warning, not an error); a target expression also counts the guards `&&`-joined at the top of the rule's `when` or `if` | `subject.labels["owner"]` fails on streams without the label: use `"owner" in subject.labels` first |
| The user saving can read the whole source | `403`: no type-level read permission on `risk` |

An effector that's offline when the rule is saved isn't an error: the rule is saved with
the action `degraded`, and a warning.

## Seeing what happened

| View | Shows |
| --- | --- |
| Rule | State per target: inactive, pending (inside `for`), active. When each turned on. |
| Effect | Desired generation vs applied generation, applied status (`in-progress`, `waiting`, `applied`, `failed`, `dismissed`) and for how long, delivery failed (a generation whose delivery gave up after 24h, or that the agent answered without taking it, such as `401`, `421 wrong-recipient`, `400`, `413`, `422`, `431` or a redirect: when and why, with the agent's answer; [recovery](wire-interface.md#recovery)), the links the plugin reported (the message, the pull request, the settings page), the subjects that caused it |
| Deliveries | Each webhook attempt in the last 24 hours: generation, event, response, retries |
| History | Every generation with its transition and reason, for the last 24 hours ([retention](operations.md#retention)) |

Actions: **redeliver** an effect (a failed delivery is re-sent as is, whatever the effect's
state), **disable** a rule. There's no resync of an effector: an agent fetches its effects at
startup, and failed deliveries are re-sent one effect at a time
([recovery](wire-interface.md#recovery)).

**Disabling a rule clears its effects.** Every active effect gets `effect.clear` with
transition `disabled`, so blocks are lifted and notifications resolved, and every effect of
the rule is shown as `disabled`. The rule isn't evaluated while disabled. Enabling it
evaluates it again from scratch: effects whose condition holds activate again (after `for`).

## Exceptions and decisions

Effectors report things the API should decide on, called *observations*. Plugins name
them however they like; the API handles them by **kind**
([wire interface](wire-interface.md#observations)). They appear in a decision queue:

| Kind | Decisions |
| --- | --- |
| `exception-request` | Accept → an exception on the effect for the requested `ref`, with an expiry and optionally a link to a risk or POA&M item. Reject → nothing changes |
| `dismissed` (a human rejected the plugin's result in the provider) | Acknowledge, or open a risk |
| `notice` | Acknowledge, or open a risk |

An accepted exception changes the effect, so the effector gets a new generation. What an
exception means in the provider is up to the plugin. Effectors never decide exceptions
themselves.

## Permissions

Rules are an admin activity with their own resource and permissions (`rule:read`,
`rule:create`, `rule:update`, `rule:delete`). They aren't scoped to an SSP or label set.

On top of that, **whoever saves a rule must be able to read its whole source**:

| Check | When | Otherwise |
| --- | --- | --- |
| The user saving can read **every** subject of the rule's source: a type-level `read` on the source's authz resource (table below), not a check on individual subjects | Every create and every update, against the user making that change | `403`: the change is rejected |

| Source | Authz resource (`internal/authz/manifest.yaml`) |
| --- | --- |
| `evidence` | `evidence` |
| `risk` | `risk` |
| `workflow-execution` | `workflow-execution` |
| `workflow-step` | `step-execution` |
| `ssp` | `ssp` |
| `catalog` | `catalog` |

Rules have **no owner**. They run as the system, and nobody's permissions are attached to
them at evaluation time. The save check is what keeps that safe: a rule can only be created or
changed by someone who could read everything it can match, so it never sees more than its
last editor could.

This is also why there's no owner to inherit from. If A creates a rule and B edits it, B is
checked as B. If B can't read the whole source, B's change is rejected, even if it only
touches the description. B can never borrow A's view by editing A's rule.

The rule records `created-by`, `created-at`, `updated-by` and `updated-at`, and every change
is in its history. That's for audit only; it doesn't affect what the rule sees.

## Routes

User routes take a user JWT.

| Route | Purpose |
| --- | --- |
| `POST /api/admin/agents`, `.../keys` | Create an agent and its keys (existing routes) |
| `DELETE /api/admin/agents/{id}?confirm=delete-rules` | Delete an agent and the rules that use it. Without `confirm`, `409` lists those rules. Where the rule engine isn't running, `503` lists them |
| `PUT /api/admin/agents/{id}/effector` | Set the agent's webhook URL (`https`); starts verification |
| `GET /api/admin/agents/{id}/effector` | An agent's effector side: instances, webhook status, effector actions, rule actions using them |
| `GET /api/effector-actions` | Registered effector actions across agents; filter by `agent`, `kind`, `effect`, `target-scheme` |
| `GET /api/effector-actions/{agent}/{action}/targets?q=` | Targets for the dropdown: published by the agent, plus matching components |
| `GET /api/rules/sources` | The trigger catalogue: per source, the CEL type declarations of its subject and events, with a description per field |
| `POST /api/rules/preview` | Dry run |
| `GET`, `POST /api/rules`; `GET`, `PUT`, `DELETE /api/rules/{id}` | Rules. `GET` includes the actions; `PUT` changes the rule's own fields only |
| `POST /api/rules/{id}/actions`; `GET`, `PUT`, `DELETE /api/rules/{id}/actions/{actionId}` | Rule actions, with stable IDs ([rule actions are resources](#rule-actions-are-resources)) |
| `PUT /api/rules/{id}/enabled` | Enable or disable (`{"enabled": true}` or `false`; without `enabled` it's a 422). Disabling clears the rule's effects |
| Every rule and rule action write | `503` on a server whose rule engine isn't running (effectors off or `CCF_WORKER_ENABLED=false`): the change couldn't be applied to effects, so it isn't saved. Reads and the dry run still work |
| `GET /api/rules/{id}/effects` | Effects of a rule, paged; each lists its first 100 subjects with `subjects-total`, like `GET /api/effects/{id}` |
| `GET /api/effects/{id}`, `.../history`, `.../deliveries` | One effect. `GET` lists its first 100 subjects, oldest match first, with `subjects-total` counting them all; its `document` carries only the entered subjects among those, and `document-subjects-omitted` counts the rest, and the first 100 entered and 100 left subjects of `trigger.changes`, with `document-changes-total` (`entered`, `left`) counting them all. `history` is paged (50 generations a page, at most 100), newest first; each generation lists its first 100 entered and left subjects, with `entered-total` and `left-total` |
| `GET /api/effects/{id}/changes?generation=&page=&limit=` | The subjects of an effect's changes, paged (100 a page, at most 500), entered first, each kind by ID, as `{id, change}` (`entered` or `left`). Without `generation`, the document's `trigger.changes`; with it, the subjects that entered or left with that generation of the history (404 once the history no longer has it) |
| `GET /api/effects/{id}/subjects?page=&limit=` | All of an effect's subjects, paged (100 a page, at most 500), pending ones included, each with the title, link and document the rule saw |
| `POST /api/effects/{id}/redeliver` | Re-send. When the latest generation is undelivered, sends that generation again, in any state, without a new one. Otherwise, for an active or finished effect, applies again: a new generation with transition `redelivered` and the same content, so the agent doesn't drop it as already applied; any other effect is a `409` |
| `GET /api/observations?decision=pending` | Decision queue |
| `POST /api/observations/{id}/decision` | Accept or reject |

## Decisions

Questions raised while writing this document, and how they were answered.

1. **Target mapping.** CCF can't assume an identity it holds is what a plugin expects. Rule
   admins map subject data to the target format, transforming it in the target expression
   if needed. Subject templates aren't required to declare identities.
2. **Writing CEL.** Start with an expression editor with completion from
   `GET /api/rules/sources`, and experiment from there. No condition forms for now.
3. **Per-rule parameters.** Rules set `params` within the plugin's schema; operators lock
   or default them per effector action (see [action parameters](action-parameters.md)).
4. **Agent references.** Rules store the agent's ID, because agent names aren't unique in
   the code. That makes the earlier "renaming is forbidden" rule unnecessary: renaming no
   longer affects rules. Deleting an agent warns, then deletes every rule that uses it.
5. **Permissions and ownership.** Rules are an admin activity with their own
   permissions, not scoped to SSPs or labels. Whoever creates or edits a rule must be able to
   read its whole source, or the change is rejected. Rules have no owner: they run as the
   system, and `created-by` / `updated-by` are kept for audit only.
6. **Actions are resources.** Rule actions have stable IDs and their own routes, so editing a
   rule or an action never resets effects that didn't change. (This replaces an earlier
   decision to edit actions only inline in the rule document.)
7. **Event batching.** Not in v1: one effect per occurrence. Batching can come later if
   needed.
8. **Disabling.** Clears the rule's effects and shows them as `disabled`.
9. **People as targets.** Subject documents expose people's linked Slack user IDs
   (`slack_user_id`) next to their email.

## Open questions

None at the moment. Remaining details can be settled during implementation.
