# Action parameters

A rule can match anything its source exposes: failing evidence, but also passing evidence,
a risk that was accepted, a catalog that changed. What the effect *looks like*, though, was
fixed per effector action: the Slack plugin said "🔴 Failing since" whatever the rule meant.
Changing the wording meant asking the operator for another effector action, one per message.

Action parameters let a rule shape what its action does, within limits the plugin declares
and the operator controls:

| Who | Owns |
| --- | --- |
| **Plugin** | Which parameters exist, their types, allowed values and defaults: a **parameter schema** per capability |
| **Operator** (agent config) | Credentials, allowed targets, and per effector action: defaults for parameters, and which parameters rules **can't** change (locked) |
| **Rule admin** (rule action) | Values for the unlocked parameters: wording, layout, which transitions to act on |

This replaces the earlier decision "no plugin configuration in the rule". The operator still
has the last word: a rule can only set what the plugin declares and the operator leaves open.

## The parameter schema

Each capability in the plugin's manifest can declare `params_schema`: a JSON Schema for the
rule action's `params` object. To keep it renderable as a form and checkable by the API, it's
a **subset** of JSON Schema:

| Construct | Allowed | The rule builder shows |
| --- | --- | --- |
| Root | `type: object`. No `default` on the root: set defaults on its properties | A form |
| `type: object` with `properties` | Nested up to 3 levels. Unknown properties are rejected (as if `additionalProperties: false`) | A group of fields |
| `type: string` | `enum`, `maxLength` (default 4096), `format: template` | `enum`: a **dropdown**. `template`: a text area with the template variables listed. Otherwise a text field |
| `type: boolean` | | A toggle |
| `type: integer` | `minimum`, `maximum` | A number field |
| `type: array` of `type: string` with `enum` | | A multi-select |
| Every field | `title`, `description`, `default` | Label, help text, placeholder |
| `x-ccf-variables` (on a `template` field) | A list of `{name, description}` | The variables a template can use |
| `x-ccf-order` (on an object) | Property names, each once | The fields in that order (others after, by name). JSON objects don't keep key order, and the API stores schemas as `jsonb`, so a schema that cares about order says so |
| `x-ccf-depends-on` (on a non-object field) | The name of a sibling boolean property, or `name=value`: a sibling `string` property with an `enum`, and one of its values | The field only while that toggle is on ("Reply text" under "Reply"), or while that dropdown has that value ("Show labels" under `layout=detailed`). Values are still validated either way |

Anything else (`$ref`, `oneOf`, `pattern`, `format` other than `template`) makes the agent
refuse the plugin at startup, so a plugin can't register a schema the API and UI can't handle.

The `name=value` form of `x-ccf-depends-on` is newer than the bare one. The agent checks
schemas with this API's `pkg/effector/params`, so a plugin can only use it once the agent it
runs in is built against an API version that accepts it (release order: API, agent, plugin);
an older agent refuses the plugin.

### Per-transition parameters

Plugins that let behaviour vary by transition put those parameters under an `on` object keyed
by transition. Each `on.<transition>` object holds **everything** the plugin does on that
transition, including the content it posts: there's no second place to look. Parameters that
apply across transitions (a layout) stay at the top level. This is a convention the rule
builder recognises; the API doesn't enforce it.

| Key | Applies to |
| --- | --- |
| `on.activated` | The effect turning active, and subjects entering an active or finished effect (`activated`, `updated` with `changes.entered`) |
| `on.repeated` | A repeat (`repeated`) |
| `on.finished` | The last repeat (`finished`) |
| `on.cleared` | Subjects leaving (`updated` with `changes.left`) and the effect clearing (`cleared`, `disabled`, `removed`) |
| `on.occurred` | Event rules (`occurred`) |

`redelivered` isn't configurable: it re-applies the current state.

The rule builder shows the top-level parameters as one panel and **each transition as its own
collapsible panel**, titled by what it means ("When it fires", "On each reminder", "On the last
reminder", "When it clears", "When an event happens"), with a one-line summary of what's set in
its header. It shows only the panels that can happen for the rule: `on.repeated` and
`on.finished` need the action's `repeat` (otherwise the panel says so), `on.occurred` only for
event rules, the others only for state rules.

### Templates

A `format: template` field is rendered **by the plugin**, because each provider formats
differently. The plugin documents the variables with `x-ccf-variables` and owns the template
language. The convention for Go plugins is `text/template` over this data:

| Variable | Value |
| --- | --- |
| `.Rule` | The rule's name |
| `.Transition` | The delivery's transition |
| `.RepeatCount`, `.MaxRepeats` | The effect's repeat count and the rule action's `max_repeats` (0 when unset) |
| `.Subject.Title`, `.Subject.Status`, `.Subject.URL`, `.Subject.Labels`, `.Subject.MatchedSince` | The subject the message is about |
| `.Target` | The target identity |

The API checks templates when a rule action is saved or previewed (`422` on the field's path,
`params.on.activated.title`): the template must parse as a Go `text/template` (functions
aren't checked, since each plugin defines its own), and, when the field declares
`x-ccf-variables`, every field it reads on the data (`.Subject.Title`, or `$.Rule` anywhere)
must be a declared variable. Keys of `.Subject.Labels` (`.Subject.Labels.team`,
`index .Subject.Labels "team"`) are allowed when `.Subject.Labels` is declared. Inside
`range` and `with` the dot is something else, so fields on it aren't checked there. A saved
rule action whose template no longer passes (a plugin dropped a variable) turns `degraded`
like any other params mismatch.

Templates are rule-admin input that the plugin executes. The plugin must expose no functions
with side effects, cap the output size, and treat a template that fails to render as a
`failed` result with the error, not fall back silently.

## Operator controls

In the agent config, per effector action:

```yaml
plugins:
  slack:
    type: effector
    actions:
      notify-channel:
        effect: notify
        targets:
          include: ["slack-channel:#ccf-*"]
        config:                    # operator-only: never visible to rules
          mention: [platform-oncall]
        params:
          defaults:                # override the plugin's schema defaults
            layout: short
          locked: [layout]         # rules can't set these; "*" locks every parameter
```

`params.defaults` must validate against the schema. `params.locked` names fields by dotted
path (`on.repeated.text`), or `*`. A locked field always takes the operator's default (or the
schema's).

## Where each check happens

| Check | Where | When | On failure |
| --- | --- | --- | --- |
| The schema uses only the supported subset | Agent | Startup, overlay apply | The agent refuses the plugin |
| `params.defaults` match the schema; `locked` paths exist | Agent | Startup, overlay apply | The agent refuses the config |
| A rule action's `params` match the schema and set no locked field; template fields parse and use only their declared variables | API | Rule save and preview | `422` with the failing field paths |
| The schema and lock checks again (not templates) | Agent | Each delivery | Locked fields the rule set are reset to the operator's value (not an error). Params that don't match the schema: the delivery is accepted, the plugin isn't called, and the effect is reported `failed` with the field errors (a `422` would be a final rejection the effect never shows) |

The agent registers each action's schema, defaults and locked paths with the API
([registration](wire-interface.md#put-apiagentinstancesinstanceideffector)). When an action's
schema changes so that a saved rule's `params` no longer match, the rule action turns
`degraded`, like an action that's no longer registered, until its `params` are fixed.

## How parameters reach the plugin

1. The rule action stores `params`: only the values the rule admin set.
2. The effect document carries them as `action.params`
   ([effect document](wire-interface.md#the-effect-document)).
3. The agent merges, last one wins: the schema's defaults, the operator's `params.defaults`,
   the rule's `params`, then the locked fields reset to the operator's value. The plugin gets
   the result in `EffectRequest.params` ([plugin runtime](plugin-runtime.md#messages)).

Changing a rule action's `params` redelivers every effect of that action with transition
`redelivered`, so plugins re-render what they posted.

## Targets in the rule builder

The same idea applies to targets: **choose, don't type**, wherever the schema allows it.

- Picking an effector action narrows the target **scheme** to a dropdown of the schemes that
  action accepts: the schemes the plugin declares for its capability that appear in the
  action's `targets.include`. A rule can't select a scheme its action would reject.
- For a fixed identity, the value field shows the scheme's format and example, and the
  action's include patterns. With published targets ([effector
  interface](effector-interface.md#published-targets)) it becomes a dropdown.
- For an expression, the builder lists the accepted schemes as hints, and the preview flags
  identities the action would reject.
- The API still checks every fixed identity on save, as before.

## Decisions

1. **Rules can parameterise actions** within the plugin's schema, minus what the operator
   locks. Credentials, targets and operator-only settings stay in the action's `config`.
2. **A JSON Schema subset** that the API can validate and the UI can render; enums are
   dropdowns.
3. **Per-transition parameters** follow the `on.<transition>` convention.
4. **Plugins render templates.**
5. **The agent enforces locks again** on delivery: the operator has the last word even if the
   API is wrong.
6. **Target schemes are chosen**, not typed, once an action is selected.
