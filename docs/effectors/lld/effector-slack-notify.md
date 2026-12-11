# LLD: effector-slack-notify (phase 1)

The Slack effector plugin that proves phase 1: post to a channel or DM a person when evidence
fails, one message per evidence stream, edited and resolved as streams change. It implements
the contract in [plugin runtime](../plugin-runtime.md) using the agent's `effector` package
([agent LLD](agent.md)).

## Repository

- Repository `compliance-framework/effector-slack-notify`, module path
  `github.com/compliance-framework/effector-slack-notify`. Laid out like `plugin-template`:
  `main.go`, `internal/`, `Makefile`.
- `make build` produces the binary (`dist/plugin`) the agent loads as a local `source`.
  Releases go through release-please and goreleaser to
  `ghcr.io/compliance-framework/effector-slack-notify`, as for the other plugins.
- Depends on `github.com/compliance-framework/agent` for the `effector` package (and on
  `github.com/compliance-framework/api` for `pkg/effector/params` in tests), and on
  `github.com/slack-go/slack` (the API already uses it). Until the effectors release
  candidates exist, `go.mod` builds against sibling checkouts of the agent and api effectors
  stacks with temporary `replace => ../agent` and `replace => ../api`; the stack's last PR
  removes both and requires `agent v0.10.0-rc1` and `api v0.23.0-rc1`.

## Manifest

One capability:

| Field | Value |
| --- | --- |
| `effect` | `notify` |
| `rule_kinds` | `state`, `event` (event rules arrive in phase 2; the plugin handles `occurred` already) |
| `default_on_clear` | `resolve` |
| `supports_exceptions` | `false` |

Target schemes:

| Scheme | `value_pattern` | Resolves to | Listing |
| --- | --- | --- | --- |
| `slack-channel` | `^(#[a-z0-9._-]{1,80}\|C[A-Z0-9]{8,})$` | A channel by name or ID. Names are resolved through `conversations.list` (cached) | phase 3 |
| `slack-user` | `^[UW][A-Z0-9]{8,}$` | A member ID; DM via `conversations.open` | no |
| `slack-email` | `^[^@\s]+@[^@\s]+$` | `users.lookupByEmail`, then DM | no |
| `slack-handle` | `^@?[^@\p{C}\p{Z}](?:(?:[^@\p{C}\p{Z}]\| ){0,78}[^@\p{C}\p{Z}])?$` | A Slack display name, matched case-insensitively against the user's `profile.display_name` (or `display_name_normalized`) only, from a cached `users.list`; an optional leading `@` is dropped. Users without a display name can't be matched. No match or several matches → `failed` | no |
| `slack-username` | `^[a-z0-9._-]{1,80}$` | A Slack username, matched against the user's `name` only (not the display name), from the same cached `users.list`. No match or several matches → `failed` | no |

The `slack-handle` pattern accepts 1–80 printable characters (what `ParseIdentity` accepts: no
control, format or separator characters other than the plain space, which can't lead or
trail) and no `@` other than an optional leading one. Both people schemes skip deleted users,
bots and Slackbot; when several users match, the error lists their IDs and points at
`slack-user:<ID>`.

`slack-username` is what makes `owner: gusfcarvalho` work:
`target: { expr: '"slack-username:" + subject.labels["owner"]' }` (guarded with
`"owner" in subject.labels`), with the action including `slack-username:*`. A label holding a
display name (`owner: Gus Carvalho`) uses `slack-handle:` instead, and the action includes
`slack-handle:**`: in target globs `*` doesn't match `/`, and display names may contain one
(`Alice Smith (she/her)`).

## Configuration

Plugin config (`plugins.<p>.config`):

| Key | Required | Meaning |
| --- | --- | --- |
| `bot_token` | yes | Bot token (`xoxb-…`), usually `${env:SLACK_BOT_TOKEN}` |
| `api_url` | no | Slack API base URL, for tests |
| `directory_ttl` | no (`15m`) | How long the channel and user caches live |

Action config (`plugins.<p>.actions.<a>.config`), operator-only:

| Key | Default | Meaning |
| --- | --- | --- |
| `mention` | — | Slack user group handles to mention in channel posts |

### Rule parameters (phase 1b)

The capability declares this `params_schema` ([action parameters](../action-parameters.md)).
Everything a rule admin may want to word differently lives here; `template` and `title`
moved here from the action config.

| Path | Type | Default | Meaning |
| --- | --- | --- | --- |
| `layout` | enum `short`, `detailed` | `detailed` | One line per subject, or status, labels and links. Applies to every message |
| `show_labels` | boolean | `true` | List the subject's labels (detailed layout) |
| `on.activated.style` | enum `neutral`, `good`, `bad`, `warning` | `neutral` | The message's marker: ⚪, 🟢, 🔴, 🟡 |
| `on.activated.title` | template | `{{.Rule}}` | Message title |
| `on.activated.text` | template | `{{.Subject.Title}}` | The message for each subject that enters, while it matches |
| `on.repeated.reply` | boolean | `true` | Reply in each open message's thread on a repeat |
| `on.repeated.text` | template, depends on `reply` | `Reminder {{.RepeatCount}}{{if .MaxRepeats}} of {{.MaxRepeats}}{{end}}: still matching.` | The reply |
| `on.finished.reply` | boolean | `true` | Reply on the last repeat |
| `on.finished.text` | template, depends on `reply` | `Reminder {{.RepeatCount}} of {{.MaxRepeats}}. No more reminders.` | The reply |
| `on.cleared.resolve` | boolean | `true` | Edit a subject's message to resolved when it leaves (strikes the text, adds ✅) |
| `on.cleared.reply` | boolean | `true` | Also reply in its thread |
| `on.cleared.text` | template, depends on `reply` | `No longer matching.` | The reply |
| `on.occurred.text` | template | `{{.Rule}}: {{.Subject.Title}}` | Event rules: the one message |

Order (`x-ccf-order`): top level `layout`, `show_labels`, `on`; `on`: `activated`, `repeated`,
`finished`, `cleared`, `occurred`; `on.activated`: `style`, `title`, `text`; switches before
their text everywhere else. There's no "post" switch: a message per entering subject is what
this action does, and replies need it as their thread.

Template variables are the [standard set](../action-parameters.md#templates). The default
wording is **neutral** ("matching since", no 🔴): the plugin can't know whether a match is
good or bad; the rule admin says so with `style` and the text.

Bot scopes: `chat:write`, `chat:write.public`, `im:write`, `users:read`, `users:read.email`,
`channels:read`, `groups:read`.

## Behaviour

The plugin keeps **one Slack message per subject** (evidence stream) per effect. Its refs:

```json
{
  "conversation": "D0123ABCD",
  "messages": { "<subject-id>": { "ts": "1764500000.000100", "state": "open" } }
}
```

| Transition | Does |
| --- | --- |
| `activated`, `redelivered` | Resolve the target to a conversation (open a DM for people). Post a message for every subject without an open message; edit existing ones |
| `updated` | For `trigger.changes.entered`: post. For `trigger.changes.left`: edit to resolved and reply in thread "resolved". Others: edit if their document changed |
| `repeated` | Thread reply on each open message: "still failing (repeat n of max)" |
| `finished` | Thread reply on each open message: "no more reminders" |
| `cleared`, `disabled`, `removed` | Edit every open message to resolved (`removed` and `disabled` say why) |
| `occurred` (event rules, later) | Post one message for the event |

Each call returns a `Result`: `applied` on success, `failed` with Slack's error otherwise.
`links` carry a permalink per message (`chat.getPermalink`, rel `message`); `refs` are written
with the full `messages` map, which the API merges key by key.

**Message content** (Block Kit): the title; per stream, its title, status, `matched-since`, the
non-system labels (names not starting with `_`), and links to the evidence and to the effect
in CCF (`links.ui`); the `mention` groups for channel posts.

**Reconcile**: for every held effect, post messages for subjects that have none, edit open
messages whose rendered content changed, and resolve messages for subjects that are no longer
listed (or of inactive effects, unless `on_clear` is `none`). Messages whose content didn't
change are not touched, so Reconcile makes no Slack call for them. A message deleted in Slack
is noticed on its next edit: when the edit answers `message_not_found`, the message is
re-posted. A deleted message whose content didn't change is therefore re-posted at the next
change, not by Reconcile alone. It never posts a second message for a subject that has one.

**Errors and limits**:

- `ratelimited` responses honour `Retry-After` inside the call when it fits the timeout;
  otherwise `failed` with the wait time, and the agent retries.
- `channel_not_found`, `not_in_channel`, `users_not_found`, an ambiguous handle →
  `failed` with a clear message (shown on the effect). The agent retries; the message tells the
  operator what to fix.

## Code layout

| Path | Contents |
| --- | --- |
| `main.go` | `effector.Serve(&Plugin{})` |
| `internal/plugin.go` | `Describe`, `Configure`, `ValidateAction`, `Apply`, `Clear`, `Reconcile` |
| `internal/targets.go` | Scheme parsing and resolution (channels, users, handles), with caches |
| `internal/messages.go` | Block Kit rendering for each template |
| `internal/refs.go` | Refs encoding and per-subject bookkeeping |

## Testing

- `slacktest` (from `slack-go`) as a fake Slack server: post, edit, thread replies, DMs,
  lookups, rate limits.
- Table tests for every transition, including per-subject posts and resolves, repeat and
  finished replies, re-posting a deleted message when its content changes, ambiguous handles.
- `ValidateAction` tests for each template and config error.

## PRs

One stack in `compliance-framework/effector-slack-notify`, never merged.

1. Scaffold from `plugin-template` (module, `Makefile` with `build` and `test`, temporary
   `replace => ../agent` and `../api`), the manifest, and config validation.
2. Target resolution and caches.
3. Transitions and message rendering.
4. Reconcile, error handling, README with a complete agent config example.
