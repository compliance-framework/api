# LLD: effector-github-settings (PoC)

A small effector plugin that makes a GitHub repository's settings match what a rule asks for,
through the GitHub REST API. It extends the phase 1 PoC after the Slack plugin and
[action parameters](../action-parameters.md); it's illustrative ([example plugins](../plugins.md)),
local build only, like `effector-slack-notify`.

## Model

The effect's target is a **repository**. While the effect is active, the plugin **enforces
the desired state the rule's parameters describe** on that repository. It doesn't map policies
to fixes: the rule's `when` picks which evidence triggers it (for example the
`repository_team_access` policy failing), and its parameters say what the repository should
look like. The subjects only explain why the effect is active; they're listed in the result.

## Manifest

One capability:

| Field | Value |
| --- | --- |
| `effect` | `remediate-apply` |
| `rule_kinds` | `state` |
| `default_on_clear` | `none`: a fix isn't undone when the evidence passes |
| Target scheme | `github-repo`, value `^github\.com/[A-Za-z0-9-]+/[A-Za-z0-9._-]+$`, example `github.com/acme/repo-1` |

Plugin config (`plugins.<p>.config`, operator-only): `token` (required; a token or GitHub App
installation token with admin on the repositories, `${env:…}`), `api_url` (optional, for tests
and GitHub Enterprise). No action config.

## Rule parameters

| Path | Type | Default | Meaning |
| --- | --- | --- | --- |
| `mode` | enum `dry-run`, `apply` | `dry-run` | `dry-run` reports what would change; `apply` changes it |
| `remediations.direct_collaborators.enabled` | boolean | `false` | Enforce direct collaborators |
| `remediations.direct_collaborators.keep` | string, depends on `enabled`, max 1000 | `""` | Comma-separated logins never removed (bots, break-glass accounts) |
| `remediations.direct_collaborators.invitations` | boolean, depends on `enabled` | `true` | Also cancel pending direct invitations |
| `remediations.web_commit_signoff.enabled` | boolean | `false` | Enforce web commit signoff |
| `remediations.web_commit_signoff.value` | enum `required`, `not-required`, depends on `enabled` | `required` | What it should be: either direction can be enforced |

Order (`x-ccf-order`): root `mode`, `remediations`; `remediations`: `direct_collaborators`,
`web_commit_signoff`; each remediation: `enabled` first. The root is titled "GitHub settings";
it has no `on` object, because every transition that applies does the same thing: enforce.

Direct collaborators are enforced to **zero, except `keep`**: every user with direct access
(`GET /repos/{o}/{r}/collaborators?affiliation=direct`) not in `keep` is removed
(`DELETE /repos/{o}/{r}/collaborators/{login}`), and, with `invitations`, every pending
invitation (`GET`/`DELETE /repos/{o}/{r}/invitations`) not for a `keep` login is deleted.
Team access is untouched.

## Behaviour

| Transition | What the plugin does |
| --- | --- |
| `activated`, `updated`, `repeated`, `redelivered` | Read the repository's current state; compute the changes the enabled remediations need; in `apply` make them, in `dry-run` don't. Repeats re-check, so drift (someone re-adds a collaborator) is fixed again |
| `finished` | Same as `repeated`, then nothing more until the effect changes |
| `cleared`, `disabled`, `removed` | Nothing (`on_clear: none`); status `applied`, "nothing to undo" |

Result:
- `status`: `applied` when the repository matches (after the changes in `apply`, or already in
  `dry-run`); in `dry-run` with pending changes also `applied`, with the plan in the message,
  because nothing failed. `failed` on any GitHub error, with the call and GitHub's message;
  changes made before the error stay made and are listed.
- `message`: one line, e.g. `dry-run: would remove 3 direct collaborators (alice, bob, carol), cancel 1 invitation (dave), set web commit signoff to required` or
  `applied: removed 2 direct collaborators (alice, bob)` or `compliant: nothing to change`.
- `links`: the repository's access settings page (`https://github.com/{o}/{r}/settings/access`).
- `refs`: `{"last_plan": {...}, "last_applied": "<RFC 3339>"}` for the effect view.

No enforcement without at least one enabled remediation: the call returns `applied` with
"no remediations enabled".

## Code layout

Same shape as `effector-slack-notify`: `main.go` serving the go-plugin effector, `internal/`
with `plugin.go` (Describe, Configure, ValidateAction, Apply, Clear, Reconcile), `params.go`
(schema + parsing), `github.go` (a small REST client over `net/http`, or `google/go-github`),
`plan.go` (current state → changes → message). `go.mod` with `replace` to `../agent` and
`../api`.

## Testing

A fake GitHub (`httptest`) with collaborators, invitations and repo settings. Cases: schema
passes `params.ValidateSchema`; dry-run lists without calling DELETE/PATCH; apply removes all
but `keep`, cancels invitations, sets signoff both ways; already compliant; GitHub 403/404 →
`failed` with partial changes listed; `keep` parsing (spaces, case-insensitive logins);
cleared does nothing; pagination of collaborators.
