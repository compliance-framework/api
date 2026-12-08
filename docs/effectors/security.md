# Security

Effectors let CCF change other systems, so the design has to hold up when one part is
compromised or misconfigured. This document collects the security decisions spread across
the other documents and adds the threat model.

## Trust boundaries

```mermaid
flowchart LR
  subgraph U["Users"]
    RA["Rule admin"]
    AP["Approver"]
  end
  subgraph C["CCF API (hosted or self-hosted)"]
    R["Rules"]
    E["Effects"]
    K["Delivery signing key"]
  end
  subgraph X["Customer environment"]
    H["Agent<br/>effector actions"]
    P["Plugins<br/>provider credentials"]
  end
  S["Slack / GitHub / AWS"]

  RA -->|"JWT + Cedar"| R
  AP -->|"JWT + Cedar"| E
  E -->|"signed webhooks"| H
  H -->|"agent JWT"| E
  H --> P
  P -->|"provider credentials"| S
```

| Boundary | Control |
| --- | --- |
| User → API | Rule permissions (`rule:*`), plus type-level read permission on the rule's whole source for whoever creates or edits it ([user interface](user-interface.md#permissions)) |
| API → effector | Ed25519-signed webhooks naming their recipient agent, timestamp window, replay protection (`webhook-id`, generation, recipient) |
| Agent → API | Agent JWT (existing token exchange); effector routes limited to the agent's own effects |
| Agent → plugin | Effector actions: the agent checks the action and target on every delivery, and supplies the config itself |
| Plugin → provider | Credentials that never leave the effector, scoped by the operator |

## Threats

| If this is compromised… | …the attacker can | …but not |
| --- | --- | --- |
| A user account with `rule:create` | Create or edit rules using registered effector actions, over sources that user can read in full | Act on or leak subjects the user can't read, change how an action behaves, or act on targets outside an action's patterns |
| The API (code or admin); out of [scope](#scope) | Send effects for registered effector actions, on targets their patterns allow; change the `refs` a plugin stored, which the plugin may act on (a message to update, a check run to close) | Make an effector run anything but its declared actions, or with other config; or read provider credentials |
| The API database only | Read rules and effects | Forge deliveries: the signing key isn't in the database |
| An agent key; out of [scope](#scope) | Register a fake instance, read that agent's effects and their context, report false status | Redirect deliveries: the webhook URL is set by an admin, not by registrations |
| An agent host | Use its provider credentials, within what the operator granted them | Affect other agents: the deliveries it holds name it as their recipient, so other agents refuse them |
| Nothing: an unauthenticated client that reaches the agent's listener or the API | Send requests | Get a delivery accepted (signature, timestamp window), or call the effector routes (agent JWT only) |
| The network between the API and an agent | Read deliveries in transit | Forge or change them (signed), replay them later (timestamp window, `webhook-id`) or to another agent (signed recipient) |
| An effector plugin | What the agent exposes to effector plugins (`EffectorHelper`) | Receive deliveries for actions that don't use it, or create evidence |

### Scope

The design defends against unauthenticated network clients, and against a delivery meant for
one agent being replayed to another. A compromised API and a stolen agent key are **out of
scope**: their rows say what still limits them, not what the design guarantees. In
particular, a plugin may act on the `refs` it stored in the API, and the API sends them back
in every document, so a compromised API can point a plugin at objects other than the ones it
created.

## Identity

- An effector is an agent with effector plugins. It uses the agent's `AgentServiceAccountKey`,
  with expiry, revocation and auth events.
- Effector routes accept agent JWTs only, and the effects routes only for instances that
  registered effector actions. An agent only sees its own effects.
- **Effector plugins can't produce evidence.** Collectors observe and effectors act; evidence
  only ever comes from observation, so the chain from a system's state to an evidence record
  to a rule to an effect is never circular. The agent enforces it by not giving effector
  plugins the `ApiHelper` (see [effector interface](effector-interface.md#no-evidence-from-effectors)).
  What an effector sees that matters (a bypass, a dismissed fix) goes back as an observation,
  for a person to decide on.
- Remote configuration can't open the effector listener or change it (`effector.*` is
  forbidden in overlays, like `api` and `remote_config`), and it can't widen what an effector
  does: adding actions or targets is forbidden in every `remote_config.mode`, `apply_all`
  included ([effector interface](effector-interface.md#remote-configuration)).

## Delivery signing

- Ed25519 (Standard Webhooks `v1a`). The private key comes from the API's configuration, a
  key file named by a new `CCF_EFFECTOR_SIGNING_KEY` variable (like `CCF_JWT_PRIVATE_KEY`),
  never from the database.
- Effectors reject: bad signatures, timestamps more than 5 minutes off, repeated
  `webhook-id`s, deliveries addressed to another agent, and generations lower than or equal
  to one they've already received.
- Every delivery names its recipient (`agent-id`) inside the signed body. The key pair is
  shared by all agents, so the signature alone would let a delivery captured at one agent be
  replayed to another; the recipient check stops it
  ([wire interface](wire-interface.md#headers-and-signing)).
- One key pair for the whole API, not one per agent. Agents only receive public keys, by
  `kid`. Rotation: configure the next key as `CCF_EFFECTOR_SIGNING_KEY_NEXT`, which agents
  learn through heartbeat responses; then promote it
  ([wire interface](wire-interface.md#headers-and-signing)).

## Effector actions as the allowlist

The effector actions in an effector's config are the most important control: an effector
only does what its actions declare, only on targets matching their patterns, with config the
operator wrote. The API can pick an action and a target, nothing else. Details are in
[effector interface](effector-interface.md#effector-actions). Recommendations:

- Keep the targets of actions that block or change systems narrow, not `*`.
- Give each plugin a provider credential limited to the same scope as the actions that use
  it.

## Out of scope: plugins

What a plugin does inside a provider, which provider permissions it needs, what it runs and
where, and how it protects itself against hostile input (for example evidence text passed
to a model) are the plugin's responsibility. Each plugin that ships covers them in its own
design. This design only guarantees what reaches a plugin: a verified delivery, for a
declared effector action, on an allowed target, with the operator's config. "Allowed" covers
what the plugin acts on: the agent refuses a target whose `scheme` or `value` disagrees with
its `identity` (`403 target-mismatch`), since the allowlist checks the identity.

## Data sent to effectors

- Effect documents include subject titles, links and target identities. Subject documents
  for people include **emails and linked Slack user IDs** (risk owners, workflow assignees,
  SSP contacts). The customer runs
  the effector, but it's still data leaving the API: document it, and allow redaction per
  rule.
- The context route returns policy output and control text for the effect's subjects only,
  with size limits.

## Data sent to the API by effectors

- Registration, status, observations: what the plugin chooses to report.
- **Published targets** (channel names, repository names) only for actions with
  `publish-targets: true`. Off by default.

## Audit trail

- Every effect generation, delivery attempt, status report, observation and decision is
  stored with timestamps and actors, for **24 hours** ([retention](operations.md#retention)).
  Each effect's current state is kept as long as the effect exists.
- Rule changes are versioned, with who changed what.
- What plugins change in providers is linked from the effect's refs. Whether a change worked
  is shown by the next collection, not by the effector.

## Decisions

1. **Signing key storage:** the delivery signing key comes from the API's configuration
   (`CCF_EFFECTOR_SIGNING_KEY`, plus `CCF_EFFECTOR_SIGNING_KEY_NEXT` while rotating, key
   files like the JWT keys), not a KMS. One key pair for the whole API.
2. **No second approval:** a rule is enabled when an authorized rule admin saves it, whatever
   its actions do.

## Open questions

None at the moment.
