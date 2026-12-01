# Example plugins

Plugins aren't part of this design. The design only defines the contract they implement
([effector interface](effector-interface.md#plugin-contract)) and the effect types they map
to. The plugins below are **illustrations** of how real use cases map onto that contract.
They get built when a phase needs them, starting with Slack in phase 1
([decisions](#decisions)). Each then has its own design covering its provider permissions,
behaviour, safety and hosting. That's the plugin's responsibility, not the effector's.

| Example plugin | Effect | Rule kinds | Target schemes | What an effector action using it might do |
| --- | --- | --- | --- | --- |
| `slack` | `notify` | state, event | `slack-channel`, `slack-user` | Post a message when an effect activates, edit it to resolved when it clears |
| `github-checks` | `block` | state | `github-repo` | Fail a required status check on open pull requests while the effect is active |
| `github-settings` | `remediate-apply` | state | `github-repo` | Re-apply a settings baseline to the repository |
| `iac-llm` | `remediate-propose` | state, event | any | Propose a fix as a pull request (designed separately) |

## How a plugin maps onto the contract

Whatever the provider, a plugin answers the same questions:

| Question | Where it's answered |
| --- | --- |
| Which effect types does it declare, with which rule kinds, default `on_clear` and target schemes? | `Describe()` → `Manifest.capabilities` |
| What credentials does it need? | Plugin config, validated by `Configure()` |
| What can an operator tune per effector action? | Action config, validated by `ValidateAction()` |
| What does "active" look like in the provider? | `Apply()` |
| What does a repeat look like (the rule's `repeat` elapsed)? | `Apply()` with transition `repeated` |
| What do its target identities look like? | `Manifest.capabilities[].target_schemes`: name, value format, example |
| Can it list targets for a dropdown? | `ListTargets()`, for schemes with `supports_listing` |
| What does "cleared" look like (revert, resolve, nothing)? | `Clear()`, following the action's `on-clear` |
| How does it converge after missed deliveries? | `Reconcile()` |
| Does it react to provider events between deliveries? | `HandleExternal()` and its external routes |
| What does it report back for a human to decide? | Observations, declared per capability ([wire interface](wire-interface.md#observations)) |

For example, a state `notify` plugin usually keeps the provider's message ID in refs so
`Apply` can edit rather than repost, and `Clear` can mark the message resolved. If it posts
one message per subject, it keys those IDs by subject and uses `trigger.changes` to know which
message to post, edit or resolve. A state
`block` plugin has to treat any target in its action's `targets` that has **no effect** as
inactive (for example posting a passing check), because the agent only holds active effects
and clears that haven't been applied yet
([what the agent holds](wire-interface.md#what-the-agent-holds)). A `remediate` plugin usually does nothing on `Clear`: a
fix isn't undone when the trigger stops holding.

## Decisions

1. **Plugins ship with the phases that need them.** Each phase builds the plugins it needs to
   be proven end to end. Phase 1 starts with the **Slack** plugin (`notify`). Phase 3 adds
   plugins for `block` and `remediate`. The other examples stay examples until a phase needs
   them, and each gets its own design then.
2. **An effector plugin template.** A starter repository like `plugin-template`, for example
   `effector-template`, with the `Effector` gRPC service stubbed, `Describe` and
   `ValidateAction` wired, and a sample action. One repository per plugin, as for collectors.

## Open questions

None at the moment.
