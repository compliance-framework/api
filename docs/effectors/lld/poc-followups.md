# Phase 1 PoC: follow-ups for the real implementation

Things the phase 1 proof of concept (forks on `effectors-phase1`, sandbox in
`effectors-poc/sandbox`) showed we need to fix or decide before the real implementation.
Each item says where the PoC handled it, if it did.

## Fix

| # | Where | What | PoC state |
| --- | --- | --- | --- |
| 1 | `plugin-github-repositories` | A repository with no direct collaborators (or no teams) sends `collaborators: null` (`repository_teams`, `org_teams` too): a nil Go slice marshals as `null`. The policies read `null` as "data not available" and skip, so the stream stops producing evidence and stays frozen at its last result (seen on `compliance-framework/ui` after its last direct collaborator was removed). Send `[]` for a successful empty fetch; keep `null` only for the permission-error path. Check the other gatherers for the same pattern | Local build only: `effectors-poc/plugin-github-repositories`, branch `poc-empty-collaborators` (f4d7d8d, on v0.9.0), not pushed. Upstream PR needed |
| 2 | `effector-slack-notify` | PoC commit `c91acfc` posts to `#name` and user IDs directly (no `conversations.list` / `conversations.open`) so a token with only `chat:write` works. Not to be carried: revert it and decide the scope set deliberately | Commit on `effectors-phase1`; revert before the real implementation |
| 3 | `effector-slack-notify` | Refs from another workspace (or a deleted channel) make every call fail with `channel_not_found` forever: the plugin keeps editing messages that don't exist. Fall back to posting afresh when the stored conversation is gone | Worked around by clearing `applied_refs` in the sandbox with the agent stopped |
| 4 | API | A subject leaving a `finished` effect while others still matched delivered nothing, so plugins never resolved that subject's message until the whole effect cleared | Fixed on the fork: `26051f1` (delivered as `updated`, stays finished). Carry it |
| 5 | API | The `CCF_EFFECTOR_*` variables weren't bound to Viper, so effectors were silently off | Fixed on the fork: `40d374c`. Carry it |
| 6 | API `pkg/agentconfig` + agent | `agentconfig.Action` has no `Params`, so the agent carries the file's `params` inside the action config as `config._params` (overlays must use that key). Add `Params` to `agentconfig.Action`, accept and classify it in the overlay check, and drop `_params` | PoC workaround in agent `39107d5` |
| 7 | agent | Viper lowercases map keys read from the config file, including `params.defaults`, so parameter names must be lowercase. Either preserve case or document lowercase/snake_case parameter names as a plugin rule | Plugin schemas use snake_case |
| 8 | API + agent | A status report with one bad link (`http://` instead of `https://`) is rejected whole with `422`; the agent logs and drops it, so the effect shows no result at all. Drop or flag the bad link and keep the status, or surface the rejection on the effect | Seen with effector-github-settings linking evidence pages from an http CCF; the plugin now links only https pages (`c52c366`) |

## Decide

| # | Topic | Question |
| --- | --- | --- |
| 9 | Silent streams | A stream that stops being reported keeps its last status, so a rule keeps matching it and its effect never clears for that subject. Fix item 1 is one cause; a removed repository or a deleted policy are others. Fix at the source (policies always emit a result), or give CCF a notion of stale streams that rules can see? (We rejected liveness rules in the design because they couple rules to streams.) **Decided (2026-12-02):** an expired status based on the evidence's `expires`. Once the latest evidence's `expires` passes, the stream's `status` is `expired` (and `reported_status` keeps what it said) until new evidence arrives; the engine re-evaluates the stream at `expires`, so its effects clear on time ([events and states](../events-and-states.md#states)). Streams without `expires` still keep their last status |
| 10 | Per-subject repeats | Repeats and `finished` belong to the effect, which groups every subject with the same target value. One new failing stream re-activates the effect and restarts reminders on every open message. Is that what users want, or does a rule action need "repeat per subject"? |
| 11 | Generation churn | Editing a rule action re-evaluated 24 subjects and produced 24 generations (and deliveries) within a second, one per subject entering; the agent dropped all but the newest. Coalesce the entries of one evaluation into one generation? |
| 12 | Raising repeats | A finished effect stays finished when its action's `max_repeats` is raised, so its reminders never come back. The implementation plan listed resume-on-raise as an open question. **Decided (2026-12-02):** raising `max_repeats` (or changing `repeat`) so that the effect has repeats left resumes it with its repeat count kept; nothing is delivered on resume, and the next repeat is delivered one interval after the last, as `repeated` (active again), or `finished` if it reaches the new `max_repeats` (it stays `finished` until then, as an effect's state only changes with a delivered generation) ([how often an action fires](../user-interface.md#how-often-an-action-fires)) |
