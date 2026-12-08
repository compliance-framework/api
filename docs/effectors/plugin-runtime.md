# Plugin runtime

How the agent runs effector plugins: their processes, the HTTP listener, the gRPC messages,
how results flow back, timeouts, ordering and retries. [Effector interface](effector-interface.md)
covers configuration and the overall contract; this document is what an agent implementation
and a plugin template need to agree on.

## What the agent has to add

The agent runs collector plugins differently from what effectors need:

| | Collector plugins today | Effector plugins |
| --- | --- | --- |
| Process | Started for one scheduled run and torn down after it (`getRunnerInstance` + `defer cleanupRunner` in `cmd/agent.go`) | **Long-lived**: started at boot, kept running, restarted if they crash |
| Triggered by | The scheduler | Deliveries from the API, provider webhooks, reconcile timers |
| Network | Outbound calls only; no listener | An HTTP **listener** for deliveries, provider webhooks, health and metrics |
| Helper | `ApiHelper` | `EffectorHelper` only |
| Agent mode | Daemon or one-shot | **Daemon only.** An agent with `daemon: false` and an enabled effector plugin refuses to start |

## Processes

- One plugin process per enabled effector plugin entry, started when the agent starts (or
  when an overlay enables it), dispensed as the `effector` go-plugin service.
- The agent supervises it: a crash or a failed go-plugin ping restarts it with backoff
  (1s doubling up to 1m). After a restart the agent runs `Configure` and `ValidateAction`
  again, then replays the current effect for each of the plugin's effects (`Apply` or
  `Clear`), then `Reconcile`.
- While a plugin is down, deliveries for its actions are answered `503`, so the API retries
  them.

## The listener

The `effector` block's `listen` address serves, under the agent's base URL:

| Path | Purpose |
| --- | --- |
| `POST /v1/webhook` | Deliveries from the API. Checked (signature, timestamp, `webhook-id`, action, target, generation), then queued; answered `202` |
| `POST /ext/{plugin}/{route}` | Provider webhooks, passed to the plugin's `HandleExternal` for routes it declared |
| `GET /healthz` | `200` while the agent process is up |
| `GET /readyz` | `200` once the agent has registered, its URL is verified, every plugin is configured, and the startup fetch of effects has completed. `503` before that and during shutdown |
| `GET /metrics` | Prometheus metrics (below). New for the agent, which exports none today |

Metrics: deliveries received and rejected (by reason), plugin calls by plugin, method and
result, call latency, effects held per plugin, time since the last successful API contact,
plugin restarts.

## Messages

```proto
syntax = "proto3";
package ccf.effector.v1;

import "google/protobuf/struct.proto";
import "google/protobuf/timestamp.proto";

service Effector {
  rpc Describe(DescribeRequest) returns (Manifest);
  rpc Configure(ConfigureRequest) returns (ConfigureResponse);
  rpc ValidateAction(ValidateActionRequest) returns (ValidateActionResponse);
  rpc Apply(EffectRequest) returns (Result);
  rpc Clear(EffectRequest) returns (Result);
  rpc Reconcile(ReconcileRequest) returns (ReconcileResponse);
  rpc HandleExternal(ExternalRequest) returns (ExternalResponse);
  rpc ListTargets(ListTargetsRequest) returns (stream ListedTarget);
}

service EffectorHelper {
  rpc ListEffects(ListEffectsRequest) returns (ListEffectsResponse);
  rpc ReportStatus(ReportStatusRequest) returns (ReportStatusResponse);
  rpc Observe(ObserveRequest) returns (ObserveResponse);
  rpc GetContext(GetContextRequest) returns (GetContextResponse);
}

message DescribeRequest {}
// Manifest, Capability, TargetScheme, ObservationType, ListedTarget: see effector-interface.md.

message ConfigureRequest {
  google.protobuf.Struct config = 1;     // plugins.<p>.config, placeholders resolved
  uint32 helper_broker_id = 2;           // go-plugin broker ID of EffectorHelper
}
message ConfigureResponse {}             // errors are gRPC InvalidArgument with a message

message ValidateActionRequest {
  string action = 1;
  string effect = 2;
  google.protobuf.Struct config = 3;     // plugins.<p>.actions.<a>.config
}
message ValidateActionResponse {
  repeated string errors = 1;            // empty means valid
}

message EffectRequest {
  string action = 1;                     // the effector action
  google.protobuf.Struct action_config = 2;
  bytes effect_document = 3;             // the effect object (not the whole webhook body), as JSON
  string on_clear = 4;                   // the action's on_clear, else the capability default
  google.protobuf.Struct params = 5;     // merged rule params: schema defaults < operator defaults < rule, locks applied
}

message Result {
  string status = 1;                     // in-progress | waiting | applied | failed | dismissed
  string message = 2;
  repeated Link links = 3;
  google.protobuf.Struct refs = 4;
}

message Link {
  string rel = 1;
  string href = 2;
  string title = 3;
}

message ReconcileRequest {
  repeated EffectRequest effects = 1;    // every effect this plugin's actions hold
}
message ReconcileResponse {
  repeated ReconcileOutcome outcomes = 1;
}
message ReconcileOutcome {
  string effect_id = 1;
  Result result = 2;                     // only for effects whose state the plugin changed
}

message ExternalRequest {
  string route = 1;                      // declared in Manifest.external_routes
  map<string, string> headers = 2;
  bytes body = 3;
}
message ExternalResponse {
  int32 http_status = 1;
  bytes body = 2;
}

message ListTargetsRequest {
  string scheme = 1;
}

message ListEffectsRequest {
  string action = 1;                     // optional filter
  string target = 2;                     // optional filter (identity)
}
message ListEffectsResponse {
  repeated EffectRequest effects = 1;
}

message ReportStatusRequest {
  string effect_id = 1;
  uint64 generation = 2;
  Result result = 3;
}
message ReportStatusResponse {}

message ObserveRequest {
  string effect_id = 1;
  uint64 generation = 2;
  string type = 3;
  string ref = 4;
  string summary = 5;
  google.protobuf.Struct data = 6;
}
message ObserveResponse {}

message GetContextRequest {
  string effect_id = 1;
  string page_token = 2;
}
message GetContextResponse {
  bytes context = 1;                     // the API's context response, as JSON
  string next_page_token = 2;
}
```

## How results flow back

- `Apply` and `Clear` **return** a `Result`. The agent sends it to the API as that
  generation's status (`PUT /api/agent/effects/{id}/status`).
- Work that outlives the call (a pull request awaiting review) returns `in-progress` or
  `waiting`, and later calls `EffectorHelper.ReportStatus` for the same generation as things
  change (`waiting`, `applied`, `dismissed`). The agent forwards each one.
- `Reconcile` returns outcomes only for effects whose state it changed; the agent forwards
  those too.
- A report for an older generation than the agent holds is dropped by the agent.
- The API merges `refs` key by key and keeps them across reports and generations; `null`
  removes a key ([status](wire-interface.md#status)). A plugin that keeps one provider
  object per subject (one Slack message per stream) can key its refs by subject ID.

## Timeouts

| Call | Default | Override |
| --- | --- | --- |
| `Configure`, `ValidateAction` | 30s | — |
| `Apply`, `Clear` | 60s | `plugins.<p>.apply_timeout` |
| `Reconcile` | 10m | `plugins.<p>.reconcile_timeout` |
| `HandleExternal` | 10s | — (providers expect a quick answer) |

A call that times out counts as a `failed` result with the message `timeout`.

## Concurrency and ordering

- **Per effect, one call at a time.** The agent never runs two calls for the same effect
  concurrently.
- **Newest generation wins.** If a newer generation arrives while an older one is queued, the
  older one is dropped. If one arrives while an older one is running, it runs next.
- **Across effects, in parallel**, up to `plugins.<p>.max_concurrency` (default 4) calls per
  plugin.
- `Reconcile` doesn't run while calls for the same plugin are in flight, and vice versa.

## Retries

- A `failed` result from `Apply` or `Clear` is retried by the agent with exponential backoff
  (30s, doubling, up to 1h between tries), for the same generation, until it succeeds or a
  newer generation replaces it. Each failure is reported, so the effect view shows it.
- `Reconcile` also retries failed effects whenever it runs.

## Startup

1. Start and configure every effector plugin (`Describe`, `Configure`, `ValidateAction`).
2. Register (`PUT /api/agent/instances/{instanceId}/effector`).
3. Fetch every effect (`GET /api/agent/effects`, all pages) into memory.
4. For each effect whose `applied.generation` is missing or older than its `generation`, call
   `Apply` (active, finished, occurred) or `Clear` (inactive).
5. Run `Reconcile` per plugin.
6. Report ready (`/readyz`).

Deliveries that arrive before step 6 are accepted and queued; they're processed after step 4.

Step 3 is the only fetch. After startup, deliveries keep the agent current: nothing
re-fetches on a timer or on a heartbeat, so a delivery backlog in the API can't make every
agent fetch every effect at once. A delivery that doesn't arrive is the API's to recover: it
retries, records the failure, and a person re-sends it
([recovery](wire-interface.md#recovery)).

## Configuration changes

The `effector` block can't change at runtime (it's forbidden in overlays), so the listener
keeps running through any applied configuration change. For each plugin whose source, config
or actions changed:

1. Stop starting new calls for it; queue its deliveries.
2. Let in-flight calls finish, up to their timeout.
3. Restart the plugin if its source or config changed; otherwise only re-run `ValidateAction`.
4. Re-register, so the API sees the new action set.
5. Resume: process the queue, then `Reconcile`.

Effects in memory are kept throughout. Plugins that didn't change aren't touched.

## Shutdown

Stop accepting deliveries (`503`, `/readyz` fails), let in-flight calls finish up to their
timeout, then stop the plugins.

## Open questions

None at the moment.
