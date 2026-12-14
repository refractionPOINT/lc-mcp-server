# Workflows tools (experimental)

The `workflows`, `workflows_readonly`, `workflows_approval` and `workflows_policy` profiles expose LimaCharlie Workflows: declarative
automations stored per organization and run by the regional workflows service. The runtime tools call the gateway
routes `/v1/workflows/{oid}/...` with the caller's own credential; the definition and policy tools read and write
the `workflow` and `workflow_policy` Hive types.

> **Off by default.** The `workflow_*` tools and the four profiles exist only when the server is started with
> `WORKFLOWS_ENABLED=true` (or `1`), the same variable that turns the Workflows API on in the gateway, Hive and the
> workflows service. Without it the tools are not registered: they are absent from `tools/list` on every endpoint
> including `all`, `/mcp/workflows` is not a route, `MCP_PROFILE=workflows` is an invalid profile, and naming one in
> `X-MCP-Tools` is an invalid tool name. Turn it on only where the Workflows API is enabled (an experimental region).
> The variable is read once at startup.

## Definitions and policies are separate

A workflow is two records with the same slug (`^[a-z][a-z0-9_-]{0,63}$`):

- `workflow/<slug>`: `{"source": "<the definition as JSON text>", "revisions": ["<earlier source>", ...]}`. Every text
  is stored byte for byte. `revisions` keeps up to 10 earlier sources, newest first, 512 KiB in all.
- `workflow_policy/<slug>`: what the workflow may do, and the lowercase hex SHA-256 of the exact source it approves.
  Everything absent is denied: who and what may start it (`allow_manual`, `dr_rules`, `allow_schedule`,
  `allow_subflow`, `webhook_secret`), the identity whose key it runs with (`identity`, a `hive://secret/<name>`), the
  HTTPS hosts and extension actions it may reach, and the named credentials its HTTP and connector steps may use
  (`connections`).

They have separate permissions on purpose: writing a definition does not let a workflow run. A workflow starts only
while its policy is enabled and pins the digest of the stored source or of one of its revisions; the engine runs
exactly that one. The tools keep that split:

- `workflow_set` never writes, updates or derives a policy. `workflow_policy_set` never computes the digest: the caller
  states it, from `workflow_get` or `workflow_validate` of the definition the user reviewed, and the policy is written
  exactly as given.
- Neither replaces an existing record unless the caller passes the `etag` of the version it read; a stale etag is
  refused by Hive.
- The source never names a credential: `hive://secret/...` and the policy's own fields at the top of a source are
  refused. Credentials are bound only by the policy.
- The `workflows` profile cannot decide approvals. Use `workflows_approval` to list runs, inspect a pending step and explicitly approve or deny it. This profile cannot start runs.
- Profiles control tool discovery. To enforce separate approvers, give `workflow.approve` only to a separate identity with `workflow.run.get`. The `all` profile includes both tools and the API checks the caller's permissions on each request.
- `workflow_recover_run` is in the `workflows` profile with the other run operations, but the gateway also requires
  `workflow.approve` for it: an identity without that permission cannot recover a run, whichever profile lists the tool.
- The `workflows` profile has no policy writes. The `workflows_policy` profile can review definitions and write policies,
  shared connections and shared table schemas, but cannot store definitions or library records, start runs or decide
  approvals.

## Drafts, revisions and rollback

A replace with `workflow_set` saves a **draft**. The previous source moves into `revisions` (deduplicated by digest;
the new source never repeats as a revision), so the source the policy approves keeps running until a policy writer
pins the new `sha256`. When the list is over 10 entries or 512 KiB, the oldest revision the policy does not approve
is evicted and reported in `evicted_revisions`. The approved source is never dropped: if it cannot fit beside the new
source, nothing is written. The tools always write `revisions` explicitly, so Hive also refuses (checking the policy
itself) a write that would drop the approved source, including when the author cannot read the policy. When the
author can read the policy, the answer says which stored source it approves (`approved_sha256`, `approval`).

`workflow_rollback` restores a revision as the source, again as a draft: the current source moves into `revisions`
and no policy is read for authority, written or changed. The restored source runs only while the policy pins its
`sha256`. Nothing is ever promoted or activated on its own.

## Policy grants

`workflow_policy_set` writes the whole policy exactly as given; a replacement drops every field it does not restate.
It returns `grants` (each authority the write adds over the stored policy: a new digest, a trigger turned on, a new
host, extension, rule, identity, webhook secret or connection) and `revokes`. Show `grants` to the user.

- `allow_schedule` lets the schedule trigger in the approved source (`"triggers": {"schedule": {...}}`) start it.
  `allow_subflow` lets other workflows start it as a subflow. `webhook_secret` (`hive://secret/<name>`) is the key
  that signs webhook starts; the source's `"triggers": {"webhook": true}` starts nothing without it.
- `connections` (at most 16): `<name>: {host, secret, kind, header?, token_url?}`. The secret is sent only to `host`,
  which must be in `http_hosts`. `kind` says what the secret holds: `bearer` (the raw token), `basic`
  (`user:password`), `api_key` (the raw key, sent in `header`, required for `api_key` only) or `oauth2` (JSON
  `{client_id, client_secret, refresh_token}`, exchanged at `token_url`, an absolute https URL whose host is in
  `http_hosts`, required for `oauth2` only). Steps name a connection by `name`; they never see the secret.
- Hosts are literal lowercase public DNS names: no scheme, port, IP or wildcard, and no private-network names.
- Hive checks that the writer can read every secret the policy references whenever a write grants more than the
  stored policy (a new digest, trigger, reach, identity, webhook secret or connection). A write that only narrows
  never needs it.

## Governance fields of a policy

All optional, all written by `workflow_policy_set` like the other policy fields, and refused at the top of a source.
A replacement drops every one it does not restate, so turning a gate or limit off by leaving it out is reported as a
grant. Hive checks every field again and, when a write widens the policy, that the writer can read each
`workflow_connection` (and its secrets), `workflow_table` and AI agent it names.

- `inspect_seconds` (60 to 604800) with `inspect_fields` (1 to 64 dotted output leaf paths: a step id or `input`, then
  slugs or zero-based indices): the exact scalar values at those paths become visible, in the console, to people who
  may inspect the run, for that long after the run starts. Never list credentials or raw bodies. Both or neither.
- `shared_connections`: `<alias> -> <workflow_connection name>`. Steps use the alias like a connection. At most 16
  together with `connections`, and an alias may not reuse a `connections` name. The record is resolved at each step; a
  removed, disabled or changed record (a host no longer in `http_hosts`) makes the step fail closed.
- `require_review` (an approved review of the exact revision, by someone other than the requester) and
  `require_tests` (the workflow's stored tests pass on the exact revision): new starts are refused until met.
  Approving a review never writes a policy, and writing a policy never approves a review.
- `owner` (1 to 128 bytes, display only), `max_active` (1 to 1000 unfinished runs), `max_starts_per_hour` (1 to
  10000), `paused` (refuse new starts).
- `monitor`: `{failures?, silence_seconds? (300 to 2592000), slow_seconds? (1 to 86400), volume_per_hour? (1 to
  10000), channel?}`, at least one condition. Alerts are listed by `workflow_list_monitors` and, with `channel`, sent
  to that notification channel as a link to the run, never with run data.
- `tables`: up to 16 `<workflow_table name> -> "read" | "write"` grants (write includes read).
- `ai_agents` (1 to 16), `ai_max_budget_usd` (more than 0, at most 100) and `ai_max_steps` (1 to 16): all or none.
- `private_actions` (1 to 16): the actions its signal steps may wait on, answered only by the customer's own local
  runner.

`grants` lists what a write adds (inspection on or longer, a newly exposed field, a shared connection or table, an AI
agent or higher AI cap, a private action, a monitor channel, a gate turned off, a limit raised or removed, a resume) and
`revokes` the reverse. Show `grants` to the user before they confirm.

## Contextual launch

A source may declare a root `launch`: 1 to 6 entries `{kind, bindings}`, at most one per kind. `kind` is `detection`,
`sensor`, `sensors`, `case`, `event` or `artifact`; `bindings` maps a declared input to a field of the selected item,
and the input's type must be the field's:

| kind | fields |
|------|--------|
| detection | `detect_id`, `cat`, `sid` (string), `detection` (object) |
| sensor | `sid`, `hostname` (string), `sensor` (object) |
| sensors | `sids` (array) |
| case | `case_number` (number), `case_id` (string), `case` (object) |
| event | `event` (object), `sid`, `event_type` (string) |
| artifact | `artifact_id`, `sid`, `path` (string), `artifact` (object) |

The console then offers the manual start from that item with those inputs filled in; the operator fills the rest and
starts it. It never starts a run, and `allow_manual` still decides whether a manual start is allowed. `workflow_set`
checks the shape before storing.

## Shared connections, tables and the library

Three more Hive types, each keyed by a slug:

- `workflow_connection` (`workflow_policy.*` permissions): one shared credential, `{host, secret, kind, header?,
  token_url?, test_secret?}`, with the same rules as a policy connection. `test_secret` is a separate, non-live
  credential used only by test previews, never the same secret. The record holds references only: rotate by replacing
  the secret's value. Writing one needs read access to each secret it references.
- `workflow_table` (`workflow_policy.*` permissions): the schema of a shared typed table, `{columns, ttl_seconds}`:
  1 to 32 columns typed `string`, `number`, `boolean`, `timestamp` (RFC 3339), `detection`, `case` or `run` (ids as
  strings), and a TTL of 60 to 2592000 seconds. A table step names it `"table": "shared.<name>"` (get, put, delete); the
  policy must grant it. Workflow-scoped tables are unchanged.
- `workflow_library` (`workflow.*` permissions): data that never runs. `tests` (named after its workflow:
  `{"version": 1, "cases": [{"name", "inputs", "mocks", "expect": {"state", "steps"?}}], "canvas"?, "suites"?}`, at most
  32 cases), `canvas` (the editor layout, named after its workflow, when there are no tests to carry it) or `template`
  (any slug). Content is a JSON object as text, at most 256 KiB, with no repeated key, no `hive://secret/` reference and
  no value under a credential-named key. Everyone with `workflow.get` can read it.

## What stays in the console

Run inspection (`runs/{id}/inspect`), single-read previews (`preview`) and shared table rows (`records/search`,
`records/change`) return live values from runs, providers and tables. They have no MCP tool, so those values never
reach an agent through this server. AI answers arrive only through the service's own callback, and private actions
only from the customer's runner. `workflow_get_run` shows what a run waits for (`prompt`: the question, the answer's
field names and types, the assigned users and the deadline; `private_action`) and AI `usage`, but an agent never
answers a prompt or a private action: `workflow_signal_run` sends only what the user gave.

## Reconciling an unknown write

A write step whose answer was lost ends `unknown`. Once the user has checked the external system,
`workflow_reconcile_run` records `applied` or `not_applied` with the run's `expected_seq`: one immutable
`reconciled_applied` / `reconciled_not_applied` event, the run keeps its terminal state and nothing is sent again. A
second reconcile or a stale seq is a conflict. Never guess the outcome.

## Replay and run search

`workflow_replay_run` shows recorded decisions on the original plan without evaluating private inputs.
Use `workflow_simulate` for custom responses with sample inputs.
Nothing runs, no secret is resolved and nothing is stored. A `source` is accepted only when it is byte for byte the
run's definition; the tool refuses any other before calling the service and checks the answer's digest. Step output
values are redacted: each step returns the names of its output `fields`. It needs `workflow.run.get` and
`workflow.set`.

`workflow_list_runs` also filters by `workflow` (slug) and `step` (a step id the run reached). `workflow_get_run`
returns `trace` when the service records it: per executed step its `step`, `use`, `state`, `reason`, `duration_ms`
and output `fields`, never values (the tool drops anything else).

## Studio: impact, operations, reviews, recovery, signals and connection checks

These tools call the studio routes. The gateway checks every permission listed below on each call, whatever the
profile; none of them is retried, and none returns inputs, mocks, step arguments, outputs or provider answers (each
answer is cut down to its documented fields).

- **Impact** (`workflow_impact`): simulates a definition against 1 to 32 samples (`"0"` to `"31"` -> input object;
  the whole request at most 1 MiB) with the same `mocks` as `workflow_simulate`. Nothing runs, nothing is written and
  no external service is called, but each call counts against the run quota. It returns counts only: `total`,
  `states`, per step `visited` (an attempted action counts, including the first blocked one), `skipped`, `blocked` and
  `branches` (yes/no), and per sample its `id`, `state`, `reason` and `step`. To test against real detections, read
  them with the detection tools within your own permissions and map each to an input object yourself: the tool never
  fetches them.
- **Operations** (`workflow_operations`): run counts by workflow and state over `1h`, `24h` (default), `7d` or `30d`,
  with the last run time and p50/p95 durations. At most the 5000 most recent runs are counted; `partial` says when the
  window holds more.
- **Reviews**: discussion of one revision (`workflow` + `sha256`). `workflow_list_reviews` reads it;
  `workflow_add_review` requests, comments (at most 2 KiB), resolves or withdraws; `workflow_decide_review` approves or
  requests changes. A review decision never writes, enables or changes a policy: the revision runs only once a policy
  writer pins its `sha256` with `workflow_policy_set`. The requester cannot approve their own review. Messages that
  reference `hive://secret/...` are refused; never put a credential in a comment.
- **Recovery** (`workflow_recover_run`): resumes a failed run from its failed step, only when that step is a read or
  transform, under the same pinned policy. Failed writes, unknown outcomes and expired runs are refused, so nothing
  already written is sent again. `expected_seq` is the run's `seq` from `workflow_get_run`; a run that moved on since is
  a conflict. It needs `workflow.approve` on top of `workflow.exec`, because it lets a stopped run go on.
- **Signals** (`workflow_signal_run`): a `signal` step waits (state `waiting`, `signal_id` set on the run) until a
  caller supplies an object, which becomes the step's output. A signal never fulfils an approval.
- **Connection check** (`workflow_check_connection`): runs the provider's fixed read-only check through a connection
  the workflow's approved policy already grants. No URL, header or credential can be passed, and none comes back: only
  `status` (`ok`, `unsupported`, `denied` or `unavailable`). It counts against the run quota.

`workflow_get_run` also returns `approvals_required` and `approvals_received` while an approval step needs several
approvers (`required_approvals` 2 to 5: each from a different person; any authorized deny ends it), and `signal_id`
while a signal step waits. The catalog lists the language additions in `capabilities` (`impact`, `operations`,
`reviews`, `recovery`, `signals`, `tables`, `approval_quorum`, `connection_check`, and where the service supports them
`contextual_launch`, `inspection`, `preview_read`, `records`, `governance`, `monitoring`, `shared_connections`,
`team_library`, `private_actions`, `requests`, `ai_answers` and `history`): `signal` and `table` steps
(get/put/delete/increment/claim, scoped to the org, workflow and table, never written in a simulation, mocked by step
id) and `parallel` with `join: "settled"`. Connectors may list `provider`, `required`, `kinds`, a non-sensitive
`example` and `setup` notes.

## Webhooks

A workflow whose approved source declares `"triggers": {"webhook": true}` and whose policy sets `webhook_secret` can
be started by an external system with `POST /v1/workflows/{oid}/hooks/{workflow}`. That route takes no LimaCharlie
credential, so there is no MCP tool for it. The caller sends the run's inputs as an `application/json` object of at
most 64 KiB and the headers `X-Workflow-Timestamp` (Unix seconds, within 5 minutes), `X-Workflow-Id` (1 to 128
letters, digits, `_` or `-`, such as a slug or UUID, naming the delivery) and `X-Workflow-Signature`: the lowercase hex HMAC-SHA256, keyed with
the secret, of `timestamp + "." + oid + "." + workflow + "." + id + "." + raw body`. The answer is a run receipt.

## Tools

| Tool | Does | Permissions | Profiles |
|------|------|-------------|----------|
| `workflow_catalog` | The language: input types, actions (`use`, `kind` control/read/write, fields), vendor `connectors`, `capabilities`, limits and an example definition. Pure | `workflow.set` | workflows |
| `workflow_validate` | Checks a definition; returns its `sha256` and step count. Pure | `workflow.set` | workflows, workflows_policy |
| `workflow_simulate` | Dry run with `mocks` (step id to mocked output, `<foreach step>.<index>` for a foreach item, the step id for a subflow, or `{"decision": "approve"\|"deny"}` for an approval). No real action, secret, sleep or stored run; a step without a mock is `blocked`. Returns the state, per step results and `issues` | `workflow.set` | workflows |
| `workflow_import_story` | Import story JSON: converts an exported automation story into a **draft** definition. Returns `compatible`, `source` and `sha256` only when everything converts, and `issues`. Stores, publishes and runs nothing | `workflow.set` | workflows |
| `workflow_start_run` | Starts a run of a stored workflow. **High impact**: the run performs real actions. `idempotency_key` is required and comes from the user; sent once, never retried | `workflow.exec` | workflows |
| `workflow_list_runs` | Runs, newest first, 50 per page; `state`, `workflow`, `step`, `cursor` | `workflow.run.get` | workflows, workflows_readonly, workflows_approval |
| `workflow_get_run` | One run: state, pending approval, ordered events, metadata-only `trace` | `workflow.run.get` | workflows, workflows_readonly, workflows_approval |
| `workflow_replay_run` | Recorded path on the original plan, without output values | `workflow.run.get`, `workflow.set` | workflows |
| `workflow_decide` | Approves or denies a pending approval. **High impact**; the decision has no default and must be the user's. Sent once | `workflow.approve`, `workflow.run.get` | workflows_approval |
| `workflow_cancel_run` | Cancels a run. Terminal; sent once | `workflow.cancel` | workflows |
| `workflow_recover_run` | Resumes a failed run from its failed read or transform step. **High impact**; needs the run's `expected_seq`; sent once | `workflow.run.get`, `workflow.exec`, `workflow.approve` | workflows |
| `workflow_signal_run` | Delivers data to a run waiting on a signal step; never an approval. **High impact**; sent once | `workflow.run.get`, `workflow.exec` | workflows |
| `workflow_impact` | Mocked simulation over 1 to 32 samples; counts only. Run quota; never retried | `workflow.set` | workflows |
| `workflow_operations` | Run counts and durations by workflow and state over a window | `workflow.run.get` | workflows, workflows_readonly |
| `workflow_list_reviews` | A revision's review discussion | `workflow.get` | workflows, workflows_readonly, workflows_policy |
| `workflow_add_review` | Requests, comments on, resolves or withdraws a review. Discussion only; sent once | `workflow.get`, `workflow.set` | workflows |
| `workflow_decide_review` | Approves a revision's review or requests changes. Never writes a policy; not by the requester; sent once | `workflow.get`, `workflow_policy.set` | workflows_policy |
| `workflow_check_connection` | Fixed read-only provider check through a granted connection; returns `status` only. Run quota; never retried | `workflow_policy.get`, `workflow_policy.set`, `secret.get` | workflows_policy |
| `workflow_list`, `workflow_get` | Stored definitions with the `sha256` and size of each source (`include_source` adds the text); one definition with its source, digest and `etag` | `workflow.get` | workflows, workflows_readonly, workflows_policy |
| `workflow_set` | Stores a definition. Replacing needs `etag` and saves a draft that keeps earlier sources in `revisions`. Returns the stored `sha256` and the revisions | `workflow.set`, `workflow.get` | workflows |
| `workflow_rollback` | Restores a revision as the source, as a draft; needs `etag`; never touches the policy | `workflow.set`, `workflow.get` | workflows |
| `workflow_delete` | Deletes a definition (its policy stays) | `workflow.del` | workflows |
| `workflow_policy_list`, `workflow_policy_get` | Policies, with their `etag` | `workflow_policy.get` | workflows, workflows_readonly, workflows_policy |
| `workflow_policy_set` | Writes a policy exactly as given, including triggers, `webhook_secret` and `connections`. **High impact**: grants authority. Requires `sha256`; replacing needs `etag`. Returns `grants` and `revokes`, and whether the digest matches the stored source or a revision | `workflow_policy.set`, `workflow_policy.get` (+ read access to referenced secrets when granting more) | workflows_policy |
| `workflow_policy_delete` | Deletes a policy: the workflow can no longer start | `workflow_policy.del` | workflows_policy |
| `workflow_list_monitors` | Current monitor alerts (fixed codes, run ids), at most 100 | `workflow.run.get` | workflows, workflows_readonly |
| `workflow_reconcile_run` | Records the user's verified outcome of an unknown write. **High impact**, irreversible; needs `expected_seq`; sent once | `workflow.run.get`, `workflow.exec`, `workflow.approve` | workflows |
| `workflow_library_list`, `workflow_library_get` | Library records (tests, canvas, templates) with their digests; one record with its content and `etag` | `workflow.get` | workflows, workflows_readonly, workflows_policy |
| `workflow_library_set`, `workflow_library_delete` | Stores (replacing needs `etag`) or deletes a library record | `workflow.set`, `workflow.get` / `workflow.del` | workflows |
| `workflow_connection_list`, `workflow_connection_get` | Shared connections: host, kind and secret references, never values | `workflow_policy.get` | workflows, workflows_readonly, workflows_policy |
| `workflow_connection_set`, `workflow_connection_delete` | Stores (replacing needs `etag`) or deletes a shared connection. **High impact** | `workflow_policy.set`, `workflow_policy.get` (+ read access to its secrets) / `workflow_policy.del` | workflows_policy |
| `workflow_table_list`, `workflow_table_get` | Shared table schemas, never rows | `workflow_policy.get` | workflows, workflows_readonly, workflows_policy |
| `workflow_table_set`, `workflow_table_delete` | Stores (replacing needs `etag`) or deletes a table schema | `workflow_policy.set`, `workflow_policy.get` / `workflow_policy.del` | workflows_policy |

## Safety rules the tools follow

- **No implicit consent.** A run starts, an approval is decided, a prompt is answered, an unknown write is reconciled
  and a policy is written only on an explicit call with the user's values: there is no default decision or outcome, no
  generated idempotency key and no derived policy. Importing
  a story never creates a workflow or a policy, and no draft or rollback is promoted on its own.
- **No side-effect retries.** `workflow_start_run`, `workflow_decide`, `workflow_cancel_run`, `workflow_recover_run`,
  `workflow_signal_run`, `workflow_reconcile_run`, the review writes, `workflow_impact` and `workflow_check_connection` are sent once. The only
  repeat is after an explicit `401` (the gateway authenticates before it forwards anything). When the outcome is
  unknown (connection lost, missing receipt, HTTP `408` or `5xx`) the tool says so: look the run up, and only start again with the
  same `idempotency_key`, workflow and inputs. Keys are scoped to the caller and organization. Use a fresh key for each new run across all workflows.
- **No logging of payloads.** Definitions, inputs, mocks and answers may hold sensitive values. The tools log
  nothing, and the server logs tool names and timings only.
- **No live values.** Inspection, previews and table rows stay in the console; monitor alerts, prompts and usage are
  projected to their fixed fields.
- **Read-only scope.** Only the list/get tools and `workflow_list_monitors` are read-only. The pure routes the gateway gates with `workflow.set`
  (catalog, validate, simulate, import) are classified as writes, so a read-only OAuth token and the
  `workflows_readonly` profile never need `workflow.set`.

## Typical loop

1. `workflow_catalog`, then write the definition.
2. `workflow_validate` until it is valid, then `workflow_simulate` with mocks for every remote action and approval.
3. `workflow_set` (a new definition does not run; an edit is a draft beside the approved source).
4. A person with `workflow_policy.set` reviews the definition (`workflow_get`) and writes the policy with its
   `sha256` (`workflow_policy_set`).
   Use `workflow_impact` first to see how many sample inputs reach each step, and the review tools to discuss the
   revision; a review approval is not a policy.
5. `workflow_start_run` with the user's idempotency key; follow it with `workflow_get_run`; the user decides any
   approval (`workflow_decide`).
6. To debug a run, `workflow_replay_run`. To undo an edit, `workflow_rollback`, then have the policy
   writer review the restored `sha256` if it is not the approved one.
