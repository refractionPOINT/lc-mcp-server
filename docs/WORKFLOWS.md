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

- `workflow/<slug>`: `{"source": "<the definition as JSON text>"}`. The text is stored byte for byte.
- `workflow_policy/<slug>`: what the workflow may do, and the lowercase hex SHA-256 of the exact source it approves.
  Everything absent is denied: who may start it (`allow_manual`, `dr_rules`), the identity whose key it runs with
  (`identity`, a `hive://secret/<name>`), and the HTTPS hosts and extension actions it may reach.

They have separate permissions on purpose: writing a definition does not let a workflow run. A workflow starts only
while its policy is enabled and pins the digest of the stored source, so any edit of the definition stops new runs
until a policy writer approves the new digest. The tools keep that split:

- `workflow_set` never writes, updates or derives a policy. `workflow_policy_set` never computes the digest: the caller
  states it, from `workflow_get` or `workflow_validate` of the definition the user reviewed, and the policy is written
  exactly as given.
- Neither replaces an existing record unless the caller passes the `etag` of the version it read; a stale etag is
  refused by Hive.
- The `workflows` profile cannot decide approvals. Use `workflows_approval` to list runs, inspect a pending step and explicitly approve or deny it. This profile cannot start runs.
- Profiles control tool discovery. To enforce separate approvers, give `workflow.approve` only to a separate identity with `workflow.run.get`. The `all` profile includes both tools and the API checks the caller's permissions on each request.
- The `workflows` profile has no policy writes. The `workflows_policy` profile can review definitions and write policies,
  but cannot store definitions, start runs or decide approvals.

## Tools

| Tool | Does | Permissions | Profiles |
|------|------|-------------|----------|
| `workflow_catalog` | The language: input types, actions (`use`, `kind` control/read/write, fields), limits and an example definition. Pure | `workflow.set` | workflows |
| `workflow_validate` | Checks a definition; returns its `sha256` and step count. Pure | `workflow.set` | workflows, workflows_policy |
| `workflow_simulate` | Dry run with `mocks` (step id to mocked output, or `{"decision": "approve"\|"deny"}` for an approval). No real action, secret, sleep or stored run; a step without a mock is `blocked`. Returns the state, per step results and `issues` | `workflow.set` | workflows |
| `workflow_import_story` | Import story JSON: converts an exported automation story into a **draft** definition. Returns `compatible`, `source` and `sha256` only when everything converts, and `issues`. Stores, publishes and runs nothing | `workflow.set` | workflows |
| `workflow_start_run` | Starts a run of a stored workflow. **High impact**: the run performs real actions. `idempotency_key` is required and comes from the user; sent once, never retried | `workflow.exec` | workflows |
| `workflow_list_runs` | Runs, newest first, 50 per page; `state`, `cursor` | `workflow.run.get` | workflows, workflows_readonly, workflows_approval |
| `workflow_get_run` | One run: state, pending approval, ordered events | `workflow.run.get` | workflows, workflows_readonly, workflows_approval |
| `workflow_decide` | Approves or denies a pending approval. **High impact**; the decision has no default and must be the user's. Sent once | `workflow.approve`, `workflow.run.get` | workflows_approval |
| `workflow_cancel_run` | Cancels a run. Terminal; sent once | `workflow.cancel` | workflows |
| `workflow_list`, `workflow_get` | Stored definitions with the `sha256` and size of each source (`include_source` adds the text); one definition with its source, digest and `etag` | `workflow.get` | workflows, workflows_readonly, workflows_policy |
| `workflow_set` | Stores a definition. Replacing needs `etag`. Returns the stored `sha256` | `workflow.set`, `workflow.get` | workflows |
| `workflow_delete` | Deletes a definition (its policy stays) | `workflow.del` | workflows |
| `workflow_policy_list`, `workflow_policy_get` | Policies, with their `etag` | `workflow_policy.get` | workflows, workflows_readonly, workflows_policy |
| `workflow_policy_set` | Writes a policy exactly as given. **High impact**: grants authority. Requires `sha256`; replacing needs `etag`. Reports whether the digest matches the stored definition (`matches_stored_source`) | `workflow_policy.set`, `workflow_policy.get` | workflows_policy |
| `workflow_policy_delete` | Deletes a policy: the workflow can no longer start | `workflow_policy.del` | workflows_policy |

## Safety rules the tools follow

- **No implicit consent.** A run starts, an approval is decided and a policy is written only on an explicit call with
  the user's values: there is no default decision, no generated idempotency key and no derived policy. Importing
  a story never creates a workflow or a policy.
- **No side-effect retries.** `workflow_start_run`, `workflow_decide` and `workflow_cancel_run` are sent once. The only
  repeat is after an explicit `401` (the gateway authenticates before it forwards anything). When the outcome is
  unknown (connection lost, missing receipt, HTTP `408` or `5xx`) the tool says so: look the run up, and only start again with the
  same `idempotency_key`, workflow and inputs. Keys are scoped to the caller and organization. Use a fresh key for each new run across all workflows.
- **No logging of payloads.** Definitions, inputs, mocks and answers may hold sensitive values. The tools log
  nothing, and the server logs tool names and timings only.
- **Read-only scope.** Only the list/get tools are read-only. The pure routes the gateway gates with `workflow.set`
  (catalog, validate, simulate, import) are classified as writes, so a read-only OAuth token and the
  `workflows_readonly` profile never need `workflow.set`.

## Typical loop

1. `workflow_catalog`, then write the definition.
2. `workflow_validate` until it is valid, then `workflow_simulate` with mocks for every remote action and approval.
3. `workflow_set` (a new definition does not run).
4. A person with `workflow_policy.set` reviews the definition (`workflow_get`) and writes the policy with its
   `sha256` (`workflow_policy_set`).
5. `workflow_start_run` with the user's idempotency key; follow it with `workflow_get_run`; the user decides any
   approval (`workflow_decide`).
