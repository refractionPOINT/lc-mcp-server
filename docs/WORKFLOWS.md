# Workflows tools (experimental)

The `workflows`, `workflows_readonly`, `workflows_approval` and `workflows_policy` profiles let an agent run and
watch LimaCharlie Workflows. Every tool calls the gateway routes `/v1/workflows/{oid}/...` (or, for a rollback, the
`workflow_policy` Hive type) with the caller's own credential. The API checks the caller's permissions on every
request; the profiles only decide which tools an agent sees.

> **Off by default.** The `workflow_*` tools and the four profiles exist only when the server is started with
> `WORKFLOWS_ENABLED=true` (or `1`), the same variable that turns the Workflows API on in the platform. Without it the
> tools are not registered: they are absent from `tools/list` on every endpoint including `all`, `/mcp/workflows` is
> not a route, `MCP_PROFILE=workflows` is an invalid profile, and naming one in `X-MCP-Tools` is an invalid tool
> name. Turn it on only where the Workflows API is enabled (an experimental region). The variable is read once at
> startup.

## The model

A workflow is a Python project (`workflow.toml`, `flow.py`, activities and schemas) that a developer tests and
compiles locally with the `limacharlie` CLI:

```
limacharlie workflow test                # pytest with in-process fakes: activities, tables, a virtual clock
limacharlie workflow publish --idempotency-key release-42
```

Publishing uploads a content-addressed package and writes nothing that runs. A workflow becomes live when two Hive
records with its name are written, usually by infrastructure as code:

- `workflow/<name>`: the package and its profiles.
- `workflow_policy/<name>`: the release that runs (`package_sha256`, `profile_sha256`, `profile`), what it may do
  (triggers, identity, hosts, extensions, tables) and its **live controls**: `paused`, `max_active`, the hourly start
  and event limits, `queue`, `source_orgs`, `keep_releases`, `owner` and `monitor`.

Writing an enabled policy activates its release. When the policy says `require_review`, the release waits for a
reviewer in the console or CLI before it runs. The engine keeps the last `keep_releases` releases of each policy.

These tools never author, publish, review or approve on their own. Authoring and publishing stay in the CLI and in
infrastructure as code, so what runs is always declared in config. An agent reads status, starts runs the user asked
for, answers a run waiting for a value, and, with the policy profile, rolls back.

## Profiles

| Profile | For | Tools |
|---|---|---|
| `workflows` | Running and watching | `workflow_start_run`, `workflow_cancel_run`, `workflow_signal_run` and every read below. No approvals, no policy writes. |
| `workflows_readonly` | Watching | Activation status, current release and history, reviews, runs, jobs, events, run graphs, health, key queues, operations and monitor alerts. |
| `workflows_approval` | Approvers | `workflow_list_runs`, `workflow_get_run`, `workflow_list_jobs`, `workflow_get_approval`, `workflow_decide`. Cannot start runs. |
| `workflows_policy` | Policy owners | `workflow_status`, `workflow_list_status`, `workflow_current_release`, `workflow_release_history`, `workflow_list_reviews`, `workflow_rollback`. Cannot start runs or decide approvals. |

Profiles control discovery, not authority. To keep approvers separate, give `workflow.approve` only to an identity
that does not also hold `workflow.exec`, and `workflow_policy.set` only to policy owners.

## Tools

| Tool | Route | Permissions |
|---|---|---|
| `workflow_start_run` | `POST runs` | `workflow.exec` |
| `workflow_cancel_run` | `POST runs/{id}/cancel` | `workflow.run.get`, `workflow.cancel` |
| `workflow_signal_run` | `POST runs/{id}/signal` | `workflow.run.get`, `workflow.exec` |
| `workflow_list_runs` | `POST runs/search` | `workflow.run.get` |
| `workflow_get_run` | `GET runs/{id}` | `workflow.run.get` |
| `workflow_list_jobs` | `POST runs/{id}/jobs` | `workflow.run.get` |
| `workflow_list_events` | `POST runs/{id}/events` | `workflow.run.get` |
| `workflow_run_graph` | `POST runs/{id}/graph` | `workflow.run.get` |
| `workflow_get_approval` | `POST runs/{id}/approvals/{approval_id}` | `workflow.run.get`, `workflow.approve` |
| `workflow_decide` | `POST runs/{id}/decision` | `workflow.run.get`, `workflow.approve` |
| `workflow_status` | `GET activations/{workflow}` | `workflow_policy.get` |
| `workflow_list_status` | `POST activations/search` | `workflow_policy.get` |
| `workflow_current_release` | `GET releases/current/{workflow}` | `workflow_policy.get` |
| `workflow_release_history` | `POST releases/history` | `workflow_policy.get` |
| `workflow_list_reviews` | `POST releases/search` (default `state: awaiting_review`) | `workflow.get`, `workflow_policy.get` |
| `workflow_health` | `GET health/{workflow}` | `workflow.run.get` |
| `workflow_list_health` | `POST health/search` | `workflow.run.get` |
| `workflow_list_queue` | `POST queues/search` | `workflow.run.get` |
| `workflow_operations` | `POST operations` | `workflow.run.get` |
| `workflow_list_monitors` | `POST monitors/search` | `workflow.run.get` |
| `workflow_rollback` | `POST releases/history`, then a conditional `workflow_policy/<workflow>` write | `workflow_policy.get`, `workflow_policy.set` |

Every list is one page: pass the answer's `cursor` back for the next page. An answer that repeats the cursor it was
given is refused, so an agent never loops on a page.

## Starting a run, and keyed starts

`workflow_start_run` takes the workflow, an `idempotency_key` and the run's `inputs`. With a `key`, the start is
**signal-or-start**: within the workflow and the calling organization, at most one run per key collects events.

- No run for the key: a run starts (`outcome: started`).
- A run for the key is still collecting (`w.collect` in the flow): the inputs are added to it (`outcome: queued`).
- The workflow is at `max_active` or its queue holds the key: the start waits for capacity (`outcome: pending`, no
  `run_id` yet).

`delay_seconds` (0 to 604800) or `start_at_ms` (not both) holds a new run's start, so later events for the same key
join it. Keyed inputs are at most 16 KiB. `flush: true` asks a collecting run for the key to stop collecting and go on
now. `workflow_list_queue` shows the keys waiting, and `workflow_health` the backlog.

The tool checks the receipt before returning it: the state, a known outcome, the same key, and a `run_id` unless the
start is pending. Anything else is reported as an unknown outcome.

## Rollback

`workflow_rollback` selects a retained release again, with one Hive write. Give `back` (1 = the release before the
live one) or `to` (a `release_sha256` from `workflow_release_history`). The tool:

1. reads the live `workflow_policy/<workflow>` record,
2. reads the policy's retained history,
3. writes that release's executable fields (package, profile, grants, review) with **today's** live controls, so a
   pause, `max_*` limits, a queue or `approvers` set since that release stay as they are, and
4. reads the activation status, which it returns (check that `state` is `ready`).

The Go SDK does steps 1 to 3. When the live policy has a setting that this version of the server does not know, the
rollback is refused, the setting is named and nothing is written: the write would remove it. Roll back in the console
or with an up-to-date `limacharlie` CLI, or update the server.

The write is guarded by the etag and the write version of the record read in step 1, and is sent once. A concurrent
change is refused, not overwritten. A write that fails says whether it was refused (nothing was written, with the
reason) or its outcome is unknown, and names the release it chose: try again with `to`, because `back` counts from
whatever is live by then. When no release is live there is nothing to count back from: use `to`. A release older
than `keep_releases` is gone: publish its commit again instead. Infrastructure as code that writes the policy later
replaces the rollback, so record the rollback in the code as well.

## Approvals

A step that needs an approval waits with an `approval_id`. `workflow_get_approval` shows what the decision covers and
its `intent_sha256`. `workflow_decide` sends `approve` or `deny` with that digest, so a decision only applies to what
the approver saw. Whoever has `workflow.approve` may decide, also a run they started or gave input to, unless the
workflow's policy names other `approvers`. With a quorum each vote must come from a different person. A user and all of
that user's API keys are one person; an organization API key is its own. The descriptions tell the agent never to decide
on the user's behalf.

## Signals

`workflow_signal_run` answers a step that waits for a named signal. `value` is any JSON value, `null` included, up to
64 KiB, and it becomes the step's result.

## No live values reach an agent

Workflows handle detection data, table records and secrets. The tools return run state, ids, timings, counts and the
shape of a run, never a step's inputs or outputs, a table record's values or a flag's value. The one exception is
`workflow_get_approval`, which shows the argument fields the approver must see. A person reads those in
the console or with `limacharlie workflow run io` and `limacharlie workflow records`, which check the same
permissions. Changing a flag or a table record is a CLI or infrastructure-as-code action.

## Safety rules the tools follow

- **Effects are sent once.** A start, cancel, signal or decision is never retried. When the answer cannot say whether
  the action was taken (a timeout, a 5xx, a dropped connection, an answer over the size limit, or a receipt that
  does not match the request), the tool says the outcome is unknown and to retry with the SAME `idempotency_key` or
  read the run first.
- **Arguments are checked before any call.** Workflow names, 64-hex ids, decimal revisions, organization ids, keys,
  delays, cursors and page sizes are validated locally. A bad argument never reaches the gateway.
- **The high-impact tools say so.** `workflow_start_run`, `workflow_signal_run`, `workflow_decide` and
  `workflow_rollback` are marked HIGH IMPACT and act only on the user's explicit request.
- **Refusals keep their reason.** A refusal comes back as `HTTP <status>: <error code> <reason>`, with the field at fault
  and when to try again if the API gave them, for example `HTTP 409: conflict POLICY_PAUSED`. No other text of the
  answer is passed on.

## Typical loop

1. `workflow_list_status` or `workflow_status`: is the workflow active, paused or blocked, and on which release?
2. `workflow_health` and `workflow_list_monitors`: is it keeping up, and is anything alerting?
3. `workflow_list_runs` with a `state`, then `workflow_get_run`, `workflow_list_jobs` and `workflow_run_graph` for a
   run that needs attention. `workflow_list_jobs` with `state` (`failed`, `blocked`, `timed_out` or `needs_resolution`)
   finds the step that failed in the whole run. If all four are empty, look in `subflow` (a step stays there while its
   child run needs resolution) and `cancelled`. When that job has a `child_run_id`, list the jobs of that run next. Follow
   the `cursor` until there is none: a page can be empty and still have one.
4. A run waiting for an answer: `workflow_signal_run`, or for an approval, `workflow_get_approval` then
   `workflow_decide` (approval profile).
5. A bad release: `workflow_release_history`, then `workflow_rollback` (policy profile).
