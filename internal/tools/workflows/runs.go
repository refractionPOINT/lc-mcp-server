package workflows

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"unicode/utf8"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
)

// Runs: start (with keyed batching), cancel and signal, and the run reads. Run, job, event and graph answers carry
// states, reasons, ids and timings, never step values: values stay behind the policy's inspect window in the console.

var outcomes = map[string]bool{"started": true, "queued": true, "pending": true}

// jobStates are the states a job can be in, and the values of workflow_list_jobs' filter.
var jobStates = []string{"ready", "delayed", "executing", "runner", "approval", "callback", "collect", "signal", "timer", "joining",
	"subflow", "restore_wait", "needs_resolution", "completed", "failed", "blocked", "timed_out", "cancelled"}

func init() {
	register("workflow_start_run", Profile,
		"Start a run of an activated workflow, or add an event to the run that is batching its key. HIGH IMPACT: the run performs the "+
			"workflow's real effects (cases, tickets, sensor tasking) within what its policy allows. Only start a run the user asked for, with "+
			"inputs they gave or confirmed. The policy must allow manual starts and its release must be `ready` (workflow_status). "+
			"`idempotency_key` is REQUIRED and must come from the user or the task (for example a ticket id): the same key and request return "+
			"the same receipt. The call is sent once and never retried; if its outcome is unknown, check workflow_list_runs and only call again "+
			"with the SAME key. Keyed batching: with `key` (usually the entity, such as a hostname), an event for a key a run already owns is "+
			"queued for that run (`outcome: queued`), otherwise a run starts (`outcome: started`), held `delay_seconds` so more events can "+
			"collect; when max_active is full the key waits for capacity (`outcome: pending`, no run_id yet). `flush` makes it due now and "+
			"wakes the owner. `start_at_ms` instead of a delay holds it until that time (at most 7 days ahead). Returns the receipt: `state`, "+
			"`outcome`, `run_id` (when started or queued), `key`, `release_sha256`. Requires workflow.exec. "+model,
		[]mcp.ToolOption{
			mcp.WithString("workflow", mcp.Required(), mcp.Description("The workflow's name.")),
			mcp.WithString("idempotency_key", mcp.Required(), mcp.Description("A key the user chose for this start, at most 128 bytes, no control characters. Never invent a new one to retry a start whose outcome is unknown.")),
			mcp.WithObject("inputs", mcp.Required(), mcp.Description("The run's inputs, matching the workflow's input schema ({} when it takes none). With a key, at most 16 KiB.")),
			mcp.WithString("key", mcp.Description("Optional. Batching key: events with the same key (from the same org) go to one run. 1 to 256 bytes, no control characters.")),
			mcp.WithNumber("delay_seconds", mcp.Description("Optional. With a key: hold a new run this many seconds (0 to 604800) so events coalesce.")),
			mcp.WithNumber("start_at_ms", mcp.Description("Optional. Hold the new run until this epoch time in milliseconds (at most 7 days ahead). Not with delay_seconds.")),
			mcp.WithBoolean("flush", mcp.Description("Optional. Make the start due now and wake the key's owner run; ignores any delay.")),
		}, handleStartRun)

	register("workflow_list_runs", ReadonlyProfile,
		"List the org's workflow runs, newest first, up to 100 per page: per run its `run_id`, `workflow`, `state`, `revision`, `trigger` "+
			"(manual, dr, webhook, schedule, key or subflow), `key` and `source_oid` for keyed runs, `not_before_ms` while delayed, `created_ms` "+
			"and the release it runs. Filter by `workflow`, `state`, `release_sha256` or `source_oid`; pass the answer's `cursor` for the next "+
			"page. Requires workflow.run.get.",
		[]mcp.ToolOption{
			mcp.WithString("workflow", mcp.Description("Optional. Only runs of this workflow.")),
			mcp.WithString("state", mcp.Description("Optional. Only runs in this state (for example waiting, failed, completed).")),
			mcp.WithString("release_sha256", mcp.Description("Optional. Only runs of this release.")),
			mcp.WithString("source_oid", mcp.Description("Optional. Only runs started from this source org.")),
			mcp.WithString("cursor", mcp.Description("Optional. The previous page's cursor.")),
			mcp.WithNumber("limit", mcp.Description("Optional. Page size, 1 to 100.")),
		}, handleListRuns)

	register("workflow_get_run", ReadonlyProfile,
		"Read one run: `state`, `reason`, `revision` (pass it to workflow_cancel_run), `trigger`, `key`, `source_oid`, `not_before_ms`, "+
			"`deadline_ms` and its release. Use workflow_list_jobs for its steps and workflow_run_graph for per-step counts. Requires workflow.run.get.",
		[]mcp.ToolOption{
			mcp.WithString("run_id", mcp.Required(), mcp.Description("The run id (64 lowercase hex characters).")),
		}, handleGetRun)

	register("workflow_list_jobs", ReadonlyProfile,
		"List a run's jobs (one per step occurrence): `job_id`, `at` ({step_id, path, attempt}), `state`, `reason`, `revision`, `due_ms`, "+
			"timings and, while waiting on an approval, `approval_id` and `intent_sha256`; a held reservation shows in `held_reservation`. "+
			"A signal or a decision needs the job's `job_id`, `at` and `revision` from here. To find the step that failed, filter by `state`: "+
			"failed, blocked, timed_out and needs_resolution, one call each. If all four are empty, that doesn't mean nothing is wrong: "+
			"look in subflow (a step stays there while its child run needs resolution) and cancelled. A job whose step started a child run has its id in "+
			"`child_run_id`: list the jobs of that run next, and repeat until you reach the step that failed. Pages: the list is complete "+
			"only when the answer has no `cursor`. A page can have few items or none and still have one, so call again with that `cursor` "+
			"and the same `state` until there is none. Requires workflow.run.get.",
		[]mcp.ToolOption{
			mcp.WithString("run_id", mcp.Required(), mcp.Description("The run id.")),
			mcp.WithString("state", mcp.Enum(jobStates...), mcp.Description("Optional. Only jobs in this state, looked for in the whole run.")),
			mcp.WithString("cursor", mcp.Description("Optional. The previous page's cursor.")),
			mcp.WithNumber("limit", mcp.Description("Optional. Page size, 1 to 100.")),
		}, handleListJobs)

	register("workflow_list_events", ReadonlyProfile,
		"List a run's history in commit order: per event its `seq`, `job_id`, `at`, `state`, `reason` and `committed_at`. Optionally one job "+
			"only. Requires workflow.run.get.",
		[]mcp.ToolOption{
			mcp.WithString("run_id", mcp.Required(), mcp.Description("The run id.")),
			mcp.WithString("job_id", mcp.Description("Optional. Only this job.")),
			mcp.WithString("cursor", mcp.Description("Optional. The previous page's cursor.")),
			mcp.WithNumber("limit", mcp.Description("Optional. Page size, 1 to 100.")),
		}, handleListEvents)

	register("workflow_run_graph", ReadonlyProfile,
		"Per-step aggregates of a run, as the console's canvas shows them: per step its `step_id`, `scope`, `use`, counts by `states`, "+
			"`attempts`, `branches` taken, first start and last end, `job_ids`, `child_run_ids` (up to 5 of the runs a subflow step started, "+
			"those behind a failed step first) and whether values are viewable in the console "+
			"(`values_available`). `scope` pages into a map or spawn. Requires workflow.run.get.",
		[]mcp.ToolOption{
			mcp.WithString("run_id", mcp.Required(), mcp.Description("The run id.")),
			mcp.WithArray("scope", mcp.Description("Optional. The scope path to expand, as the graph returned it.")),
			mcp.WithString("cursor", mcp.Description("Optional. The previous page's cursor.")),
			mcp.WithNumber("limit", mcp.Description("Optional. Page size, 1 to 100.")),
		}, handleRunGraph)

	register("workflow_cancel_run", Profile,
		"Cancel a workflow run. Its remaining steps do not run. An effect already sent cannot be recalled: one interrupted this way ends "+
			"`unknown` and must be checked outside LimaCharlie. Cannot be undone. Pass the run's current `revision` (workflow_get_run): a run "+
			"that changed since is a conflict. Sent once, never retried. Requires workflow.run.get and workflow.cancel.",
		[]mcp.ToolOption{
			mcp.WithString("run_id", mcp.Required(), mcp.Description("The run id.")),
			mcp.WithString("expected_revision", mcp.Required(), mcp.Description("The run's revision from workflow_get_run.")),
			mcp.WithString("idempotency_key", mcp.Required(), mcp.Description("A key for this cancel, at most 128 bytes. Reuse it only to repeat this exact call.")),
		}, handleCancelRun)

	register("workflow_signal_run", Profile,
		"Deliver a named signal to a run that waits for it (`await w.signal(...)` in the flow). HIGH IMPACT: the value becomes the waiting "+
			"step's result and the run goes on to its next steps, which may include real effects. Whoever sends a signal cannot approve that run's effects. Only send a value the user gave. Take `job_id`, "+
			"`at` and `revision` from the waiting job in workflow_list_jobs. Sent once, never retried. Requires workflow.run.get and workflow.exec.",
		[]mcp.ToolOption{
			mcp.WithString("run_id", mcp.Required(), mcp.Description("The run id.")),
			mcp.WithString("job_id", mcp.Required(), mcp.Description("The waiting job's id.")),
			mcp.WithObject("at", mcp.Required(), mcp.Description("The waiting job's `at` object, unchanged.")),
			mcp.WithString("expected_revision", mcp.Required(), mcp.Description("The waiting job's revision.")),
			mcp.WithString("name", mcp.Required(), mcp.Description("The signal name the step waits for.")),
			mcp.WithAny("value", mcp.Required(), mcp.Description("The signal's value: any JSON value (an object, list, string, number, boolean or null), at most 64 KiB, in the shape the step expects. Send an object as an object, not as a string holding JSON.")),
			mcp.WithString("idempotency_key", mcp.Required(), mcp.Description("A key for this signal, at most 128 bytes.")),
		}, handleSignalRun)
}

func handleStartRun(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	b := newBody(args).workflow("workflow", true).idempotencyKey().object("inputs", true).
		integer("delay_seconds", 0, maxDelaySeconds).integer("start_at_ms", 1, 1<<53-1).flag("flush")
	key, present, err := str(args, "key", false)
	if err == nil && present && (len(key) > maxRunKeyBytes || !utf8.ValidString(key) || !runKeyRe.MatchString(key)) {
		err = errors.New("key must be 1 to 256 bytes without control characters")
	}
	b.set("key", key, err, present)
	if b.err == nil && b.out["delay_seconds"] != nil && b.out["start_at_ms"] != nil {
		b.err = errors.New("give delay_seconds or start_at_ms, not both")
	}
	if b.err != nil {
		return fail(b.err)
	}
	out, err := do(ctx, call{method: http.MethodPost, suffix: "runs", body: b.out})
	if err == nil {
		err = checkStart(out, key)
	}
	if err != nil {
		return failWrite(err, "look for the run with workflow_list_runs, and only start it again with the SAME idempotency_key and request, which returns the receipt of the start that was taken")
	}
	return tools.SuccessResult(out), nil
}

// checkStart verifies a start receipt: a state, a known outcome, the key that was sent and a run id unless pending.
func checkStart(out map[string]interface{}, key string) error {
	state, _ := out["state"].(string)
	outcome, hasOutcome := out["outcome"].(string)
	runID, hasRun := out["run_id"].(string)
	gotKey, hasKey := out["key"].(string)
	switch {
	case state == "":
		return errors.New("the gateway did not return a run receipt")
	case hasOutcome && !outcomes[outcome]:
		return errors.New("the gateway returned an unknown start outcome")
	case hasKey && gotKey != key:
		return errors.New("the gateway's receipt names another key")
	case outcome != "pending" && (!hasRun || runID == ""):
		return errors.New("the gateway's receipt has no run id")
	}
	return nil
}

// checkReceipt verifies the receipt of a change to an existing run.
func checkReceipt(out map[string]interface{}, runID string) error {
	state, _ := out["state"].(string)
	id, _ := out["run_id"].(string)
	if state == "" || id != runID {
		return errors.New("the gateway did not return a receipt for this run")
	}
	return nil
}

func runSuffix(b *body, rest string) string {
	return "runs/" + url.PathEscape(b.out["run_id"].(string)) + rest
}

func handleListRuns(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	b := newBody(args).workflow("workflow", false).hash("release_sha256", false).cursor().limit()
	state, present, err := str(args, "state", false)
	if err == nil && present && !textOK(state, 64) {
		err = errors.New("state must be a run state such as waiting or failed")
	}
	b.set("state", state, err, present)
	source, present, err := str(args, "source_oid", false)
	if err == nil && present && !oidRe.MatchString(source) {
		err = errors.New("source_oid must be an organization id")
	}
	b.set("source_oid", source, err, present)
	return readPage(ctx, b, "runs/search")
}

func handleGetRun(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	b := newBody(args).hash("run_id", true)
	if b.err != nil {
		return fail(b.err)
	}
	out, err := do(ctx, call{method: http.MethodGet, suffix: runSuffix(b, "")})
	if err != nil {
		return fail(err)
	}
	if out["run_id"] != b.out["run_id"] {
		return fail(errors.New("the workflows API answered for another run"))
	}
	return tools.SuccessResult(out), nil
}

func handleListJobs(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	b := newBody(args).hash("run_id", true).choice("state", jobStates...).cursor().limit()
	if b.err != nil {
		return fail(b.err)
	}
	return readPage(ctx, b, runSuffix(b, "/jobs"))
}

func handleListEvents(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	b := newBody(args).hash("run_id", true).hash("job_id", false).cursor().limit()
	if b.err != nil {
		return fail(b.err)
	}
	return readPage(ctx, b, runSuffix(b, "/events"))
}

func handleRunGraph(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	b := newBody(args).hash("run_id", true).cursor().limit()
	if v, present := args["scope"]; present && v != nil {
		scope, ok := v.([]interface{})
		if !ok || len(scope) > 8 {
			b.set("scope", nil, errors.New("scope must be the scope array the graph returned (at most 8 levels)"), false)
		} else {
			b.set("scope", scope, nil, true)
		}
	}
	if b.err != nil {
		return fail(b.err)
	}
	out, err := readOnce(ctx, b, runSuffix(b, "/graph"))
	if err != nil {
		return fail(err)
	}
	if out["run_id"] != b.out["run_id"] {
		return fail(errors.New("the workflows API answered for another run"))
	}
	return tools.SuccessResult(out), nil
}

func handleCancelRun(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	b := newBody(args).hash("run_id", true).revision("expected_revision").idempotencyKey()
	if b.err != nil {
		return fail(b.err)
	}
	out, err := do(ctx, call{method: http.MethodPost, suffix: runSuffix(b, "/cancel"), body: b.out})
	if err == nil {
		err = checkReceipt(out, b.out["run_id"].(string))
	}
	if err != nil {
		return failWrite(err, "read the run with workflow_get_run to see whether it was cancelled")
	}
	return tools.SuccessResult(out), nil
}

func handleSignalRun(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	b := newBody(args).hash("run_id", true).hash("job_id", true).occurrence().revision("expected_revision").
		value("value").idempotencyKey()
	name, present, err := str(args, "name", true)
	if err == nil && !workflowNameRe.MatchString(name) {
		err = errors.New("name must be the signal's name: a lowercase letter, then lowercase letters, digits, '_' or '-'")
	}
	b.set("name", name, err, present)
	if b.err != nil {
		return fail(b.err)
	}
	out, err := do(ctx, call{method: http.MethodPost, suffix: runSuffix(b, "/signal"), body: b.out})
	if err == nil {
		err = checkReceipt(out, b.out["run_id"].(string))
	}
	if err != nil {
		return failWrite(err, "read the run's jobs with workflow_list_jobs to see whether the step still waits, and only repeat with the SAME idempotency_key")
	}
	return tools.SuccessResult(out), nil
}

// readOnce posts a read request built from b.
func readOnce(ctx context.Context, b *body, suffix string) (map[string]interface{}, error) {
	return do(ctx, call{method: http.MethodPost, suffix: suffix, body: b.out})
}

// readPage posts a read and checks that the answer is a page.
func readPage(ctx context.Context, b *body, suffix string) (*mcp.CallToolResult, error) {
	if b.err != nil {
		return fail(b.err)
	}
	out, err := readOnce(ctx, b, suffix)
	if err == nil {
		err = page(out, b.out["cursor"])
	}
	if err != nil {
		return fail(err)
	}
	return tools.SuccessResult(out), nil
}
