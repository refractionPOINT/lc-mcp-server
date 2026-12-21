package workflows

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
)

// Activation status, releases and reviews, health, key queues and monitors: what runs where, and whether it keeps up.

func init() {
	register("workflow_status", ReadonlyProfile,
		"Read a workflow's activation status: `state` (ready, awaiting_review, paused, disabled, denied, revoked or blocked), `reason` "+
			"when it is not ready, and the selected `release_sha256`, `package_sha256`, `author` and `revision`. Check it before starting "+
			"runs and after any policy write. Requires workflow_policy.get. "+model,
		[]mcp.ToolOption{
			mcp.WithString("workflow", mcp.Required(), mcp.Description("The workflow's name.")),
		}, handleStatus)

	register("workflow_list_status", ReadonlyProfile,
		"List the activation status of every workflow policy in the org, a page at a time. Requires workflow_policy.get.",
		[]mcp.ToolOption{
			mcp.WithString("workflow", mcp.Description("Optional. Only this workflow.")),
			mcp.WithString("cursor", mcp.Description("Optional. The previous page's cursor.")),
			mcp.WithNumber("limit", mcp.Description("Optional. Page size, 1 to 100.")),
		}, handleListStatus)

	register("workflow_current_release", ReadonlyProfile,
		"Read the release the policy selects now, with the live policy, its etag, the review state and `blockers`, even while paused or "+
			"blocked. Requires workflow_policy.get.",
		[]mcp.ToolOption{
			mcp.WithString("workflow", mcp.Required(), mcp.Description("The workflow's name.")),
		}, handleCurrentRelease)

	register("workflow_release_history", ReadonlyProfile,
		"List the releases a policy retains (its `keep_releases`, default 10), newest first: per entry its `release_sha256`, "+
			"`package_sha256`, `profile`, `author`, when it was selected and deselected, whether it is `live`, and the `policy` it ran with. "+
			"workflow_rollback can return to any of them with one policy write. Requires workflow_policy.get.",
		[]mcp.ToolOption{
			mcp.WithString("workflow", mcp.Required(), mcp.Description("The workflow's name.")),
			mcp.WithString("cursor", mcp.Description("Optional. The previous page's cursor.")),
			mcp.WithNumber("limit", mcp.Description("Optional. Page size, 1 to 100.")),
		}, handleReleaseHistory)

	register("workflow_list_reviews", ReadonlyProfile,
		"List releases by review state, newest first: by default the review queue (`awaiting_review`), or approved, denied or revoked. "+
			"Per release its author, package, `revision`, `blockers` and whether the caller `can_review`. A release's author cannot review it, and "+
			"one whose author is not known cannot be approved until its policy is written again with a change. Reviewing is the reviewer's own "+
			"act in the console or CLI; there is no review tool here. Requires workflow.get and workflow_policy.get.",
		[]mcp.ToolOption{
			mcp.WithString("workflow", mcp.Description("Optional. Only this workflow.")),
			mcp.WithString("state", mcp.Enum("awaiting_review", "approved", "denied", "revoked"), mcp.Description("Optional. The review state; default awaiting_review.")),
			mcp.WithString("cursor", mcp.Description("Optional. The previous page's cursor.")),
			mcp.WithNumber("limit", mcp.Description("Optional. Page size, 1 to 100.")),
		}, handleListReviews)

	register("workflow_health", ReadonlyProfile,
		"Read one workflow's health numbers: `active` and `waiting` runs, `pending_keys`, `queued_events`, `lag_ms` and "+
			"`oldest_pending_ms`, starts, events and failures in the last hour, `refusals_last_hour` by limit, the policy's monitor "+
			"`thresholds`, `state` (ok or alerting) and `alerts`. Requires workflow.run.get.",
		[]mcp.ToolOption{
			mcp.WithString("workflow", mcp.Required(), mcp.Description("The workflow's name.")),
		}, handleHealth)

	register("workflow_list_health", ReadonlyProfile,
		"List the health numbers of every workflow in the org, a page at a time. Requires workflow.run.get.",
		[]mcp.ToolOption{
			mcp.WithString("cursor", mcp.Description("Optional. The previous page's cursor.")),
			mcp.WithNumber("limit", mcp.Description("Optional. Page size, 1 to 100.")),
		}, handleListHealth)

	register("workflow_list_queue", ReadonlyProfile,
		"List a workflow's key queues (keyed starts): totals `queued` and `pending_keys`, and per key its `source_oid`, `key`, `depth`, "+
			"`first_ms`, whether it is `pending` (waiting for capacity), `flush` and its `owner_run_id`. Requires workflow.run.get.",
		[]mcp.ToolOption{
			mcp.WithString("workflow", mcp.Required(), mcp.Description("The workflow's name.")),
			mcp.WithString("cursor", mcp.Description("Optional. The previous page's cursor.")),
			mcp.WithNumber("limit", mcp.Description("Optional. Page size, 1 to 100.")),
		}, handleListQueue)

	register("workflow_operations", ReadonlyProfile,
		"Count the org's unfinished runs: `active`, `waiting`, `needs_resolution` and the oldest due time, for the org or one workflow. "+
			"Requires workflow.run.get.",
		[]mcp.ToolOption{
			mcp.WithString("workflow", mcp.Description("Optional. Only this workflow.")),
		}, handleOperations)

	register("workflow_list_monitors", ReadonlyProfile,
		"List the monitor states of the org's workflows (or one): per workflow its `state`, `reason` and when it last changed. A "+
			"policy's `monitor` decides what is watched (failures, silence, slowness, volume, backlog, queue depth, lag). Requires "+
			"workflow.run.get.",
		[]mcp.ToolOption{
			mcp.WithString("workflow", mcp.Description("Optional. Only this workflow.")),
			mcp.WithString("cursor", mcp.Description("Optional. The previous page's cursor.")),
			mcp.WithNumber("limit", mcp.Description("Optional. Page size, 1 to 100.")),
		}, handleListMonitors)
}

// getWorkflow reads a GET route keyed by the workflow name and checks the answer names it.
func getWorkflow(ctx context.Context, args map[string]interface{}, prefix string) (*mcp.CallToolResult, error) {
	b := newBody(args).workflow("workflow", true)
	if b.err != nil {
		return fail(b.err)
	}
	name := b.out["workflow"].(string)
	out, err := do(ctx, call{method: http.MethodGet, suffix: prefix + url.PathEscape(name)})
	if err == nil && out["workflow"] != name {
		err = errors.New("the workflows API answered for another workflow")
	}
	if err != nil {
		return fail(err)
	}
	return tools.SuccessResult(out), nil
}

func handleStatus(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	return getWorkflow(ctx, args, "activations/")
}

func handleCurrentRelease(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	return getWorkflow(ctx, args, "releases/current/")
}

func handleHealth(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	return getWorkflow(ctx, args, "health/")
}

func handleListStatus(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	return readPage(ctx, newBody(args).workflow("workflow", false).cursor().limit(), "activations/search")
}

func handleReleaseHistory(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	return readPage(ctx, newBody(args).workflow("workflow", true).cursor().limit(), "releases/history")
}

func handleListReviews(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	b := newBody(args).workflow("workflow", false).choice("state", "awaiting_review", "approved", "denied", "revoked").cursor().limit()
	if b.err == nil && b.out["state"] == nil {
		b.out["state"] = "awaiting_review"
	}
	return readPage(ctx, b, "releases/search")
}

func handleListHealth(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	return readPage(ctx, newBody(args).cursor().limit(), "health/search")
}

func handleListQueue(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	return readPage(ctx, newBody(args).workflow("workflow", true).cursor().limit(), "queues/search")
}

func handleListMonitors(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	return readPage(ctx, newBody(args).workflow("workflow", false).cursor().limit(), "monitors/search")
}

func handleOperations(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	b := newBody(args).workflow("workflow", false)
	if b.err != nil {
		return fail(b.err)
	}
	out, err := readOnce(ctx, b, "operations")
	if err != nil {
		return fail(err)
	}
	return tools.SuccessResult(out), nil
}
