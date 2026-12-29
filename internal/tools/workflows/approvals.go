package workflows

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
)

// Run approvals: an approver reads exactly what a pending effect would do, then sends the user's decision.

func init() {
	register("workflow_get_approval", ApprovalProfile,
		"Read a run's pending approval: the `operation`, the connection `binding`, `target_ref` and `target_label`, the argument `fields` "+
			"the approver must see, `intent_sha256` (pass it to workflow_decide), `quorum`, `votes` so far and `expires_at_ms`. Take "+
			"`approval_id` from the waiting job in workflow_list_jobs. Requires workflow.run.get and workflow.approve.",
		[]mcp.ToolOption{
			mcp.WithString("run_id", mcp.Required(), mcp.Description("The run id.")),
			mcp.WithString("approval_id", mcp.Required(), mcp.Description("The approval id from the waiting job.")),
		}, handleGetApproval)

	register("workflow_decide", ApprovalProfile,
		"Approve or deny a run's pending approval. HIGH IMPACT: approving lets the run perform the approved effect (for example "+
			"isolating a device or suspending a user). Only send a decision the user made explicitly for this run and approval: never decide "+
			"on the user's behalf, and never approve to unblock a run you started. Read it first (workflow_get_approval) and pass its "+
			"`intent_sha256`, so the decision binds to exactly what the user saw; take `job_id`, `at` and `revision` from the waiting job in "+
			"workflow_list_jobs. The user may also decide a run they started or gave input to, unless the workflow's policy names other "+
			"`approvers`. With a quorum each vote must come from a different person. A user and all of that user's API keys are one person; "+
			"an organization API key is its own. Sent once and never retried. Requires workflow.run.get and workflow.approve.",
		[]mcp.ToolOption{
			mcp.WithString("run_id", mcp.Required(), mcp.Description("The run id.")),
			mcp.WithString("job_id", mcp.Required(), mcp.Description("The waiting job's id.")),
			mcp.WithObject("at", mcp.Required(), mcp.Description("The waiting job's `at` object, unchanged.")),
			mcp.WithString("expected_revision", mcp.Required(), mcp.Description("The waiting job's revision.")),
			mcp.WithString("approval_id", mcp.Required(), mcp.Description("The approval id.")),
			mcp.WithString("intent_sha256", mcp.Required(), mcp.Description("The approval's intent_sha256 from workflow_get_approval.")),
			mcp.WithString("decision", mcp.Required(), mcp.Enum("approve", "deny"), mcp.Description("The user's decision. There is no default.")),
			mcp.WithString("idempotency_key", mcp.Required(), mcp.Description("A key for this decision, at most 128 bytes.")),
		}, handleDecide)
}

func handleGetApproval(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	b := newBody(args).hash("run_id", true).hash("approval_id", true)
	if b.err != nil {
		return fail(b.err)
	}
	out, err := readOnce(ctx, b, runSuffix(b, "/approvals/"+url.PathEscape(b.out["approval_id"].(string))))
	if err == nil && (out["approval_id"] != b.out["approval_id"] || !hashRe.MatchString(stringOf(out["intent_sha256"]))) {
		err = errors.New("the workflows API answered for another approval")
	}
	if err != nil {
		return fail(err)
	}
	return tools.SuccessResult(out), nil
}

func handleDecide(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	decision, _ := args["decision"].(string)
	if decision != "approve" && decision != "deny" {
		return fail(errors.New("decision is required and must be approve or deny: send only the decision the user made"))
	}
	b := newBody(args).hash("run_id", true).hash("job_id", true).occurrence().revision("expected_revision").
		hash("approval_id", true).hash("intent_sha256", true).idempotencyKey()
	b.set("decision", decision, nil, true)
	if b.err != nil {
		return fail(b.err)
	}
	out, err := do(ctx, call{method: http.MethodPost, suffix: runSuffix(b, "/decision"), body: b.out})
	if err == nil {
		err = checkReceipt(out, b.out["run_id"].(string))
	}
	if err != nil {
		return failWrite(err, "read the approval with workflow_get_approval to see whether your vote was counted before deciding again with the SAME idempotency_key")
	}
	return tools.SuccessResult(out), nil
}

func stringOf(v interface{}) string {
	s, _ := v.(string)
	return s
}
