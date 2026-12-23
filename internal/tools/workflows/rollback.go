package workflows

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
)

// Rollback selects a retained release again with one conditional workflow_policy write: the release's executable
// fields (package, profile, grants, review) with today's live controls. The SDK does all of it, so that only the SDK
// has to know the fields of a policy: it refuses a policy with a field that it does not know, which could be a live
// control. Nothing is uploaded or rebuilt; the engine accepts a policy whose release is in its retained history.

func init() {
	register("workflow_rollback", PolicyProfile,
		"Roll a workflow back to a release its policy retains, with one Hive write of `workflow_policy/<workflow>`. HIGH IMPACT: new runs "+
			"use the older package, profile and grants at once. Only roll back when the user asked for it. Give `back` (1 = the release "+
			"before the live one; needs a live release) or `to` (an exact release_sha256 from workflow_release_history). The written policy is that release's "+
			"executable fields with today's live controls (such as paused, the max_* limits, queue, monitor and approvers), and the write "+
			"is conditional on the record the tool just read, so a concurrent change is refused instead of overwritten. A release older than "+
			"keep_releases is gone: re-publish that commit instead. Returns the chosen release and the activation status after the write "+
			"(check that `state` is ready). Infrastructure as code that writes the policy later replaces this. Requires workflow_policy.get "+
			"and workflow_policy.set. "+model,
		[]mcp.ToolOption{
			mcp.WithString("workflow", mcp.Required(), mcp.Description("The workflow's name.")),
			mcp.WithNumber("back", mcp.Description("Go back this many releases from the live one (1 = previous). Not with to.")),
			mcp.WithString("to", mcp.Description("The exact release_sha256 to return to. Not with back.")),
		}, handleRollback)
}

func handleRollback(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	b := newBody(args).workflow("workflow", true).hash("to", false).integer("back", 1, 100)
	if b.err == nil && (b.out["to"] == nil) == (b.out["back"] == nil) {
		b.err = errors.New("give exactly one of back or to")
	}
	if b.err != nil {
		return fail(b.err)
	}
	name := b.out["workflow"].(string)
	org, err := tools.GetOrganization(ctx)
	if err != nil {
		return fail(fmt.Errorf("cannot get organization: %w", err))
	}
	var to lc.WorkflowRollbackTarget
	if back, ok := b.out["back"].(int64); ok {
		to.Back = int(back)
	} else {
		to.ReleaseSHA256 = b.out["to"].(string)
	}
	// Without a result the SDK sent no write. When a write was sent, the result names the chosen release, also with an error.
	done, err := org.WorkflowRollback(ctx, name, to)
	if done == nil {
		return fail(fmt.Errorf("nothing was written: %w", beforeRollback(err, name, to.Back)))
	}
	if err != nil {
		return failRollback(err, done.Release.ReleaseSHA256)
	}
	out := map[string]interface{}{
		"workflow":       name,
		"release_sha256": done.Release.ReleaseSHA256,
		"package_sha256": done.Release.PackageSHA256,
		"profile":        done.Release.Profile,
	}
	status, err := do(ctx, call{method: http.MethodGet, suffix: "activations/" + url.PathEscape(name)})
	if err != nil {
		out["status_error"] = "the policy was written; read workflow_status to see its activation state"
	} else {
		out["status"] = status
	}
	return tools.SuccessResult(out), nil
}

// beforeRollback says why a rollback ended before its write, and what to do instead.
func beforeRollback(err error, name string, back int) error {
	var later *lc.WorkflowLaterFieldsError
	if errors.As(err, &later) {
		return errors.New(laterFields(later.Fields))
	}
	var refused *lc.WorkflowError
	if errors.As(err, &refused) {
		switch {
		case refused.Reason == "RELEASE_IS_LIVE":
			return errors.New("that release is already live")
		case refused.Reason == "RELEASE_NOT_RETAINED" && back > 0:
			return fmt.Errorf("there is no release %d before the live one: the policy retains fewer, or no release is live to count back from. "+
				"Read workflow_release_history and give the release_sha256 to select in `to`", back)
		case refused.Reason == "RELEASE_NOT_RETAINED":
			return errors.New("that release is not in the retained history: re-publish its commit instead")
		}
	}
	return fmt.Errorf("cannot read the live policy of %q and its releases, or build the policy to write: %w", name, sdkError(err))
}

// laterFields is the refusal of a policy with fields that this server does not know. A name that is not a plain field
// path is left out: it comes from the record, and an agent reads this text.
func laterFields(names []string) string {
	known := slices.DeleteFunc(slices.Clone(names), func(name string) bool { return !fieldRe.MatchString(name) })
	which := ""
	if len(known) > 0 {
		which = " (" + strings.Join(known, ", ") + ")"
	}
	return "the live policy has a setting that this version of the MCP server does not know" + which + ", and a rollback from here would remove it. " +
		"Roll back in the console or with an up-to-date limacharlie CLI (`limacharlie workflow rollback`), or update the MCP server"
}

// failRollback reports a failed policy write. It names the release that was chosen: `back` counts from the release
// live at the time of the call, so after a write that did land it would select another one.
func failRollback(err error, release string) (*mcp.CallToolResult, error) {
	again := fmt.Sprintf("to try again use `to` = %s, not `back`", release)
	switch {
	case errors.Is(err, lc.ErrWorkflowRecordChanged):
		return fail(fmt.Errorf("the write was refused because the policy changed after it was read: read workflow_current_release "+
			"to see what is selected now, and if this rollback is still wanted, %s", again))
	case refusedWrite(err):
		return fail(fmt.Errorf("the policy write was refused and nothing was written: %w; once that is resolved, %s", sdkError(err), again))
	}
	return failUnknown(fmt.Errorf("the policy write failed: %w", sdkError(err)), "read workflow_status and workflow_current_release to see which release is selected, and "+again)
}

// refusedWrite says whether an answer proves that the policy did not change. The gateway answers a guarded write that was
// refused with a code. No answer, or one without a code, which can be another service's, proves nothing.
func refusedWrite(err error) bool {
	var e *lc.WorkflowError
	return errors.As(err, &e) && e.Status != 0 && !e.Unknown && e.Code != "invalid_response" &&
		(e.Code != "conflict" || e.Reason != "" || e.Message != "")
}
