package workflows

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
)

// Monitors and reconciliation, and the metadata a run reports about a pending prompt, its AI usage and a private
// action. The run data routes the console uses (inspect, preview and the shared table records) have no tool on purpose:
// they return live values from runs, providers and tables, which never reach an agent through this server.

const (
	maxMonitorAlerts = 100
	maxQuestionBytes = 512
	maxPromptFields  = 16
	maxAssignees     = 16
)

var (
	// canonicalRunIDRe is the run id form the newer run routes accept (lower hex SHA-256 length).
	canonicalRunIDRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// alertKindRe is a monitor alert's fixed code (failure, silence, slow, volume, ...).
	alertKindRe = regexp.MustCompile(`^[a-z][a-z_]{0,63}$`)
	// assigneeRe is a prompt assignee: a user, never an API key.
	assigneeRe        = regexp.MustCompile(`^user:[A-Za-z0-9._@+-]{1,128}$`)
	reconcileOutcomes = []string{"applied", "not_applied"}
	promptFieldTypes  = map[string]bool{"string": true, "boolean": true, "number": true}
)

func init() {
	register("workflow_list_monitors", ReadonlyProfile,
		"List the current monitor alerts of the org's workflows (or one workflow), newest first, at most 100: per alert its `workflow`, `kind` "+
			"(a fixed code such as failure, silence, slow or volume), `at`, `state` and, for a run alert, `run_id`. `partial` is true when there are "+
			"more. Codes only: no run data or detail text. A policy's `monitor` decides what is watched. Requires workflow.run.get.",
		[]mcp.ToolOption{
			mcp.WithString("workflow", mcp.Description("Optional. Only this workflow (its slug).")),
		}, handleListMonitors)

	register("workflow_reconcile_run", Profile,
		"Record what happened to a write whose outcome is `unknown` (the run lost the answer, so LimaCharlie cannot tell whether the external "+
			"system applied it). HIGH IMPACT and irreversible: it appends one immutable event (reconciled_applied or reconciled_not_applied) to the "+
			"run; the run stays in its terminal state and nothing is sent again. Only send an outcome the user verified in the external system and "+
			"told you: never guess or infer it, and never reconcile a run to clear it. Read the run first (workflow_get_run) for its `seq` and pass it "+
			"as `expected_seq`; a run that changed since, or one already reconciled, is a conflict. Sent once and never retried. Returns a receipt "+
			"(`run_id`, `state`, `sha256`). Requires workflow.run.get, workflow.exec and workflow.approve.",
		[]mcp.ToolOption{
			mcp.WithString("run_id", mcp.Required(), mcp.Description("The run id (64 lowercase hex characters).")),
			mcp.WithString("expected_seq", mcp.Required(), mcp.Description("The run's current seq from workflow_get_run, as a positive decimal string.")),
			mcp.WithString("outcome", mcp.Required(), mcp.Enum(reconcileOutcomes...), mcp.Description("What the user verified: applied or not_applied. There is no default.")),
		}, handleReconcileRun)
}

func handleListMonitors(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	body := map[string]interface{}{}
	if v, present := args["workflow"]; present && v != nil && v != "" {
		name, err := reqWorkflowName(args, "workflow")
		if err != nil {
			return fail(err)
		}
		body["workflow"] = name
	}
	out, err := do(ctx, call{method: http.MethodPost, suffix: "monitors", body: body})
	if err != nil {
		return fail(err)
	}
	return tools.SuccessResult(monitorsResult(out)), nil
}

// monitorsResult keeps each alert's fixed fields: anything else the service might add never reaches an agent.
func monitorsResult(out map[string]interface{}) map[string]interface{} {
	rows, _ := out["alerts"].([]interface{})
	alerts := make([]interface{}, 0, len(rows))
	partial, _ := out["partial"].(bool)
	for _, row := range rows {
		m, ok := row.(map[string]interface{})
		if !ok {
			continue
		}
		if len(alerts) == maxMonitorAlerts {
			partial = true
			break
		}
		a := pickStrings(m, "workflow", "kind", "at", "state")
		if k, _ := a["kind"].(string); !alertKindRe.MatchString(k) {
			continue
		}
		if w, _ := a["workflow"].(string); !workflowNameRe.MatchString(w) {
			continue
		}
		if st, _ := a["state"].(string); !alertKindRe.MatchString(st) {
			delete(a, "state")
		}
		if id, ok := m["run_id"].(string); ok && canonicalRunIDRe.MatchString(id) {
			a["run_id"] = id
		}
		alerts = append(alerts, a)
	}
	return map[string]interface{}{"alerts": alerts, "partial": partial}
}

func handleReconcileRun(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	id, _ := args["run_id"].(string)
	if !canonicalRunIDRe.MatchString(id) {
		return fail(errors.New("run_id is required: the run's id, 64 lowercase hex characters"))
	}
	seq, _ := args["expected_seq"].(string)
	if !seqRe.MatchString(seq) {
		return fail(errors.New("expected_seq is required: the run's current seq from workflow_get_run, a positive decimal string such as \"7\""))
	}
	outcome, _ := args["outcome"].(string)
	if !oneOf(outcome, reconcileOutcomes) {
		return fail(errors.New("outcome is required and must be applied or not_applied: send only what the user verified"))
	}
	out, err := do(ctx, call{method: http.MethodPost, suffix: "runs/" + url.PathEscape(id) + "/reconcile",
		body: map[string]interface{}{"expected_seq": seq, "outcome": outcome}})
	if err == nil {
		out, err = receipt(out, id)
	}
	if err != nil {
		return failWrite(err, "read the run with workflow_get_run to see whether the reconciliation was recorded before trying again")
	}
	return tools.SuccessResult(out), nil
}

// runMetadata projects the fields a run reports about what it waits for and what it spent: a prompt's question,
// field names and types, assignees and deadline; AI usage numbers; the private action it waits on. Any other value
// under those keys is dropped.
func runMetadata(out map[string]interface{}) {
	if p, present := out["prompt"]; present {
		if kept := promptMetadata(p); kept != nil {
			out["prompt"] = kept
		} else {
			delete(out, "prompt")
		}
	}
	if u, present := out["usage"]; present {
		m, _ := u.(map[string]interface{})
		kept := map[string]interface{}{}
		for _, k := range []string{"cost_usd", "input_tokens", "output_tokens"} {
			if n, ok := m[k].(float64); ok && n >= 0 {
				kept[k] = n
			}
		}
		if len(kept) > 0 {
			out["usage"] = kept
		} else {
			delete(out, "usage")
		}
	}
	if a, present := out["private_action"]; present {
		if s, ok := a.(string); !ok || !workflowNameRe.MatchString(s) {
			delete(out, "private_action")
		}
	}
}

func promptMetadata(v interface{}) map[string]interface{} {
	m, ok := v.(map[string]interface{})
	if !ok {
		return nil
	}
	q, _ := m["question"].(string)
	if q == "" || len(q) > maxQuestionBytes {
		return nil
	}
	kept := map[string]interface{}{"question": q}
	if f, ok := m["fields"].(map[string]interface{}); ok {
		fields := map[string]interface{}{}
		for _, name := range sortedKeys(f) {
			t, _ := f[name].(string)
			if workflowNameRe.MatchString(name) && promptFieldTypes[t] && len(fields) < maxPromptFields {
				fields[name] = t
			}
		}
		if len(fields) > 0 {
			kept["fields"] = fields
		}
	}
	if a, ok := m["assignees"].([]interface{}); ok {
		assignees := []string{}
		for _, item := range a {
			if s, ok := item.(string); ok && assigneeRe.MatchString(s) && len(assignees) < maxAssignees {
				assignees = append(assignees, s)
			}
		}
		if len(assignees) > 0 {
			kept["assignees"] = assignees
		}
	}
	if d, ok := m["deadline"].(string); ok && d != "" && len(d) <= 64 && !strings.ContainsAny(d, "\n\r") {
		kept["deadline"] = d
	}
	return kept
}
