package workflows

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"unicode"
	"unicode/utf8"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
)

// Profiles. Each is defined only while WORKFLOWS_ENABLED is on (tools.EnvWorkflows).
const (
	// Profile authors, tests and runs workflows without policy writes or approval decisions.
	Profile = "workflows"
	// ApprovalProfile lets an approver inspect runs and make an explicit decision.
	ApprovalProfile = "workflows_approval"
	// ReadonlyProfile reads definitions, policies and runs.
	ReadonlyProfile = "workflows_readonly"
	// PolicyProfile reviews definitions and writes the policies that let them run.
	PolicyProfile = "workflows_policy"
)

// lifecycle is the loop every workflow tool teaches, so an agent that has read any one description knows where it is.
const lifecycle = "Workflow lifecycle (experimental): (1) workflow_catalog for the language (input types, actions with their fields and kind, limits, an example); " +
	"(2) write the definition as JSON text (schema 1, `inputs`, ordered `steps`); (3) workflow_validate until it is valid; " +
	"(4) workflow_simulate with `mocks` for every remote action and approval: nothing runs, nothing is stored; " +
	"(5) workflow_set stores the definition under its slug; a stored definition does NOT run: (6) a person with workflow_policy.set reviews it and " +
	"writes its policy (workflow_policy_set) pinning the definition's exact sha256 and listing what it may reach (hosts, extensions, connections, " +
	"triggers); a later edit is a draft kept beside the approved source (in revisions) and runs only once the policy pins its sha256; " +
	"workflow_rollback restores a revision as a draft; (7) workflow_start_run with an idempotency_key the user chose; workflow_replay_run " +
	"re-simulates a stored run offline. Nothing here publishes a policy, grants authority, promotes a revision or approves a step on its own."

var (
	// workflowNameRe is the slug of a workflow (legion_config_hive hives/def_workflow.go workflowNameRe).
	workflowNameRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
	// idRe is a run or approval id as the gateway accepts it (lc_api-go investigateIDRe).
	idRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
)

// maxShortString bounds the short strings the gateway accepts (steps, states, cursors, idempotency keys).
const maxShortString = 128

func init() {
	register("workflow_catalog", Profile,
		"Describe the workflow language this org's workflows service accepts: `schema` (the definition schema version), `inputs` (the input types), "+
			"`actions` (per action its `use` name, `kind` control|read|write, a description and its `fields`), `connectors` (per vendor action its `action`, "+
			"`description`, `fields`, whether it is a `write`, its `host` and, when listed, `provider`, `required` fields, `kinds` (connection kinds), "+
			"a non-sensitive `example` and `setup` notes), `capabilities` (the language features this service supports: expressions, "+
			"revisions, triggers, foreach, subflow, on_error, http_options, connectors, impact, operations, reviews, recovery, signals, tables, "+
			"approval_quorum, connection_check and, where supported, contextual_launch, inspection, preview_read, records, governance, monitoring, "+
			"shared_connections, team_library, private_actions, requests, ai_answers, history), `limits` (steps, source_bytes, inputs_bytes) "+
			"and `example` (a complete definition as JSON text). Call it first when writing a definition, and use only what `capabilities` lists. "+
			"Nothing runs and nothing is read from the org. "+
			"Requires workflow.set. "+lifecycle,
		nil, handleCatalog)

	register("workflow_validate", Profile,
		"Check a workflow definition without storing or running anything. Returns the `sha256` of the exact text (the digest a policy must pin) and the "+
			"step count; an invalid definition is refused with the service's error. Requires workflow.set. "+lifecycle,
		[]mcp.ToolOption{
			mcp.WithString("source", mcp.Required(), mcp.Description("The workflow definition as JSON text, exactly as it will be stored: the sha256 is over these bytes.")),
		}, handleValidate)

	register("workflow_simulate", Profile,
		"Dry-run a workflow definition with mocked results. No real action runs, no secret is resolved, no wait sleeps and no run is stored. "+
			"Every remote action needs a mock (its step id mapped to the output object it should return; for a foreach, each child action by "+
			"`<step>.<index>`; a subflow by its step id; a `signal` step and a `table` step by their step id: simulations never write a table) and every approval a mock "+
			"(`{\"decision\": \"approve\"}` or `{\"decision\": \"deny\"}`); a step without one is `blocked`. Returns `state` (completed, blocked, denied or invalid), "+
			"the `sha256` of the source, per step its `state` (mocked, skipped, completed, blocked or denied), `reason` and `output`, and `issues` "+
			"(path, code, message) when the definition is invalid. Inputs and mocks may hold sensitive values: use synthetic data. Requires workflow.set. "+lifecycle,
		[]mcp.ToolOption{
			mcp.WithString("source", mcp.Required(), mcp.Description("The workflow definition as JSON text.")),
			mcp.WithObject("inputs", mcp.Description("Optional. The run's inputs, by name; default {}.")),
			mcp.WithObject("mocks", mcp.Description("Optional. Step id (or <foreach step>.<index>) -> the mocked output object of a remote action or subflow, or {\"decision\": \"approve\"|\"deny\"} for an approval step; default {}.")),
		}, handleSimulate)

	register("workflow_import_story", Profile,
		"Import story JSON: convert an exported automation story (the raw JSON export, as text) into a DRAFT workflow definition. Nothing is stored, "+
			"published or run. Returns `compatible`; when the whole story converts, `source` (the definition as JSON text) and its `sha256`; and `issues` "+
			"(path, code, message) for every part with no equivalent. A story with any unsupported part returns no source. Review the draft, then "+
			"workflow_validate, workflow_simulate and workflow_set it like any definition: importing never creates a workflow or a policy. "+
			"Requires workflow.set. "+lifecycle,
		[]mcp.ToolOption{
			mcp.WithString("story", mcp.Required(), mcp.Description("The story's raw JSON export, as text (at most about 1 MiB).")),
		}, handleImportStory)

	register("workflow_start_run", Profile,
		"Start a run of a stored workflow. HIGH IMPACT: the run performs the workflow's real actions (HTTP requests, extension calls, sensor tasking such as "+
			"network isolation) within what its policy allows, with the policy's identity. Only start a run the user asked for, with inputs they gave or confirmed. "+
			"The workflow runs only when its policy exists, is enabled, allows manual starts and pins the stored definition's sha256. "+
			"`idempotency_key` is REQUIRED and must come from the user or the task (for example a ticket id): the same key with the same workflow and inputs "+
			"returns the same run, the same key with anything different is a conflict. The call is sent once and never retried; if its outcome is unknown "+
			"(timeout, connection lost), check workflow_list_runs, and only call again with the SAME key. Returns the run's `run_id`, `state` and approved `sha256`. "+
			"Requires workflow.exec. "+lifecycle,
		[]mcp.ToolOption{
			mcp.WithString("workflow", mcp.Required(), mcp.Description("The workflow's slug (its workflow hive record name).")),
			mcp.WithString("idempotency_key", mcp.Required(), mcp.Description("A key the user chose for this start, at most 128 bytes, no control characters. Never invent a new one to retry a start whose outcome is unknown.")),
			mcp.WithObject("inputs", mcp.Description("Optional. The run's inputs, by name. Every input the workflow declares is required.")),
		}, handleStartRun)

	register("workflow_list_runs", ReadonlyProfile,
		"List the org's workflow runs, newest first, up to 50 per page. `state` filters by run state (for example approval for the runs waiting on a "+
			"decision), `workflow` by workflow slug and `step` by a step id the run reached; pass the answer's cursor as `cursor` for the next page. "+
			"Requires workflow.run.get.",
		[]mcp.ToolOption{
			mcp.WithString("state", mcp.Description("Optional. Only runs in this state.")),
			mcp.WithString("workflow", mcp.Description("Optional. Only runs of this workflow (its slug).")),
			mcp.WithString("step", mcp.Description("Optional. Only runs that reached this step id.")),
			mcp.WithString("cursor", mcp.Description("Optional. The cursor of the previous page.")),
		}, handleListRuns)

	register("workflow_get_run", ReadonlyProfile,
		"Read one workflow run: its state, `seq` (pass it to workflow_recover_run), pending approval (with its approval_id and step, and "+
			"`approvals_required`/`approvals_received` while it needs several approvers), `signal_id` while it waits on a signal step, `prompt` when a "+
			"person is asked (its `question`, the `fields` an answer holds with their types, `assignees` and `deadline`: the answer is the person's, "+
			"never yours), `usage` of an AI step (`cost_usd`, `input_tokens`, `output_tokens`), `private_action` while it waits on the customer's "+
			"private runner, ordered events and, when the service records it, "+
			"`trace`: per executed step its `step`, `use`, `state`, `reason`, `duration_ms` and output `fields` (names only, never values). "+
			"Requires workflow.run.get.",
		[]mcp.ToolOption{
			mcp.WithString("run_id", mcp.Required(), mcp.Description("The run id.")),
		}, handleGetRun)

	register("workflow_replay_run", Profile,
		"Show the recorded path on the original run without evaluating private inputs or calling external actions. Use workflow_simulate for custom mocks. Requires workflow.run.get and workflow.set.",
		[]mcp.ToolOption{
			mcp.WithString("run_id", mcp.Required(), mcp.Description("The run id.")),
			mcp.WithString("source", mcp.Description("Optional. The run's definition as JSON text; refused unless its sha256 is the run's.")),
		}, handleReplayRun)

	register("workflow_decide", ApprovalProfile,
		"Approve or deny a run's pending approval. HIGH IMPACT: approving lets the run go on to the actions after the approval step (for example isolating "+
			"a device). Only send a decision the user made explicitly for this run and step: never decide on the user's behalf, and never approve to "+
			"unblock a run you started. Read the run first (workflow_get_run) for its pending `approval_id` and `step`. Approval ids are single use; "+
			"the call is sent once and never retried. When the step needs several approvals (`approvals_required`), each must come from a different "+
			"person and any deny ends it. Requires workflow.approve and workflow.run.get.",
		[]mcp.ToolOption{
			mcp.WithString("run_id", mcp.Required(), mcp.Description("The run id.")),
			mcp.WithString("step", mcp.Required(), mcp.Description("The approval step's id.")),
			mcp.WithString("approval_id", mcp.Required(), mcp.Description("The pending approval's id, from workflow_get_run.")),
			mcp.WithString("decision", mcp.Required(), mcp.Enum("approve", "deny"), mcp.Description("The user's decision: approve or deny. There is no default.")),
		}, handleDecide)

	register("workflow_cancel_run", Profile,
		"Cancel a workflow run. Its remaining steps do not run and its open approvals expire. A request a step already sent cannot be recalled: a write "+
			"interrupted this way ends `unknown` and must be checked outside LimaCharlie. Cannot be undone; sent once, never retried. Requires workflow.cancel.",
		[]mcp.ToolOption{
			mcp.WithString("run_id", mcp.Required(), mcp.Description("The run id.")),
		}, handleCancelRun)
}

// readOnly lists the tools that change nothing and whose gateway route needs only a read permission. The pure routes
// that the gateway gates with workflow.set (catalog, validate, simulate, import) are classified as writes, like
// investigate_compare: a read-only OAuth token or the read-only profile must not need workflow.set.
var readOnly = map[string]bool{
	"workflow_list_runs":    true,
	"workflow_get_run":      true,
	"workflow_list":         true,
	"workflow_get":          true,
	"workflow_policy_list":  true,
	"workflow_policy_get":   true,
	"workflow_operations":   true,
	"workflow_list_reviews": true,

	"workflow_list_monitors":   true,
	"workflow_connection_list": true,
	"workflow_connection_get":  true,
	"workflow_table_list":      true,
	"workflow_table_get":       true,
	"workflow_library_list":    true,
	"workflow_library_get":     true,
}

func register(name, profile, description string, options []mcp.ToolOption, h tools.ToolHandler) {
	opts := append([]mcp.ToolOption{mcp.WithDescription(description), mcp.WithReadOnlyHintAnnotation(readOnly[name])}, options...)
	tools.RegisterWorkflowsTool(&tools.ToolRegistration{
		Name:        name,
		Description: description,
		Profile:     profile,
		RequiresOID: true,
		Schema:      mcp.NewTool(name, opts...),
		Handler:     h,
	})
}

// fail is the tool error for a bad argument or a failed call.
func fail(err error) (*mcp.CallToolResult, error) {
	return tools.ErrorResult(err.Error()), nil
}

// failWrite is fail for a call with an effect: when the gateway or the connection could not say whether the
// service took it, the error says so and how to find out, instead of inviting a blind retry.
func failWrite(err error, check string) (*mcp.CallToolResult, error) {
	var gw *gatewayError
	if errors.As(err, &gw) && gw.Status < 500 && gw.Status != http.StatusRequestTimeout {
		return fail(err)
	}
	return tools.ErrorResult(err.Error() + ". The outcome is unknown: do not repeat the call blindly; " + check), nil
}

func handleCatalog(ctx context.Context, _ map[string]interface{}) (*mcp.CallToolResult, error) {
	out, err := do(ctx, call{method: http.MethodGet, suffix: "catalog"})
	if err != nil {
		return fail(err)
	}
	return tools.SuccessResult(out), nil
}

func handleValidate(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	source, err := reqText(args, "source")
	if err != nil {
		return fail(err)
	}
	out, err := do(ctx, call{method: http.MethodPost, suffix: "validate", body: map[string]interface{}{"source": source}})
	if err != nil {
		return fail(err)
	}
	if out["sha256"] != digest(source) {
		return fail(errors.New("the workflow response does not match the supplied source"))
	}
	return tools.SuccessResult(out), nil
}

func handleSimulate(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	source, err := reqText(args, "source")
	if err != nil {
		return fail(err)
	}
	body := map[string]interface{}{"source": source}
	for _, name := range []string{"inputs", "mocks"} {
		v, present, err := optObject(args, name)
		if err != nil {
			return fail(err)
		}
		if present {
			body[name] = v
		}
	}
	if err := checkMocks(body["mocks"]); err != nil {
		return fail(err)
	}
	out, err := do(ctx, call{method: http.MethodPost, suffix: "simulate", body: body})
	if err != nil {
		return fail(err)
	}
	if out["sha256"] != digest(source) {
		return fail(errors.New("the workflow response does not match the supplied source"))
	}
	return tools.SuccessResult(out), nil
}

func handleImportStory(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	story, err := reqText(args, "story")
	if err != nil {
		return fail(err)
	}
	out, err := do(ctx, call{method: http.MethodPost, suffix: "import/tines", body: map[string]interface{}{"story": story}})
	if err != nil {
		return fail(err)
	}
	compatible, ok := out["compatible"].(bool)
	source, _ := out["source"].(string)
	if !ok || (compatible && (source == "" || out["sha256"] != digest(source))) {
		return fail(errors.New("the story import response has no verified result"))
	}
	if !compatible {
		delete(out, "source")
		delete(out, "sha256")
	}
	return tools.SuccessResult(out), nil
}

func handleStartRun(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	name, err := reqWorkflowName(args, "workflow")
	if err != nil {
		return fail(err)
	}
	key, err := reqShort(args, "idempotency_key")
	if err != nil {
		return fail(err)
	}
	body := map[string]interface{}{"workflow": name, "idempotency_key": key}
	inputs, present, err := optObject(args, "inputs")
	if err != nil {
		return fail(err)
	}
	if present {
		body["inputs"] = inputs
	}
	out, err := do(ctx, call{method: http.MethodPost, suffix: "runs", body: body})
	if err == nil {
		err = checkReceipt(out, "")
	}
	if err != nil {
		return failWrite(err, "look for the run with workflow_list_runs, and only start it again with the SAME idempotency_key and inputs, which returns the run that was taken instead of starting a second one")
	}
	return tools.SuccessResult(out), nil
}

func handleListRuns(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	body := map[string]interface{}{}
	for _, name := range []string{"state", "cursor", "workflow", "step"} {
		v, present, err := optShort(args, name)
		if err != nil {
			return fail(err)
		}
		if present {
			body[name] = v
		}
	}
	out, err := do(ctx, call{method: http.MethodPost, suffix: "runs/search", body: body})
	if err != nil {
		return fail(err)
	}
	if rows, ok := out["runs"].([]interface{}); ok {
		for _, row := range rows {
			if m, ok := row.(map[string]interface{}); ok {
				runMetadata(m)
			}
		}
	}
	return tools.SuccessResult(out), nil
}

func handleGetRun(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	id, err := reqID(args, "run_id")
	if err != nil {
		return fail(err)
	}
	out, err := do(ctx, call{method: http.MethodGet, suffix: "runs/" + url.PathEscape(id)})
	if err != nil {
		return fail(err)
	}
	if trace, present := out["trace"]; present {
		out["trace"] = traceMetadata(trace)
	}
	runMetadata(out)
	return tools.SuccessResult(out), nil
}

func handleDecide(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	id, err := reqID(args, "run_id")
	if err != nil {
		return fail(err)
	}
	step, err := reqShort(args, "step")
	if err != nil {
		return fail(err)
	}
	approval, err := reqID(args, "approval_id")
	if err != nil {
		return fail(err)
	}
	decision, _ := args["decision"].(string)
	if decision != "approve" && decision != "deny" {
		return fail(errors.New("decision is required and must be approve or deny: send only the decision the user made"))
	}
	out, err := do(ctx, call{method: http.MethodPost, suffix: "runs/" + url.PathEscape(id) + "/decision",
		body: map[string]interface{}{"step": step, "approval_id": approval, "decision": decision}})
	if err == nil {
		err = checkReceipt(out, id)
	}
	if err != nil {
		return failWrite(err, "read the run with workflow_get_run to see whether the approval is still pending before deciding again")
	}
	return tools.SuccessResult(out), nil
}

func handleCancelRun(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	id, err := reqID(args, "run_id")
	if err != nil {
		return fail(err)
	}
	out, err := do(ctx, call{method: http.MethodPost, suffix: "runs/" + url.PathEscape(id) + "/cancel"})
	if err == nil {
		err = checkReceipt(out, id)
	}
	if err != nil {
		return failWrite(err, "read the run with workflow_get_run to see whether it was cancelled")
	}
	return tools.SuccessResult(out), nil
}

func checkMocks(v interface{}) error {
	mocks, ok := v.(map[string]interface{})
	if !ok {
		return nil
	}
	for step, m := range mocks {
		if _, ok := m.(map[string]interface{}); !ok {
			return fmt.Errorf("mocks.%s must be an object: the mocked output, or {\"decision\": \"approve\"|\"deny\"}", step)
		}
	}
	return nil
}

// A successful HTTP status alone does not confirm that a write was applied.
func checkReceipt(out map[string]any, expectedID string) error {
	id, err := reqID(out, "run_id")
	state, _ := out["state"].(string)
	if err != nil || state == "" || (expectedID != "" && id != expectedID) {
		return errors.New("the gateway did not return a valid run receipt")
	}
	return nil
}

// reqText is a required, non-blank, valid UTF-8 string argument (a definition or an export).
func reqText(args map[string]interface{}, name string) (string, error) {
	s, ok := args[name].(string)
	if !ok || !utf8.ValidString(s) || isBlank(s) {
		return "", fmt.Errorf("%s is required and must be a non-empty string", name)
	}
	return s, nil
}

func isBlank(s string) bool {
	for _, r := range s {
		if !unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

// shortOK is what the gateway accepts for a short string: 1 to 128 bytes of valid UTF-8 without control or format characters.
func shortOK(s string) bool {
	if s == "" || len(s) > maxShortString || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

func reqShort(args map[string]interface{}, name string) (string, error) {
	s, ok := args[name].(string)
	if !ok || !shortOK(s) {
		return "", fmt.Errorf("%s is required: a string of 1 to %d bytes without control characters", name, maxShortString)
	}
	return s, nil
}

func optShort(args map[string]interface{}, name string) (string, bool, error) {
	v, present := args[name]
	if !present || v == nil {
		return "", false, nil
	}
	s, ok := v.(string)
	if !ok {
		return "", false, fmt.Errorf("%s must be a string", name)
	}
	if s == "" {
		return "", false, nil
	}
	if !shortOK(s) {
		return "", false, fmt.Errorf("%s must be at most %d bytes without control characters", name, maxShortString)
	}
	return s, true, nil
}

func reqID(args map[string]interface{}, name string) (string, error) {
	s, ok := args[name].(string)
	if !ok || s == "." || s == ".." || !idRe.MatchString(s) {
		return "", fmt.Errorf("%s is required: 1 to 128 letters, digits, '.', '_', ':' or '-'", name)
	}
	return s, nil
}

func reqWorkflowName(args map[string]interface{}, name string) (string, error) {
	s, ok := args[name].(string)
	if !ok || !workflowNameRe.MatchString(s) {
		return "", fmt.Errorf("%s is required: a workflow slug (a lowercase letter, then up to 63 lowercase letters, digits, '_' or '-')", name)
	}
	return s, nil
}

func optObject(args map[string]interface{}, name string) (map[string]interface{}, bool, error) {
	v, present := args[name]
	if !present || v == nil {
		return nil, false, nil
	}
	m, ok := v.(map[string]interface{})
	if !ok {
		return nil, false, fmt.Errorf("%s must be an object", name)
	}
	return m, true, nil
}

// traceFields are the metadata a trace entry may carry. Anything else (a value the service might add later) is
// dropped, so a trace never relays step outputs.
var traceFields = map[string]bool{"step": true, "use": true, "state": true, "reason": true, "duration_ms": true, "fields": true}

func traceMetadata(v interface{}) []interface{} {
	rows, _ := v.([]interface{})
	out := make([]interface{}, 0, len(rows))
	for _, row := range rows {
		m, ok := row.(map[string]interface{})
		if !ok {
			continue
		}
		kept := map[string]interface{}{}
		for k, val := range m {
			if !traceFields[k] {
				continue
			}
			switch k {
			case "duration_ms":
				if n, ok := val.(float64); ok {
					kept[k] = n
				}
			case "fields":
				switch f := val.(type) {
				case []any:
					names := []string{}
					for _, item := range f {
						if name, ok := item.(string); ok {
							names = append(names, name)
						}
					}
					kept[k] = names
				case map[string]any:
					kept[k] = sortedKeys(f)
				}
			default:
				if v, ok := val.(string); ok {
					kept[k] = v
				}
			}
		}
		out = append(out, kept)
	}
	return out
}

// redactSteps replaces each simulated step's output with the names of its fields.
func redactSteps(out map[string]interface{}) {
	for k := range out {
		if k != "steps" && k != "state" && k != "sha256" && k != "issues" {
			delete(out, k)
		}
	}
	steps, _ := out["steps"].([]any)
	for _, raw := range steps {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if obj, ok := m["output"].(map[string]any); ok {
			names := []any{}
			for _, key := range sortedKeys(obj) {
				names = append(names, key)
			}
			m["fields"] = names
		}
		if id, ok := m["id"].(string); ok && m["step"] == nil {
			m["step"] = id
		}
	}
	out["steps"] = traceMetadata(steps)
}

func handleReplayRun(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	id, err := reqID(args, "run_id")
	if err != nil {
		return fail(err)
	}
	body := map[string]interface{}{}
	if _, present := args["mocks"]; present {
		return fail(errors.New("replay uses recorded decisions. Use workflow_simulate for custom mocks"))
	}
	source := ""
	if v, present := args["source"]; present && v != nil {
		if source, err = reqText(args, "source"); err != nil {
			return fail(err)
		}
		body["source"] = source
	}
	// The run's own digest is what may be replayed: read it first, so another definition is refused here and the
	// answer is checked against it.
	r, err := do(ctx, call{method: http.MethodGet, suffix: "runs/" + url.PathEscape(id)})
	if err != nil {
		return fail(err)
	}
	approved, _ := r["sha256"].(string)
	if !sha256Re.MatchString(approved) {
		return fail(errors.New("the run has no approved sha256 to replay"))
	}
	if source != "" && digest(source) != approved {
		return fail(fmt.Errorf("source has sha256 %s but run %s ran %s: replay requires the exact definition the run used", digest(source), id, approved))
	}
	out, err := do(ctx, call{method: http.MethodPost, suffix: "runs/" + url.PathEscape(id) + "/replay", body: body})
	if err != nil {
		return fail(err)
	}
	if out["sha256"] != approved {
		return fail(errors.New("the replay response does not match the run's approved definition"))
	}
	redactSteps(out)
	return tools.SuccessResult(out), nil
}
