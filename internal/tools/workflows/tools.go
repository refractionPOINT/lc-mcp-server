package workflows

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"unicode"
	"unicode/utf8"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
)

// Profiles. Each is defined only while WORKFLOWS_ENABLED is on (tools.EnvWorkflows).
const (
	// Profile runs and watches workflows: start, cancel, signal, and every read. No approvals or policy writes.
	Profile = "workflows"
	// ApprovalProfile lets an approver inspect a run's pending approval and make an explicit decision.
	ApprovalProfile = "workflows_approval"
	// ReadonlyProfile reads activation status, releases, runs, health and queues.
	ReadonlyProfile = "workflows_readonly"
	// PolicyProfile changes which release a policy runs (rollback), with the reads it needs.
	PolicyProfile = "workflows_policy"
)

// model is the short description every tool repeats, so an agent that has read any one knows where it is.
const model = "Workflows (experimental): a workflow is a Python project, compiled and published from a developer machine with the " +
	"limacharlie CLI (`limacharlie workflow test`, `publish`), then activated by writing two Hive records through infrastructure as code: " +
	"`workflow/<name>` (package and profiles) and `workflow_policy/<name>` (the package it runs, its grants and live controls). Writing an " +
	"enabled policy activates the release. These tools run and watch activated workflows; they never author, publish or approve on their own."

var (
	// workflowNameRe is a workflow slug (the workflow and workflow_policy record name).
	workflowNameRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
	// hashRe is a lowercase hex SHA-256: run, job, approval, release and package ids.
	hashRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// oidRe is an organization id.
	oidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	// decRe is a decimal revision as the API writes it.
	decRe = regexp.MustCompile(`^(0|[1-9][0-9]{0,18})$`)
	// runKeyRe is a batching key's characters: anything but the ASCII control characters, as the API takes it.
	runKeyRe = regexp.MustCompile(`^[^\x00-\x1f\x7f]+$`)
)

const (
	// maxKeyBytes bounds idempotency keys.
	maxKeyBytes = 128
	// maxRunKeyBytes bounds a keyed start's batching key.
	maxRunKeyBytes = 256
	// maxDelaySeconds is the longest delay a keyed start may ask for (7 days).
	maxDelaySeconds = 604800
	// maxCursorBytes bounds an opaque page cursor.
	maxCursorBytes = 4096
	// maxPage is the largest page the API serves.
	maxPage = 100
)

// readOnly lists the tools that change nothing.
var readOnly = map[string]bool{
	"workflow_status":          true,
	"workflow_list_status":     true,
	"workflow_current_release": true,
	"workflow_release_history": true,
	"workflow_list_reviews":    true,
	"workflow_list_runs":       true,
	"workflow_get_run":         true,
	"workflow_list_jobs":       true,
	"workflow_list_events":     true,
	"workflow_run_graph":       true,
	"workflow_get_approval":    true,
	"workflow_health":          true,
	"workflow_list_health":     true,
	"workflow_list_queue":      true,
	"workflow_operations":      true,
	"workflow_list_monitors":   true,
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
	if errors.As(err, &gw) && !gw.unknownOutcome() {
		return fail(err)
	}
	return failUnknown(err, check)
}

// failUnknown reports a call that may have had its effect although nothing confirmed it.
func failUnknown(err error, check string) (*mcp.CallToolResult, error) {
	return tools.ErrorResult(err.Error() + ". The outcome is unknown: do not repeat the call blindly; " + check), nil
}

// body collects a request's fields from the tool arguments, stopping at the first invalid one.
type body struct {
	args map[string]interface{}
	out  map[string]interface{}
	err  error
}

func newBody(args map[string]interface{}) *body {
	return &body{args: args, out: map[string]interface{}{}}
}

func (b *body) set(name string, v interface{}, err error, present bool) *body {
	if b.err != nil {
		return b
	}
	if err != nil {
		b.err = err
		return b
	}
	if present {
		b.out[name] = v
	}
	return b
}

// textOK is 1 to max bytes of valid UTF-8 without control or format characters.
func textOK(s string, max int) bool {
	if s == "" || len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

func str(args map[string]interface{}, name string, required bool) (string, bool, error) {
	v, present := args[name]
	if !present || v == nil {
		if required {
			return "", false, fmt.Errorf("%s is required", name)
		}
		return "", false, nil
	}
	s, ok := v.(string)
	if !ok {
		return "", false, fmt.Errorf("%s must be a string", name)
	}
	if s == "" && !required {
		return "", false, nil
	}
	return s, true, nil
}

func (b *body) workflow(name string, required bool) *body {
	s, present, err := str(b.args, name, required)
	if err == nil && present && !workflowNameRe.MatchString(s) {
		err = fmt.Errorf("%s must be a workflow name: a lowercase letter, then up to 63 lowercase letters, digits, '_' or '-'", name)
	}
	return b.set(name, s, err, present)
}

func (b *body) hash(name string, required bool) *body {
	s, present, err := str(b.args, name, required)
	if err == nil && present && !hashRe.MatchString(s) {
		err = fmt.Errorf("%s must be 64 lowercase hex characters", name)
	}
	return b.set(name, s, err, present)
}

func (b *body) revision(name string) *body {
	s, present, err := str(b.args, name, true)
	if err == nil && !decRe.MatchString(s) {
		err = fmt.Errorf("%s must be the decimal revision string the API returned", name)
	}
	return b.set(name, s, err, present)
}

func (b *body) idempotencyKey() *body {
	s, present, err := str(b.args, "idempotency_key", true)
	if err == nil && !textOK(s, maxKeyBytes) {
		err = fmt.Errorf("idempotency_key must be 1 to %d bytes without control characters", maxKeyBytes)
	}
	return b.set("idempotency_key", s, err, present)
}

func (b *body) cursor() *body {
	s, present, err := str(b.args, "cursor", false)
	if err == nil && present && !textOK(s, maxCursorBytes) {
		err = errors.New("cursor must be the cursor of the previous page")
	}
	return b.set("cursor", s, err, present)
}

func (b *body) choice(name string, values ...string) *body {
	s, present, err := str(b.args, name, false)
	if err == nil && present {
		ok := false
		for _, v := range values {
			ok = ok || s == v
		}
		if !ok {
			err = fmt.Errorf("%s must be one of %v", name, values)
		}
	}
	return b.set(name, s, err, present)
}

func integer(args map[string]interface{}, name string, min, max int64) (int64, bool, error) {
	v, present := args[name]
	if !present || v == nil {
		return 0, false, nil
	}
	f, ok := v.(float64)
	if !ok || f != math.Trunc(f) || f < float64(min) || f > float64(max) {
		return 0, false, fmt.Errorf("%s must be a whole number from %d to %d", name, min, max)
	}
	return int64(f), true, nil
}

func (b *body) integer(name string, min, max int64) *body {
	n, present, err := integer(b.args, name, min, max)
	return b.set(name, n, err, present)
}

func (b *body) limit() *body { return b.integer("limit", 1, maxPage) }

func (b *body) flag(name string) *body {
	v, present := b.args[name]
	if !present || v == nil {
		return b
	}
	t, ok := v.(bool)
	if !ok {
		return b.set(name, nil, fmt.Errorf("%s must be a boolean", name), false)
	}
	return b.set(name, true, nil, t)
}

func (b *body) object(name string, required bool) *body {
	v, present := b.args[name]
	if !present || v == nil {
		if required {
			return b.set(name, nil, fmt.Errorf("%s is required: a JSON object", name), false)
		}
		return b
	}
	m, ok := v.(map[string]interface{})
	if !ok {
		return b.set(name, nil, fmt.Errorf("%s must be a JSON object", name), false)
	}
	return b.set(name, m, nil, true)
}

// value is a required field of any JSON type. A present null is a value.
func (b *body) value(name string) *body {
	v, present := b.args[name]
	if !present {
		return b.set(name, nil, fmt.Errorf("%s is required: any JSON value", name), false)
	}
	return b.set(name, v, nil, true)
}

// occurrence is a job's `at` ({step_id, path, attempt}) exactly as workflow_list_jobs returned it.
func (b *body) occurrence() *body {
	v, _ := b.args["at"].(map[string]interface{})
	_, isStep := v["step_id"].(string)
	_, isPath := v["path"].([]interface{})
	attempt, isAttempt := v["attempt"].(float64)
	if v == nil || !isStep || !isPath || !isAttempt || attempt < 1 || attempt != math.Trunc(attempt) || len(v) != 3 {
		return b.set("at", nil, errors.New("at is required: the job's `at` object ({step_id, path, attempt}) from workflow_list_jobs, unchanged"), false)
	}
	return b.set("at", v, nil, true)
}

// page checks a paged answer: an `items` array and, if any, a cursor that moved.
func page(out map[string]interface{}, cursor interface{}) error {
	if _, ok := out["items"].([]interface{}); !ok {
		return errors.New("the workflows API did not answer with a page of items")
	}
	if c, present := out["cursor"]; present && cursor != nil && c == cursor {
		return errors.New("the workflows API repeated the cursor")
	}
	return nil
}
