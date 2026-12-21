package workflows

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/refractionpoint/lc-mcp-go/internal/tools/hive"
)

// Rollback selects a retained release again with one conditional workflow_policy write: the release's executable
// fields (package, profile, grants, review) with today's live controls. Nothing is uploaded or rebuilt; the engine
// accepts a policy whose release is in its retained history.

const policyHive = "workflow_policy"

// maxHistoryPages bounds the history read: keep_releases is at most 100, one full page.
const maxHistoryPages = 10

// liveControls are the policy fields that change without a new release (contract LiveControls). A rollback keeps
// today's values of these.
var liveControls = []string{
	"paused", "max_active", "max_starts_per_hour", "max_events_per_hour", "max_events_per_source_hour",
	"queue", "source_orgs", "keep_releases", "owner", "monitor",
}

func init() {
	register("workflow_rollback", PolicyProfile,
		"Roll a workflow back to a release its policy retains, with one Hive write of `workflow_policy/<workflow>`. HIGH IMPACT: new runs "+
			"use the older package, profile and grants at once. Only roll back when the user asked for it. Give `back` (1 = the release "+
			"before the live one; needs a live release) or `to` (an exact release_sha256 from workflow_release_history). The written policy is that release's "+
			"executable fields with today's live controls (paused, the max_* limits, queue, source_orgs, keep_releases, owner, monitor), and the write "+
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
	current, err := readPolicy(ctx, org, name)
	if err != nil {
		return fail(fmt.Errorf("cannot read the live policy of %q, so nothing was written", name))
	}
	// The history is read after the record, so the conditional write also covers any change made while it is read.
	history, err := releaseHistory(ctx, name)
	if err != nil {
		return fail(err)
	}
	entry, err := chooseRelease(history, b.out["to"], b.out["back"])
	if err != nil {
		return fail(err)
	}
	release, _ := entry["policy"].(map[string]interface{})
	policy, err := rollbackPolicy(release, current.Data)
	if err != nil {
		return fail(err)
	}
	if err := writePolicy(ctx, org, name, policy, current); err != nil {
		return failRollback(err, stringOf(entry["release_sha256"]))
	}
	out := map[string]interface{}{
		"workflow":       name,
		"release_sha256": entry["release_sha256"],
		"package_sha256": entry["package_sha256"],
		"profile":        entry["profile"],
	}
	status, err := do(ctx, call{method: http.MethodGet, suffix: "activations/" + url.PathEscape(name)})
	if err != nil {
		out["status_error"] = "the policy was written; read workflow_status to see its activation state"
	} else {
		out["status"] = status
	}
	return tools.SuccessResult(out), nil
}

// policyRecord is the policy record as read. The write is conditional on both its etag and its write version.
type policyRecord struct {
	Data   map[string]interface{} `json:"data"`
	SysMtd struct {
		Etag         string `json:"etag"`
		WriteVersion string `json:"write_version"`
	} `json:"sys_mtd"`
}

func policyRoute(org *lc.Organization, name string) string {
	return "hive/" + policyHive + "/" + url.PathEscape(org.GetOID()) + "/" + url.PathEscape(name) + "/data"
}

func readPolicy(ctx context.Context, org *lc.Organization, name string) (*policyRecord, error) {
	status, raw, err := send(ctx, org, http.MethodGet, policyRoute(org, name), "", nil)
	if err != nil {
		return nil, err
	}
	var out policyRecord
	if status != http.StatusOK || len(raw) > maxResponseBytes || json.Unmarshal(raw, &out) != nil || out.SysMtd.Etag == "" || out.SysMtd.WriteVersion == "" {
		return nil, errors.New("unexpected answer")
	}
	return &out, nil
}

var (
	errPolicyChanged = errors.New("the write was refused because the policy changed after it was read")
	// errPolicyRefused marks a write that is known to have changed nothing.
	errPolicyRefused = errors.New("the policy write was refused and nothing was written")
)

// writePolicy sends one guarded write (with expected_version). The gateway sends it on once, and for a guarded write
// it answers WRITE_OUTCOME_UNKNOWN whenever the record may have changed although the write was not confirmed. An
// ordinary Hive write answers such a case like a refusal, so it cannot be used to say that nothing was written.
func writePolicy(ctx context.Context, org *lc.Organization, name string, policy map[string]interface{}, current *policyRecord) error {
	data, err := json.Marshal(policy)
	if err != nil {
		return fmt.Errorf("%w: cannot encode the policy", errPolicyRefused)
	}
	form := url.Values{"data": {string(data)}, "etag": {current.SysMtd.Etag}, "expected_version": {current.SysMtd.WriteVersion}}
	status, raw, err := send(ctx, org, http.MethodPost, policyRoute(org, name), "application/x-www-form-urlencoded", []byte(form.Encode()))
	if err != nil || status == http.StatusOK {
		return err
	}
	var e struct {
		Error      string `json:"error"`
		ErrorCode  string `json:"error_code"`
		HTTPStatus int    `json:"http_status"`
	}
	_ = json.Unmarshal(raw, &e)
	refused := refusal(status, raw)
	hiveError, coded := strings.CutPrefix(e.Error, "lc_error_code:")
	switch {
	case e.ErrorCode == "WRITE_VERSION_MISMATCH" || hive.IsEtagMismatch(errors.New(e.Error)):
		return errPolicyChanged
	case e.HTTPStatus == status && refused.contract:
		// The gateway checks a policy before it writes it, and repeats the status in those refusals. Their text says
		// which field is wrong and what is allowed, without a value of the record. An older gateway repeats a code.
		if text := sentence(e.Error); text != "" && !strings.Contains(refused.Message, text) {
			return fmt.Errorf("%w: %w: %s", errPolicyRefused, refused, text)
		}
		return fmt.Errorf("%w: %w", errPolicyRefused, refused)
	case coded && !strings.HasPrefix(hiveError, "WRITE_OUTCOME_UNKNOWN"):
		// Hive's own coded refusals come before its write. Any other text can be a proxy's, and is not relayed.
		return fmt.Errorf("%w: HTTP %d: %s", errPolicyRefused, status, verdict(hiveError))
	case e.ErrorCode == "WRITE_VERSION_UNSUPPORTED" || status == http.StatusUnauthorized || status == http.StatusForbidden ||
		status == http.StatusTooManyRequests:
		return fmt.Errorf("%w: %w", errPolicyRefused, refused)
	}
	return fmt.Errorf("the policy write failed: HTTP %d", status)
}

var (
	verdictCodeRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}`)
	// oldVerdictRe matches the refusals of an earlier record store, which name the kind of record a second time.
	oldVerdictRe = regexp.MustCompile(`: workflow(?:_[a-z]+)?: `)
	// allowedVerdict is what a refusal may quote or refer to: the characters of a name, and the form of a reference.
	allowedVerdict = strings.NewReplacer(`"_" or "-"`, "", "hive://secret/<name>", "")
)

// verdict is Hive's refusal of a record as an agent may see it. An earlier record store showed values of the record, which
// can be a credential in the wrong field: of those refusals only the code is shown.
func verdict(text string) string {
	if rest := allowedVerdict.Replace(text); oldVerdictRe.MatchString(text) || strings.Contains(rest, `"`) || strings.Contains(rest, "hive://") {
		return verdictCodeRe.FindString(text)
	}
	return sentence(text)
}

// failRollback reports a failed policy write. It names the release that was chosen: `back` counts from the release
// live at the time of the call, so after a write that did land it would select another one.
func failRollback(err error, release string) (*mcp.CallToolResult, error) {
	again := fmt.Sprintf("to try again use `to` = %s, not `back`", release)
	switch {
	case errors.Is(err, errPolicyChanged):
		return fail(fmt.Errorf("%w: read workflow_current_release to see what is selected now, and if this rollback is still wanted, %s", err, again))
	case errors.Is(err, errPolicyRefused):
		return fail(fmt.Errorf("%w; once that is resolved, %s", err, again))
	}
	return failWrite(err, "read workflow_status and workflow_current_release to see which release is selected, and "+again)
}

// releaseHistory reads every retained release of a policy, newest first.
func releaseHistory(ctx context.Context, name string) ([]map[string]interface{}, error) {
	var entries []map[string]interface{}
	body := map[string]interface{}{"workflow": name, "limit": maxPage}
	for i := 0; i < maxHistoryPages; i++ {
		out, err := do(ctx, call{method: http.MethodPost, suffix: "releases/history", body: body})
		if err == nil {
			err = page(out, body["cursor"])
		}
		if err != nil {
			return nil, err
		}
		if out["workflow"] != name {
			return nil, errors.New("the workflows API answered for another workflow")
		}
		for _, item := range out["items"].([]interface{}) {
			e, ok := item.(map[string]interface{})
			if !ok || !hashRe.MatchString(stringOf(e["release_sha256"])) {
				return nil, errors.New("the release history has an invalid entry")
			}
			entries = append(entries, e)
		}
		cursor, _ := out["cursor"].(string)
		if cursor == "" {
			return entries, nil
		}
		body = map[string]interface{}{"workflow": name, "limit": maxPage, "cursor": cursor}
	}
	return nil, errors.New("the release history is longer than expected")
}

func chooseRelease(history []map[string]interface{}, to, back interface{}) (map[string]interface{}, error) {
	var entry map[string]interface{}
	if to != nil {
		for _, e := range history {
			if e["release_sha256"] == to {
				entry = e
				break
			}
		}
		if entry == nil {
			return nil, errors.New("that release is not in the retained history: re-publish its commit instead")
		}
	} else {
		live := -1
		for i, e := range history {
			if e["live"] == true {
				live = i
				break
			}
		}
		if live < 0 {
			return nil, errors.New("no release is live, so there is nothing to count back from: give the release_sha256 to select in to")
		}
		index := live + int(back.(int64))
		if index >= len(history) {
			return nil, fmt.Errorf("the policy retains only %d releases", len(history))
		}
		entry = history[index]
	}
	if entry["live"] == true {
		return nil, errors.New("that release is already live")
	}
	if _, ok := entry["policy"].(map[string]interface{}); !ok {
		return nil, errors.New("the retained release has no policy")
	}
	return entry, nil
}

// rollbackPolicy is the release's executable fields with the live record's live controls.
func rollbackPolicy(release, live map[string]interface{}) (lc.Dict, error) {
	if release == nil {
		return nil, errors.New("the retained release has no policy")
	}
	controls := map[string]bool{}
	for _, k := range liveControls {
		controls[k] = true
	}
	policy := lc.Dict{}
	for k, v := range release {
		if !controls[k] {
			policy[k] = v
		}
	}
	for _, k := range liveControls {
		if v, ok := live[k]; ok {
			policy[k] = v
		}
	}
	if _, ok := policy["version"]; !ok {
		policy["version"] = 3
	}
	for _, k := range []string{"package_sha256", "profile_sha256"} {
		if !hashRe.MatchString(stringOf(policy[k])) {
			return nil, fmt.Errorf("the retained release's policy has no valid %s", k)
		}
	}
	if !workflowNameRe.MatchString(stringOf(policy["profile"])) {
		return nil, errors.New("the retained release's policy has no valid profile")
	}
	return policy, nil
}
