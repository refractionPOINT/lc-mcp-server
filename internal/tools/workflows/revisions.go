package workflows

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/refractionpoint/lc-mcp-go/internal/tools/hive"
)

// Revisions. A workflow record is {"source": ..., "revisions": [...]}: up to maxRevisions earlier sources, byte for
// byte, newest first. The engine runs whichever of source and revisions has exactly the policy's sha256, so a new
// draft does not stop the source a policy writer approved. Hive never adds a revision on its own: this client keeps
// them on every replace and always writes the list explicitly, which makes Hive refuse (as root, against the policy)
// a write that would drop the approved source. Nothing here promotes a revision: the policy alone decides what runs.

const (
	// maxRevisions and maxTotalSourceBytes are legion_config_hive WorkflowMaxRevisions and WorkflowMaxTotalSourceBytes.
	maxRevisions        = 10
	maxTotalSourceBytes = 512 * 1024
	secretRefPrefix     = "hive://secret/"
)

// policyOnlyFields may never appear at the top of a source (legion_config_hive workflowPolicyOnlyFields): what a
// workflow may reach, and under which credential, is decided only by a workflow_policy writer.
var policyOnlyFields = append([]string{"sha256", "allow_manual", "allow_schedule", "allow_subflow", "dr_rules", "identity", "connections", "webhook_secret", "http_hosts", "extensions"}, governanceFields...)

// checkSourceLaunch checks a source's optional root `launch` (see checkLaunch). A source that is not a JSON object is
// left to the service, which refuses it with its own error.
func checkSourceLaunch(source string) error {
	var top map[string]interface{}
	if json.Unmarshal([]byte(source), &top) != nil {
		return nil
	}
	return checkLaunch(top)
}

func init() {
	register("workflow_rollback", Profile,
		"Roll a workflow back to one of its stored revisions: that earlier source becomes the record's `source` again, byte for byte, and the current "+
			"source moves into `revisions`. It is restored as a DRAFT: the policy is not read for authority, written or changed, so the restored source "+
			"runs only while the policy pins its `sha256` (a policy writer reviews it with workflow_get and workflow_policy_set). A revision the policy "+
			"already approves was already the one running. REQUIRES `etag` from workflow_get. Requires workflow.set and workflow.get. "+lifecycle,
		[]mcp.ToolOption{
			mcp.WithString("name", mcp.Required(), mcp.Description("The workflow's slug.")),
			mcp.WithString("sha256", mcp.Required(), mcp.Description("The sha256 of the revision to restore, from workflow_get's `revisions`.")),
			mcp.WithString("etag", mcp.Required(), mcp.Description("The etag workflow_get returned for the version you read.")),
		}, handleRollback)
}

// checkNoCredentials refuses, before anything is written, a source that names a credential or a policy field. Hive
// refuses both too; failing here gives the author the reason without a round trip.
func containsSecret(value any) bool {
	switch v := value.(type) {
	case string:
		return strings.Contains(v, secretRefPrefix)
	case map[string]any:
		for k, item := range v {
			if containsSecret(k) || containsSecret(item) {
				return true
			}
		}
	case []any:
		for _, item := range v {
			if containsSecret(item) {
				return true
			}
		}
	}
	return false
}

func checkNoCredentials(source string) error {
	var decoded any
	if json.Unmarshal([]byte(source), &decoded) != nil {
		decoded = source
	}
	if containsSecret(decoded) {
		return fmt.Errorf("source must not reference %s<name>: credentials are bound only by the workflow_policy (identity, connections, webhook_secret)", secretRefPrefix)
	}
	var top map[string]json.RawMessage
	if json.Unmarshal([]byte(source), &top) == nil {
		for _, f := range policyOnlyFields {
			if _, ok := top[f]; ok {
				return fmt.Errorf("source.%s is a workflow_policy field: what a workflow may reach and under which credential is set only in its policy", f)
			}
		}
	}
	return nil
}

// storedRevisions reads a record's revisions leniently: anything that is not a string is ignored.
func storedRevisions(data map[string]interface{}) []string {
	var out []string
	switch revs := data["revisions"].(type) {
	case []interface{}:
		for _, v := range revs {
			if s, ok := v.(string); ok {
				out = append(out, s)
			}
		}
	case []string:
		out = append(out, revs...)
	}
	return out
}

// approvedDigest reads the sha256 the workflow's policy approves. known is false when the policy could not be read
// (no workflow_policy.get, an outage): the caller then cannot tell which source is approved, and Hive's own check
// is what keeps it. "" with known means there is no policy.
func approvedDigest(org *lc.Organization, name string) (sha string, known bool) {
	rec, err := hive.NewClient(org).Get(lc.HiveArgs{HiveName: policyHive, PartitionKey: org.GetOID(), Key: name})
	switch {
	case err == nil && rec != nil:
		s, _ := rec.Data["sha256"].(string)
		return s, true
	case hive.IsRecordNotFound(err):
		return "", true
	}
	return "", false
}

// keepRevisions builds the revisions list that goes with source: candidates (newest first) without the new source and
// without repeats, by digest. When the list is over maxRevisions or the sources over maxTotalSourceBytes it evicts
// the oldest revision the policy does not approve, and returns their digests. It never evicts the approved source;
// when the approval is unknown Hive refuses the write if the evicted one was approved.
func keepRevisions(source string, candidates []string, approved string, approvedKnown bool) ([]string, []string, error) {
	seen := map[string]bool{digest(source): true}
	revs := []string{}
	total := len(source)
	for _, c := range candidates {
		d := digest(c)
		if c == "" || seen[d] {
			continue
		}
		seen[d] = true
		revs = append(revs, c)
		total += len(c)
	}
	var evicted []string
	for len(revs) > maxRevisions || total > maxTotalSourceBytes {
		i := len(revs) - 1
		for ; i >= 0; i-- {
			if !approvedKnown || approved == "" || digest(revs[i]) != approved {
				break
			}
		}
		if i < 0 {
			return nil, nil, errors.New("the new source does not fit beside the source the policy approves (at most 10 revisions and 512 KiB in all); " +
				"nothing was written: have a policy writer approve another source first, or make the new source smaller")
		}
		evicted = append(evicted, digest(revs[i]))
		total -= len(revs[i])
		revs = append(revs[:i], revs[i+1:]...)
	}
	return revs, evicted, nil
}

// revisionSummary is the digest and size of each revision, newest first.
func revisionSummary(revs []string) []map[string]interface{} {
	out := make([]map[string]interface{}, 0, len(revs))
	for _, r := range revs {
		out = append(out, map[string]interface{}{"sha256": digest(r), "source_bytes": len(r)})
	}
	return out
}

// describeApproval says which stored source the policy approves, when the caller could read the policy. It is
// information for the author, never a decision: what runs is decided by the engine against the policy.
func describeApproval(out map[string]interface{}, approved string, known bool, source string, revs []string) {
	if !known {
		out["approval"] = "unknown: the workflow_policy could not be read; Hive still refuses a write that drops the approved source"
		return
	}
	if approved == "" {
		out["approval"] = "no policy: nothing runs until a policy writer pins a sha256"
		return
	}
	out["approved_sha256"] = approved
	if approved == digest(source) {
		out["approval"] = "the policy approves this source"
		return
	}
	for _, r := range revs {
		if digest(r) == approved {
			out["approval"] = "the policy approves a kept revision, which keeps running; this source is a draft until a policy writer pins its sha256"
			return
		}
	}
	out["approval"] = "the policy approves none of the stored sources: the workflow does not start"
}

func handleRollback(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	name, err := reqWorkflowName(args, "name")
	if err != nil {
		return fail(err)
	}
	want, _ := args["sha256"].(string)
	if !sha256Re.MatchString(want) {
		return fail(errors.New("sha256 is required: the lowercase hex SHA-256 of the revision to restore, from workflow_get"))
	}
	etag, err := optEtag(args)
	if err != nil {
		return fail(err)
	}
	if etag == "" {
		return fail(errors.New("etag is required: read the workflow with workflow_get and pass its etag"))
	}
	org, err := tools.GetOrganization(ctx)
	if err != nil {
		return fail(fmt.Errorf("cannot get organization: %w", err))
	}
	existing, err := guardReplace(org, workflowHive, name, etag)
	if err != nil {
		return fail(err)
	}
	current, _ := existing.Data["source"].(string)
	if digest(current) == want {
		return fail(fmt.Errorf("sha256 %s is already the source of workflow %q; nothing was written", want, name))
	}
	stored := storedRevisions(existing.Data)
	restored := ""
	others := []string{current}
	for _, r := range stored {
		if restored == "" && digest(r) == want {
			restored = r
			continue
		}
		others = append(others, r)
	}
	if restored == "" {
		return fail(fmt.Errorf("workflow %q has no revision with sha256 %s; read workflow_get for its revisions", name, want))
	}
	approved, known := approvedDigest(org, name)
	revs, evicted, err := keepRevisions(restored, others, approved, known)
	if err != nil {
		return fail(err)
	}
	warning, err := hive.SetRecord(org, hive.RecordWrite{
		HiveName: workflowHive,
		Key:      name,
		Data:     lc.Dict{"source": restored, "revisions": revs},
		ETag:     etag,
	})
	if err != nil {
		return fail(fmt.Errorf("failed to roll back workflow %q: %w", name, err))
	}
	out := map[string]interface{}{
		"name":         name,
		"sha256":       want,
		"source_bytes": len(restored),
		"revisions":    revisionSummary(revs),
		"note":         "Restored as the source, as a draft. No policy was written or changed: it runs only while the policy pins this sha256.",
	}
	if len(evicted) > 0 {
		out["evicted_revisions"] = evicted
	}
	describeApproval(out, approved, known, restored, revs)
	if warning != "" {
		out["warning"] = warning
	}
	return tools.SuccessResult(out), nil
}
