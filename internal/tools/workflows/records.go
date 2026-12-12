package workflows

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"unicode/utf8"

	"github.com/mark3labs/mcp-go/mcp"
	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/refractionpoint/lc-mcp-go/internal/tools/hive"
)

// Workflow definitions and their policies are two Hive types with separate permissions (legion_config_hive
// hives/def_workflow.go): the `workflow` record holds {"source": "<the definition as JSON text>"}, kept byte for
// byte, and the `workflow_policy` record of the same name says what that workflow may do and pins the SHA-256 of
// the exact source it approves. Writing a source never writes, updates or derives a policy, and writing a policy
// never computes its digest: the caller states it. Both writes refuse to replace an existing record unless the
// caller passes the etag of the version they read, so nothing is overwritten by accident.

const (
	workflowHive = "workflow"
	policyHive   = "workflow_policy"
	// maxSourceBytes is the definition size limit (legion_config_hive WorkflowMaxSourceBytes).
	maxSourceBytes = 128 * 1024
)

var sha256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)

func digest(source string) string {
	sum := sha256.Sum256([]byte(source))
	return hex.EncodeToString(sum[:])
}

func init() {
	register("workflow_list", ReadonlyProfile,
		"List the org's stored workflow definitions (the `workflow` hive), one page at a time: per workflow its enabled state, tags, comment, system "+
			"metadata and, in `data`, the `sha256` and `source_bytes` of its definition. `include_source` adds the definition text. Requires workflow.get.",
		[]mcp.ToolOption{
			mcp.WithBoolean("include_source", mcp.Description("Optional. Include each definition's source text (large).")),
			mcp.WithBoolean("metadata_only", mcp.Description("Optional. Only the metadata, without sha256 or source.")),
			hive.WithListPagingParams(),
		}, handleList)

	register("workflow_get", ReadonlyProfile,
		"Read one stored workflow definition: its `source` text exactly as stored, the `sha256` of that text (what its policy must pin to run it), "+
			"`source_bytes`, enabled state, tags, comment and `etag` (pass it to workflow_set to replace this version). Requires workflow.get.",
		[]mcp.ToolOption{
			mcp.WithString("name", mcp.Required(), mcp.Description("The workflow's slug.")),
		}, handleGet)

	register("workflow_set", Profile,
		"Store a workflow definition under its slug in the `workflow` hive. The `source` text is stored byte for byte. This never creates, "+
			"updates or approves a policy: a new definition does not run until a person with workflow_policy.set writes a policy pinning its sha256, "+
			"and replacing a definition changes its sha256, so new runs stop until the policy is updated (runs already going keep their definition). "+
			"Creating needs no etag; replacing an existing definition REQUIRES `etag` from workflow_get, so an edit never overwrites a version you did not read. "+
			"Validate and simulate first. Returns the stored `sha256`. Requires workflow.set (and workflow.get to check whether the record exists). "+lifecycle,
		[]mcp.ToolOption{
			mcp.WithString("name", mcp.Required(), mcp.Description("The workflow's slug: a lowercase letter, then up to 63 lowercase letters, digits, '_' or '-'.")),
			mcp.WithString("source", mcp.Required(), mcp.Description("The definition as JSON text (schema 1), at most 128 KiB. Stored exactly as given.")),
			mcp.WithString("etag", mcp.Description("Required to replace an existing definition: the etag workflow_get returned. Omit to create.")),
			hive.WithMetadataOverrideParams(),
		}, handleSet)

	register("workflow_delete", Profile,
		"Delete a stored workflow definition. New runs of it are no longer possible; its policy is a separate record and is not deleted. Cannot be undone. "+
			"Requires workflow.del.",
		[]mcp.ToolOption{
			mcp.WithString("name", mcp.Required(), mcp.Description("The workflow's slug.")),
		}, handleDelete)

	register("workflow_policy_list", ReadonlyProfile,
		"List the org's workflow policies (the `workflow_policy` hive), one page at a time: per workflow the pinned `sha256`, `allow_manual`, `dr_rules`, "+
			"`identity`, `http_hosts` and `extensions`. Requires workflow_policy.get.",
		[]mcp.ToolOption{
			mcp.WithBoolean("metadata_only", mcp.Description("Optional. Only the metadata, without the policy fields.")),
			hive.WithListPagingParams(),
		}, handlePolicyList)

	register("workflow_policy_get", ReadonlyProfile,
		"Read one workflow's policy: the pinned `sha256`, `allow_manual`, `dr_rules`, `identity`, `http_hosts`, `extensions`, enabled state and `etag`. "+
			"Requires workflow_policy.get.",
		[]mcp.ToolOption{
			mcp.WithString("name", mcp.Required(), mcp.Description("The workflow's slug (the policy has the same name).")),
		}, handlePolicyGet)

	register("workflow_policy_set", PolicyProfile,
		"Write the policy that lets a stored workflow run. HIGH IMPACT: it grants the workflow authority (who may start it, the identity whose key it runs "+
			"with, the hosts and extension actions it may reach). Only write a policy the user reviewed and explicitly asked for, with the values they gave: "+
			"never to make a workflow you wrote runnable on your own. The policy is written exactly as given: every field not given is denied, nothing is "+
			"derived from the definition, and `sha256` must be stated (from workflow_get or workflow_validate of the definition the user reviewed); the "+
			"workflow runs only while its stored source has that digest. Creating needs no etag; replacing REQUIRES `etag` from workflow_policy_get. "+
			"Returns whether `sha256` matches the definition stored now (`matches_stored_source`, informational). "+
			"Requires workflow_policy.set (and workflow_policy.get; binding an identity also needs access to that secret).",
		[]mcp.ToolOption{
			mcp.WithString("name", mcp.Required(), mcp.Description("The workflow's slug.")),
			mcp.WithString("sha256", mcp.Required(), mcp.Description("Lowercase hex SHA-256 of the exact definition this policy approves.")),
			mcp.WithBoolean("allow_manual", mcp.Description("Optional. Let a person or API key with workflow.exec start it. Default false.")),
			mcp.WithArray("dr_rules", mcp.WithStringItems(), mcp.Description("Optional. The exact D&R rule names whose `start workflow` action may start it.")),
			mcp.WithString("identity", mcp.Description("Optional. hive://secret/<name>: the secret holding the API key the workflow runs with. Absent, it has no identity.")),
			mcp.WithArray("http_hosts", mcp.WithStringItems(), mcp.Description("Optional. The literal lowercase DNS hostnames it may send HTTPS requests to. No wildcards, IPs, ports or schemes.")),
			mcp.WithArray("extensions", mcp.WithStringItems(), mcp.Description("Optional. The `<extension>/<action>` pairs it may call.")),
			mcp.WithString("etag", mcp.Description("Required to replace an existing policy: the etag workflow_policy_get returned. Omit to create.")),
			hive.WithMetadataOverrideParams(),
		}, handlePolicySet)

	register("workflow_policy_delete", PolicyProfile,
		"Delete a workflow's policy. The workflow can no longer start, and runs already going stop at their next effect. Cannot be undone. "+
			"Requires workflow_policy.del.",
		[]mcp.ToolOption{
			mcp.WithString("name", mcp.Required(), mcp.Description("The workflow's slug.")),
		}, handlePolicyDelete)
}

// sourceSummary replaces a workflow record's data with the digest and size of its source (and the source itself
// when asked), so a listing is an index rather than a dump of every definition.
func sourceSummary(includeSource bool) func(map[string]interface{}) map[string]interface{} {
	return func(data map[string]interface{}) map[string]interface{} {
		if data == nil {
			return nil
		}
		source, ok := data["source"].(string)
		if !ok {
			return map[string]interface{}{"error": "the record has no source text"}
		}
		out := map[string]interface{}{"sha256": digest(source), "source_bytes": len(source)}
		if includeSource {
			out["source"] = source
		}
		return out
	}
}

func handleList(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	req, err := hive.ParseListArgs(args, false)
	if err != nil {
		return fail(err)
	}
	includeSource, _ := args["include_source"].(bool)
	org, err := tools.GetOrganization(ctx)
	if err != nil {
		return fail(fmt.Errorf("cannot get organization: %w", err))
	}
	out, err := hive.ListRecords(hive.NewClient(org), workflowHive, org.GetOID(), "workflows", req, sourceSummary(includeSource))
	if err != nil {
		return fail(fmt.Errorf("failed to list workflows: %w", err))
	}
	return tools.SuccessResult(out), nil
}

func handlePolicyList(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	req, err := hive.ParseListArgs(args, false)
	if err != nil {
		return fail(err)
	}
	org, err := tools.GetOrganization(ctx)
	if err != nil {
		return fail(fmt.Errorf("cannot get organization: %w", err))
	}
	out, err := hive.ListRecords(hive.NewClient(org), policyHive, org.GetOID(), "policies", req, nil)
	if err != nil {
		return fail(fmt.Errorf("failed to list workflow policies: %w", err))
	}
	return tools.SuccessResult(out), nil
}

// record is one record with its metadata, as the get tools return it.
func record(name string, rec *lc.HiveData) map[string]interface{} {
	return map[string]interface{}{
		"name":    name,
		"enabled": rec.UsrMtd.Enabled,
		"tags":    rec.UsrMtd.Tags,
		"comment": rec.UsrMtd.Comment,
		"etag":    rec.SysMtd.Etag,
		"metadata": map[string]interface{}{
			"created_at":  rec.SysMtd.CreatedAt,
			"created_by":  rec.SysMtd.CreatedBy,
			"last_mod":    rec.SysMtd.LastMod,
			"last_author": rec.SysMtd.LastAuthor,
			"guid":        rec.SysMtd.GUID,
		},
	}
}

func handleGet(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	name, err := reqWorkflowName(args, "name")
	if err != nil {
		return fail(err)
	}
	org, err := tools.GetOrganization(ctx)
	if err != nil {
		return fail(fmt.Errorf("cannot get organization: %w", err))
	}
	rec, err := hive.NewClient(org).Get(lc.HiveArgs{HiveName: workflowHive, PartitionKey: org.GetOID(), Key: name})
	if err != nil {
		return fail(fmt.Errorf("failed to get workflow %q: %w", name, err))
	}
	out := record(name, rec)
	source, ok := rec.Data["source"].(string)
	if !ok {
		return fail(fmt.Errorf("workflow %q has no source text", name))
	}
	out["source"] = source
	out["sha256"] = digest(source)
	out["source_bytes"] = len(source)
	return tools.SuccessResult(out), nil
}

func handlePolicyGet(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	name, err := reqWorkflowName(args, "name")
	if err != nil {
		return fail(err)
	}
	org, err := tools.GetOrganization(ctx)
	if err != nil {
		return fail(fmt.Errorf("cannot get organization: %w", err))
	}
	rec, err := hive.NewClient(org).Get(lc.HiveArgs{HiveName: policyHive, PartitionKey: org.GetOID(), Key: name})
	if err != nil {
		return fail(fmt.Errorf("failed to get the policy of workflow %q: %w", name, err))
	}
	out := record(name, rec)
	out["policy"] = rec.Data
	return tools.SuccessResult(out), nil
}

// Send a create-only precondition even after checking that a record is
// absent. Otherwise a concurrent writer can be silently overwritten.
func writeETag(etag string) string {
	if etag == "" {
		return "create-only: the record must not exist"
	}
	return etag
}

// guardReplace checks the caller's intended operation against the current
// revision. The etag also travels with the write for verification in Hive.
func guardReplace(org *lc.Organization, hiveName, name, etag string) error {
	rec, err := hive.NewClient(org).GetMTD(lc.HiveArgs{HiveName: hiveName, PartitionKey: org.GetOID(), Key: name})
	var rest lc.RESTError
	switch {
	case errors.As(err, &rest) && (rest.StatusCode() == http.StatusBadRequest || rest.StatusCode() == http.StatusNotFound) && hive.IsRecordNotFound(err):
		if etag != "" {
			return fmt.Errorf("%s record %q was deleted since you read it; no replacement was written", hiveName, name)
		}
	case err != nil:
		return fmt.Errorf("cannot verify %s record %q, so nothing was written", hiveName, name)
	case etag == "":
		return fmt.Errorf("%s record %q already exists: read it first and pass its etag to replace it", hiveName, name)
	case rec == nil || rec.SysMtd.Etag != etag:
		return fmt.Errorf("%s record %q changed since you read it; read it again", hiveName, name)
	}
	return nil
}

func optEtag(args map[string]interface{}) (string, error) {
	v, present := args["etag"]
	if !present {
		return "", nil
	}
	s, ok := v.(string)
	if !ok || s == "" {
		return "", errors.New("etag must be a non-empty string when replacing a record")
	}
	return s, nil
}

func handleSet(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	name, err := reqWorkflowName(args, "name")
	if err != nil {
		return fail(err)
	}
	source, err := reqText(args, "source")
	if err != nil {
		return fail(err)
	}
	if len(source) > maxSourceBytes {
		return fail(fmt.Errorf("source is %d bytes, over the %d byte limit", len(source), maxSourceBytes))
	}
	etag, err := optEtag(args)
	if err != nil {
		return fail(err)
	}
	overrides, err := hive.ParseMetadataOverrides(args)
	if err != nil {
		return fail(err)
	}
	org, err := tools.GetOrganization(ctx)
	if err != nil {
		return fail(fmt.Errorf("cannot get organization: %w", err))
	}
	if err := guardReplace(org, workflowHive, name, etag); err != nil {
		return fail(err)
	}
	warning, err := hive.SetRecord(org, hive.RecordWrite{
		HiveName:  workflowHive,
		Key:       name,
		Data:      lc.Dict{"source": source},
		Overrides: overrides,
		ETag:      writeETag(etag),
	})
	if err != nil {
		return fail(fmt.Errorf("failed to store workflow %q: %w", name, err))
	}
	out := map[string]interface{}{
		"name":         name,
		"sha256":       digest(source),
		"source_bytes": len(source),
		"replaced":     etag != "",
		"note":         "Stored only. It runs once its workflow_policy record pins this sha256; no policy was written or changed.",
	}
	if warning != "" {
		out["warning"] = warning
	}
	return tools.SuccessResult(out), nil
}

// stringList reads an optional array of non-empty strings.
func stringList(args map[string]interface{}, name string) ([]string, bool, error) {
	v, present := args[name]
	if !present || v == nil {
		return nil, false, nil
	}
	items, ok := v.([]interface{})
	if !ok {
		return nil, false, fmt.Errorf("%s must be an array of strings", name)
	}
	out := make([]string, 0, len(items))
	for i, item := range items {
		s, ok := item.(string)
		if !ok || s == "" || !utf8.ValidString(s) {
			return nil, false, fmt.Errorf("%s[%d] must be a non-empty string", name, i)
		}
		out = append(out, s)
	}
	return out, true, nil
}

func handlePolicySet(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	name, err := reqWorkflowName(args, "name")
	if err != nil {
		return fail(err)
	}
	sum, _ := args["sha256"].(string)
	if !sha256Re.MatchString(sum) {
		return fail(errors.New("sha256 is required: the lowercase hex SHA-256 (64 characters) of the exact definition the user approved"))
	}
	data := lc.Dict{"sha256": sum}
	if v, present := args["allow_manual"]; present && v != nil {
		b, ok := v.(bool)
		if !ok {
			return fail(errors.New("allow_manual must be a boolean"))
		}
		if b {
			data["allow_manual"] = true
		}
	}
	for _, field := range []string{"dr_rules", "http_hosts", "extensions"} {
		list, present, err := stringList(args, field)
		if err != nil {
			return fail(err)
		}
		if present && len(list) > 0 {
			data[field] = list
		}
	}
	if v, present := args["identity"]; present && v != nil {
		s, ok := v.(string)
		if !ok {
			return fail(errors.New("identity must be a string: hive://secret/<name>"))
		}
		if s != "" {
			data["identity"] = s
		}
	}
	etag, err := optEtag(args)
	if err != nil {
		return fail(err)
	}
	overrides, err := hive.ParseMetadataOverrides(args)
	if err != nil {
		return fail(err)
	}
	org, err := tools.GetOrganization(ctx)
	if err != nil {
		return fail(fmt.Errorf("cannot get organization: %w", err))
	}
	if err := guardReplace(org, policyHive, name, etag); err != nil {
		return fail(err)
	}
	warning, err := hive.SetRecord(org, hive.RecordWrite{
		HiveName:  policyHive,
		Key:       name,
		Data:      data,
		Overrides: overrides,
		ETag:      writeETag(etag),
	})
	if err != nil {
		return fail(fmt.Errorf("failed to store the policy of workflow %q: %w", name, err))
	}
	out := map[string]interface{}{"name": name, "policy": data, "replaced": etag != ""}
	if warning != "" {
		out["warning"] = warning
	}
	// Informational only: the policy is written as stated whatever the stored definition is (a policy may be staged
	// before its definition), and a caller without workflow.get still gets the write.
	rec, err := hive.NewClient(org).Get(lc.HiveArgs{HiveName: workflowHive, PartitionKey: org.GetOID(), Key: name})
	switch {
	case err == nil:
		source, _ := rec.Data["source"].(string)
		out["matches_stored_source"] = digest(source) == sum
	case hive.IsRecordNotFound(err):
		out["matches_stored_source"] = false
		out["source_check"] = "no workflow definition is stored under this name yet"
	default:
		out["source_check"] = "could not read the stored definition to compare digests"
	}
	return tools.SuccessResult(out), nil
}

func remove(ctx context.Context, hiveName, name string) error {
	org, err := tools.GetOrganization(ctx)
	if err != nil {
		return fmt.Errorf("cannot get organization: %w", err)
	}
	_, err = hive.NewClient(org).Remove(lc.HiveArgs{HiveName: hiveName, PartitionKey: org.GetOID(), Key: name})
	return err
}

func handleDelete(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	name, err := reqWorkflowName(args, "name")
	if err != nil {
		return fail(err)
	}
	if err := remove(ctx, workflowHive, name); err != nil {
		return fail(fmt.Errorf("failed to delete workflow %q: %w", name, err))
	}
	return tools.SuccessResult(map[string]interface{}{"name": name, "deleted": true}), nil
}

func handlePolicyDelete(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	name, err := reqWorkflowName(args, "name")
	if err != nil {
		return fail(err)
	}
	if err := remove(ctx, policyHive, name); err != nil {
		return fail(fmt.Errorf("failed to delete the policy of workflow %q: %w", name, err))
	}
	return tools.SuccessResult(map[string]interface{}{"name": name, "deleted": true}), nil
}
