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
			"metadata and, in `data`, the `sha256` and `source_bytes` of its definition and the sha256 of each kept revision. `include_source` adds the "+
			"definition text. Requires workflow.get.",
		[]mcp.ToolOption{
			mcp.WithBoolean("include_source", mcp.Description("Optional. Include each definition's source text (large).")),
			mcp.WithBoolean("metadata_only", mcp.Description("Optional. Only the metadata, without sha256 or source.")),
			hive.WithListPagingParams(),
		}, handleList)

	register("workflow_get", ReadonlyProfile,
		"Read one stored workflow definition: its `source` text exactly as stored, the `sha256` of that text (what its policy must pin to run it), "+
			"`source_bytes`, `revisions` (up to 10 earlier sources kept byte for byte, newest first, each with its `sha256`: the policy may approve any one "+
			"of source and revisions, and that one is what runs), enabled state, tags, comment and `etag` (pass it to workflow_set or workflow_rollback "+
			"to replace this version). Requires workflow.get.",
		[]mcp.ToolOption{
			mcp.WithString("name", mcp.Required(), mcp.Description("The workflow's slug.")),
		}, handleGet)

	register("workflow_set", Profile,
		"Store a workflow definition under its slug in the `workflow` hive. The `source` text is stored byte for byte. This never creates, "+
			"updates or approves a policy: a new definition does not run until a person with workflow_policy.set writes a policy pinning its sha256. "+
			"Replacing saves a DRAFT: the previous source moves into `revisions` (at most 10, 512 KiB in all, deduplicated by digest; the oldest revision "+
			"the policy does not approve is evicted first, and the approved source is never dropped), so the source the policy approves keeps running "+
			"until a policy writer pins the new sha256. Nothing is promoted on its own. The source must not name a credential (hive://secret/...) or a policy field. "+
			"An optional root `launch` (1 to 6 entries {kind: detection|sensor|sensors|case|event|artifact, bindings: {<input>: <item field>}}, one per "+
			"kind, each input of the field's exact type) lets the console offer the manual start from a selected item with those inputs filled in; it never starts a run. "+
			"Creating needs no etag; replacing an existing definition REQUIRES `etag` from workflow_get, so an edit never overwrites a version you did not read. "+
			"Validate and simulate first. Returns the stored `sha256`, the kept `revisions` and, when you can read the policy, which source it approves. "+
			"Requires workflow.set (and workflow.get to read the record it replaces). "+lifecycle,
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
			"`allow_schedule`, `allow_subflow`, `identity`, `webhook_secret`, `connections`, `http_hosts`, `extensions` and any governance fields "+
			"(inspection, shared_connections, require_review, require_tests, owner, limits, paused, monitor, tables, AI and private_actions). Requires workflow_policy.get.",
		[]mcp.ToolOption{
			mcp.WithBoolean("metadata_only", mcp.Description("Optional. Only the metadata, without the policy fields.")),
			hive.WithListPagingParams(),
		}, handlePolicyList)

	register("workflow_policy_get", ReadonlyProfile,
		"Read one workflow's policy: the pinned `sha256`, `allow_manual`, `allow_schedule`, `allow_subflow`, `dr_rules`, `identity`, `webhook_secret`, "+
			"`connections` (secret references only, never their values), `http_hosts`, `extensions`, the governance fields when set (inspect_seconds, "+
			"inspect_fields, shared_connections, require_review, require_tests, owner, max_active, max_starts_per_hour, paused, monitor, tables, "+
			"ai_agents, ai_max_budget_usd, ai_max_steps, private_actions), enabled state and `etag`. "+
			"Requires workflow_policy.get.",
		[]mcp.ToolOption{
			mcp.WithString("name", mcp.Required(), mcp.Description("The workflow's slug (the policy has the same name).")),
		}, handlePolicyGet)

	register("workflow_policy_set", PolicyProfile,
		"Write the policy that lets a stored workflow run. HIGH IMPACT: it grants the workflow authority (who may start it, the identity whose key it runs "+
			"with, the hosts and extension actions it may reach). Only write a policy the user reviewed and explicitly asked for, with the values they gave: "+
			"never to make a workflow you wrote runnable on your own. The policy is written exactly as given: every field not given is denied, nothing is "+
			"derived from the definition, and `sha256` must be stated (from workflow_get or workflow_validate of the definition the user reviewed); the "+
			"workflow runs only while its stored source or one of its kept revisions has that digest. A replacement drops every field it does not restate, "+
			"including connections and webhook_secret. Creating needs no etag; replacing REQUIRES `etag` from workflow_policy_get. "+
			"The governance fields are policy fields too and a replacement drops them unless restated: dropping require_review, require_tests, paused or a "+
			"limit is a GRANT. Run field inspection, shared connections, shared tables, AI agents and private actions are grants as well. "+
			"Returns `grants` (each authority this write adds over the stored policy: show it to the user), `revokes`, and whether `sha256` matches "+
			"the stored source or a revision (`matches_stored_source`, `matches_revision`, informational). "+
			"Requires workflow_policy.set (and workflow_policy.get). Any write that grants more while identity, webhook_secret or connections reference "+
			"secrets also needs read access to each of those secrets, and to every workflow_connection (and its secrets), workflow_table and AI agent "+
			"it names; Hive refuses it otherwise.",
		[]mcp.ToolOption{
			mcp.WithString("name", mcp.Required(), mcp.Description("The workflow's slug.")),
			mcp.WithString("sha256", mcp.Required(), mcp.Description("Lowercase hex SHA-256 of the exact definition this policy approves.")),
			mcp.WithBoolean("allow_manual", mcp.Description("Optional. Let a person or API key with workflow.exec start it. Default false.")),
			mcp.WithArray("dr_rules", mcp.WithStringItems(), mcp.Description("Optional. The exact D&R rule names whose `start workflow` action may start it.")),
			mcp.WithString("identity", mcp.Description("Optional. hive://secret/<name>: the secret holding the API key the workflow runs with. Absent, it has no identity.")),
			mcp.WithArray("http_hosts", mcp.WithStringItems(), mcp.Description("Optional. The literal lowercase DNS hostnames it may send HTTPS requests to. No wildcards, IPs, ports or schemes.")),
			mcp.WithArray("extensions", mcp.WithStringItems(), mcp.Description("Optional. The `<extension>/<action>` pairs it may call.")),
			mcp.WithBoolean("allow_schedule", mcp.Description("Optional. Let the schedule trigger of the approved source start it. Default false.")),
			mcp.WithBoolean("allow_subflow", mcp.Description("Optional. Let other workflows start it as a subflow. Default false.")),
			mcp.WithString("webhook_secret", mcp.Description("Optional. hive://secret/<name>: the key that signs webhook starts. The approved source's webhook trigger starts nothing without it.")),
			mcp.WithObject("connections", mcp.Description("Optional. At most 16 named credentials its HTTP and connector steps may use (`connection: <name>`): "+
				"<name> -> {host, secret, kind, header?, token_url?}. host is the one host the secret is sent to and must be in http_hosts; secret is "+
				"hive://secret/<name>; kind is bearer (the secret holds the raw token), basic (user:password), api_key (the raw key, sent in `header`, "+
				"required for api_key only) or oauth2 (JSON {client_id, client_secret, refresh_token}, exchanged at `token_url`, an absolute https URL "+
				"whose host is in http_hosts, required for oauth2 only).")),
			mcp.WithNumber("inspect_seconds", mcp.Description("Optional. 60 to 604800: for how long after a run starts the run's `inspect_fields` are visible to people who may inspect it (in the console). Set with inspect_fields; absent or 0 is no inspection.")),
			mcp.WithArray("inspect_fields", mcp.WithStringItems(), mcp.Description("Optional. 1 to 64 dotted output leaf paths, each a step id or `input`, then slugs or zero-based indices (for example lookup.owner or input.sid). Only exact scalar values at these paths become visible; never list credentials or raw bodies.")),
			mcp.WithObject("shared_connections", mcp.Description("Optional. <alias> -> the name of a workflow_connection record. Steps name the alias like a connection. At most 16 together with connections, and an alias may not reuse a connections name. Each record's host (and token_url host) must be in http_hosts; it is resolved at each step and the step fails closed when the record is removed, disabled or changed beyond this policy.")),
			mcp.WithBoolean("require_review", mcp.Description("Optional. New starts need an approved review (workflow_decide_review, by someone other than the requester) of the exact approved revision.")),
			mcp.WithBoolean("require_tests", mcp.Description("Optional. New starts need the workflow's stored tests (workflow_library kind tests) to pass on the exact approved revision.")),
			mcp.WithString("owner", mcp.Description("Optional. Who owns the workflow, 1 to 128 bytes, display only.")),
			mcp.WithNumber("max_active", mcp.Description("Optional. 1 to 1000: at most this many unfinished runs; further starts are refused.")),
			mcp.WithNumber("max_starts_per_hour", mcp.Description("Optional. 1 to 10000: at most this many starts per hour.")),
			mcp.WithBoolean("paused", mcp.Description("Optional. Refuse new starts; runs already going continue.")),
			mcp.WithObject("monitor", mcp.Description("Optional. {failures?: bool, silence_seconds?: 300-2592000, slow_seconds?: 1-86400, volume_per_hour?: 1-10000, channel?: notification channel slug}. At least one condition; alerts appear in workflow_list_monitors and, with channel, are sent there.")),
			mcp.WithObject("tables", mcp.Description("Optional. At most 16 grants: <workflow_table record name> -> \"read\" or \"write\" (write includes read). A table step reaches a shared table as \"table\": \"shared.<name>\".")),
			mcp.WithArray("ai_agents", mcp.WithStringItems(), mcp.Description("Optional. 1 to 16 distinct AI agent names its ai.ask steps may use. Set together with ai_max_budget_usd and ai_max_steps, or none of them.")),
			mcp.WithNumber("ai_max_budget_usd", mcp.Description("Optional. More than 0 and at most 100: the spend cap of one ai.ask step.")),
			mcp.WithNumber("ai_max_steps", mcp.Description("Optional. 1 to 16: the most ai.ask steps one run may take.")),
			mcp.WithArray("private_actions", mcp.WithStringItems(), mcp.Description("Optional. 1 to 16 distinct private action names its signal steps may wait on, answered only by the customer's dedicated local runner.")),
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
		if revs := storedRevisions(data); len(revs) > 0 {
			digests := make([]string, 0, len(revs))
			for _, r := range revs {
				digests = append(digests, digest(r))
			}
			out["revisions"] = digests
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
	revs := storedRevisions(rec.Data)
	listed := revisionSummary(revs)
	for i, r := range revs {
		listed[i]["source"] = r
	}
	out["revisions"] = listed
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
// revision and returns that revision (nil when the record does not exist). The
// etag also travels with the write for verification in Hive.
func guardReplace(org *lc.Organization, hiveName, name, etag string) (*lc.HiveData, error) {
	rec, err := hive.NewClient(org).Get(lc.HiveArgs{HiveName: hiveName, PartitionKey: org.GetOID(), Key: name})
	var rest lc.RESTError
	switch {
	case errors.As(err, &rest) && (rest.StatusCode() == http.StatusBadRequest || rest.StatusCode() == http.StatusNotFound) && hive.IsRecordNotFound(err):
		if etag != "" {
			return nil, fmt.Errorf("%s record %q was deleted since you read it; no replacement was written", hiveName, name)
		}
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("cannot verify %s record %q, so nothing was written", hiveName, name)
	case etag == "":
		return nil, fmt.Errorf("%s record %q already exists: read it first and pass its etag to replace it", hiveName, name)
	case rec == nil || rec.SysMtd.Etag != etag:
		return nil, fmt.Errorf("%s record %q changed since you read it; read it again", hiveName, name)
	}
	return rec, nil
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
	if err := checkNoCredentials(source); err != nil {
		return fail(err)
	}
	if err := checkSourceLaunch(source); err != nil {
		return fail(err)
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
	existing, err := guardReplace(org, workflowHive, name, etag)
	if err != nil {
		return fail(err)
	}
	data := lc.Dict{"source": source}
	out := map[string]interface{}{
		"name":         name,
		"sha256":       digest(source),
		"source_bytes": len(source),
		"replaced":     existing != nil,
		"note":         "Stored only. It runs once its workflow_policy record pins this sha256; no policy was written or changed.",
	}
	if existing != nil {
		// A replace keeps the earlier sources as revisions, so the source the policy approves keeps running while
		// this one waits for review. The list is always written explicitly, which makes Hive refuse a write that
		// would drop the approved source.
		approved, approvedKnown := approvedDigest(org, name)
		previous, _ := existing.Data["source"].(string)
		revs, evicted, err := keepRevisions(source, append([]string{previous}, storedRevisions(existing.Data)...), approved, approvedKnown)
		if err != nil {
			return fail(err)
		}
		data["revisions"] = revs
		out["revisions"] = revisionSummary(revs)
		if len(evicted) > 0 {
			out["evicted_revisions"] = evicted
		}
		describeApproval(out, approved, approvedKnown, source, revs)
	}
	warning, err := hive.SetRecord(org, hive.RecordWrite{
		HiveName:  workflowHive,
		Key:       name,
		Data:      data,
		Overrides: overrides,
		ETag:      writeETag(etag),
	})
	if err != nil {
		return fail(fmt.Errorf("failed to store workflow %q: %w", name, err))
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
	data, err := parsePolicy(args)
	if err != nil {
		return fail(err)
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
	existing, err := guardReplace(org, policyHive, name, etag)
	if err != nil {
		return fail(err)
	}
	var old map[string]interface{}
	if existing != nil {
		old = existing.Data
	}
	grants, revokes := policyChanges(old, data)
	wasEnabled := existing != nil && existing.UsrMtd.Enabled
	enabled := existing == nil || wasEnabled
	if overrides.Enabled != nil {
		enabled = *overrides.Enabled
	}
	if enabled && !wasEnabled {
		grants = append(grants, "policy enabled")
	} else if !enabled && wasEnabled {
		revokes = append(revokes, "policy disabled")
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
	sum := data["sha256"].(string)
	out := map[string]interface{}{"name": name, "policy": data, "replaced": existing != nil, "grants": grants, "revokes": revokes}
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
		matchesRevision := false
		for _, r := range storedRevisions(rec.Data) {
			if digest(r) == sum {
				matchesRevision = true
			}
		}
		out["matches_revision"] = matchesRevision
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
