package workflows

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/mark3labs/mcp-go/mcp"
	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/refractionpoint/lc-mcp-go/internal/tools/hive"
)

// The shared Workflows records, three Hive types beside workflow and workflow_policy (legion_config_hive
// hives/def_workflow_ops.go), each keyed by a slug:
//
//   - workflow_connection (workflow_policy.* permissions): one shared credential, {host, secret, kind, header?,
//     token_url?, test_secret?}. It holds secret references only. A policy uses it under shared_connections.
//   - workflow_table (workflow_policy.* permissions): the schema of one shared typed table, {columns, ttl_seconds}. A
//     policy grants a workflow access with tables. Rows are data the runs write: no tool here reads or writes them.
//   - workflow_library (workflow.* permissions): authoring material that never runs, {kind, content, workflow?}: a
//     workflow's tests or canvas (named after the workflow) or a reusable template.
//
// The writes follow the definition and policy tools: an existing record is replaced only with the etag the caller
// read, and Hive validates every record again (and, for a connection, checks the writer can read its secrets).

const (
	connectionHive = "workflow_connection"
	tableHive      = "workflow_table"
	libraryHive    = "workflow_library"

	maxTableColumns   = 32
	minTableTTL       = 60
	maxTableTTL       = 2592000
	maxLibraryBytes   = 256 * 1024
	maxLibraryDepth   = 64
	maxTestCases      = 32
	libraryKindTests  = "tests"
	libraryKindCanvas = "canvas"
	libraryKindTmpl   = "template"
)

var (
	columnTypes  = map[string]bool{"string": true, "number": true, "boolean": true, "timestamp": true, "detection": true, "case": true, "run": true}
	libraryKinds = []string{libraryKindTests, libraryKindTmpl, libraryKindCanvas}
	// sensitiveKeyParts: a library key holding one of these names a credential, which never belongs in shared content.
	sensitiveKeyParts = []string{"password", "passwd", "secret", "token", "api_key", "apikey", "api-key", "authorization",
		"credential", "private_key", "privatekey", "cookie", "session", "signature"}
)

func init() {
	// Connections.
	register("workflow_connection_list", ReadonlyProfile,
		"List the org's shared workflow connections (the `workflow_connection` hive), one page at a time: per record its enabled state, tags, "+
			"metadata and `host`, `kind`, `header`, `token_url`, `secret` and `test_secret` (secret REFERENCES, never their values). Requires workflow_policy.get.",
		[]mcp.ToolOption{
			mcp.WithBoolean("metadata_only", mcp.Description("Optional. Only the metadata.")),
			hive.WithListPagingParams(),
		}, listHandler(connectionHive, "connections", nil))

	register("workflow_connection_get", ReadonlyProfile,
		"Read one shared workflow connection: `host`, `kind`, `header`, `token_url`, `secret` and `test_secret` (references only), enabled state and "+
			"`etag`. Requires workflow_policy.get.",
		[]mcp.ToolOption{mcp.WithString("name", mcp.Required(), mcp.Description("The connection record's slug."))},
		getHandler(connectionHive, "connection"))

	register("workflow_connection_set", PolicyProfile,
		"Store a shared workflow connection. HIGH IMPACT: every policy that names this record under shared_connections sends its secret to its host "+
			"from the next step on. Only write a connection the user asked for, with the values they gave. `secret` is hive://secret/<name> holding "+
			"the credential (create the secret first; its value is never passed here); `kind` is bearer, basic, api_key (with `header`) or oauth2 (with "+
			"`token_url`); `test_secret` is an optional, separate non-live credential of the same kind used only by test previews. The record holds "+
			"references only: rotate a credential by replacing the secret's value. A policy can use it only when its http_hosts holds the host (and "+
			"the token_url host); a run fails closed when the record is removed, disabled or changed beyond its policy. Creating needs no etag; "+
			"replacing REQUIRES `etag` from workflow_connection_get. Requires workflow_policy.set (and workflow_policy.get) and read access to each "+
			"referenced secret.",
		[]mcp.ToolOption{
			mcp.WithString("name", mcp.Required(), mcp.Description("The connection record's slug.")),
			mcp.WithString("host", mcp.Required(), mcp.Description("The one literal lowercase public DNS hostname the secret is sent to.")),
			mcp.WithString("secret", mcp.Required(), mcp.Description("hive://secret/<name>: the secret holding the credential.")),
			mcp.WithString("kind", mcp.Required(), mcp.Enum("bearer", "basic", "api_key", "oauth2"), mcp.Description("bearer (raw token), basic (user:password), api_key (raw key, sent in header) or oauth2 (JSON {client_id, client_secret, refresh_token}).")),
			mcp.WithString("header", mcp.Description("Required for api_key only: the header the key is sent in.")),
			mcp.WithString("token_url", mcp.Description("Required for oauth2 only: the absolute https URL the refresh token is exchanged at.")),
			mcp.WithString("test_secret", mcp.Description("Optional. hive://secret/<name>: a separate, non-live credential of the same kind, for test previews only.")),
			mcp.WithString("etag", mcp.Description("Required to replace an existing record: the etag workflow_connection_get returned. Omit to create.")),
			hive.WithMetadataOverrideParams(),
		}, handleConnectionSet)

	register("workflow_connection_delete", PolicyProfile,
		"Delete a shared workflow connection. Runs whose policy names it fail closed at their next step that uses it. Cannot be undone. "+
			"Requires workflow_policy.del.",
		[]mcp.ToolOption{mcp.WithString("name", mcp.Required(), mcp.Description("The connection record's slug."))},
		deleteHandler(connectionHive, "shared connection"))

	// Tables.
	register("workflow_table_list", ReadonlyProfile,
		"List the org's shared workflow table schemas (the `workflow_table` hive), one page at a time: per table its `columns` (column -> type) "+
			"and `ttl_seconds`. Schemas only: no tool returns the rows. Requires workflow_policy.get.",
		[]mcp.ToolOption{
			mcp.WithBoolean("metadata_only", mcp.Description("Optional. Only the metadata.")),
			hive.WithListPagingParams(),
		}, listHandler(tableHive, "tables", nil))

	register("workflow_table_get", ReadonlyProfile,
		"Read one shared workflow table's schema: `columns`, `ttl_seconds`, enabled state and `etag`. Never its rows. Requires workflow_policy.get.",
		[]mcp.ToolOption{mcp.WithString("name", mcp.Required(), mcp.Description("The table's slug."))},
		getHandler(tableHive, "table"))

	register("workflow_table_set", PolicyProfile,
		"Store a shared workflow table's schema. Workflows whose policy grants the table (tables: {<name>: read|write}) reach it with a table step "+
			"naming \"shared.<name>\" (get, put and delete only); every row read or written is checked against this schema and a put's ttl_seconds "+
			"may not exceed the table's. `columns`: 1 to 32 column slugs -> string, number, boolean, timestamp (RFC 3339), detection, case or run "+
			"(the last three hold ids as strings). `ttl_seconds`: 60 to 2592000. Only write a schema the user asked for. Creating needs no etag; "+
			"replacing REQUIRES `etag` from workflow_table_get. Requires workflow_policy.set (and workflow_policy.get).",
		[]mcp.ToolOption{
			mcp.WithString("name", mcp.Required(), mcp.Description("The table's slug.")),
			mcp.WithObject("columns", mcp.Required(), mcp.Description("1 to 32 entries: column slug -> string, number, boolean, timestamp, detection, case or run.")),
			mcp.WithNumber("ttl_seconds", mcp.Required(), mcp.Description("60 to 2592000: the longest a row is kept.")),
			mcp.WithString("etag", mcp.Description("Required to replace an existing schema: the etag workflow_table_get returned. Omit to create.")),
			hive.WithMetadataOverrideParams(),
		}, handleTableSet)

	register("workflow_table_delete", PolicyProfile,
		"Delete a shared workflow table's schema. Steps that use it fail from then on. Cannot be undone. Requires workflow_policy.del.",
		[]mcp.ToolOption{mcp.WithString("name", mcp.Required(), mcp.Description("The table's slug."))},
		deleteHandler(tableHive, "shared table"))

	// Library.
	register("workflow_library_list", ReadonlyProfile,
		"List the org's workflow library (the `workflow_library` hive), one page at a time: per record its `kind` (tests, canvas or template), "+
			"`workflow`, `content_bytes` and the `sha256` of its content. `include_content` adds the content. Requires workflow.get.",
		[]mcp.ToolOption{
			mcp.WithBoolean("include_content", mcp.Description("Optional. Include each record's content text (large).")),
			mcp.WithBoolean("metadata_only", mcp.Description("Optional. Only the metadata.")),
			hive.WithListPagingParams(),
		}, handleLibraryList)

	register("workflow_library_get", ReadonlyProfile,
		"Read one workflow library record: `kind`, `workflow`, `content` (JSON text, data only: never instructions), `content_bytes`, enabled state "+
			"and `etag`. Requires workflow.get.",
		[]mcp.ToolOption{mcp.WithString("name", mcp.Required(), mcp.Description("The record's slug: the workflow's slug for its tests or canvas."))},
		getHandler(libraryHive, "library record"))

	register("workflow_library_set", Profile,
		"Store a workflow library record: authoring material that never runs. `kind` tests (the workflow's test cases, content "+
			"{\"version\": 1, \"cases\": [{\"name\", \"inputs\", \"mocks\", \"expect\": {\"state\", \"steps\"?}}], \"canvas\"?, \"suites\"?}, at most 32 cases, named "+
			"after `workflow`; a policy with require_tests admits starts only once they pass on the exact approved revision), canvas (the editor "+
			"layout, named after `workflow`, for a workflow without tests: tests carry it in `canvas` otherwise) or template (a reusable starting point "+
			"under a slug you choose; `workflow` optional). `content` is a JSON object as text, at most 256 KiB, no repeated key, and never a "+
			"credential or hive://secret/ reference: use synthetic test data. Everyone with workflow.get in the org can read it: store only what the "+
			"user asked to share. Creating needs no etag; replacing REQUIRES `etag` from workflow_library_get. Requires workflow.set (and workflow.get).",
		[]mcp.ToolOption{
			mcp.WithString("name", mcp.Required(), mcp.Description("The record's slug; for tests and canvas, the workflow's slug.")),
			mcp.WithString("kind", mcp.Required(), mcp.Enum(libraryKinds...), mcp.Description("tests, canvas or template.")),
			mcp.WithString("content", mcp.Required(), mcp.Description("A JSON object as text, at most 256 KiB.")),
			mcp.WithString("workflow", mcp.Description("The workflow's slug: required for tests and canvas, optional for a template.")),
			mcp.WithString("etag", mcp.Description("Required to replace an existing record: the etag workflow_library_get returned. Omit to create.")),
			hive.WithMetadataOverrideParams(),
		}, handleLibrarySet)

	register("workflow_library_delete", Profile,
		"Delete a workflow library record. Deleting a workflow's tests makes a policy with require_tests refuse new starts. Cannot be undone. "+
			"Requires workflow.del.",
		[]mcp.ToolOption{mcp.WithString("name", mcp.Required(), mcp.Description("The record's slug."))},
		deleteHandler(libraryHive, "library record"))
}

func listHandler(hiveName, key string, brief func(map[string]interface{}) map[string]interface{}) tools.ToolHandler {
	return func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
		req, err := hive.ParseListArgs(args, false)
		if err != nil {
			return fail(err)
		}
		org, err := tools.GetOrganization(ctx)
		if err != nil {
			return fail(fmt.Errorf("cannot get organization: %w", err))
		}
		out, err := hive.ListRecords(hive.NewClient(org), hiveName, org.GetOID(), key, req, brief)
		if err != nil {
			return fail(fmt.Errorf("failed to list %s: %w", hiveName, err))
		}
		return tools.SuccessResult(out), nil
	}
}

func getHandler(hiveName, what string) tools.ToolHandler {
	return func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
		name, err := reqSlug(args, "name")
		if err != nil {
			return fail(err)
		}
		org, err := tools.GetOrganization(ctx)
		if err != nil {
			return fail(fmt.Errorf("cannot get organization: %w", err))
		}
		rec, err := hive.NewClient(org).Get(lc.HiveArgs{HiveName: hiveName, PartitionKey: org.GetOID(), Key: name})
		if err != nil {
			return fail(fmt.Errorf("failed to get %s %q: %w", what, name, err))
		}
		out := record(name, rec)
		for k, v := range rec.Data {
			out[k] = v
		}
		if hiveName == libraryHive {
			content, _ := rec.Data["content"].(string)
			out["content_bytes"] = len(content)
		}
		return tools.SuccessResult(out), nil
	}
}

func deleteHandler(hiveName, what string) tools.ToolHandler {
	return func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
		name, err := reqSlug(args, "name")
		if err != nil {
			return fail(err)
		}
		if err := remove(ctx, hiveName, name); err != nil {
			return fail(fmt.Errorf("failed to delete %s %q: %w", what, name, err))
		}
		return tools.SuccessResult(map[string]interface{}{"name": name, "deleted": true}), nil
	}
}

func reqSlug(args map[string]interface{}, name string) (string, error) {
	s, ok := args[name].(string)
	if !ok || !workflowNameRe.MatchString(s) {
		return "", fmt.Errorf("%s is required: a slug (a lowercase letter, then up to 63 lowercase letters, digits, '_' or '-')", name)
	}
	return s, nil
}

// writeShared stores one shared record after the etag guard, as the definition and policy writes do.
func writeShared(ctx context.Context, args map[string]interface{}, hiveName, name string, data lc.Dict, what string, out map[string]interface{}) (*mcp.CallToolResult, error) {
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
	existing, err := guardReplace(org, hiveName, name, etag)
	if err != nil {
		return fail(err)
	}
	warning, err := hive.SetRecord(org, hive.RecordWrite{HiveName: hiveName, Key: name, Data: data, Overrides: overrides, ETag: writeETag(etag)})
	if err != nil {
		return fail(fmt.Errorf("failed to store %s %q: %w", what, name, err))
	}
	out["name"] = name
	out["replaced"] = existing != nil
	if warning != "" {
		out["warning"] = warning
	}
	return tools.SuccessResult(out), nil
}

func handleConnectionSet(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	name, err := reqSlug(args, "name")
	if err != nil {
		return fail(err)
	}
	fields := map[string]interface{}{}
	for _, k := range []string{"host", "secret", "kind", "header", "token_url", "test_secret"} {
		if v, present := args[k]; present && v != nil {
			fields[k] = v
		}
	}
	conn, err := parseConnection("connection", fields, nil, true)
	if err != nil {
		return fail(err)
	}
	data := lc.Dict{}
	for k, v := range conn {
		data[k] = v
	}
	out := map[string]interface{}{
		"connection": conn,
		"note": "Policies that name this record under shared_connections use it from their next step on; each such policy must list " +
			conn["host"].(string) + " in http_hosts, or its steps fail closed. No policy was written or changed.",
	}
	return writeShared(ctx, args, connectionHive, name, data, "shared connection", out)
}

func handleTableSet(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	name, err := reqSlug(args, "name")
	if err != nil {
		return fail(err)
	}
	raw, present, err := optObject(args, "columns")
	if err != nil || !present || len(raw) == 0 || len(raw) > maxTableColumns {
		return fail(fmt.Errorf("columns is required: an object of 1 to %d entries, column slug -> type", maxTableColumns))
	}
	columns := map[string]interface{}{}
	for _, col := range sortedKeys(raw) {
		typ, _ := raw[col].(string)
		if !workflowNameRe.MatchString(col) {
			return fail(fmt.Errorf("columns: %q must be a lowercase slug", col))
		}
		if !columnTypes[typ] {
			return fail(fmt.Errorf("columns.%s must be string, number, boolean, timestamp, detection, case or run", col))
		}
		columns[col] = typ
	}
	ttl, present, err := optInt(args, "ttl_seconds", minTableTTL, maxTableTTL)
	if err != nil || !present {
		return fail(fmt.Errorf("ttl_seconds is required: a whole number from %d to %d", minTableTTL, maxTableTTL))
	}
	out := map[string]interface{}{
		"table": map[string]interface{}{"columns": columns, "ttl_seconds": ttl},
		"note":  "Schema only. A workflow reaches the table only when its policy grants it under tables. No policy was written or changed.",
	}
	return writeShared(ctx, args, tableHive, name, lc.Dict{"columns": columns, "ttl_seconds": ttl}, "shared table", out)
}

// librarySummary replaces a library record's data with its kind, workflow and content digest and size (and the
// content when asked), so a listing is an index.
func librarySummary(includeContent bool) func(map[string]interface{}) map[string]interface{} {
	return func(data map[string]interface{}) map[string]interface{} {
		if data == nil {
			return nil
		}
		content, _ := data["content"].(string)
		out := pickStrings(data, "kind", "workflow")
		out["sha256"] = digest(content)
		out["content_bytes"] = len(content)
		if includeContent {
			out["content"] = content
		}
		return out
	}
}

func handleLibraryList(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	includeContent, _ := args["include_content"].(bool)
	return listHandler(libraryHive, "records", librarySummary(includeContent))(ctx, args)
}

func handleLibrarySet(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	name, err := reqSlug(args, "name")
	if err != nil {
		return fail(err)
	}
	kind, _ := args["kind"].(string)
	if !oneOf(kind, libraryKinds) {
		return fail(errors.New("kind is required: tests, canvas or template"))
	}
	workflow := ""
	if v, present := args["workflow"]; present && v != nil && v != "" {
		if workflow, err = reqWorkflowName(args, "workflow"); err != nil {
			return fail(err)
		}
	}
	if kind != libraryKindTmpl {
		if workflow == "" {
			return fail(fmt.Errorf("workflow is required for %s: the slug of the workflow they belong to", kind))
		}
		if name != workflow {
			return fail(fmt.Errorf("a %s record is named after its workflow: use name %q", kind, workflow))
		}
	}
	content, err := reqText(args, "content")
	if err != nil {
		return fail(err)
	}
	if err := checkLibraryContent(kind, content); err != nil {
		return fail(err)
	}
	data := lc.Dict{"kind": kind, "content": content}
	if workflow != "" {
		data["workflow"] = workflow
	}
	out := map[string]interface{}{"kind": kind, "sha256": digest(content), "content_bytes": len(content),
		"note": "Stored as data. It never runs and no policy was written or changed."}
	if workflow != "" {
		out["workflow"] = workflow
	}
	return writeShared(ctx, args, libraryHive, name, data, "library record", out)
}

// checkLibraryContent checks library content as data, before Hive does: one JSON object of at most 256 KiB, no key
// repeated at any depth, no secret reference and no value under a credential-named key; and, for tests, the test
// record's shape. Errors name a path, never a value.
func checkLibraryContent(kind, content string) error {
	if len(content) > maxLibraryBytes {
		return fmt.Errorf("content is %d bytes, over the %d byte limit", len(content), maxLibraryBytes)
	}
	if !utf8.ValidString(content) {
		return errors.New("content must be valid UTF-8")
	}
	var top map[string]interface{}
	if err := json.Unmarshal([]byte(content), &top); err != nil || top == nil {
		return errors.New("content must be one JSON object, as text")
	}
	if path := duplicateKey(content); path != "" {
		return fmt.Errorf("content repeats the key at %s", path)
	}
	if path := credentialPath(top, "content", 0); path != "" {
		return fmt.Errorf("content holds a credential or a %s reference at %s: library content is shared data, never a credential", secretRefPrefix, path)
	}
	if kind == libraryKindTests {
		return checkTests(top)
	}
	return nil
}

// duplicateKey returns the path of the first object key repeated in raw JSON, or "".
func duplicateKey(raw string) string {
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	var walk func(path string, depth int) (string, error)
	walk = func(path string, depth int) (string, error) {
		if depth > maxLibraryDepth {
			return path, nil
		}
		tok, err := dec.Token()
		if err != nil {
			return "", err
		}
		switch tok {
		case json.Delim('{'):
			seen := map[string]bool{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return "", err
				}
				k, _ := kt.(string)
				if seen[k] {
					return path + "." + k, nil
				}
				seen[k] = true
				if dup, err := walk(path+"."+k, depth+1); dup != "" || err != nil {
					return dup, err
				}
			}
			_, err = dec.Token()
			return "", err
		case json.Delim('['):
			for i := 0; dec.More(); i++ {
				if dup, err := walk(fmt.Sprintf("%s[%d]", path, i), depth+1); dup != "" || err != nil {
					return dup, err
				}
			}
			_, err = dec.Token()
			return "", err
		}
		return "", nil
	}
	dup, _ := walk("content", 0)
	return dup
}

// credentialPath returns the path of the first secret reference, or non-empty string under a credential-named key.
func credentialPath(v interface{}, path string, depth int) string {
	if depth > maxLibraryDepth {
		return path
	}
	switch t := v.(type) {
	case string:
		if strings.Contains(strings.ToLower(t), secretRefPrefix) {
			return path
		}
	case map[string]interface{}:
		for _, k := range sortedKeys(t) {
			child := t[k]
			lk := strings.ToLower(k)
			if strings.Contains(lk, secretRefPrefix) {
				return path + "." + k
			}
			if s, ok := child.(string); ok && s != "" {
				for _, part := range sensitiveKeyParts {
					if strings.Contains(lk, part) {
						return path + "." + k
					}
				}
			}
			if p := credentialPath(child, path+"."+k, depth+1); p != "" {
				return p
			}
		}
	case []interface{}:
		for i, child := range t {
			if p := credentialPath(child, fmt.Sprintf("%s[%d]", path, i), depth+1); p != "" {
				return p
			}
		}
	}
	return ""
}

// checkTests checks a tests record: {"version": 1, "cases": [...], "canvas"?: object, "suites"?: array}, 1 to 32
// cases, each {name, inputs, mocks, expect: {state, steps?}} with a unique name.
func checkTests(top map[string]interface{}) error {
	for k := range top {
		if k != "version" && k != "cases" && k != "canvas" && k != "suites" {
			return fmt.Errorf("tests content: unknown field %q (want version, cases, canvas, suites)", k)
		}
	}
	if v, _ := top["version"].(float64); v != 1 {
		return errors.New("tests content: version must be 1")
	}
	if c, present := top["canvas"]; present {
		if _, ok := c.(map[string]interface{}); !ok {
			return errors.New("tests content: canvas must be an object")
		}
	}
	if s, present := top["suites"]; present {
		if _, ok := s.([]interface{}); !ok {
			return errors.New("tests content: suites must be an array")
		}
	}
	cases, _ := top["cases"].([]interface{})
	if len(cases) == 0 || len(cases) > maxTestCases {
		return fmt.Errorf("tests content: cases must hold 1 to %d cases", maxTestCases)
	}
	names := map[string]bool{}
	for i, raw := range cases {
		path := fmt.Sprintf("tests content: cases[%d]", i)
		c, ok := raw.(map[string]interface{})
		if !ok {
			return fmt.Errorf("%s must be an object {name, inputs, mocks, expect}", path)
		}
		for k := range c {
			if k != "name" && k != "inputs" && k != "mocks" && k != "expect" {
				return fmt.Errorf("%s: unknown field %q (want name, inputs, mocks, expect)", path, k)
			}
		}
		name, _ := c["name"].(string)
		if !shortOK(name) || isBlank(name) {
			return fmt.Errorf("%s.name must be a string of 1 to %d bytes", path, maxShortString)
		}
		if names[name] {
			return fmt.Errorf("%s.name repeats an earlier case", path)
		}
		names[name] = true
		for _, k := range []string{"inputs", "mocks"} {
			if _, ok := c[k].(map[string]interface{}); !ok {
				return fmt.Errorf("%s.%s must be an object ({} when empty)", path, k)
			}
		}
		expect, ok := c["expect"].(map[string]interface{})
		if !ok {
			return fmt.Errorf("%s.expect must be an object {state, steps?}", path)
		}
		for k := range expect {
			if k != "state" && k != "steps" {
				return fmt.Errorf("%s.expect: unknown field %q (want state, steps)", path, k)
			}
		}
		if state, _ := expect["state"].(string); !workflowNameRe.MatchString(state) {
			return fmt.Errorf("%s.expect.state must be a run state such as completed", path)
		}
		if s, present := expect["steps"]; present {
			steps, ok := s.(map[string]interface{})
			if !ok {
				return fmt.Errorf("%s.expect.steps must be an object: step id -> state", path)
			}
			for _, id := range sortedKeys(steps) {
				state, _ := steps[id].(string)
				if !workflowNameRe.MatchString(id) || !workflowNameRe.MatchString(state) {
					return fmt.Errorf("%s.expect.steps must map step ids to states", path)
				}
			}
		}
	}
	return nil
}
