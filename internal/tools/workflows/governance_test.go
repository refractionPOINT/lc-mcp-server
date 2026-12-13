package workflows

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const runHex = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// governedPolicy is a policy using every governance field, as a caller passes it.
func governedPolicy() map[string]any {
	return map[string]any{
		"name": "inventory", "sha256": sum(source), "allow_manual": true,
		"http_hosts":          []any{"tickets.example.org"},
		"inspect_seconds":     float64(3600),
		"inspect_fields":      []any{"look.hostname", "input.sid", "look.tags.0"},
		"shared_connections":  map[string]any{"tickets": "ticketing"},
		"require_review":      true,
		"require_tests":       true,
		"owner":               "SOC automation team",
		"max_active":          float64(10),
		"max_starts_per_hour": float64(100),
		"paused":              false,
		"monitor":             map[string]any{"failures": true, "silence_seconds": float64(3600), "channel": "soc-alerts"},
		"tables":              map[string]any{"seen": "write", "owners": "read"},
		"ai_agents":           []any{"triage"},
		"ai_max_budget_usd":   2.5,
		"ai_max_steps":        float64(3),
		"private_actions":     []any{"lookup-asset"},
	}
}

func TestEveryNewToolKeepsTheProfileSplit(t *testing.T) {
	in := func(profile, tool string) bool {
		for _, name := range tools.ProfileDefinitions[profile] {
			if name == tool {
				return true
			}
		}
		return false
	}
	// Shared credentials and table schemas are policy authority: only the policy profile writes them.
	for _, tool := range []string{"workflow_connection_set", "workflow_connection_delete", "workflow_table_set", "workflow_table_delete"} {
		assert.True(t, in(PolicyProfile, tool), tool)
		assert.False(t, in(Profile, tool), tool)
		assert.False(t, in(ReadonlyProfile, tool), tool)
		assert.False(t, in(ApprovalProfile, tool), tool)
		a, _ := tools.AnnotationFor(tool)
		assert.Equal(t, "Sensitive write", a.MuseClass(), tool)
	}
	// The library is authoring material: the authoring profile writes it, the policy profile only reads tests.
	for _, tool := range []string{"workflow_library_set", "workflow_library_delete"} {
		assert.True(t, in(Profile, tool), tool)
		assert.False(t, in(PolicyProfile, tool), tool)
		assert.False(t, in(ReadonlyProfile, tool), tool)
	}
	// Reconciling an unknown write is a run operation like recovery; never an approver or policy tool.
	assert.True(t, in(Profile, "workflow_reconcile_run"))
	assert.False(t, in(PolicyProfile, "workflow_reconcile_run"))
	assert.False(t, in(ApprovalProfile, "workflow_reconcile_run"))
	for _, tool := range []string{"workflow_list_monitors", "workflow_connection_list", "workflow_connection_get", "workflow_table_list",
		"workflow_table_get", "workflow_library_list", "workflow_library_get"} {
		assert.True(t, in(ReadonlyProfile, tool), tool)
		a, _ := tools.AnnotationFor(tool)
		assert.True(t, a.ReadOnly, tool)
	}
	reg, _ := tools.GetTool("workflow_reconcile_run")
	assert.Contains(t, reg.Description, "HIGH IMPACT")
	assert.Contains(t, reg.Description, "never guess")
	reg, _ = tools.GetTool("workflow_connection_set")
	assert.Contains(t, reg.Description, "HIGH IMPACT")
}

// Live run, preview and table values have no tool: no code in this package calls those routes.
func TestNoToolReachesLiveRunPreviewOrRecordValues(t *testing.T) {
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(f)
		require.NoError(t, err)
		for _, route := range []string{`/inspect"`, `"preview"`, `"records/search"`, `"records/change"`, `/answer"`} {
			assert.NotContains(t, string(raw), route, "%s calls %s", f, route)
		}
	}
	for _, name := range tools.GetAllRegisteredToolNames() {
		if !strings.HasPrefix(name, "workflow_") {
			continue
		}
		assert.NotContains(t, name, "inspect", name)
		assert.NotContains(t, name, "preview", name)
		assert.NotContains(t, name, "record", name)
		assert.NotContains(t, name, "answer", name)
	}
}

func TestPolicyGovernanceRoundTripAndGrants(t *testing.T) {
	g := newGateway(t)
	g.seed(workflowHive, "inventory", map[string]any{"source": source}, "w1")

	res, out := run(t, "workflow_policy_set", governedPolicy())
	require.False(t, res.IsError, text(res))
	_, _, writes := g.snapshot()
	require.Len(t, writes, 1)
	want := map[string]any{
		"sha256": sum(source), "allow_manual": true, "http_hosts": []any{"tickets.example.org"},
		"inspect_seconds": float64(3600), "inspect_fields": []any{"look.hostname", "input.sid", "look.tags.0"},
		"shared_connections": map[string]any{"tickets": "ticketing"}, "require_review": true, "require_tests": true,
		"owner": "SOC automation team", "max_active": float64(10), "max_starts_per_hour": float64(100),
		"monitor": map[string]any{"failures": true, "silence_seconds": float64(3600), "channel": "soc-alerts"},
		"tables":  map[string]any{"seen": "write", "owners": "read"}, "ai_agents": []any{"triage"},
		"ai_max_budget_usd": 2.5, "ai_max_steps": float64(3), "private_actions": []any{"lookup-asset"},
	}
	assert.Equal(t, want, writes[0].data, "written exactly as given, paused=false omitted")
	grants := strings.Join(toStrings(out["grants"]), "\n")
	for _, g := range []string{"inspection on", "inspect_fields: exposes look.hostname", "shared connection tickets: uses the workflow_connection record ticketing",
		"monitor: sends alerts to the notification channel soc-alerts", "table seen: write access", "table owners: read access",
		"ai_agents: adds triage", "ai_max_budget_usd raised to 2.5", "ai_max_steps raised to 3", "private_actions: adds lookup-asset"} {
		assert.Contains(t, grants, g)
	}
	revokes := strings.Join(toStrings(out["revokes"]), "\n")
	for _, r := range []string{"require_review: new starts need", "require_tests: new starts need", "max_active limited to 10", "max_starts_per_hour limited to 100"} {
		assert.Contains(t, revokes, r)
	}

	// A replacement that restates less drops gates and limits: those are grants the person must see.
	etag := g.records[policyHive+"/inventory"]["sys_mtd"].(map[string]any)["etag"].(string)
	res, out = run(t, "workflow_policy_set", map[string]any{
		"name": "inventory", "sha256": sum(source), "allow_manual": true, "http_hosts": []any{"tickets.example.org"},
		"tables": map[string]any{"seen": "read"}, "max_active": float64(20), "etag": etag,
	})
	require.False(t, res.IsError, text(res))
	grants = strings.Join(toStrings(out["grants"]), "\n")
	for _, g := range []string{"require_review turned off", "require_tests turned off", "max_active raised to 20", "max_starts_per_hour removed: no limit"} {
		assert.Contains(t, grants, g)
	}
	revokes = strings.Join(toStrings(out["revokes"]), "\n")
	for _, r := range []string{"inspection turned off", "inspect_fields: hides input.sid", "shared connection tickets removed", "table seen: read access only",
		"table owners access removed", "ai_agents: removes triage", "ai_max_budget_usd removed", "private_actions: removes lookup-asset",
		"monitor: no longer sends alerts to soc-alerts"} {
		assert.Contains(t, revokes, r)
	}
	_, _, writes = g.snapshot()
	require.Len(t, writes, 2)
	assert.NotContains(t, writes[1].data, "require_review")

	// Pausing is a revoke, resuming a grant.
	etag = g.records[policyHive+"/inventory"]["sys_mtd"].(map[string]any)["etag"].(string)
	_, out = run(t, "workflow_policy_set", map[string]any{"name": "inventory", "sha256": sum(source), "paused": true, "etag": etag})
	assert.Contains(t, toStrings(out["revokes"]), "paused: new starts are refused")
	etag = g.records[policyHive+"/inventory"]["sys_mtd"].(map[string]any)["etag"].(string)
	_, out = run(t, "workflow_policy_set", map[string]any{"name": "inventory", "sha256": sum(source), "etag": etag})
	assert.Contains(t, toStrings(out["grants"]), "resumed: new starts are admitted again")
}

func TestPolicyGovernanceShapeErrorsWriteNothing(t *testing.T) {
	g := newGateway(t)
	with := func(k string, v any) map[string]any {
		p := governedPolicy()
		if v == nil {
			delete(p, k)
		} else {
			p[k] = v
		}
		return p
	}
	sixteen := map[string]any{}
	for _, c := range "abcdefghijklmnopq" {
		sixteen["c"+string(c)] = "conn"
	}
	for name, args := range map[string]map[string]any{
		"inspection without fields":       with("inspect_fields", nil),
		"fields without inspection":       with("inspect_seconds", nil),
		"inspection too short":            with("inspect_seconds", float64(59)),
		"inspection too long":             with("inspect_seconds", float64(604801)),
		"inspection not whole":            with("inspect_seconds", 60.5),
		"path with one part":              with("inspect_fields", []any{"look"}),
		"path with a non-canonical index": with("inspect_fields", []any{"look.items.01"}),
		"path starting with an index":     with("inspect_fields", []any{"0.items"}),
		"path repeated":                   with("inspect_fields", []any{"look.a", "look.a"}),
		"path too deep":                   with("inspect_fields", []any{"a" + strings.Repeat(".b", 16)}),
		"alias reuses a connection": func() map[string]any {
			p := governedPolicy()
			p["connections"] = map[string]any{"tickets": map[string]any{"host": "tickets.example.org", "secret": "hive://secret/t", "kind": "bearer"}}
			return p
		}(),
		"over 16 connections":       with("shared_connections", sixteen),
		"alias not a slug":          with("shared_connections", map[string]any{"Tickets": "ticketing"}),
		"target not a slug":         with("shared_connections", map[string]any{"tickets": "hive://secret/x"}),
		"owner with a control char": with("owner", "team\u0007"),
		"owner too long":            with("owner", strings.Repeat("o", 129)),
		"max_active over":           with("max_active", float64(1001)),
		"starts per hour over":      with("max_starts_per_hour", float64(10001)),
		"paused not bool":           with("paused", "yes"),
		"empty monitor":             with("monitor", map[string]any{"channel": "soc"}),
		"monitor unknown field":     with("monitor", map[string]any{"failures": true, "webhook": "https://x.example.org"}),
		"monitor silence too short": with("monitor", map[string]any{"silence_seconds": float64(299)}),
		"monitor bad channel":       with("monitor", map[string]any{"failures": true, "channel": "#soc"}),
		"table access admin":        with("tables", map[string]any{"seen": "admin"}),
		"AI partly set":             with("ai_max_steps", nil),
		"AI budget over":            with("ai_max_budget_usd", 100.5),
		"AI steps over":             with("ai_max_steps", float64(17)),
		"AI agents repeat":          with("ai_agents", []any{"triage", "triage"}),
		"private actions repeat":    with("private_actions", []any{"a", "a"}),
		"private action not a slug": with("private_actions", []any{"https://10.0.0.1/"}),
	} {
		res, _ := run(t, "workflow_policy_set", args)
		assert.True(t, res.IsError, name)
	}
	_, _, writes := g.snapshot()
	assert.Empty(t, writes)
}

func TestSourceRefusesGovernanceFieldsAndChecksLaunch(t *testing.T) {
	g := newGateway(t)
	for _, f := range governanceFields {
		src := `{"schema": 1, "` + f + `": 1, "steps": []}`
		res, _ := run(t, "workflow_set", map[string]any{"name": "inventory", "source": src})
		assert.True(t, res.IsError, f)
		assert.Contains(t, text(res), "workflow_policy field", f)
	}
	for name, launch := range map[string]string{
		"empty":               `[]`,
		"unknown kind":        `[{"kind": "host", "bindings": {}}]`,
		"repeated kind":       `[{"kind": "sensor", "bindings": {}}, {"kind": "sensor", "bindings": {}}]`,
		"unknown item field":  `[{"kind": "sensor", "bindings": {"sid": "agent_id"}}]`,
		"undeclared input":    `[{"kind": "sensor", "bindings": {"host": "hostname"}}]`,
		"type mismatch":       `[{"kind": "case", "bindings": {"sid": "case_number"}}]`,
		"extra entry field":   `[{"kind": "sensor", "bindings": {}, "auto": true}]`,
		"seven entries":       `[{"kind":"sensor","bindings":{}},{"kind":"sensors","bindings":{}},{"kind":"case","bindings":{}},{"kind":"event","bindings":{}},{"kind":"artifact","bindings":{}},{"kind":"detection","bindings":{}},{"kind":"detection","bindings":{}}]`,
		"bindings not object": `[{"kind": "sensor", "bindings": ["sid"]}]`,
	} {
		src := `{"schema": 1, "inputs": {"sid": "string", "n": "number"}, "launch": ` + launch + `, "steps": []}`
		res, _ := run(t, "workflow_set", map[string]any{"name": "inventory", "source": src})
		assert.True(t, res.IsError, name)
	}
	_, _, writes := g.snapshot()
	require.Empty(t, writes)

	src := "{\"schema\": 1, \"inputs\": {\"sid\": \"string\", \"detection_id\": \"string\", \"n\": \"number\"},\n \"launch\": [{\"kind\": \"detection\", \"bindings\": {\"detection_id\": \"detect_id\", \"sid\": \"sid\"}}, {\"kind\": \"case\", \"bindings\": {\"n\": \"case_number\"}}],\n \"steps\": []}\n"
	res, out := run(t, "workflow_set", map[string]any{"name": "inventory", "source": src})
	require.False(t, res.IsError, text(res))
	assert.Equal(t, sum(src), out["sha256"])
	_, _, writes = g.snapshot()
	require.Len(t, writes, 1)
	assert.Equal(t, src, writes[0].data["source"], "stored byte for byte")
}

func TestSharedConnectionRoundTrip(t *testing.T) {
	g := newGateway(t)
	conn := map[string]any{"name": "ticketing", "host": "tickets.example.org", "secret": "hive://secret/tickets", "kind": "oauth2",
		"token_url": "https://tickets.example.org/oauth/token", "test_secret": "hive://secret/tickets-sandbox"}
	res, out := run(t, "workflow_connection_set", conn)
	require.False(t, res.IsError, text(res))
	assert.Equal(t, false, out["replaced"])
	_, _, writes := g.snapshot()
	require.Len(t, writes, 1)
	assert.Equal(t, connectionHive, writes[0].hive)
	assert.Equal(t, map[string]any{"host": "tickets.example.org", "secret": "hive://secret/tickets", "kind": "oauth2",
		"token_url": "https://tickets.example.org/oauth/token", "test_secret": "hive://secret/tickets-sandbox"}, writes[0].data)
	assert.Equal(t, writeETag(""), writes[0].etag, "a create never overwrites")

	res, got := run(t, "workflow_connection_get", map[string]any{"name": "ticketing"})
	require.False(t, res.IsError, text(res))
	assert.Equal(t, "hive://secret/tickets-sandbox", got["test_secret"])
	assert.NotEmpty(t, got["etag"])

	// Replacing needs the etag.
	res, _ = run(t, "workflow_connection_set", conn)
	assert.True(t, res.IsError)
	conn["etag"] = got["etag"]
	conn["kind"], conn["header"] = "api_key", "X-Api-Key"
	delete(conn, "token_url")
	res, out = run(t, "workflow_connection_set", conn)
	require.False(t, res.IsError, text(res))
	assert.Equal(t, true, out["replaced"])

	for name, bad := range map[string]map[string]any{
		"test secret is the secret": {"name": "c", "host": "a.example.org", "secret": "hive://secret/s", "kind": "bearer", "test_secret": "hive://secret/s"},
		"raw credential":            {"name": "c", "host": "a.example.org", "secret": "sk-live-123", "kind": "bearer"},
		"private host":              {"name": "c", "host": "jira.internal", "secret": "hive://secret/s", "kind": "bearer"},
		"ip host":                   {"name": "c", "host": "10.0.0.1", "secret": "hive://secret/s", "kind": "bearer"},
		"api_key without header":    {"name": "c", "host": "a.example.org", "secret": "hive://secret/s", "kind": "api_key"},
		"bad name":                  {"name": "C!", "host": "a.example.org", "secret": "hive://secret/s", "kind": "bearer"},
	} {
		res, _ := run(t, "workflow_connection_set", bad)
		assert.True(t, res.IsError, name)
	}
	_, _, writes = g.snapshot()
	assert.Len(t, writes, 2)

	res, _ = run(t, "workflow_connection_delete", map[string]any{"name": "ticketing"})
	require.False(t, res.IsError, text(res))
	assert.Contains(t, g.deletes, connectionHive+"/ticketing")
}

func TestSharedTableSchemaRoundTrip(t *testing.T) {
	g := newGateway(t)
	res, _ := run(t, "workflow_table_set", map[string]any{"name": "seen", "ttl_seconds": float64(86400),
		"columns": map[string]any{"host": "string", "count": "number", "first": "timestamp", "det": "detection", "open": "boolean", "case": "case", "run": "run"}})
	require.False(t, res.IsError, text(res))
	_, _, writes := g.snapshot()
	require.Len(t, writes, 1)
	assert.Equal(t, tableHive, writes[0].hive)
	assert.Equal(t, map[string]any{"ttl_seconds": float64(86400), "columns": map[string]any{"host": "string", "count": "number",
		"first": "timestamp", "det": "detection", "open": "boolean", "case": "case", "run": "run"}}, writes[0].data)
	res, got := run(t, "workflow_table_get", map[string]any{"name": "seen"})
	require.False(t, res.IsError, text(res))
	assert.Equal(t, float64(86400), got["ttl_seconds"])

	many := map[string]any{}
	for i := 0; i < 33; i++ {
		many["c"+strings.Repeat("x", i)] = "string"
	}
	for name, bad := range map[string]map[string]any{
		"no columns":    {"name": "t", "ttl_seconds": float64(60), "columns": map[string]any{}},
		"33 columns":    {"name": "t", "ttl_seconds": float64(60), "columns": many},
		"bad type":      {"name": "t", "ttl_seconds": float64(60), "columns": map[string]any{"a": "object"}},
		"bad column":    {"name": "t", "ttl_seconds": float64(60), "columns": map[string]any{"A b": "string"}},
		"ttl too short": {"name": "t", "ttl_seconds": float64(59), "columns": map[string]any{"a": "string"}},
		"ttl too long":  {"name": "t", "ttl_seconds": float64(2592001), "columns": map[string]any{"a": "string"}},
		"no ttl":        {"name": "t", "columns": map[string]any{"a": "string"}},
	} {
		res, _ := run(t, "workflow_table_set", bad)
		assert.True(t, res.IsError, name)
	}
	_, _, writes = g.snapshot()
	assert.Len(t, writes, 1)
}

const testsContent = `{"version": 1, "cases": [{"name": "isolates", "inputs": {"sid": "s-1"}, "mocks": {"look": {"ok": true}}, "expect": {"state": "completed", "steps": {"look": "mocked"}}}], "canvas": {"look": {"x": 1, "y": 2}}}`

func TestLibraryRoundTripAndContentChecks(t *testing.T) {
	g := newGateway(t)
	res, out := run(t, "workflow_library_set", map[string]any{"name": "inventory", "kind": "tests", "workflow": "inventory", "content": testsContent})
	require.False(t, res.IsError, text(res))
	assert.Equal(t, sum(testsContent), out["sha256"])
	res, _ = run(t, "workflow_library_set", map[string]any{"name": "triage-starter", "kind": "template", "content": `{"schema": 1, "steps": []}`})
	require.False(t, res.IsError, text(res))
	_, _, writes := g.snapshot()
	require.Len(t, writes, 2)
	assert.Equal(t, map[string]any{"kind": "tests", "workflow": "inventory", "content": testsContent}, writes[0].data)
	assert.Equal(t, map[string]any{"kind": "template", "content": `{"schema": 1, "steps": []}`}, writes[1].data)

	res, got := run(t, "workflow_library_get", map[string]any{"name": "inventory"})
	require.False(t, res.IsError, text(res))
	assert.Equal(t, testsContent, got["content"])
	assert.Equal(t, float64(len(testsContent)), got["content_bytes"])

	tooMany := `{"version": 1, "cases": [` + strings.TrimSuffix(strings.Repeat(`{"name": "x", "inputs": {}, "mocks": {}, "expect": {"state": "completed"}},`, 33), ",") + `]}`
	for name, bad := range map[string]map[string]any{
		"tests not named after workflow": {"name": "other", "kind": "tests", "workflow": "inventory", "content": testsContent},
		"canvas without workflow":        {"name": "inventory", "kind": "canvas", "content": `{}`},
		"unknown kind":                   {"name": "x", "kind": "script", "content": `{}`},
		"not an object":                  {"name": "x", "kind": "template", "content": `[1]`},
		"repeated key":                   {"name": "x", "kind": "template", "content": `{"a": {"b": 1, "b": 2}}`},
		"secret reference":               {"name": "x", "kind": "template", "content": `{"steps": [{"with": {"key": "hive://secret/k"}}]}`},
		"escaped secret reference":       {"name": "x", "kind": "template", "content": `{"k": "hive:\/\/secret\/k"}`},
		"credential under a key":         {"name": "x", "kind": "template", "content": `{"headers": {"Authorization": "Bearer abc"}}`},
		"api token in a mock":            {"name": "inventory", "kind": "tests", "workflow": "inventory", "content": `{"version": 1, "cases": [{"name": "a", "inputs": {}, "mocks": {"m": {"api_token": "abc"}}, "expect": {"state": "completed"}}]}`},
		"too large":                      {"name": "x", "kind": "template", "content": `{"a": "` + strings.Repeat("a", maxLibraryBytes) + `"}`},
		"tests version 2":                {"name": "inventory", "kind": "tests", "workflow": "inventory", "content": `{"version": 2, "cases": []}`},
		"tests empty":                    {"name": "inventory", "kind": "tests", "workflow": "inventory", "content": `{"version": 1, "cases": []}`},
		"tests over 32":                  {"name": "inventory", "kind": "tests", "workflow": "inventory", "content": tooMany},
		"tests repeated name":            {"name": "inventory", "kind": "tests", "workflow": "inventory", "content": `{"version": 1, "cases": [{"name": "a", "inputs": {}, "mocks": {}, "expect": {"state": "completed"}}, {"name": "a", "inputs": {}, "mocks": {}, "expect": {"state": "completed"}}]}`},
		"tests missing mocks":            {"name": "inventory", "kind": "tests", "workflow": "inventory", "content": `{"version": 1, "cases": [{"name": "a", "inputs": {}, "expect": {"state": "completed"}}]}`},
		"tests unknown field":            {"name": "inventory", "kind": "tests", "workflow": "inventory", "content": `{"version": 1, "cases": [], "run": true}`},
	} {
		res, _ := run(t, "workflow_library_set", bad)
		assert.True(t, res.IsError, name)
		assert.NotContains(t, text(res), "abc", "%s: errors never quote content", name)
	}
	_, _, writes = g.snapshot()
	assert.Len(t, writes, 2)
}

func TestLibraryListIsAnIndex(t *testing.T) {
	fakeAPI.Handle(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if !strings.HasPrefix(r.URL.Path, "/v1/hive/workflow_library/"+testOID) {
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"error":"unexpected"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"records": map[string]any{
			"inventory": map[string]any{"data": map[string]any{"kind": "tests", "workflow": "inventory", "content": testsContent}, "usr_mtd": map[string]any{"enabled": true}, "sys_mtd": map[string]any{"etag": "e1"}},
		}})
	})
	res, out := run(t, "workflow_library_list", map[string]any{})
	require.False(t, res.IsError, text(res))
	rec := out["records"].(map[string]any)["inventory"].(map[string]any)
	assert.Equal(t, map[string]any{"kind": "tests", "workflow": "inventory", "sha256": sum(testsContent), "content_bytes": float64(len(testsContent))}, rec["data"])
	_, out = run(t, "workflow_library_list", map[string]any{"include_content": true})
	rec = out["records"].(map[string]any)["inventory"].(map[string]any)
	assert.Equal(t, testsContent, rec["data"].(map[string]any)["content"])
}

func TestMonitorsCarryFixedCodesOnly(t *testing.T) {
	g := newGateway(t)
	alerts := []any{
		map[string]any{"workflow": "inventory", "kind": "failure", "at": "2026-12-13T00:00:00Z", "run_id": runHex, "state": "failed", "detail": "private-value", "inputs": map[string]any{"sid": "private-value"}},
		map[string]any{"workflow": "inventory", "kind": "Free text: private-value", "at": "2026-12-13T00:00:00Z", "state": "open"},
		map[string]any{"workflow": "inventory", "kind": "volume", "at": "2026-12-13T00:00:00Z", "run_id": "private-value", "state": "open"},
	}
	for i := 0; i < 120; i++ {
		alerts = append(alerts, map[string]any{"workflow": "bulk", "kind": "slow", "at": "2026-12-13T00:00:00Z", "state": "open"})
	}
	g.reply("POST monitors", 200, map[string]any{"alerts": alerts, "partial": false})
	res, out := run(t, "workflow_list_monitors", map[string]any{"workflow": "inventory"})
	require.False(t, res.IsError, text(res))
	assert.NotContains(t, text(res), "private-value")
	got := out["alerts"].([]any)
	require.Len(t, got, maxMonitorAlerts)
	assert.Equal(t, map[string]any{"workflow": "inventory", "kind": "failure", "at": "2026-12-13T00:00:00Z", "run_id": runHex, "state": "failed"}, got[0])
	assert.Equal(t, map[string]any{"workflow": "inventory", "kind": "volume", "at": "2026-12-13T00:00:00Z", "state": "open"}, got[1])
	assert.Equal(t, true, out["partial"])
	_, bodies, _ := g.snapshot()
	assert.Equal(t, map[string]any{"workflow": "inventory"}, bodies[0])

	res, _ = run(t, "workflow_list_monitors", map[string]any{"workflow": "Bad Name"})
	assert.True(t, res.IsError)
}

func TestReconcileSendsTheUsersOutcomeOnce(t *testing.T) {
	g := newGateway(t)
	g.reply("POST runs/"+runHex+"/reconcile", 200, map[string]any{"run_id": runHex, "state": "unknown", "sha256": revSHA, "output": "private-value"})
	res, out := run(t, "workflow_reconcile_run", map[string]any{"run_id": runHex, "expected_seq": "9", "outcome": "not_applied"})
	require.False(t, res.IsError, text(res))
	assert.Equal(t, map[string]any{"run_id": runHex, "state": "unknown", "sha256": revSHA}, out)
	calls, bodies, _ := g.snapshot()
	assert.Equal(t, []string{"POST runs/" + runHex + "/reconcile"}, calls)
	assert.Equal(t, map[string]any{"expected_seq": "9", "outcome": "not_applied"}, bodies[0])

	for name, args := range map[string]map[string]any{
		"no outcome":       {"run_id": runHex, "expected_seq": "9"},
		"guessed outcome":  {"run_id": runHex, "expected_seq": "9", "outcome": "probably"},
		"no seq":           {"run_id": runHex, "outcome": "applied"},
		"short run id":     {"run_id": "r-1", "expected_seq": "9", "outcome": "applied"},
		"upper hex run id": {"run_id": strings.ToUpper(runHex), "expected_seq": "9", "outcome": "applied"},
	} {
		res, _ := run(t, "workflow_reconcile_run", args)
		assert.True(t, res.IsError, name)
	}
	calls, _, _ = g.snapshot()
	assert.Len(t, calls, 1)

	for _, status := range []int{http.StatusBadGateway, http.StatusConflict} {
		g := newGateway(t)
		g.reply("POST runs/"+runHex+"/reconcile", status, map[string]any{"error": "conflict"})
		res, _ := run(t, "workflow_reconcile_run", map[string]any{"run_id": runHex, "expected_seq": "9", "outcome": "applied"})
		require.True(t, res.IsError)
		assert.Equal(t, status >= 500, strings.Contains(text(res), "outcome is unknown"), text(res))
		calls, _, _ := g.snapshot()
		assert.Len(t, calls, 1, "never retried")
	}
}

func TestGetRunProjectsPromptUsageAndPrivateAction(t *testing.T) {
	g := newGateway(t)
	g.reply("GET runs/r-1", 200, map[string]any{
		"run_id": "r-1", "state": "waiting", "signal_id": "g-1", "private_action": "lookup-asset",
		"prompt": map[string]any{
			"question":  "Is this host a server?",
			"fields":    map[string]any{"server": "boolean", "owner": "string", "leak": "private-value", "Bad Key": "string"},
			"assignees": []any{"user:u-1", "apikey:k-1", "private-value"},
			"deadline":  "2026-12-14T00:00:00Z",
			"answer":    map[string]any{"server": "private-value"},
		},
		"usage": map[string]any{"cost_usd": 0.12, "input_tokens": float64(1000), "output_tokens": float64(200), "transcript": "private-value"},
	})
	res, out := run(t, "workflow_get_run", map[string]any{"run_id": "r-1"})
	require.False(t, res.IsError, text(res))
	assert.NotContains(t, text(res), "private-value")
	assert.Equal(t, map[string]any{"question": "Is this host a server?", "fields": map[string]any{"server": "boolean", "owner": "string"},
		"assignees": []any{"user:u-1"}, "deadline": "2026-12-14T00:00:00Z"}, out["prompt"])
	assert.Equal(t, map[string]any{"cost_usd": 0.12, "input_tokens": float64(1000), "output_tokens": float64(200)}, out["usage"])
	assert.Equal(t, "lookup-asset", out["private_action"])

	g.reply("GET runs/r-1", 200, map[string]any{"run_id": "r-1", "state": "waiting", "private_action": "https://10.0.0.5/private-value",
		"prompt": map[string]any{"question": strings.Repeat("q", maxQuestionBytes+1)}, "usage": "private-value"})
	res, out = run(t, "workflow_get_run", map[string]any{"run_id": "r-1"})
	require.False(t, res.IsError, text(res))
	assert.NotContains(t, text(res), "private-value")
	assert.NotContains(t, out, "prompt")
	assert.NotContains(t, out, "usage")
	assert.NotContains(t, out, "private_action")
}

func TestListRunsProjectsEachRunsPrompt(t *testing.T) {
	g := newGateway(t)
	g.reply("POST runs/search", 200, map[string]any{"runs": []any{
		map[string]any{"run_id": "r-1", "state": "waiting", "prompt": map[string]any{"question": "Server?", "answer": "private-value", "fields": map[string]any{"server": "private-value"}}},
	}})
	res, out := run(t, "workflow_list_runs", map[string]any{"state": "waiting"})
	require.False(t, res.IsError, text(res))
	assert.NotContains(t, text(res), "private-value")
	assert.Equal(t, map[string]any{"question": "Server?"}, out["runs"].([]any)[0].(map[string]any)["prompt"])
}
