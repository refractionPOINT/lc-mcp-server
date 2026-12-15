package workflows

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/refractionpoint/lc-mcp-go/internal/auth"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/refractionpoint/lc-mcp-go/internal/tools/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testOID = "11111111-1111-4111-8111-111111111111"

var fakeAPI *testutil.FakeAPI

func TestMain(m *testing.M) {
	// The tools are behind WORKFLOWS_ENABLED; these tests exercise them, so run with the gate on. The gate being
	// off is covered by internal/http/workflows_gate_test.go.
	tools.EnableWorkflowsForTest()
	api, stop := testutil.InstallFakeAPI()
	fakeAPI = api
	code := m.Run()
	stop()
	os.Exit(code)
}

// gateway stands in for the LimaCharlie gateway: the /v1/workflows routes (answers set per test) and the workflow
// and workflow_policy hives.
type gateway struct {
	mu      sync.Mutex
	routes  map[string]func(body map[string]any) (int, any)
	calls   []string
	bodies  []map[string]any
	records map[string]map[string]any
	writes  []hiveWrite
	deletes []string
	// denied hive records ("<hive>/<name>") answer 403, like a caller without the hive's get permission.
	denied map[string]bool
}

type hiveWrite struct {
	hive, key string
	data      map[string]any
	etag      string
	usrMtd    map[string]any
}

func newGateway(t *testing.T) *gateway {
	g := &gateway{routes: map[string]func(map[string]any) (int, any){}, records: map[string]map[string]any{}, denied: map[string]bool{}}
	fakeAPI.Handle(t, g.serve)
	return g
}

func (g *gateway) reply(route string, status int, v any) {
	g.routes[route] = func(map[string]any) (int, any) { return status, v }
}

func (g *gateway) serve(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	g.mu.Lock()
	defer g.mu.Unlock()
	send := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	path := r.URL.EscapedPath()
	if rest, ok := strings.CutPrefix(path, "/v1/workflows/"+testOID+"/"); ok {
		key := r.Method + " " + rest
		g.calls = append(g.calls, key)
		var body map[string]any
		if r.Method == http.MethodPost {
			if r.Header.Get("Content-Type") != "application/json" {
				send(415, map[string]string{"error": "uncompressed application/json required"})
				return
			}
			if err := json.Unmarshal(raw, &body); err != nil || body == nil {
				send(400, map[string]string{"error": "request body must be a JSON object"})
				return
			}
		} else if len(raw) != 0 {
			send(400, map[string]string{"error": "a GET has no body"})
			return
		}
		g.bodies = append(g.bodies, body)
		h := g.routes[key]
		if h == nil {
			send(404, map[string]string{"error": "no fake for " + key})
			return
		}
		status, v := h(body)
		send(status, v)
		return
	}
	parts := strings.Split(strings.TrimPrefix(path, "/v1/hive/"), "/")
	if len(parts) == 3 && r.Method == http.MethodDelete {
		parts = append(parts, "data")
	}
	if len(parts) != 4 || !fakeHives[parts[0]] || parts[1] != testOID {
		send(404, map[string]string{"error": "unexpected call " + r.Method + " " + path})
		return
	}
	name, _ := url.PathUnescape(parts[2])
	key, kind := parts[0]+"/"+name, parts[3]
	rec, exists := g.records[key]
	if g.denied[key] {
		send(403, map[string]string{"error": "forbidden"})
		return
	}
	switch {
	case r.Method == http.MethodGet && !exists:
		send(404, map[string]string{"error": "RECORD_NOT_FOUND"})
	case r.Method == http.MethodGet:
		send(200, rec)
	case r.Method == http.MethodDelete:
		g.deletes = append(g.deletes, key)
		if !exists {
			send(404, map[string]string{"error": "RECORD_NOT_FOUND"})
			return
		}
		delete(g.records, key)
		send(200, map[string]any{})
	case r.Method == http.MethodPost && kind == "data":
		form, _ := url.ParseQuery(string(raw))
		wr := hiveWrite{hive: parts[0], key: name, etag: form.Get("etag")}
		if gz := form.Get("gzdata"); gz != "" {
			wr.data = decodeGz(gz)
		}
		if um := form.Get("usr_mtd"); um != "" {
			_ = json.Unmarshal([]byte(um), &wr.usrMtd)
		}
		g.writes = append(g.writes, wr)
		if exists && wr.etag != "" && rec["sys_mtd"].(map[string]any)["etag"] != wr.etag {
			send(409, map[string]string{"error": "ETAG_MISMATCH"})
			return
		}
		usr := map[string]any{"enabled": true}
		if wr.usrMtd != nil {
			usr = wr.usrMtd
		} else if exists {
			usr = rec["usr_mtd"].(map[string]any)
		}
		g.records[key] = map[string]any{"data": wr.data, "usr_mtd": usr, "sys_mtd": map[string]any{"etag": "etag-" + strconv.Itoa(len(g.writes))}}
		send(200, map[string]any{})
	default:
		send(404, map[string]string{"error": "unexpected hive call " + r.Method + " " + path})
	}
}

func decodeGz(s string) map[string]any {
	raw, _ := base64.StdEncoding.DecodeString(s)
	z, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil
	}
	var out map[string]any
	_ = json.NewDecoder(z).Decode(&out)
	return out
}

func (g *gateway) seed(hive, key string, data map[string]any, etag string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.records[hive+"/"+key] = map[string]any{"data": data, "usr_mtd": map[string]any{"enabled": true}, "sys_mtd": map[string]any{"etag": etag}}
}

func (g *gateway) snapshot() ([]string, []map[string]any, []hiveWrite) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.calls...), append([]map[string]any(nil), g.bodies...), append([]hiveWrite(nil), g.writes...)
}

func run(t *testing.T, name string, args map[string]any) (*mcp.CallToolResult, map[string]any) {
	t.Helper()
	ctx := fakeAPI.Context(t, auth.AuthModeNormal, testOID)
	reg, ok := tools.GetTool(name)
	require.True(t, ok, "tool %s is not registered", name)
	res, err := reg.Invoke(ctx, args)
	require.NoError(t, err)
	var body map[string]any
	_ = json.Unmarshal([]byte(text(res)), &body)
	return res, body
}

func text(res *mcp.CallToolResult) string {
	var b strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return b.String()
}

func sum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// The source keeps characters a JSON encoder escapes and a trailing newline: its bytes, and so its digest, must survive.
const source = "{\"schema\": 1, \"inputs\": {\"sid\": \"string\"},\n  \"steps\": [{\"id\": \"look\", \"use\": \"sensor.get\", \"with\": {\"sid\": \"$input.sid\"}}],\n  \"note\": \"<a & b> é \\u00e9\"}\n"

var allTools = []string{
	"workflow_catalog", "workflow_validate", "workflow_simulate", "workflow_import_story", "workflow_start_run", "workflow_list_runs",
	"workflow_get_run", "workflow_decide", "workflow_cancel_run", "workflow_list", "workflow_get", "workflow_set", "workflow_delete",
	"workflow_policy_list", "workflow_policy_get", "workflow_policy_set", "workflow_policy_delete", "workflow_rollback", "workflow_replay_run",
	"workflow_recover_run", "workflow_signal_run", "workflow_impact", "workflow_operations", "workflow_list_reviews", "workflow_add_review",
	"workflow_decide_review", "workflow_check_connection",
	"workflow_list_monitors", "workflow_reconcile_run", "workflow_connection_list", "workflow_connection_get", "workflow_connection_set",
	"workflow_connection_delete", "workflow_table_list", "workflow_table_get", "workflow_table_set", "workflow_table_delete",
	"workflow_library_list", "workflow_library_get", "workflow_library_set", "workflow_library_delete",
}

// fakeHives are the hives the fake gateway stores.
var fakeHives = map[string]bool{workflowHive: true, policyHive: true, connectionHive: true, tableHive: true, libraryHive: true}

func TestEveryToolIsRegisteredClassifiedAndInAProfile(t *testing.T) {
	inProfiles := map[string][]string{}
	for _, p := range []string{Profile, ReadonlyProfile, PolicyProfile, ApprovalProfile} {
		for _, name := range tools.ProfileDefinitions[p] {
			inProfiles[name] = append(inProfiles[name], p)
		}
	}
	for _, name := range allTools {
		reg, ok := tools.GetTool(name)
		require.True(t, ok, name)
		assert.True(t, reg.RequiresOID, name)
		_, classified := tools.AnnotationFor(name)
		assert.True(t, classified, name)
		assert.NotEmpty(t, inProfiles[name], "%s is in no workflows profile", name)
	}
	var registered []string
	for _, name := range tools.GetAllRegisteredToolNames() {
		if strings.HasPrefix(name, "workflow_") {
			registered = append(registered, name)
		}
	}
	sort.Strings(registered)
	want := append([]string(nil), allTools...)
	sort.Strings(want)
	assert.Equal(t, want, registered)
}

// The authority boundaries: the read-only profile only reads, the authoring profile cannot write a policy, and the
// policy profile can neither run, approve nor change a definition.
func TestProfilesKeepPolicyAndRuntimeAuthorityApart(t *testing.T) {
	for _, name := range tools.ProfileDefinitions[ReadonlyProfile] {
		a, _ := tools.AnnotationFor(name)
		assert.True(t, a.ReadOnly, "%s in %s", name, ReadonlyProfile)
	}
	assert.NotContains(t, tools.ProfileDefinitions[Profile], "workflow_decide")
	assert.ElementsMatch(t, []string{"workflow_get_run", "workflow_list_runs", "workflow_decide"}, tools.ProfileDefinitions[ApprovalProfile])
	assert.NotContains(t, tools.ProfileDefinitions[Profile], "workflow_policy_set")
	assert.NotContains(t, tools.ProfileDefinitions[Profile], "workflow_policy_delete")
	for _, name := range []string{"workflow_start_run", "workflow_decide", "workflow_cancel_run", "workflow_set", "workflow_delete", "workflow_import_story"} {
		assert.NotContains(t, tools.ProfileDefinitions[PolicyProfile], name)
	}
	for _, name := range []string{"workflow_start_run", "workflow_decide", "workflow_policy_set"} {
		a, _ := tools.AnnotationFor(name)
		assert.Equal(t, "Sensitive write", a.MuseClass(), name)
	}
	// Tools gated by workflow.set are never read-only, so a read-only OAuth token never reaches them.
	for _, name := range []string{"workflow_catalog", "workflow_validate", "workflow_simulate", "workflow_import_story"} {
		a, _ := tools.AnnotationFor(name)
		assert.False(t, a.ReadOnly, name)
		assert.False(t, a.Destructive, name)
	}
}

func TestHighImpactToolsAskForTheUsersExplicitDecision(t *testing.T) {
	for name, phrase := range map[string]string{
		"workflow_start_run":  "Only start a run the user asked for",
		"workflow_decide":     "never decide on the user's behalf",
		"workflow_policy_set": "Only write a policy the user reviewed and explicitly asked for",
	} {
		reg, _ := tools.GetTool(name)
		assert.Contains(t, reg.Description, phrase, name)
		assert.Contains(t, reg.Description, "HIGH IMPACT", name)
	}
	reg, _ := tools.GetTool("workflow_import_story")
	assert.NotContains(t, strings.ToLower(reg.Description), "tines", "no vendor name in what the user sees")
	assert.Contains(t, reg.Description, "Import story JSON")
}

func TestRuntimeToolsCallTheirRoutesWithOnlyTheirFields(t *testing.T) {
	g := newGateway(t)
	g.reply("GET catalog", 200, map[string]any{"schema": 1, "actions": []any{}})
	g.reply("POST validate", 200, map[string]any{"sha256": sum(source), "steps": 1})
	g.reply("POST simulate", 200, map[string]any{"state": "completed", "sha256": sum(source), "steps": []any{}, "issues": []any{}})
	g.reply("POST import/tines", 200, map[string]any{"compatible": false, "issues": []any{map[string]any{"path": "agents[0]", "code": "unsupported", "message": "x"}}})
	g.reply("POST runs", 200, map[string]any{"run_id": "r-1", "state": "ready", "sha256": sum(source)})
	g.reply("POST runs/search", 200, map[string]any{"runs": []any{}})
	g.reply("GET runs/r-1", 200, map[string]any{"run_id": "r-1", "state": "approval"})
	g.reply("POST runs/r-1/decision", 200, map[string]any{"run_id": "r-1", "state": "running"})
	g.reply("POST runs/r-1/cancel", 200, map[string]any{"run_id": "r-1", "state": "cancelled"})

	cases := []struct {
		tool  string
		args  map[string]any
		route string
		body  map[string]any
	}{
		{"workflow_catalog", map[string]any{}, "GET catalog", nil},
		{"workflow_validate", map[string]any{"source": source}, "POST validate", map[string]any{"source": source}},
		{"workflow_simulate", map[string]any{"source": source}, "POST simulate", map[string]any{"source": source}},
		{"workflow_simulate", map[string]any{"source": source, "inputs": map[string]any{"sid": "s"}, "mocks": map[string]any{"look": map[string]any{"ok": true}, "review": map[string]any{"decision": "deny"}}},
			"POST simulate", map[string]any{"source": source, "inputs": map[string]any{"sid": "s"}, "mocks": map[string]any{"look": map[string]any{"ok": true}, "review": map[string]any{"decision": "deny"}}}},
		{"workflow_import_story", map[string]any{"story": `{"agents": []}`}, "POST import/tines", map[string]any{"story": `{"agents": []}`}},
		{"workflow_start_run", map[string]any{"workflow": "inventory", "idempotency_key": "ticket-42", "inputs": map[string]any{"sid": "s"}}, "POST runs",
			map[string]any{"workflow": "inventory", "idempotency_key": "ticket-42", "inputs": map[string]any{"sid": "s"}}},
		{"workflow_list_runs", map[string]any{}, "POST runs/search", map[string]any{}},
		{"workflow_list_runs", map[string]any{"state": "approval", "cursor": "c"}, "POST runs/search", map[string]any{"state": "approval", "cursor": "c"}},
		{"workflow_get_run", map[string]any{"run_id": "r-1"}, "GET runs/r-1", nil},
		{"workflow_decide", map[string]any{"run_id": "r-1", "step": "review", "approval_id": "a-1", "decision": "approve"}, "POST runs/r-1/decision",
			map[string]any{"step": "review", "approval_id": "a-1", "decision": "approve"}},
		{"workflow_cancel_run", map[string]any{"run_id": "r-1"}, "POST runs/r-1/cancel", map[string]any{}},
	}
	for i, c := range cases {
		res, _ := run(t, c.tool, c.args)
		require.False(t, res.IsError, "%s: %s", c.tool, text(res))
		calls, bodies, writes := g.snapshot()
		require.Len(t, calls, i+1, c.tool)
		assert.Equal(t, c.route, calls[i], c.tool)
		assert.Equal(t, c.body, bodies[i], c.tool)
		assert.Empty(t, writes, "%s wrote to a hive", c.tool)
	}
	// The import's answer comes back as is: a draft with issues, nothing stored.
	_, out := run(t, "workflow_import_story", map[string]any{"story": `{}`})
	assert.Equal(t, false, out["compatible"])
	assert.NotContains(t, out, "source")
}

func TestArgumentErrorsNeverReachTheGateway(t *testing.T) {
	g := newGateway(t)
	for _, c := range []struct {
		tool string
		args map[string]any
	}{
		{"workflow_validate", map[string]any{}},
		{"workflow_validate", map[string]any{"source": "   "}},
		{"workflow_simulate", map[string]any{"source": source, "mocks": map[string]any{"look": "approve"}}},
		{"workflow_simulate", map[string]any{"source": source, "inputs": []any{}}},
		{"workflow_import_story", map[string]any{"story": map[string]any{}}},
		// No implicit idempotency key, decision or workflow.
		{"workflow_start_run", map[string]any{"workflow": "inventory"}},
		{"workflow_start_run", map[string]any{"workflow": "inventory", "idempotency_key": ""}},
		{"workflow_start_run", map[string]any{"workflow": "inventory", "idempotency_key": strings.Repeat("k", 129)}},
		{"workflow_start_run", map[string]any{"workflow": "inventory", "idempotency_key": "a\u200bb"}},
		{"workflow_start_run", map[string]any{"workflow": "Inventory", "idempotency_key": "k"}},
		{"workflow_start_run", map[string]any{"idempotency_key": "k"}},
		{"workflow_decide", map[string]any{"run_id": "r-1", "step": "review", "approval_id": "a-1"}},
		{"workflow_decide", map[string]any{"run_id": "r-1", "step": "review", "approval_id": "a-1", "decision": "yes"}},
		{"workflow_decide", map[string]any{"run_id": "..", "step": "review", "approval_id": "a-1", "decision": "deny"}},
		{"workflow_get_run", map[string]any{"run_id": "r/1"}},
		{"workflow_cancel_run", map[string]any{"run_id": "."}},
		{"workflow_list_runs", map[string]any{"state": "a\nb"}},
	} {
		res, _ := run(t, c.tool, c.args)
		assert.True(t, res.IsError, "%s %v", c.tool, c.args)
	}
	calls, _, _ := g.snapshot()
	assert.Empty(t, calls)
}

// A start, a decision and a cancel are sent once, whatever the answer: the client never re-sends an effect, and an
// answer that cannot say whether it was taken says so.
func TestEffectsAreSentOnceAndAnUnknownOutcomeIsReported(t *testing.T) {
	for _, status := range []int{http.StatusBadGateway, http.StatusGatewayTimeout, http.StatusServiceUnavailable, http.StatusInternalServerError, http.StatusRequestTimeout, http.StatusForbidden, http.StatusConflict} {
		g := newGateway(t)
		g.reply("POST runs", status, map[string]any{"error": "x"})
		g.reply("POST runs/r-1/decision", status, map[string]any{"error": "x"})
		g.reply("POST runs/r-1/cancel", status, map[string]any{"error": "x"})
		for _, c := range []struct {
			tool string
			args map[string]any
		}{
			{"workflow_start_run", map[string]any{"workflow": "inventory", "idempotency_key": "ticket-42"}},
			{"workflow_decide", map[string]any{"run_id": "r-1", "step": "review", "approval_id": "a-1", "decision": "approve"}},
			{"workflow_cancel_run", map[string]any{"run_id": "r-1"}},
		} {
			res, _ := run(t, c.tool, c.args)
			require.True(t, res.IsError, c.tool)
			unknown := status >= 500 || status == http.StatusRequestTimeout
			assert.Equal(t, unknown, strings.Contains(text(res), "outcome is unknown"), "%s %d: %s", c.tool, status, text(res))
		}
		calls, _, _ := g.snapshot()
		assert.Len(t, calls, 3, "status %d: every effect is sent exactly once", status)
	}
	g := newGateway(t)
	g.reply("POST runs", http.StatusGatewayTimeout, map[string]any{"error": "workflows service timed out"})
	res, _ := run(t, "workflow_start_run", map[string]any{"workflow": "inventory", "idempotency_key": "ticket-42"})
	assert.Contains(t, text(res), "SAME idempotency_key")
}

func TestGatewayRefusalsKeepTheirCode(t *testing.T) {
	g := newGateway(t)
	g.reply("GET catalog", http.StatusForbidden, map[string]any{"error": "forbidden"})
	res, _ := run(t, "workflow_catalog", map[string]any{})
	require.True(t, res.IsError)
	assert.Equal(t, "HTTP 403: forbidden", text(res))
}

func TestSetStoresTheSourceByteForByteAndNeverTouchesThePolicy(t *testing.T) {
	g := newGateway(t)
	res, out := run(t, "workflow_set", map[string]any{"name": "inventory", "source": source})
	require.False(t, res.IsError, text(res))
	assert.Equal(t, sum(source), out["sha256"])
	assert.Equal(t, false, out["replaced"])
	_, _, writes := g.snapshot()
	require.Len(t, writes, 1)
	assert.Equal(t, workflowHive, writes[0].hive)
	assert.Equal(t, map[string]any{"source": source}, writes[0].data)
	assert.Equal(t, true, writes[0].usrMtd["enabled"], "a new definition is created enabled")

	// Reading it back gives the same bytes and digest.
	res, out = run(t, "workflow_get", map[string]any{"name": "inventory"})
	require.False(t, res.IsError, text(res))
	assert.Equal(t, source, out["source"])
	assert.Equal(t, sum(source), out["sha256"])
	etag, _ := out["etag"].(string)
	require.NotEmpty(t, etag)

	// Replacing needs the etag of the version read.
	edited := strings.Replace(source, "look", "lookup", 1)
	res, _ = run(t, "workflow_set", map[string]any{"name": "inventory", "source": edited})
	require.True(t, res.IsError)
	assert.Contains(t, text(res), "already exists")
	_, _, writes = g.snapshot()
	assert.Len(t, writes, 1, "nothing was overwritten")

	res, out = run(t, "workflow_set", map[string]any{"name": "inventory", "source": edited, "etag": etag})
	require.False(t, res.IsError, text(res))
	assert.Equal(t, true, out["replaced"])
	assert.Equal(t, sum(edited), out["sha256"])
	_, _, writes = g.snapshot()
	require.Len(t, writes, 2)
	assert.Equal(t, etag, writes[1].etag)
	assert.Nil(t, writes[1].usrMtd, "a replace without overrides keeps the record's metadata")

	res, _ = run(t, "workflow_set", map[string]any{"name": "inventory", "source": source, "etag": "stale"})
	assert.True(t, res.IsError, "a stale etag is refused before writing")

	for _, w := range func() []hiveWrite { _, _, w := g.snapshot(); return w }() {
		assert.Equal(t, workflowHive, w.hive, "workflow_set never writes a policy")
	}
	calls, _, _ := g.snapshot()
	assert.Empty(t, calls, "workflow_set calls no workflows route")
}

func TestSetRefusesBadNamesAndOversizedSources(t *testing.T) {
	g := newGateway(t)
	for _, args := range []map[string]any{
		{"name": "Inventory", "source": source},
		{"name": "9lives", "source": source},
		{"name": "a/b", "source": source},
		{"name": strings.Repeat("a", 65), "source": source},
		{"name": "inventory", "source": ""},
		{"name": "inventory", "source": strings.Repeat(" ", maxSourceBytes+1)},
		{"name": "inventory", "source": "{" + strings.Repeat(" ", maxSourceBytes) + "}"},
		{"name": "inventory", "source": source, "etag": 7},
	} {
		res, _ := run(t, "workflow_set", args)
		assert.True(t, res.IsError, "%v", args["name"])
	}
	_, _, writes := g.snapshot()
	assert.Empty(t, writes)
}

func TestListShowsDigestsNotSources(t *testing.T) {
	fakeAPI.Handle(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if !strings.HasPrefix(r.URL.Path, "/v1/hive/workflow/"+testOID) {
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"error":"unexpected"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"records": map[string]any{
			"inventory": map[string]any{"data": map[string]any{"source": source}, "usr_mtd": map[string]any{"enabled": true}, "sys_mtd": map[string]any{"etag": "e1"}},
		}})
	})
	res, out := run(t, "workflow_list", map[string]any{})
	require.False(t, res.IsError, text(res))
	rec := out["workflows"].(map[string]any)["inventory"].(map[string]any)
	assert.Equal(t, map[string]any{"sha256": sum(source), "source_bytes": float64(len(source))}, rec["data"])

	res, out = run(t, "workflow_list", map[string]any{"include_source": true})
	require.False(t, res.IsError, text(res))
	rec = out["workflows"].(map[string]any)["inventory"].(map[string]any)
	assert.Equal(t, source, rec["data"].(map[string]any)["source"])
}

func TestPolicySetWritesExactlyWhatWasGivenAndRequiresTheDigest(t *testing.T) {
	g := newGateway(t)
	g.seed(workflowHive, "inventory", map[string]any{"source": source}, "w1")

	res, _ := run(t, "workflow_policy_set", map[string]any{"name": "inventory", "allow_manual": true})
	require.True(t, res.IsError, "no digest, no policy")
	res, _ = run(t, "workflow_policy_set", map[string]any{"name": "inventory", "sha256": strings.ToUpper(sum(source))})
	require.True(t, res.IsError, "the digest is lowercase hex")
	_, _, writes := g.snapshot()
	require.Empty(t, writes)

	res, out := run(t, "workflow_policy_set", map[string]any{
		"name": "inventory", "sha256": sum(source), "allow_manual": true,
		"http_hosts": []any{"inventory.example.org"}, "identity": "hive://secret/inventory-key",
	})
	require.False(t, res.IsError, text(res))
	assert.Equal(t, true, out["matches_stored_source"])
	_, _, writes = g.snapshot()
	require.Len(t, writes, 1)
	assert.Equal(t, policyHive, writes[0].hive)
	assert.Equal(t, map[string]any{
		"sha256": sum(source), "allow_manual": true, "http_hosts": []any{"inventory.example.org"}, "identity": "hive://secret/inventory-key",
	}, writes[0].data, "nothing is added: absent fields stay denied")

	// Replacing needs the etag; a policy for a digest that is not the stored source is written but flagged.
	res, _ = run(t, "workflow_policy_set", map[string]any{"name": "inventory", "sha256": sum("other")})
	require.True(t, res.IsError)
	assert.Contains(t, text(res), "already exists")
	_, pol := run(t, "workflow_policy_get", map[string]any{"name": "inventory"})
	res, out = run(t, "workflow_policy_set", map[string]any{"name": "inventory", "sha256": sum("other"), "etag": pol["etag"]})
	require.False(t, res.IsError, text(res))
	assert.Equal(t, false, out["matches_stored_source"])
	assert.Equal(t, map[string]any{"sha256": sum("other")}, out["policy"], "the replacement drops what it does not restate")

	_, _, writes = g.snapshot()
	for _, w := range writes {
		assert.Equal(t, policyHive, w.hive, "workflow_policy_set never writes a definition")
	}
	calls, _, _ := g.snapshot()
	assert.Empty(t, calls, "no workflows route is called, nothing runs")
}

func TestPolicySetRefusesMalformedFields(t *testing.T) {
	g := newGateway(t)
	for _, args := range []map[string]any{
		{"name": "inventory", "sha256": sum(source), "allow_manual": "true"},
		{"name": "inventory", "sha256": sum(source), "http_hosts": "a.example.org"},
		{"name": "inventory", "sha256": sum(source), "dr_rules": []any{""}},
		{"name": "inventory", "sha256": sum(source), "extensions": []any{3}},
		{"name": "inventory", "sha256": sum(source), "identity": true},
		{"name": "bad name", "sha256": sum(source)},
	} {
		res, _ := run(t, "workflow_policy_set", args)
		assert.True(t, res.IsError, "%v", args)
	}
	_, _, writes := g.snapshot()
	assert.Empty(t, writes)
}

func TestDeletesTouchOnlyTheirOwnHive(t *testing.T) {
	g := newGateway(t)
	g.seed(workflowHive, "inventory", map[string]any{"source": source}, "w1")
	g.seed(policyHive, "inventory", map[string]any{"sha256": sum(source)}, "p1")
	res, _ := run(t, "workflow_delete", map[string]any{"name": "inventory"})
	require.False(t, res.IsError, text(res))
	g.mu.Lock()
	assert.Equal(t, []string{workflowHive + "/inventory"}, g.deletes)
	_, policyKept := g.records[policyHive+"/inventory"]
	g.mu.Unlock()
	assert.True(t, policyKept)

	res, _ = run(t, "workflow_policy_delete", map[string]any{"name": "inventory"})
	require.False(t, res.IsError, text(res))
	g.mu.Lock()
	assert.Equal(t, []string{workflowHive + "/inventory", policyHive + "/inventory"}, g.deletes)
	g.mu.Unlock()
}

func TestOnlyVerifiedAnswersReachAgents(t *testing.T) {
	g := newGateway(t)
	for _, op := range []string{"validate", "simulate"} {
		g.reply("POST "+op, 200, map[string]any{"sha256": sum("wrong")})
		res, _ := run(t, "workflow_"+op, map[string]any{"source": source})
		require.True(t, res.IsError)
	}
	for _, compatible := range []bool{true, false} {
		g.reply("POST import/tines", 200, map[string]any{"compatible": compatible, "source": "partial draft", "sha256": sum("wrong")})
		res, _ := run(t, "workflow_import_story", map[string]any{"story": strings.Repeat("<<x>>", 55000)})
		assert.Equal(t, compatible, res.IsError)
		assert.NotContains(t, text(res), "partial draft")
		assert.NotContains(t, text(res), sum("wrong"))
	}
	for _, status := range []int{200, 503} {
		g.reply("POST runs/r-1/cancel", status, map[string]any{"run_id": "other", "state": "cancelled", "error": "private input"})
		res, _ := run(t, "workflow_cancel_run", map[string]any{"run_id": "r-1"})
		require.True(t, res.IsError)
		assert.Contains(t, text(res), "outcome is unknown")
		assert.NotContains(t, text(res), "private input")
	}
}

func TestCreatesSendAConditionEvenAfterCheckingAbsence(t *testing.T) {
	g := newGateway(t)
	for _, req := range []struct {
		tool string
		args map[string]any
	}{
		{"workflow_set", map[string]any{"name": "inventory", "source": source}},
		{"workflow_policy_set", map[string]any{"name": "inventory", "sha256": sum(source)}},
	} {
		res, _ := run(t, req.tool, req.args)
		require.False(t, res.IsError, text(res))
	}
	_, _, writes := g.snapshot()
	require.Len(t, writes, 2)
	for _, w := range writes {
		require.NotEmpty(t, w.etag)
	}
}

func TestDeletedRecordsCannotBeReplaced(t *testing.T) {
	for _, tc := range []struct {
		name, hive string
		data       map[string]any
	}{
		{"workflow", workflowHive, map[string]any{"source": source}},
		{"workflow_policy", policyHive, map[string]any{"sha256": sum(source), "allow_manual": true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newGateway(t)
			g.seed(tc.hive, "inventory", tc.data, "initial")
			args := map[string]any{"name": "inventory"}
			res, record := run(t, tc.name+"_get", args)
			require.False(t, res.IsError, text(res))
			require.Equal(t, "initial", record["etag"])
			res, _ = run(t, tc.name+"_delete", args)
			require.False(t, res.IsError, text(res))
			for k, v := range tc.data {
				args[k] = v
			}
			for _, etag := range []any{record["etag"], "", nil} {
				args["etag"] = etag
				res, _ = run(t, tc.name+"_set", args)
				require.True(t, res.IsError)
				if etag == record["etag"] {
					assert.Contains(t, text(res), "deleted")
				}
			}
			_, _, writes := g.snapshot()
			assert.Empty(t, writes)
		})
	}
}

func TestRefusedMetadataReadCannotAuthorizeCreate(t *testing.T) {
	fakeAPI.Handle(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("unexpected %s after a refused read", r.Method)
		}
		http.Error(w, "denied: RECORD_NOT_FOUND", http.StatusForbidden)
	})
	res, _ := run(t, "workflow_set", map[string]any{"name": "inventory", "source": source})
	require.True(t, res.IsError)
	require.Len(t, fakeAPI.Requests(), 1)
}

func TestStartRefreshesOnlyOnce(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusUnauthorized} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var exchanges atomic.Int32
			issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				exchanges.Add(1)
				_, _ = io.WriteString(w, `{"jwt":"refreshed"}`)
			}))
			defer issuer.Close()
			t.Setenv("LC_JWT_URL", issuer.URL)
			require.Equal(t, issuer.URL, auth.JWTURL())
			fakeAPI.Handle(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.Header.Get("Authorization") {
				case "Bearer original":
					w.WriteHeader(http.StatusUnauthorized)
				case "Bearer refreshed":
					w.WriteHeader(status)
					_, _ = io.WriteString(w, `{"run_id":"one","state":"ready"}`)
				default:
					t.Error("unexpected credential")
					w.WriteHeader(http.StatusForbidden)
				}
			})
			cache := auth.NewSDKCache(time.Minute, nil)
			defer cache.Close()
			ctx := auth.WithAuthContext(auth.WithSDKCache(t.Context(), cache), &auth.AuthContext{Mode: auth.AuthModeNormal, OID: testOID, APIKey: "22222222-2222-4222-8222-222222222222", JWTToken: "original"})
			res, err := handleStartRun(ctx, map[string]any{"workflow": "inventory", "idempotency_key": "ticket-42"})
			require.NoError(t, err)
			assert.Equal(t, status == http.StatusUnauthorized, res.IsError, text(res))
			require.Equal(t, int32(1), exchanges.Load())
			calls := fakeAPI.Requests()
			require.Len(t, calls, 2)
			assert.Equal(t, calls[0].Body, calls[1].Body)
		})
	}
}

func TestStartWithOnlyAJWTDoesNotRetryUnauthorized(t *testing.T) {
	g := newGateway(t)
	g.reply("POST runs", http.StatusUnauthorized, map[string]any{"error": "invalid token"})
	res, _ := run(t, "workflow_start_run", map[string]any{"workflow": "inventory", "idempotency_key": "key"})
	require.True(t, res.IsError)
	assert.Len(t, fakeAPI.Requests(), 1)
}

func TestMissingStartResponseIsUncertain(t *testing.T) {
	for _, problem := range []string{"disconnected", "oversized"} {
		t.Run(problem, func(t *testing.T) {
			fakeAPI.Handle(t, func(w http.ResponseWriter, r *http.Request) {
				if problem == "disconnected" {
					conn, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Errorf("hijack: %v", err)
						return
					}
					conn.Close()
					return
				}
				_, _ = io.WriteString(w, strings.Repeat("x", maxResponseBytes+1))
			})
			res, _ := run(t, "workflow_start_run", map[string]any{"workflow": "inventory", "idempotency_key": "ticket-42"})
			require.True(t, res.IsError)
			assert.Contains(t, text(res), "outcome is unknown")
			assert.Contains(t, text(res), "SAME idempotency_key")
			assert.Len(t, fakeAPI.Requests(), 1)
		})
	}
}
