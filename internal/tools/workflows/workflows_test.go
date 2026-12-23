package workflows

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
	"github.com/refractionpoint/lc-mcp-go/internal/auth"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/refractionpoint/lc-mcp-go/internal/tools/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testOID = "11111111-1111-4111-8111-111111111111"

const policyHive = lc.WorkflowPolicyHive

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

// gateway stands in for the LimaCharlie gateway: the /v1/workflows routes (answers set per test) and the
// workflow_policy hive.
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
	// afterGet runs (under the lock) once a hive record has been read, to change it before the caller writes.
	afterGet func(key string)
	// answerWrite, when set, may answer a data write itself: applied says whether the record still changes. A status of 0,
	// here and in routes, drops the connection without an answer.
	answerWrite func(hiveWrite) (status int, body any, applied bool)
}

type hiveWrite struct {
	hive, key string
	data      map[string]any
	etag      string
	version   string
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
		if status == 0 {
			panic(http.ErrAbortHandler) // drop the connection
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	path := r.URL.EscapedPath()
	if rest, ok := strings.CutPrefix(path, "/v1/workflows/"+testOID+"/"); ok {
		key := r.Method + " " + rest
		g.calls = append(g.calls, key)
		var body map[string]any
		if r.Header.Get("Accept") != "application/json; errors=detailed" {
			send(400, map[string]string{"error": "the client did not ask for the reason of a refusal"})
			return
		}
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
		if g.afterGet != nil {
			g.afterGet(key)
		}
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
		} else {
			_ = json.Unmarshal([]byte(form.Get("data")), &wr.data)
		}
		wr.version = form.Get("expected_version")
		if um := form.Get("usr_mtd"); um != "" {
			_ = json.Unmarshal([]byte(um), &wr.usrMtd)
		}
		g.writes = append(g.writes, wr)
		if exists && wr.etag != "" && rec["sys_mtd"].(map[string]any)["etag"] != wr.etag {
			send(400, map[string]any{"error": "lc_error_code:ETAG_MISMATCH", "data": map[string]any{}, "retry": false})
			return
		}
		if exists && wr.version != "" && rec["sys_mtd"].(map[string]any)["write_version"] != wr.version {
			send(409, map[string]any{"error": "WRITE_VERSION_MISMATCH", "error_code": "WRITE_VERSION_MISMATCH", "retryable": false})
			return
		}
		status, answer, applied := 200, any(map[string]any{}), true
		if g.answerWrite != nil {
			if status, answer, applied = g.answerWrite(wr); !applied {
				send(status, answer)
				return
			}
		}
		usr := map[string]any{"enabled": true}
		if wr.usrMtd != nil {
			usr = wr.usrMtd
		} else if exists {
			usr = rec["usr_mtd"].(map[string]any)
		}
		etag, version := "etag-"+strconv.Itoa(len(g.writes)), "v-"+strconv.Itoa(len(g.writes))
		g.records[key] = map[string]any{"data": wr.data, "usr_mtd": usr, "sys_mtd": map[string]any{"etag": etag, "write_version": version}}
		if g.answerWrite == nil {
			// The receipt of a guarded write.
			answer = map[string]any{"etag": etag, "write_version": version, "record_id": map[string]any{
				"hive": map[string]any{"name": parts[0], "partition": testOID}, "name": name, "guid": sourceOID}}
		}
		send(status, answer)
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
	g.records[hive+"/"+key] = map[string]any{"data": data, "usr_mtd": map[string]any{"enabled": true}, "sys_mtd": map[string]any{"etag": etag, "write_version": "v-" + etag}}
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

// fakeHives are the hives the fake gateway stores.
var fakeHives = map[string]bool{policyHive: true}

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
					_, _ = io.WriteString(w, `{"run_id":"`+runID+`","state":"queued","outcome":"started"}`)
				default:
					t.Error("unexpected credential")
					w.WriteHeader(http.StatusForbidden)
				}
			})
			cache := auth.NewSDKCache(time.Minute, nil)
			defer cache.Close()
			ctx := auth.WithAuthContext(auth.WithSDKCache(t.Context(), cache), &auth.AuthContext{Mode: auth.AuthModeNormal, OID: testOID, APIKey: "22222222-2222-4222-8222-222222222222", JWTToken: "original"})
			res, err := handleStartRun(ctx, map[string]any{"workflow": "inventory", "idempotency_key": "ticket-42", "inputs": map[string]any{}})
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
	res, _ := run(t, "workflow_start_run", map[string]any{"workflow": "inventory", "idempotency_key": "key", "inputs": map[string]any{}})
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
			res, _ := run(t, "workflow_start_run", map[string]any{"workflow": "inventory", "idempotency_key": "ticket-42", "inputs": map[string]any{}})
			require.True(t, res.IsError)
			assert.Contains(t, text(res), "outcome is unknown")
			assert.Contains(t, text(res), "SAME idempotency_key")
			assert.Len(t, fakeAPI.Requests(), 1)
		})
	}
}
