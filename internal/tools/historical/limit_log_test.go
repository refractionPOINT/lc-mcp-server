package historical

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/refractionpoint/lc-mcp-go/internal/auth"
	"github.com/refractionpoint/lc-mcp-go/internal/gcs"
	"github.com/refractionpoint/lc-mcp-go/internal/largebody"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/api"
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/artifacts"
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/cloudsec"
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/core"
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/forensics"
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/pricing"
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/rules"
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/schemas"
	"github.com/refractionpoint/lc-mcp-go/internal/tools/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An answer cut or refused for its size writes one log line, by which these are
// counted in production. It names the tool, the limit and the sizes, and has
// nothing of the request or of the answer.
func TestLimitedAnswersAreLogged(t *testing.T) {
	const (
		secret = "s3cr3t-marker"
		sid    = "cccccccc-cccc-cccc-cccc-cccccccccccc"
		record = `{"cat":"` + secret + `","data":{"a":1}}`
	)
	window := func(more map[string]interface{}) map[string]interface{} {
		args := map[string]interface{}{"start": float64(1700000000), "end": float64(1700003600)}
		for k, v := range more {
			args[k] = v
		}
		return args
	}
	page := func(field, record string, size int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { testutil.WriteHugeRecordPage(w, field, record, size) }
	}
	compressed := func(record string, size int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			testutil.WriteHugeCompressedPage(w, "events", record, size)
		}
	}
	search := func(size int) http.HandlerFunc {
		rest := (&lcqlSearchAPI{}).handler(t)
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && r.URL.Path == "/v1/search/q-1" {
				testutil.WriteHugeSearchPage(w, record, size)
				return
			}
			rest(w, r)
		}
	}
	sensors := func(w http.ResponseWriter, r *http.Request) {
		// Every page has other sensors, and there is always a next page.
		n := r.URL.Query().Get("continuation_token") + "x"
		list := []map[string]any{}
		for i := range 5_000 {
			list = append(list, map[string]any{"sid": n + string(rune('a'+i%26)) + strings.Repeat("0", i/26), "hostname": secret + strings.Repeat("h", 500)})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"sensors": testutil.Compressed(list), "continuation_token": n})
	}
	artifact := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/download" {
			_, _ = w.Write(bytes.Repeat([]byte(secret), tools.MaxInlineDownloadBytes/len(secret)+1))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"export": fakeAPI.Server.URL + "/download"})
	}
	export := func(size int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			row := "1," + secret + "\n"
			_, _ = io.WriteString(w, "id,value\n"+strings.Repeat(row, size/len(row)))
		}
	}
	receipt := "# lc_iac_filters_v1=" + base64.RawURLEncoding.EncodeToString([]byte(`{"has_iac_origin":true}`)) + "\n"
	withReceipt := func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, receipt+"id,value\n1,ok\n") }
	// rules has one namespace of size bytes, and nothing in the others.
	rules := func(size int) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("namespace") != "managed" {
				_, _ = io.WriteString(w, `{}`)
				return
			}
			_, _ = fmt.Fprintf(w, `{"rule":{"name":"%s%s"}}`, secret, strings.Repeat("x", size))
		}
	}
	entity := func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/entities/resolve") {
			_, _ = io.WriteString(w, `{"index_ready":true,"results":[{"ambiguous":false,"matches":[`+
				`{"entity_id":"eh_a","confidence":"authoritative"},{"entity_id":"eh_b","confidence":"authoritative"}]}]}`)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/eh_a") {
			testutil.WriteHugeRecordPage(w, "facts", record, 20<<20)
			return
		}
		_, _ = io.WriteString(w, `{"entity":{}}`)
	}
	schemas := func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/A") {
			testutil.WriteHugeRecordPage(w, "schema", record, 20<<20)
			return
		}
		_, _ = io.WriteString(w, `{"schema":{"elements":[]}}`)
	}
	prices := func(w http.ResponseWriter, _ *http.Request) {
		testutil.WriteHugeRecordPage(w, "products", record, 9<<20)
	}
	// No limit of this server, though a request or an API says so.
	const madeUp = "the response is larger than the limit of 4155551234 bytes"
	quoted := func(w http.ResponseWriter, _ *http.Request) { http.Error(w, madeUp, http.StatusBadRequest) }
	atom := map[string]interface{}{"sid": sid, "atom": sid}
	query := map[string]interface{}{"query": "-1h | * | * | " + secret}
	noLimit := map[string]interface{}{"query": query["query"], "limit": float64(1e9)}
	const big = 20 << 20

	for name, c := range map[string]struct {
		tool    string
		args    map[string]interface{}
		api     http.HandlerFunc
		noRoom  bool   // there is no room to decode a large answer
		outcome string // "" for no line
		limit   string
		max     int
		logged  string // the tool named, when not tool
		fails   bool   // an error that has no line
	}{
		"events over the default rows":     {tool: "get_historic_events", args: window(map[string]interface{}{"sid": sid}), api: compressed(record, 1<<20), outcome: "cut", limit: "default_rows", max: tools.DefaultRowLimit},
		"an export over the default size":  {tool: "cloudsec_export_csv", args: map[string]interface{}{"dataset": "findings", "q": secret}, api: export(2 << 20), outcome: "cut", limit: "export_bytes", max: tools.DefaultExportBytes},
		"an export over the largest size":  {tool: "cloudsec_export_csv", args: map[string]interface{}{"dataset": "findings", "max_bytes": float64(1e9)}, api: export(9 << 20), outcome: "cut", limit: "export_bytes", max: tools.MaxExportBytes},
		"an export over the caller's size": {tool: "cloudsec_export_csv", args: map[string]interface{}{"dataset": "findings", "max_bytes": float64(4321)}, api: export(1 << 20), outcome: "cut", limit: "export_bytes", max: 0},
		"an export chunk over the size":    {tool: "cloudsec_export_csv", args: map[string]interface{}{"dataset": "findings", "max_rows": float64(1000)}, api: export(2 << 20), outcome: "refused", limit: "export_bytes", max: tools.DefaultExportBytes},
		"an export with room for nothing":  {tool: "cloudsec_export_csv", args: map[string]interface{}{"dataset": "findings", "has_iac_origin": true, "max_bytes": float64(len(receipt))}, api: withReceipt, outcome: "refused", limit: "export_bytes", max: 0},
		"an export within the size":        {tool: "cloudsec_export_csv", args: map[string]interface{}{"dataset": "findings"}, api: export(1 << 10)},
		"prices":                           {tool: "get_pricing", args: map[string]interface{}{}, api: prices, outcome: "refused", limit: "response_bytes", max: 8 << 20},
		"one huge rule namespace":          {tool: "get_detection_rules", args: map[string]interface{}{}, api: rules(big), outcome: "partial", limit: "response_bytes", max: 16 << 20},
		"a partial answer, indirectly":     {tool: "lc_call_tool", args: map[string]interface{}{"tool_name": "get_detection_rules", "parameters": map[string]interface{}{}}, api: rules(big), outcome: "partial", limit: "response_bytes", max: 16 << 20, logged: "get_detection_rules"},
		"one huge entity card":             {tool: "cloudsec_entity_pivot", args: map[string]interface{}{"identifier": secret}, api: entity, outcome: "partial", limit: "response_bytes", max: 16 << 20},
		"one huge event schema":            {tool: "get_event_schemas_batch", args: map[string]interface{}{"event_names": []interface{}{"A", "B"}}, api: schemas, outcome: "partial", limit: "response_bytes", max: 16 << 20},
		"ordinary rules":                   {tool: "get_detection_rules", args: map[string]interface{}{}, api: rules(10)},
		"no room":                          {tool: "get_event_by_atom", args: atom, api: page("event", record, 1<<20), noRoom: true, outcome: "busy", limit: "memory"},
		"no room, through lc_call_tool":    {tool: "lc_call_tool", args: map[string]interface{}{"tool_name": "get_event_by_atom", "parameters": atom}, api: page("event", record, 1<<20), noRoom: true, outcome: "busy", limit: "memory", logged: "get_event_by_atom"},
		"no room for one rule namespace":   {tool: "get_detection_rules", args: map[string]interface{}{}, api: rules(1 << 20), noRoom: true, outcome: "partial", limit: "memory"},
		"no room for an event":             {tool: "get_historic_events", args: window(map[string]interface{}{"sid": sid}), api: compressed(`{"event":"`+secret+strings.Repeat("e", 1<<20)+`"}`, 0), noRoom: true, outcome: "partial", limit: "memory"},
		"a limit made up by the caller":    {tool: "lc_call_tool", args: map[string]interface{}{"tool_name": largebody.TooLargeError{Limit: largebody.MaxBytes}.Error(), "parameters": map[string]interface{}{}}, api: page("event", record, 0), fails: true},
		"a name that says busy":            {tool: "lc_call_tool", args: map[string]interface{}{"tool_name": largebody.ErrBusy.Error(), "parameters": map[string]interface{}{}}, api: page("event", record, 0), fails: true},
		"a limit in another case":          {tool: "cloudsec_export_csv", args: map[string]interface{}{"dataset": strings.ToUpper(madeUp)}, api: export(0), fails: true},
		"busy in another case":             {tool: "cloudsec_export_csv", args: map[string]interface{}{"dataset": strings.ToUpper(largebody.ErrBusy.Error())}, api: export(0), fails: true},
		"a parameter that says busy":       {tool: "lc_call_tool", args: map[string]interface{}{"tool_name": "get_event_by_atom", "parameters": map[string]interface{}{largebody.ErrBusy.Error(): "x"}}, api: page("event", record, 0), fails: true},
		"a limit quoted by the API":        {tool: "get_event_by_atom", args: atom, api: quoted, outcome: "refused", limit: "response_bytes", max: 0},
		"the caller's own limit of events": {tool: "get_historic_events", args: window(map[string]interface{}{"sid": sid, "limit": float64(2)}), api: compressed(record, 1<<20)},
		"detections over the result size":  {tool: "get_historic_detections", args: window(map[string]interface{}{"cat": secret, "limit": float64(1e9)}), api: page("detects", record, big), outcome: "cut", limit: "result_bytes", max: tools.MaxResultBytes},
		"detections over the default rows": {tool: "get_historic_detections", args: window(nil), api: page("detects", record, 1<<20), outcome: "cut", limit: "default_rows", max: tools.DefaultRowLimit},
		"a huge event":                     {tool: "get_historic_events", args: window(map[string]interface{}{"sid": sid}), api: compressed(`{"event":"`+secret+strings.Repeat("e", 10<<20)+`"}`, big), outcome: "cut", limit: "page_bytes", max: 2 * tools.MaxResultBytes},
		"LCQL over the result size":        {tool: "run_lcql_query", args: noLimit, api: search(big), outcome: "cut", limit: "result_bytes", max: tools.MaxResultBytes},
		"LCQL over the default rows":       {tool: "run_lcql_query", args: query, api: search(1 << 20), outcome: "cut", limit: "default_rows", max: tools.LCQLDefaultRowLimit},
		"sensors":                          {tool: "list_sensors", args: map[string]interface{}{"selector": secret}, api: sensors, outcome: "cut", limit: "sensor_list_bytes", max: tools.MaxSensorsBytes},
		"an answer read whole":             {tool: "get_event_by_atom", args: atom, api: page("event", record, big), outcome: "refused", limit: "response_bytes", max: 16 << 20},
		"an artifact":                      {tool: "get_artifact", args: map[string]interface{}{"artifact_id": secret}, api: artifact, outcome: "refused", limit: "download_bytes", max: tools.MaxInlineDownloadBytes},
		"cut, through lc_call_tool":        {tool: "lc_call_tool", args: map[string]interface{}{"tool_name": "run_lcql_query", "parameters": noLimit}, api: search(big), outcome: "cut", limit: "result_bytes", max: tools.MaxResultBytes, logged: "run_lcql_query"},
		"refused, through lc_call_tool":    {tool: "lc_call_tool", args: map[string]interface{}{"tool_name": "get_event_by_atom", "parameters": atom}, api: page("event", record, big), outcome: "refused", limit: "response_bytes", max: 16 << 20, logged: "get_event_by_atom"},
		"an ordinary answer":               {tool: "get_historic_detections", args: window(nil), api: page("detects", record, 0)},
		"the caller's own limit":           {tool: "get_historic_detections", args: window(map[string]interface{}{"limit": float64(2)}), api: page("detects", record, 1<<20)},
	} {
		t.Run(name, func(t *testing.T) {
			fakeAPI.Handle(t, c.api)
			ctx := fakeAPI.Context(t, auth.AuthModeUIDOAuth, queryTestOID)
			logs := captureLogs(t)
			restore := func() {}
			if c.noRoom {
				restore = largebody.NoRoomForTest()
			}
			res, err := tools.CallTool(ctx, c.tool, c.args)
			restore()
			require.NoError(t, err)
			text := lcqlResultText(res)
			assert.Equal(t, c.outcome == "refused" || c.outcome == "busy" || c.fails, res.IsError, text[:min(len(text), 300)])

			var lines []map[string]any
			for line := range strings.Lines(logs.String()) {
				var l map[string]any
				require.NoError(t, json.Unmarshal([]byte(line), &l))
				if l["msg"] == "Tool answer limited" {
					assert.NotContains(t, line, secret)
					lines = append(lines, l)
				}
			}
			if c.outcome == "" {
				assert.Empty(t, lines)
				assert.NotContains(t, text, "its answer is too large")
				return
			}
			require.Len(t, lines, 1, "each is counted once")
			got := lines[0]
			assert.NotEmpty(t, got["time"])
			if c.outcome == "partial" {
				assert.NotContains(t, got, "returned_rows", "the rows of a partial answer are not counted")
				got["returned_rows"] = float64(0)
			}
			rows, size := got["returned_rows"].(float64), got["returned_bytes"].(float64)
			for _, k := range []string{"time", "returned_rows", "returned_bytes"} {
				delete(got, k)
			}
			tool := c.tool
			if c.logged != "" {
				tool = c.logged
			}
			// The whole line, so that a field added to it has to be added here.
			assert.Equal(t, map[string]any{"level": "INFO", "msg": "Tool answer limited", "tool": tool,
				"outcome": c.outcome, "limit": c.limit, "limit_value": float64(c.max)}, got)
			switch {
			case c.outcome == "partial":
				assert.Equal(t, float64(len(text)), size)
			case c.outcome == "refused" || c.outcome == "busy" || c.limit == "page_bytes":
				assert.Zero(t, rows)
				assert.Zero(t, size)
			case c.limit == "default_rows":
				assert.Equal(t, float64(c.max), rows)
				assert.Positive(t, size)
			case c.max == 0:
				assert.Positive(t, rows)
				assert.Less(t, size, c.args["max_bytes"].(float64)+200, "the rows and a note")
			default:
				assert.Positive(t, rows)
				assert.InDelta(t, c.max, size, 4096, "filled up to the limit")
			}
		})
	}
}

// The answer that links to a stored result says that a part of it is missing.
func TestLinkToAStoredResultSaysWhatIsMissing(t *testing.T) {
	const huge = 20 << 20
	long := strings.Repeat("x", 8_000)
	rules := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("namespace") == "managed" {
			testutil.WriteHugeRecordPage(w, "rule", testutil.SmallRecord, huge)
			return
		}
		_, _ = fmt.Fprintf(w, `{"rule":{"name":"%s"}}`, long)
	}
	schemas := func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/A") {
			testutil.WriteHugeRecordPage(w, "schema", testutil.SmallRecord, huge)
			return
		}
		_, _ = fmt.Fprintf(w, `{"schema":{"elements":["%s"]}}`, long)
	}
	for name, c := range map[string]struct {
		tool string
		args map[string]interface{}
		api  http.HandlerFunc
		note string // "" when nothing is missing
	}{
		"rules":   {"get_detection_rules", map[string]interface{}{}, rules, `This result is incomplete: it lacks the rules of 1 of the 3 namespaces. Its "unavailable_namespaces" field says which and why.`},
		"schemas": {"get_event_schemas_batch", map[string]interface{}{"event_names": []interface{}{"A", "B", "C"}}, schemas, `This result is incomplete: it lacks 1 of the 3 schemas. Its "errors" field says which and why.`},
		"all rules": {"get_detection_rules", map[string]interface{}{}, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprintf(w, `{"rule":{"name":"%s"}}`, long)
		}, ""},
		"all schemas": {"get_event_schemas_batch", map[string]interface{}{"event_names": []interface{}{"B", "C"}}, schemas, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("TMPDIR", t.TempDir()) // where the result is stored
			fakeAPI.Handle(t, c.api)
			ctx := auth.WithLocalFilesystemAccess(fakeAPI.Context(t, auth.AuthModeUIDOAuth, queryTestOID))
			manager, err := gcs.NewManager(ctx, &gcs.Config{TokenThreshold: 1_000})
			require.NoError(t, err)
			ctx = gcs.WithGCSManager(ctx, manager)
			res, err := tools.CallTool(ctx, c.tool, c.args)
			require.NoError(t, err)

			encoded, err := json.Marshal(gcs.WrapMCPResult(ctx, res, c.tool))
			require.NoError(t, err)
			var out struct {
				Content []struct{ Text string }
			}
			require.NoError(t, json.Unmarshal(encoded, &out))
			var link map[string]any
			require.NoError(t, json.Unmarshal([]byte(out.Content[0].Text), &link))
			require.Contains(t, link, "resource_link")
			if c.note == "" {
				assert.NotContains(t, link, "truncated")
				assert.NotContains(t, link, "note")
				return
			}
			assert.Equal(t, true, link["truncated"])
			assert.Equal(t, c.note, link["note"])
		})
	}
}

func captureLogs(t *testing.T) *bytes.Buffer {
	logs := &bytes.Buffer{}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelInfo})))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return logs
}

// A caller who leaves while the answer waits for room was not told that the server is
// busy, and the server may not have been.
func TestCallerWhoLeftIsNotCountedAsBusy(t *testing.T) {
	defer largebody.NoRoomForTest()()
	for name, handle := range map[string]tools.ToolHandler{
		"the answer": func(ctx context.Context, _ map[string]interface{}) (*mcp.CallToolResult, error) {
			_, err := largebody.BeforeDecode(ctx, 1<<20)
			require.ErrorIs(t, err, largebody.ErrBusy)
			return tools.ErrorResult(err.Error()), nil
		},
		"a part": func(ctx context.Context, _ map[string]interface{}) (*mcp.CallToolResult, error) {
			_, err := largebody.BeforeDecode(ctx, 1<<20)
			require.True(t, tools.NotePartError(ctx, err))
			return tools.SuccessResult(map[string]interface{}{"part": "missing"}), nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			reg := &tools.ToolRegistration{Name: "waits", Handler: handle}
			logs := captureLogs(t)
			left, leave := context.WithCancel(t.Context())
			leave()
			_, err := reg.Invoke(left, nil)
			require.NoError(t, err)
			assert.Empty(t, logs.String())
			_, err = reg.Invoke(t.Context(), nil)
			require.NoError(t, err)
			assert.Contains(t, logs.String(), `"limit":"memory"`, "one who stays is counted")
		})
	}
}

// An entity card that is too large is left out, and the answer says why.
func TestHugeEntityCardSaysWhy(t *testing.T) {
	fakeAPI.Handle(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/entities/resolve"):
			_, _ = io.WriteString(w, `{"index_ready":true,"results":[{"ambiguous":false,"matches":[`+
				`{"entity_id":"eh_a","confidence":"authoritative"},{"entity_id":"eh_b","confidence":"authoritative"}]}]}`)
		case strings.HasSuffix(r.URL.Path, "/eh_a"):
			testutil.WriteHugeRecordPage(w, "facts", testutil.SmallRecord, 20<<20)
		default:
			http.Error(w, "not yours", http.StatusForbidden)
		}
	})
	res, err := tools.CallTool(fakeAPI.Context(t, auth.AuthModeUIDOAuth, queryTestOID), "cloudsec_entity_pivot", map[string]interface{}{"identifier": "x"})
	require.NoError(t, err)
	var out struct {
		CardErrors []map[string]string `json:"card_errors"`
	}
	require.NoError(t, json.Unmarshal([]byte(lcqlResultText(res)), &out))
	assert.Equal(t, []map[string]string{
		{"entity_id": "eh_a", "status": "unavailable", "reason": "the response is larger than the limit of 16 MiB"},
		{"entity_id": "eh_b", "status": "unavailable"},
	}, out.CardErrors)
}
