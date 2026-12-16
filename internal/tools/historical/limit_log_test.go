package historical

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/refractionpoint/lc-mcp-go/internal/auth"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/api"
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/artifacts"
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/core"
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/forensics"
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
	query := map[string]interface{}{"query": "-1h | * | * | " + secret}
	noLimit := map[string]interface{}{"query": query["query"], "limit": float64(1e9)}
	const big = 20 << 20

	for name, c := range map[string]struct {
		tool    string
		args    map[string]interface{}
		api     http.HandlerFunc
		outcome string // "" for no line
		limit   string
		max     int
		logged  string // the tool named, when not tool
	}{
		"detections over the result size":  {tool: "get_historic_detections", args: window(map[string]interface{}{"cat": secret, "limit": float64(1e9)}), api: page("detects", record, big), outcome: "cut", limit: "result_bytes", max: tools.MaxResultBytes},
		"detections over the default rows": {tool: "get_historic_detections", args: window(nil), api: page("detects", record, 1<<20), outcome: "cut", limit: "default_rows", max: tools.DefaultRowLimit},
		"a huge event":                     {tool: "get_historic_events", args: window(map[string]interface{}{"sid": sid}), api: compressed(`{"event":"`+secret+strings.Repeat("e", 10<<20)+`"}`, big), outcome: "cut", limit: "page_bytes", max: 2 * tools.MaxResultBytes},
		"LCQL over the result size":        {tool: "run_lcql_query", args: noLimit, api: search(big), outcome: "cut", limit: "result_bytes", max: tools.MaxResultBytes},
		"LCQL over the default rows":       {tool: "run_lcql_query", args: query, api: search(1 << 20), outcome: "cut", limit: "default_rows", max: tools.LCQLDefaultRowLimit},
		"sensors":                          {tool: "list_sensors", args: map[string]interface{}{"selector": secret}, api: sensors, outcome: "cut", limit: "sensor_list_bytes", max: tools.MaxSensorsBytes},
		"an answer read whole":             {tool: "get_event_by_atom", args: map[string]interface{}{"sid": sid, "atom": sid}, api: page("event", record, big), outcome: "refused", limit: "response_bytes", max: 16 << 20},
		"an artifact":                      {tool: "get_artifact", args: map[string]interface{}{"artifact_id": secret}, api: artifact, outcome: "refused", limit: "download_bytes", max: tools.MaxInlineDownloadBytes},
		"cut, through lc_call_tool":        {tool: "lc_call_tool", args: map[string]interface{}{"tool_name": "run_lcql_query", "parameters": noLimit}, api: search(big), outcome: "cut", limit: "result_bytes", max: tools.MaxResultBytes, logged: "run_lcql_query"},
		"refused, through lc_call_tool":    {tool: "lc_call_tool", args: map[string]interface{}{"tool_name": "get_event_by_atom", "parameters": map[string]interface{}{"sid": sid, "atom": sid}}, api: page("event", record, big), outcome: "refused", limit: "response_bytes", max: 16 << 20, logged: "get_event_by_atom"},
		"an ordinary answer":               {tool: "get_historic_detections", args: window(nil), api: page("detects", record, 0)},
		"the caller's own limit":           {tool: "get_historic_detections", args: window(map[string]interface{}{"limit": float64(2)}), api: page("detects", record, 1<<20)},
	} {
		t.Run(name, func(t *testing.T) {
			fakeAPI.Handle(t, c.api)
			ctx := fakeAPI.Context(t, auth.AuthModeUIDOAuth, queryTestOID)
			var logs bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo})))
			res, err := tools.CallTool(ctx, c.tool, c.args)
			slog.SetDefault(previous)
			require.NoError(t, err)
			text := lcqlResultText(res)
			assert.Equal(t, c.outcome == "refused", res.IsError, text[:min(len(text), 300)])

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
				return
			}
			require.Len(t, lines, 1, "each is counted once")
			got := lines[0]
			assert.NotEmpty(t, got["time"])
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
			case c.outcome == "refused" || c.limit == "page_bytes":
				assert.Zero(t, rows)
				assert.Zero(t, size)
			case c.limit == "default_rows":
				assert.Equal(t, float64(c.max), rows)
				assert.Positive(t, size)
			default:
				assert.Positive(t, rows)
				assert.InDelta(t, c.max, size, 4096, "filled up to the limit")
			}
		})
	}
}
