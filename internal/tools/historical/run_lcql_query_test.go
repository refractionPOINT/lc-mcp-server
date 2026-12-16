package historical

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/refractionpoint/lc-mcp-go/internal/auth"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/refractionpoint/lc-mcp-go/internal/tools/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const queryTestOID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"

var fakeAPI *testutil.FakeAPI

func TestMain(m *testing.M) {
	api, stop := testutil.InstallFakeAPI()
	fakeAPI = api
	code := m.Run()
	stop()
	os.Exit(code)
}

// lcqlSearchAPI answers the calls the LCQL tools make through the real SDK: the
// org's service URLs (search served by the same fake), query validation, and a
// Search API query whose pages each carry rowsPerPage rows. It counts the pages
// fetched and the cancels received.
type lcqlSearchAPI struct {
	pages       int
	rowsPerPage int
	// padBytes, when set, pads each row with that many bytes.
	padBytes int
	// partial, keyed by 1-based page number, is that page's "partial" block.
	partial map[int]map[string]any
	// validateError, when set, is the error the validate call answers with.
	validateError string
	// validated records the query each validate call was sent. mu guards it:
	// calls may run at once.
	mu        sync.Mutex
	validated []string
	pageGets  atomic.Int32
	cancels   atomic.Int32
}

func (s *lcqlSearchAPI) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		p := r.URL.Path
		switch {
		case strings.HasSuffix(p, "/orgs/"+queryTestOID+"/url"):
			_, _ = fmt.Fprintf(w, `{"url":{"search":%q}}`, fakeAPI.Server.URL)
		case r.Method == http.MethodPost && p == "/v1/search/validate":
			var body struct {
				Query string `json:"query"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			s.mu.Lock()
			s.validated = append(s.validated, body.Query)
			s.mu.Unlock()
			if s.validateError != "" {
				_ = json.NewEncoder(w).Encode(map[string]string{"error": s.validateError})
				return
			}
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodPost && p == "/v1/search":
			_, _ = w.Write([]byte(`{"queryId":"q-1"}`))
		case r.Method == http.MethodGet && p == "/v1/search/q-1":
			n := int(s.pageGets.Add(1))
			rows := make([]map[string]any, 0, s.rowsPerPage)
			for i := 0; i < s.rowsPerPage; i++ {
				data := map[string]any{"page": n, "i": i}
				if s.padBytes > 0 {
					data["pad"] = strings.Repeat("x", s.padBytes)
				}
				rows = append(rows, map[string]any{"data": data})
			}
			page := map[string]any{"type": "events", "rows": rows}
			if n < s.pages {
				page["nextToken"] = fmt.Sprintf("t-%d", n+1)
			}
			poll := map[string]any{"completed": true, "results": []any{page}}
			if p, ok := s.partial[n]; ok {
				poll["partial"] = p
			}
			_ = json.NewEncoder(w).Encode(poll)
		case r.Method == http.MethodDelete && p == "/v1/search/q-1":
			s.cancels.Add(1)
			_, _ = w.Write([]byte(`{}`))
		default:
			t.Errorf("unexpected request %s %s", r.Method, p)
			w.WriteHeader(http.StatusNotFound)
		}
	}
}

func callLCQLTool(t *testing.T, tool string, args map[string]interface{}) map[string]any {
	t.Helper()
	ctx := fakeAPI.Context(t, auth.AuthModeUIDOAuth, queryTestOID)
	res, err := tools.CallTool(ctx, tool, args)
	require.NoError(t, err)
	text := lcqlResultText(res)
	require.False(t, res.IsError, text)
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(text), &out))
	return out
}

func lcqlResultText(res *mcp.CallToolResult) string {
	var b strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return b.String()
}

// TestLCQLToolsHonourLimit drives run_lcql_query and run_lcql_query_free through the
// real SDK and the Search API. Each must stop fetching pages once its limit is met,
// cancel the search it leaves unfinished, and report has_more only when rows remain.
func TestLCQLToolsHonourLimit(t *testing.T) {
	for _, tool := range []string{"run_lcql_query", "run_lcql_query_free"} {
		t.Run(tool, func(t *testing.T) {
			t.Run("stops at the limit and cancels the unfinished search", func(t *testing.T) {
				api := &lcqlSearchAPI{pages: 5, rowsPerPage: 3}
				fakeAPI.Handle(t, api.handler(t))

				out := callLCQLTool(t, tool, map[string]interface{}{"query": "-1h | * | NEW_PROCESS | *", "limit": float64(4)})

				assert.Len(t, out["results"], 4)
				assert.Equal(t, true, out["has_more"])
				assert.Equal(t, int32(2), api.pageGets.Load(), "pages past the limit are not fetched")
				assert.Equal(t, int32(1), api.cancels.Load(), "the unfinished search is cancelled")
				assert.NotContains(t, out, "truncated_reason", "the caller's own limit is not a truncation")
				assert.NotContains(t, out, "note")
			})

			t.Run("limit met at a page boundary with more pages left", func(t *testing.T) {
				api := &lcqlSearchAPI{pages: 3, rowsPerPage: 2}
				fakeAPI.Handle(t, api.handler(t))

				out := callLCQLTool(t, tool, map[string]interface{}{"query": "-1h | * | NEW_PROCESS | *", "limit": float64(2)})

				assert.Len(t, out["results"], 2)
				assert.Equal(t, true, out["has_more"])
				assert.Equal(t, int32(1), api.pageGets.Load())
				assert.Equal(t, int32(1), api.cancels.Load())
			})

			t.Run("limit equal to the whole result is not reported as more", func(t *testing.T) {
				api := &lcqlSearchAPI{pages: 2, rowsPerPage: 2}
				fakeAPI.Handle(t, api.handler(t))

				out := callLCQLTool(t, tool, map[string]interface{}{"query": "-1h | * | NEW_PROCESS | *", "limit": float64(4)})

				assert.Len(t, out["results"], 4)
				assert.Equal(t, false, out["has_more"])
				assert.Equal(t, int32(0), api.cancels.Load(), "a finished search is not cancelled")
			})

			t.Run("no limit over many pages stops at the default row limit and says so", func(t *testing.T) {
				api := &lcqlSearchAPI{pages: 40, rowsPerPage: 100}
				fakeAPI.Handle(t, api.handler(t))

				out := callLCQLTool(t, tool, map[string]interface{}{"query": "-1h | * | NEW_PROCESS | *"})

				assert.Len(t, out["results"], tools.LCQLDefaultRowLimit)
				assert.Equal(t, true, out["has_more"])
				assert.Equal(t, tools.TruncatedDefaultRowLimit, out["truncated_reason"])
				assert.Contains(t, out["note"], "no limit was given")
				assert.Equal(t, int32(tools.LCQLDefaultRowLimit/100), api.pageGets.Load(), "pages past the default limit are not fetched")
				assert.Equal(t, int32(1), api.cancels.Load(), "the unfinished search is cancelled")
			})

			t.Run("a huge limit stops at the result size cap and says so", func(t *testing.T) {
				api := &lcqlSearchAPI{pages: 40, rowsPerPage: 10, padBytes: 100_000}
				fakeAPI.Handle(t, api.handler(t))

				out := callLCQLTool(t, tool, map[string]interface{}{"query": "-1h | * | NEW_PROCESS | *", "limit": float64(1e9)})

				results := out["results"].([]any)
				assert.Equal(t, tools.MaxResultBytes/100_000, len(results), "rows stop at the one that would cross the cap")
				assert.Equal(t, true, out["has_more"])
				assert.Equal(t, tools.TruncatedMaxResultBytes, out["truncated_reason"])
				assert.Contains(t, out["note"], "result size cap")
				assert.Equal(t, int32(tools.MaxResultBytes/100_000/10+1), api.pageGets.Load(), "pages past the cap are not fetched")
				assert.Equal(t, int32(1), api.cancels.Load())
			})

			t.Run("no limit reads every page and cancels nothing", func(t *testing.T) {
				api := &lcqlSearchAPI{pages: 3, rowsPerPage: 2}
				fakeAPI.Handle(t, api.handler(t))

				out := callLCQLTool(t, tool, map[string]interface{}{"query": "-1h | * | NEW_PROCESS | *"})

				assert.Len(t, out["results"], 6)
				assert.Equal(t, false, out["has_more"])
				assert.Equal(t, int32(3), api.pageGets.Load())
				assert.Equal(t, int32(0), api.cancels.Load())
				assert.NotContains(t, out, "truncated_reason")
			})
		})
	}
}

// TestLCQLToolsReportPartialResults checks that a search the Search API marks as
// non-exhaustive is reported as such, with every page's reasons and counts, and
// that a complete search carries no partial field.
func TestLCQLToolsReportPartialResults(t *testing.T) {
	for _, tool := range []string{"run_lcql_query", "run_lcql_query_free"} {
		t.Run(tool, func(t *testing.T) {
			t.Run("partial pages are merged into the result", func(t *testing.T) {
				api := &lcqlSearchAPI{pages: 3, rowsPerPage: 1, partial: map[int]map[string]any{
					1: {"reasons": []string{"batch_fetch_error"}, "batchFetchErrors": 2},
					3: {"reasons": []string{"batch_fetch_error", "event_too_large"}, "batchFetchErrors": 1, "eventsSkippedTooLarge": 4},
				}}
				fakeAPI.Handle(t, api.handler(t))

				out := callLCQLTool(t, tool, map[string]interface{}{"query": "-1h | * | NEW_PROCESS | *"})

				require.Contains(t, out, "partial")
				partial := out["partial"].(map[string]any)
				assert.Equal(t, []any{"batch_fetch_error", "event_too_large"}, partial["reasons"])
				assert.Equal(t, float64(3), partial["batchFetchErrors"])
				assert.Equal(t, float64(4), partial["eventsSkippedTooLarge"])
			})

			t.Run("a complete search has no partial field", func(t *testing.T) {
				api := &lcqlSearchAPI{pages: 2, rowsPerPage: 1}
				fakeAPI.Handle(t, api.handler(t))

				out := callLCQLTool(t, tool, map[string]interface{}{"query": "-1h | * | NEW_PROCESS | *"})

				assert.NotContains(t, out, "partial")
			})
		})
	}
}

// run_lcql_query_free puts a default time range in front of a query that has
// none, so the SDK reports parse positions in that longer text. The tool must
// report them in the query the caller wrote.
func TestRunLCQLQueryFreeReportsPositionsInCallersQuery(t *testing.T) {
	cases := []struct {
		name  string
		query string
		// sent is the query the SDK sends the Search API, and sentErr the
		// error the Search API reports for it, with positions in that text.
		sent    string
		sentErr string
		want    string
	}{
		{
			name:    "no time range",
			query:   `* | NEW_PROCESS | event/COMMAND_LINE contians "x"`,
			sent:    `* | NEW_PROCESS | event/COMMAND_LINE contians "x"`,
			sentErr: "failed to transcode query: " + "1:38 (37): no match found",
			want:    "invalid LCQL query: " + "failed to transcode query: " + "1:38 (37): no match found",
		},
		{
			name:    "no time range, multi-line",
			query:   "* | NEW_PROCESS\n| event/COMMAND_LINE contians \"x\"",
			sent:    "* | NEW_PROCESS\n| event/COMMAND_LINE contians \"x\"",
			sentErr: "failed to transcode query: " + "2:22 (37): no match found",
			want:    "invalid LCQL query: " + "failed to transcode query: " + "2:22 (37): no match found",
		},
		{
			name:    "the caller's own time range",
			query:   `-24h | * | NEW_PROCESS | event/COMMAND_LINE contians "x"`,
			sent:    `* | NEW_PROCESS | event/COMMAND_LINE contians "x"`,
			sentErr: "failed to transcode query: " + "1:38 (37): no match found",
			want:    "invalid LCQL query: " + "failed to transcode query: " + "1:45 (44): no match found",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			api := &lcqlSearchAPI{validateError: c.sentErr}
			fakeAPI.Handle(t, api.handler(t))

			ctx := fakeAPI.Context(t, auth.AuthModeUIDOAuth, queryTestOID)
			res, err := tools.CallTool(ctx, "run_lcql_query_free", map[string]interface{}{"query": c.query})
			require.NoError(t, err)
			require.True(t, res.IsError)
			assert.Equal(t, c.want, lcqlResultText(res))
			assert.Equal(t, []string{c.sent}, api.validated)
			assert.Zero(t, api.pageGets.Load(), "an invalid query is not run")
		})
	}
}
