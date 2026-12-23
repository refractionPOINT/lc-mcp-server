package hive

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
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

// savedQueryAPI answers the calls run_saved_query makes through the real SDK: the
// org's service URLs (search served by the same fake), the saved query record, and
// a Search API query whose pages each carry rowsPerPage rows. It counts the pages
// fetched and the cancels received.
type savedQueryAPI struct {
	pages       int
	rowsPerPage int
	// padBytes, when set, pads each row with that many bytes.
	padBytes int
	// partial, keyed by 1-based page number, is that page's "partial" block.
	partial  map[int]map[string]any
	pageGets atomic.Int32
	cancels  atomic.Int32
}

func (s *savedQueryAPI) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		p := r.URL.Path
		switch {
		case strings.HasSuffix(p, "/orgs/"+orgA+"/url"):
			_, _ = fmt.Fprintf(w, `{"url":{"search":%q}}`, fakeAPI.Server.URL)
		case strings.Contains(p, "/hive/query/"+orgA+"/my-query/data"):
			_, _ = w.Write([]byte(`{"data":{"query":"-1h | * | NEW_PROCESS | *"}}`))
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

func runSavedQuery(t *testing.T, args map[string]interface{}) map[string]any {
	t.Helper()
	ctx := fakeAPI.Context(t, auth.AuthModeUIDOAuth, orgA)
	res, err := tools.CallTool(ctx, "run_saved_query", args)
	require.NoError(t, err)
	require.False(t, res.IsError, resultText(res))
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(resultText(res)), &out))
	return out
}

// TestRunSavedQueryHonoursLimit drives run_saved_query through the real SDK and the
// Search API. A whole-query SDK call would fetch every page before a limit could
// apply, so the tool reads page by page: it must stop fetching once the limit is
// met and cancel the search it leaves unfinished.
func TestRunSavedQueryHonoursLimit(t *testing.T) {
	t.Run("stops at the limit and cancels the unfinished search", func(t *testing.T) {
		api := &savedQueryAPI{pages: 5, rowsPerPage: 3}
		fakeAPI.Handle(t, api.handler(t))

		out := runSavedQuery(t, map[string]interface{}{"query_name": "my-query", "limit": float64(4)})

		assert.Equal(t, float64(4), out["count"])
		assert.Len(t, out["results"], 4)
		assert.Equal(t, true, out["has_more"])
		assert.Equal(t, int32(2), api.pageGets.Load(), "pages past the limit are not fetched")
		assert.Equal(t, int32(1), api.cancels.Load(), "the unfinished search is cancelled")
		assert.NotContains(t, out, "truncated_reason", "the caller's own limit is not a truncation")
	})

	t.Run("limit met exactly at a page boundary with more pages left", func(t *testing.T) {
		api := &savedQueryAPI{pages: 3, rowsPerPage: 2}
		fakeAPI.Handle(t, api.handler(t))

		out := runSavedQuery(t, map[string]interface{}{"query_name": "my-query", "limit": float64(2)})

		assert.Equal(t, float64(2), out["count"])
		assert.Equal(t, true, out["has_more"])
		assert.Equal(t, int32(1), api.pageGets.Load())
		assert.Equal(t, int32(1), api.cancels.Load())
	})

	t.Run("no limit over many pages stops at the default row limit and says so", func(t *testing.T) {
		api := &savedQueryAPI{pages: 40, rowsPerPage: 100}
		fakeAPI.Handle(t, api.handler(t))

		out := runSavedQuery(t, map[string]interface{}{"query_name": "my-query"})

		assert.Equal(t, float64(tools.LCQLDefaultRowLimit), out["count"])
		assert.Equal(t, true, out["has_more"])
		assert.Equal(t, tools.TruncatedDefaultRowLimit, out["truncated_reason"])
		assert.Contains(t, out["note"], "no limit was given")
		assert.Equal(t, int32(tools.LCQLDefaultRowLimit/100), api.pageGets.Load(), "pages past the default limit are not fetched")
		assert.Equal(t, int32(1), api.cancels.Load())
	})

	t.Run("a huge limit stops at the result size cap and says so", func(t *testing.T) {
		api := &savedQueryAPI{pages: 40, rowsPerPage: 10, padBytes: 100_000}
		fakeAPI.Handle(t, api.handler(t))

		out := runSavedQuery(t, map[string]interface{}{"query_name": "my-query", "limit": float64(1e9)})

		assert.Equal(t, float64(tools.MaxResultBytes/100_000), out["count"])
		assert.Equal(t, true, out["has_more"])
		assert.Equal(t, tools.TruncatedMaxResultBytes, out["truncated_reason"])
		assert.Equal(t, int32(tools.MaxResultBytes/100_000/10+1), api.pageGets.Load(), "pages past the cap are not fetched")
		assert.Equal(t, int32(1), api.cancels.Load())
	})

	t.Run("no limit reads every page and cancels nothing", func(t *testing.T) {
		api := &savedQueryAPI{pages: 3, rowsPerPage: 2}
		fakeAPI.Handle(t, api.handler(t))

		out := runSavedQuery(t, map[string]interface{}{"query_name": "my-query"})

		assert.Equal(t, float64(6), out["count"])
		assert.Equal(t, false, out["has_more"])
		assert.Equal(t, int32(3), api.pageGets.Load())
		assert.Equal(t, int32(0), api.cancels.Load(), "a finished search is not cancelled")
		assert.NotContains(t, out, "cursor")
	})

	t.Run("limit equal to the whole result is not reported as more", func(t *testing.T) {
		api := &savedQueryAPI{pages: 2, rowsPerPage: 2}
		fakeAPI.Handle(t, api.handler(t))

		out := runSavedQuery(t, map[string]interface{}{"query_name": "my-query", "limit": float64(4)})

		assert.Equal(t, float64(4), out["count"])
		assert.Equal(t, false, out["has_more"])
		assert.Equal(t, int32(0), api.cancels.Load())
	})

	t.Run("a non-positive limit is refused before any query", func(t *testing.T) {
		api := &savedQueryAPI{pages: 1, rowsPerPage: 1}
		fakeAPI.Handle(t, api.handler(t))
		ctx := fakeAPI.Context(t, auth.AuthModeUIDOAuth, orgA)

		res, err := tools.CallTool(ctx, "run_saved_query", map[string]interface{}{"query_name": "my-query", "limit": float64(0)})
		require.NoError(t, err)
		require.True(t, res.IsError)
		assert.Contains(t, resultText(res), "limit must be greater than 0")
		assert.Empty(t, fakeAPI.Requests())
	})
}

// One page of results can be any size; see TestLCQLToolsMemoryOnOneHugePage.
func TestRunSavedQueryMemoryOnOneHugePage(t *testing.T) {
	api := &savedQueryAPI{}
	rest := api.handler(t)
	fakeAPI.Handle(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/v1/search/q-1" {
			testutil.WriteHugeSearchPage(w, `{"mtd":{"id":""},"data":{"count":1,"host":"host-1","u":{"a":1}}}`, 200<<20)
			return
		}
		rest(w, r)
	})
	ctx := fakeAPI.Context(t, auth.AuthModeUIDOAuth, orgA)
	var res *mcp.CallToolResult
	var err error
	peak := testutil.PeakHeapGrowth(func() {
		res, err = tools.CallTool(ctx, "run_saved_query", map[string]interface{}{"query_name": "my-query", "limit": float64(1e9)})
	})
	require.NoError(t, err)
	require.False(t, res.IsError, resultText(res))
	t.Logf("peak heap growth %d MB", peak>>20)
	assert.Less(t, peak, uint64(512<<20))
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(resultText(res)), &out))
	assert.Equal(t, tools.TruncatedMaxResultBytes, out["truncated_reason"])
	assert.Equal(t, int32(1), api.cancels.Load())
}

// TestRunSavedQueryReportsPartialResults checks that a search the Search API
// marks as non-exhaustive is reported as such, and that pages not read (the
// limit stopped first) contribute nothing.
func TestRunSavedQueryReportsPartialResults(t *testing.T) {
	api := &savedQueryAPI{pages: 3, rowsPerPage: 2, partial: map[int]map[string]any{
		1: {"reasons": []string{"batch_fetch_error"}, "batchFetchErrors": 1},
		3: {"reasons": []string{"event_too_large"}, "eventsSkippedTooLarge": 9},
	}}
	fakeAPI.Handle(t, api.handler(t))

	out := runSavedQuery(t, map[string]interface{}{"query_name": "my-query", "limit": float64(3)})

	require.Contains(t, out, "partial")
	partial := out["partial"].(map[string]any)
	assert.Equal(t, []any{"batch_fetch_error"}, partial["reasons"])
	assert.Equal(t, float64(1), partial["batchFetchErrors"])
	assert.NotContains(t, partial, "eventsSkippedTooLarge", "page 3 was never fetched")
	assert.Equal(t, int32(2), api.pageGets.Load())
}

// A saved query that would run past the time limit is stopped and cancelled, and the
// rows read by then are returned as an incomplete result.
func TestRunSavedQueryStopsAtTheTimeLimit(t *testing.T) {
	api := &savedQueryAPI{pages: 2, rowsPerPage: 3}
	rest := api.handler(t)
	// Without the limit, the call waits for this and then answers in full.
	slowPageEnds := time.After(15 * time.Second)
	fakeAPI.Handle(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/v1/search/q-1" && api.pageGets.Load() == 1 {
			select {
			case <-r.Context().Done():
			case <-slowPageEnds:
			}
		}
		rest(w, r)
	})
	ctx := tools.WithLCQLDeadline(fakeAPI.Context(t, auth.AuthModeUIDOAuth, orgA), time.Now().Add(time.Second))

	res, err := tools.CallTool(ctx, "run_saved_query", map[string]interface{}{"query_name": "my-query"})

	require.NoError(t, err)
	require.False(t, res.IsError, resultText(res))
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(resultText(res)), &out))
	assert.Len(t, out["results"], 3)
	assert.Equal(t, float64(3), out["count"])
	assert.Equal(t, true, out["has_more"])
	assert.Equal(t, tools.TruncatedTimeLimit, out["truncated_reason"])
	assert.Contains(t, out["note"], "This result is incomplete")
	assert.Equal(t, int32(1), api.cancels.Load())
}

// With no rows to return, the answer is an error that a caller who knows only the name
// of the query can act on.
func TestRunSavedQuerySaysWhenNothingWasFoundInTime(t *testing.T) {
	api := &savedQueryAPI{pages: 1, rowsPerPage: 1}
	rest := api.handler(t)
	slowPageEnds := time.After(15 * time.Second)
	fakeAPI.Handle(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/v1/search/q-1" {
			select {
			case <-r.Context().Done():
			case <-slowPageEnds:
			}
		}
		rest(w, r)
	})
	ctx := tools.WithLCQLDeadline(fakeAPI.Context(t, auth.AuthModeUIDOAuth, orgA), time.Now().Add(time.Second))

	res, err := tools.CallTool(ctx, "run_saved_query", map[string]interface{}{"query_name": "my-query"})

	require.NoError(t, err)
	require.True(t, res.IsError, resultText(res))
	assert.Contains(t, resultText(res), "does not mean that nothing matches")
	assert.Contains(t, resultText(res), "run a changed copy of it with run_lcql_query. The saved query is: -1h | * | NEW_PROCESS | *")
	assert.Equal(t, int32(1), api.cancels.Load())
}
