package historical

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/refractionpoint/lc-mcp-go/internal/auth"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/refractionpoint/lc-mcp-go/internal/tools/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// hugePageRow is the shape of a small aggregation row: a page of these takes
// about 18 times its size once decoded.
const hugePageRow = `{"mtd":{"id":"","ts":0,"stream":"event","projection":true},"data":{"count":1,"host":"host-1","u":{"a":1}}}`

// hugePage answers every page fetch with one page of rows of about size bytes.
func hugePage(t *testing.T, row string, size int) *lcqlSearchAPI {
	api := &lcqlSearchAPI{}
	rest := api.handler(t)
	fakeAPI.Handle(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/v1/search/q-1" {
			api.pageGets.Add(1)
			testutil.WriteHugeSearchPage(w, row, size)
			return
		}
		rest(w, r)
	})
	return api
}

// denseRow is a row of about size bytes of the shape that costs most to decode:
// about 60 times its size.
func denseRow(size int) string {
	return `{"data":{"list":[{"a":1}` + strings.Repeat(`,{"a":1}`, size/8-4) + `]}}`
}

// measureLCQLTool calls tool and returns its answer and the most memory the call
// took.
func measureLCQLTool(t *testing.T, tool string, args map[string]interface{}) (map[string]any, uint64) {
	t.Helper()
	ctx := fakeAPI.Context(t, auth.AuthModeUIDOAuth, queryTestOID)
	var res *mcp.CallToolResult
	var err error
	peak := testutil.PeakHeapGrowth(func() { res, err = tools.CallTool(ctx, tool, args) })
	require.NoError(t, err)
	require.False(t, res.IsError, lcqlResultText(res))
	t.Logf("peak heap growth %d MB", peak>>20)
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(lcqlResultText(res)), &out))
	return out, peak
}

// One page of results can be any size. Decoded whole, a page of 200 MB took
// more than 3 GB, and the instance with it.
func TestLCQLToolsMemoryOnOneHugePage(t *testing.T) {
	for _, tool := range []string{"run_lcql_query", "run_lcql_query_free"} {
		t.Run(tool, func(t *testing.T) {
			api := hugePage(t, hugePageRow, 200<<20)
			out, peak := measureLCQLTool(t, tool, map[string]interface{}{"query": "-1h | * | * | *", "limit": float64(1e9)})
			assert.Less(t, peak, uint64(512<<20))
			assert.Greater(t, len(out["results"].([]any)), 30_000)
			assert.Equal(t, true, out["has_more"])
			assert.Equal(t, tools.TruncatedMaxResultBytes, out["truncated_reason"])
			assert.Contains(t, out["note"], "narrow the time range")
			assert.Contains(t, out["note"], "not known whether it also skipped")
			assert.Equal(t, int32(1), api.pageGets.Load())
			assert.Equal(t, int32(1), api.cancels.Load())
		})
	}

	for name, c := range map[string]struct {
		row      string
		args     map[string]interface{}
		wantRows int
	}{
		"small rows, asking for every one": {hugePageRow, map[string]interface{}{"query": "-1h | * | * | *", "limit": float64(1e9)}, 30_000},
		"64 KiB rows":                      {denseRow(64 << 10), map[string]interface{}{"query": "-1h | * | * | *"}, 60},
		"1 MiB rows":                       {denseRow(1 << 20), map[string]interface{}{"query": "-1h | * | * | *"}, 4},
		"one row of the largest size":      {denseRow(8<<20 - 1024), map[string]interface{}{"query": "-1h | * | * | *"}, 1},
	} {
		t.Run("20 calls at once: "+name, func(t *testing.T) {
			api := hugePage(t, c.row, 200<<20)
			answers := make([]string, 20)
			peak := testutil.PeakHeapGrowth(func() {
				var wg sync.WaitGroup
				for i := range answers {
					wg.Go(func() {
						ctx := fakeAPI.Context(t, auth.AuthModeUIDOAuth, queryTestOID)
						res, err := tools.CallTool(ctx, "run_lcql_query_free", c.args)
						if assert.NoError(t, err) && assert.False(t, res.IsError) {
							answers[i] = lcqlResultText(res)
						}
					})
				}
				wg.Wait()
			})
			t.Logf("peak heap growth %d MB", peak>>20)
			assert.Less(t, peak, uint64(5<<29), "as many calls as an instance takes fit in its 4 GiB")
			assert.Equal(t, int32(20), api.pageGets.Load())
			var out struct {
				Results []json.RawMessage `json:"results"`
				HasMore bool              `json:"has_more"`
			}
			for _, answer := range answers {
				require.NoError(t, json.Unmarshal([]byte(answer), &out))
				assert.GreaterOrEqual(t, len(out.Results), c.wantRows)
				assert.True(t, out.HasMore)
			}
		})
	}

	t.Run("one huge row", func(t *testing.T) {
		hugePage(t, `{"data":{"list":"`+strings.Repeat("0123456789abcdef", 1<<20)+`"}}`, 200<<20)
		out, peak := measureLCQLTool(t, "run_lcql_query_free", map[string]interface{}{"query": "-1h | * | * | *"})
		assert.Less(t, peak, uint64(512<<20))
		assert.Empty(t, out["results"])
		assert.Equal(t, true, out["has_more"])
		assert.Equal(t, tools.TruncatedMaxResultBytes, out["truncated_reason"])
		assert.Contains(t, out["note"], "No rows are returned")
	})

	t.Run("a small limit on a huge page", func(t *testing.T) {
		hugePage(t, hugePageRow, 200<<20)
		out := callLCQLTool(t, "run_lcql_query", map[string]interface{}{"query": "-1h | * | * | *", "limit": float64(5)})
		require.Len(t, out["results"], 5)
		assert.Equal(t, true, out["has_more"])
		assert.NotContains(t, out, "truncated_reason", "the caller's own limit is not a truncation")
		assert.Contains(t, out["note"], "not known whether it also skipped")
	})
}
