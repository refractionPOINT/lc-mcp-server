package historical

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/refractionpoint/lc-mcp-go/internal/auth"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// detectionsAPI serves pages of historic detections, each carrying perPage
// detections, and counts the pages fetched. The cursor names the next page.
type detectionsAPI struct {
	pages    int
	perPage  int
	padBytes int
	pageGets atomic.Int32
	limits   []string
}

func (s *detectionsAPI) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodGet || r.URL.Path != "/v1/insight/"+queryTestOID+"/detections" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		s.pageGets.Add(1)
		s.limits = append(s.limits, r.URL.Query().Get("limit"))
		n := 1
		if c := r.URL.Query().Get("cursor"); c != "-" {
			n, _ = strconv.Atoi(strings.TrimPrefix(c, "p"))
		}
		detects := make([]map[string]any, 0, s.perPage)
		for i := 0; i < s.perPage; i++ {
			d := map[string]any{"detect_id": fmt.Sprintf("d-%d-%d", n, i), "cat": "c <&>"}
			if s.padBytes > 0 {
				d["detect"] = map[string]any{"pad": strings.Repeat("x", s.padBytes)}
			}
			detects = append(detects, d)
		}
		resp := map[string]any{"detects": detects}
		if n < s.pages {
			resp["next_cursor"] = fmt.Sprintf("p%d", n+1)
		}
		_ = json.NewEncoder(w).Encode(resp)
	}
}

func callDetections(t *testing.T, args map[string]interface{}) map[string]any {
	t.Helper()
	args["start"] = float64(1700000000)
	args["end"] = float64(1700003600)
	ctx := fakeAPI.Context(t, auth.AuthModeUIDOAuth, queryTestOID)
	res, err := tools.CallTool(ctx, "get_historic_detections", args)
	require.NoError(t, err)
	text := lcqlResultText(res)
	require.False(t, res.IsError, text)
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(text), &out))
	return out
}

// TestHistoricDetectionsBounds drives get_historic_detections through the real
// SDK. With no limit it used to follow every page and hold every detection.
func TestHistoricDetectionsBounds(t *testing.T) {
	t.Run("no limit over many pages stops at the default row limit and says so", func(t *testing.T) {
		api := &detectionsAPI{pages: 40, perPage: 100}
		fakeAPI.Handle(t, api.handler(t))

		out := callDetections(t, map[string]interface{}{})

		assert.Equal(t, float64(tools.DefaultRowLimit), out["count"])
		assert.Len(t, out["detections"], tools.DefaultRowLimit)
		assert.Equal(t, true, out["has_more"])
		assert.Equal(t, tools.TruncatedDefaultRowLimit, out["truncated_reason"])
		assert.Contains(t, out["note"], "no limit was given")
		assert.Equal(t, int32(tools.DefaultRowLimit/100), api.pageGets.Load(), "pages past the default limit are not fetched")
		assert.Equal(t, "0", api.limits[0], "the API is asked as before")
	})

	t.Run("no limit on a result that ends at the default limit is not cut", func(t *testing.T) {
		api := &detectionsAPI{pages: 10, perPage: 100}
		fakeAPI.Handle(t, api.handler(t))

		out := callDetections(t, map[string]interface{}{})

		assert.Equal(t, float64(tools.DefaultRowLimit), out["count"])
		assert.NotContains(t, out, "has_more")
		assert.NotContains(t, out, "truncated_reason")
	})

	t.Run("a huge limit stops at the result size cap and says so", func(t *testing.T) {
		api := &detectionsAPI{pages: 40, perPage: 10, padBytes: 100_000}
		fakeAPI.Handle(t, api.handler(t))

		out := callDetections(t, map[string]interface{}{"limit": float64(1e9)})

		assert.Equal(t, float64(tools.MaxResultBytes/100_000), out["count"])
		assert.Equal(t, true, out["has_more"])
		assert.Equal(t, tools.TruncatedMaxResultBytes, out["truncated_reason"])
		assert.Contains(t, out["note"], "result size cap")
		assert.Equal(t, int32(tools.MaxResultBytes/100_000/10+1), api.pageGets.Load(), "pages past the cap are not fetched")
	})

	t.Run("a limit reached inside the last page is not cut", func(t *testing.T) {
		api := &detectionsAPI{pages: 2, perPage: 3}
		fakeAPI.Handle(t, api.handler(t))

		out := callDetections(t, map[string]interface{}{"limit": float64(5)})

		assert.Equal(t, float64(5), out["count"])
		assert.NotContains(t, out, "has_more")
		assert.NotContains(t, out, "truncated_reason")
		assert.Equal(t, int32(2), api.pageGets.Load())
	})

	t.Run("a limit too large for an int is a huge limit, not no limit", func(t *testing.T) {
		api := &detectionsAPI{pages: 15, perPage: 100}
		fakeAPI.Handle(t, api.handler(t))

		out := callDetections(t, map[string]interface{}{"limit": float64(1e19)})

		assert.Equal(t, float64(1500), out["count"])
		assert.NotContains(t, out, "truncated_reason")
	})

	t.Run("a small explicit limit behaves as before", func(t *testing.T) {
		api := &detectionsAPI{pages: 5, perPage: 3}
		fakeAPI.Handle(t, api.handler(t))

		ctx := fakeAPI.Context(t, auth.AuthModeUIDOAuth, queryTestOID)
		res, err := tools.CallTool(ctx, "get_historic_detections", map[string]interface{}{
			"start": float64(1700000000), "end": float64(1700003600), "limit": float64(4)})
		require.NoError(t, err)
		text := lcqlResultText(res)
		require.False(t, res.IsError, text)

		assert.Equal(t, int32(2), api.pageGets.Load())
		assert.Equal(t, "4", api.limits[0])
		var out struct {
			Detections []map[string]any `json:"detections"`
			Count      int              `json:"count"`
		}
		require.NoError(t, json.Unmarshal([]byte(text), &out))
		assert.Equal(t, 4, out.Count)
		assert.Equal(t, "d-2-0", out.Detections[3]["detect_id"])
		assert.NotContains(t, text, "has_more")
		assert.NotContains(t, text, "truncated_reason")
		assert.Contains(t, text, `"cat":"c <&>"`, "no HTML escaping, as before")
	})
}
