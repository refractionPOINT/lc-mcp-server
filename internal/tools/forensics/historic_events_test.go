package forensics

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strconv"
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

const eventsTestOID = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
const eventsTestSID = "cccccccc-cccc-cccc-cccc-cccccccccccc"

var fakeAPI *testutil.FakeAPI

func TestMain(m *testing.M) {
	api, stop := testutil.InstallFakeAPI()
	fakeAPI = api
	code := m.Run()
	stop()
	os.Exit(code)
}

// eventsAPI serves pages of a sensor's historic events, each carrying perPage
// events, and counts the pages fetched. failAt is a 1-based page that fails, 0 for none.
type eventsAPI struct {
	pages    int
	perPage  int
	padBytes int
	failAt   int
	pageGets atomic.Int32
}

func (s *eventsAPI) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodGet || r.URL.Path != "/v1/insight/"+eventsTestOID+"/"+eventsTestSID {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		s.pageGets.Add(1)
		n := 1
		if c := r.URL.Query().Get("cursor"); c != "-" {
			n, _ = strconv.Atoi(strings.TrimPrefix(c, "p"))
		}
		if n == s.failAt {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"page failed"}`))
			return
		}
		events := make([]map[string]any, 0, s.perPage)
		for i := 0; i < s.perPage; i++ {
			e := map[string]any{"routing": map[string]any{"event_id": fmt.Sprintf("e-%d-%d", n, i)}}
			if s.padBytes > 0 {
				e["event"] = map[string]any{"pad": strings.Repeat("x", s.padBytes)}
			}
			events = append(events, e)
		}
		assert.Equal(t, "true", r.URL.Query().Get("is_compressed"), "the API decodes a page that is not whole")
		resp := map[string]any{"events": testutil.Compressed(events)}
		if n < s.pages {
			resp["next_cursor"] = fmt.Sprintf("p%d", n+1)
		}
		_ = json.NewEncoder(w).Encode(resp)
	}
}

func callHistoricEvents(t *testing.T, args map[string]interface{}) map[string]any {
	t.Helper()
	args["sid"] = eventsTestSID
	args["start"] = float64(1700000000)
	args["end"] = float64(1700003600)
	ctx := fakeAPI.Context(t, auth.AuthModeUIDOAuth, eventsTestOID)
	res, err := tools.CallTool(ctx, "get_historic_events", args)
	require.NoError(t, err)
	var b strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	require.False(t, res.IsError, b.String())
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(b.String()), &out))
	return out
}

// TestHistoricEventsResultSizeCap drives get_historic_events through the real
// SDK. A large explicit limit used to hold every event of every page.
func TestHistoricEventsResultSizeCap(t *testing.T) {
	t.Run("a huge limit stops at the result size cap and says so", func(t *testing.T) {
		api := &eventsAPI{pages: 40, perPage: 10, padBytes: 100_000}
		fakeAPI.Handle(t, api.handler(t))

		out := callHistoricEvents(t, map[string]interface{}{"limit": float64(1e9)})

		assert.Equal(t, float64(tools.MaxResultBytes/100_000), out["count"])
		assert.Equal(t, true, out["has_more"])
		assert.Equal(t, tools.TruncatedMaxResultBytes, out["truncated_reason"])
		assert.Contains(t, out["note"], "result size cap")
		assert.NotContains(t, out, "truncated", "a deliberate cut is not a failed page")
		assert.Equal(t, int32(tools.MaxResultBytes/100_000/10+1), api.pageGets.Load(), "pages past the cap are not fetched")
	})

	t.Run("the default limit says that there may be more", func(t *testing.T) {
		api := &eventsAPI{pages: 30, perPage: 50}
		fakeAPI.Handle(t, api.handler(t))

		out := callHistoricEvents(t, map[string]interface{}{})

		assert.Equal(t, float64(1000), out["count"])
		assert.Equal(t, "e-1-0", out["events"].([]any)[0].(map[string]any)["routing"].(map[string]any)["event_id"])
		assert.Equal(t, true, out["has_more"])
		assert.Equal(t, tools.TruncatedDefaultRowLimit, out["truncated_reason"])
		assert.Contains(t, out["note"], "Only the first 1000 rows are returned because no limit was given; there may be more.")
		assert.NotContains(t, out, "truncated")
	})

	t.Run("the caller's own limit says that there may be more", func(t *testing.T) {
		for name, limit := range map[string]float64{"inside a page": 70, "at the end of a page": 100} {
			t.Run(name, func(t *testing.T) {
				api := &eventsAPI{pages: 30, perPage: 50}
				fakeAPI.Handle(t, api.handler(t))

				out := callHistoricEvents(t, map[string]interface{}{"limit": limit})

				assert.Equal(t, limit, out["count"])
				assert.Equal(t, true, out["has_more"])
				assert.Equal(t, tools.StoppedAtLimit, out["truncated_reason"])
				assert.Contains(t, out["note"], "because that is the limit asked for; there may be more.")
				assert.NotContains(t, out, "truncated")
			})
		}
	})

	t.Run("every event there is says nothing of more", func(t *testing.T) {
		for name, args := range map[string]map[string]interface{}{"by default": {}, "at the limit": {"limit": float64(100)}} {
			t.Run(name, func(t *testing.T) {
				api := &eventsAPI{pages: 2, perPage: 50}
				fakeAPI.Handle(t, api.handler(t))

				out := callHistoricEvents(t, args)

				assert.Equal(t, float64(100), out["count"])
				for _, k := range []string{"has_more", "truncated_reason", "note", "truncated"} {
					assert.NotContains(t, out, k)
				}
			})
		}
	})

	t.Run("a limit that is not positive is the default one", func(t *testing.T) {
		api := &eventsAPI{pages: 30, perPage: 50}
		fakeAPI.Handle(t, api.handler(t))
		assert.Equal(t, float64(1000), callHistoricEvents(t, map[string]interface{}{"limit": float64(0)})["count"])
	})

	t.Run("a failed page still reads as truncated, a partial result", func(t *testing.T) {
		api := &eventsAPI{pages: 5, perPage: 3, failAt: 2}
		fakeAPI.Handle(t, api.handler(t))

		out := callHistoricEvents(t, map[string]interface{}{"limit": float64(100)})

		assert.Equal(t, float64(3), out["count"])
		assert.Equal(t, true, out["truncated"])
		assert.NotEmpty(t, out["error"])
		assert.NotContains(t, out, "truncated_reason")
		assert.NotContains(t, out, "has_more")
	})
}

func TestHistoricEventsCapOnAPagesLastEvent(t *testing.T) {
	// 41 events of about 100 KB fit under the cap, so the 42nd, the last of
	// page 1, is the one refused; page 2 fails if the pager goes on to it.
	perPage := tools.MaxResultBytes/100_000 + 1
	api := &eventsAPI{pages: 3, perPage: perPage, padBytes: 100_000, failAt: 2}
	fakeAPI.Handle(t, api.handler(t))

	out := callHistoricEvents(t, map[string]interface{}{"limit": float64(1e9)})

	assert.Equal(t, float64(perPage-1), out["count"])
	assert.Equal(t, tools.TruncatedMaxResultBytes, out["truncated_reason"])
	assert.NotContains(t, out, "truncated", "the cap came first; a later page's failure is not this result's")
	assert.NotContains(t, out, "error")
}

const timeLimitLine = `"tool":"get_historic_events","outcome":"cut","limit":"time","limit_value":0,"returned_rows":%d,`

// The API gives a page up with this answer when it reads 50 seconds without a match.
const eventsGaveUp = `{"error":"timeout: events query hard deadline reached"}`

func TestHistoricEventsThatTakeTooLong(t *testing.T) {
	const newest = 1700003000
	// page answers with 2 events, the newest first, and names a next page.
	page := func(w http.ResponseWriter) {
		events := []map[string]any{}
		for i := range 2 {
			events = append(events, map[string]any{"routing": map[string]any{"event_id": strconv.Itoa(i), "event_time": int64(newest-i*60) * 1000}})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"events": testutil.Compressed(events), "next_cursor": "p2"})
	}
	gaveUp := func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(eventsGaveUp))
	}
	neverComes := func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }
	for name, slow := range map[string]http.HandlerFunc{"the API gives a page up": gaveUp, "a page never comes": neverComes} {
		call := func(t *testing.T, handler http.HandlerFunc) (*mcp.CallToolResult, string, string) {
			fakeAPI.Handle(t, handler)
			logs := &bytes.Buffer{}
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(logs, nil)))
			t.Cleanup(func() { slog.SetDefault(previous) })
			ctx := tools.WithLCQLDeadline(fakeAPI.Context(t, auth.AuthModeUIDOAuth, eventsTestOID), time.Now().Add(500*time.Millisecond))
			res, err := tools.CallTool(ctx, "get_historic_events", map[string]interface{}{"sid": eventsTestSID, "start": float64(1699990000), "end": float64(1700003600)})
			require.NoError(t, err)
			return res, res.Content[0].(mcp.TextContent).Text, logs.String()
		}
		t.Run(name+" after another", func(t *testing.T) {
			res, text, logs := call(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("cursor") == "-" {
					page(w)
					return
				}
				slow(w, r)
			})
			require.False(t, res.IsError, text)
			var out map[string]any
			require.NoError(t, json.Unmarshal([]byte(text), &out))
			assert.Equal(t, float64(2), out["count"])
			assert.Equal(t, true, out["has_more"])
			assert.Equal(t, tools.TruncatedTimeLimit, out["truncated_reason"])
			assert.NotContains(t, out, "truncated", "no page failed")
			assert.NotContains(t, out, "error")
			assert.Contains(t, out["note"], "All it had found by then is returned (2 events)")
			assert.Contains(t, out["note"], "It goes back in time from the end of the range, and had got to about 2023-11-14T23:03:20Z (1700003000).")
			assert.Contains(t, out["note"], "search with start 1700001970 and end 1700003300 ")
			assert.Equal(t, 1, strings.Count(logs, fmt.Sprintf(timeLimitLine, 2)), logs)
			assert.Len(t, fakeAPI.Requests(), 2, "the page is requested once")
		})
		t.Run(name+" with nothing before it", func(t *testing.T) {
			res, text, logs := call(t, slow)
			assert.True(t, res.IsError, "an empty result would read as no such event")
			assert.Contains(t, text, "The search did not finish")
			assert.Contains(t, text, "does not mean that nothing matches")
			assert.Contains(t, text, "search a shorter time range")
			assert.NotContains(t, text, "http")
			assert.Equal(t, 1, strings.Count(logs, fmt.Sprintf(timeLimitLine, 0)), logs)
			assert.Len(t, fakeAPI.Requests(), 1)
		})
	}
}

// With no event to return, a refused request is an error and not an empty result.
func TestHistoricEventsRefused(t *testing.T) {
	fakeAPI.Handle(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"sid not found in oid"}`))
	})
	res, err := tools.CallTool(fakeAPI.Context(t, auth.AuthModeUIDOAuth, eventsTestOID), "get_historic_events",
		map[string]interface{}{"sid": eventsTestSID, "start": float64(1), "end": float64(2)})
	require.NoError(t, err)
	assert.True(t, res.IsError)
	assert.Equal(t, `failed to get events: api error: 400 Bad Request: {"error":"sid not found in oid"}`, res.Content[0].(mcp.TextContent).Text)
}
