package historical

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/refractionpoint/lc-mcp-go/internal/auth"
	"github.com/refractionpoint/lc-mcp-go/internal/largebody"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// slowSearchEnds is when a slow fake search ends by itself. A tool that does not
	// stop at its deadline waits for that, and then answers without a time limit.
	slowSearchEnds = 15 * time.Second
	// testTimeLimit leaves time for the pages that come before the slow one.
	testTimeLimit = time.Second
	// answersWithin is the most a tool may take past its deadline.
	answersWithin = 5 * time.Second
)

// hang holds a request until its caller gives up or the slow search ends.
func hang(r *http.Request, ends <-chan time.Time) {
	select {
	case <-r.Context().Done():
	case <-ends:
	}
}

// slowSearch is a search that answers quick pages of rowsPerPage rows and is then slow,
// as slow says.
func slowSearch(t *testing.T, quick, rowsPerPage int, slow func(w http.ResponseWriter, r *http.Request, ends <-chan time.Time)) *lcqlSearchAPI {
	api := &lcqlSearchAPI{pages: quick + 1, rowsPerPage: rowsPerPage}
	rest := api.handler(t)
	ends := make(chan time.Time)
	timer := time.AfterFunc(slowSearchEnds, func() { close(ends) })
	t.Cleanup(func() { timer.Stop() })
	fakeAPI.Handle(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/v1/search/q-1" && int(api.pageGets.Load()) >= quick {
			select {
			case <-ends:
			default:
				slow(w, r, ends)
				return
			}
		}
		rest(w, r)
	})
	return api
}

// The ways a search can be slow. Each one holds the tool in another place.
var slowWays = map[string]func(w http.ResponseWriter, r *http.Request, ends <-chan time.Time){
	"the page is never complete": func(w http.ResponseWriter, _ *http.Request, _ <-chan time.Time) {
		_, _ = w.Write([]byte(`{"queryId":"q-1","completed":false,"nextPollInMs":60000,"results":[]}`))
	},
	"the request for the page hangs": func(_ http.ResponseWriter, r *http.Request, ends <-chan time.Time) {
		hang(r, ends)
	},
	"the page stops halfway": func(w http.ResponseWriter, r *http.Request, ends <-chan time.Time) {
		_, _ = w.Write([]byte(`{"completed":true,"results":[{"type":"events","rows":[{"data":{"page":"slow"}},`))
		w.(http.Flusher).Flush()
		hang(r, ends)
	},
	"the pages never end": func(w http.ResponseWriter, _ *http.Request, _ <-chan time.Time) {
		time.Sleep(20 * time.Millisecond)
		_, _ = fmt.Fprintf(w, `{"completed":true,"results":[{"type":"events","rows":[],"nextToken":"n-%d"}]}`, time.Now().UnixNano())
	},
}

// callWithLimit calls tool with testTimeLimit, and requires its answer soon after.
func callWithLimit(t *testing.T, tool string, args map[string]interface{}) (string, bool) {
	t.Helper()
	deadline := time.Now().Add(testTimeLimit)
	ctx := tools.WithLCQLDeadline(fakeAPI.Context(t, auth.AuthModeUIDOAuth, queryTestOID), deadline)
	// A server that sets a later deadline does not move an earlier one.
	ctx = tools.WithLCQLDeadline(ctx, deadline.Add(time.Hour))
	res, err := tools.CallTool(ctx, tool, args)
	require.NoError(t, err)
	assert.Less(t, time.Since(deadline), answersWithin)
	return lcqlResultText(res), res.IsError
}

// A search that would run past the time limit is stopped and cancelled, wherever it is
// slow, and the rows read by then are returned as an incomplete result.
func TestLCQLToolsStopAtTheTimeLimit(t *testing.T) {
	for _, tool := range []string{"run_lcql_query", "run_lcql_query_free"} {
		for way, slow := range slowWays {
			t.Run(tool+"/"+way, func(t *testing.T) {
				api := slowSearch(t, 2, 3, slow)
				logs := captureLogs(t)

				text, isError := callWithLimit(t, tool, map[string]interface{}{"query": "-1h | * | * | *"})

				require.False(t, isError, text)
				var out map[string]any
				require.NoError(t, json.Unmarshal([]byte(text), &out))
				assert.Len(t, out["results"], 6, "the rows of the pages read whole")
				assert.Equal(t, true, out["has_more"])
				assert.Equal(t, tools.TruncatedTimeLimit, out["truncated_reason"])
				assert.Contains(t, out["note"], "This result is incomplete")
				assert.Contains(t, out["note"], "Only the 6 rows found by then")
				assert.Contains(t, out["note"], "use a shorter time range")
				assert.NotContains(t, out["note"], "aggregate", "an aggregation takes longer")
				assert.Equal(t, int32(1), api.cancels.Load(), "the search is cancelled")
				assert.Equal(t, 1, strings.Count(logs.String(), `"outcome":"cut","limit":"time","limit_value":0,"returned_rows":6,`), logs.String())
			})
		}
	}
}

// With no rows to return, the answer is an error: an empty result reads as "no such event".
func TestLCQLToolsSayWhenNothingWasFoundInTime(t *testing.T) {
	noAnswer := func(t *testing.T, text string, isError bool) {
		t.Helper()
		assert.True(t, isError)
		assert.Contains(t, text, "The search did not finish")
		assert.Contains(t, text, "does not mean that nothing matches")
		assert.Contains(t, text, "use a shorter time range")
	}
	t.Run("in the first page", func(t *testing.T) {
		api := slowSearch(t, 0, 0, slowWays["the request for the page hangs"])
		text, isError := callWithLimit(t, "run_lcql_query", map[string]interface{}{"query": "-1h | * | * | *"})
		noAnswer(t, text, isError)
		assert.Equal(t, int32(1), api.cancels.Load())
	})
	t.Run("after pages without a match", func(t *testing.T) {
		api := slowSearch(t, 3, 0, slowWays["the pages never end"])
		text, isError := callWithLimit(t, "run_lcql_query", map[string]interface{}{"query": "-1h | * | * | *"})
		noAnswer(t, text, isError)
		assert.Equal(t, int32(1), api.cancels.Load())
	})
	t.Run("while large rows wait for their turn to be decoded", func(t *testing.T) {
		done, err := largebody.BeforeDecode(t.Context(), largebody.SmallBytes) // another call has the turn
		require.NoError(t, err)
		defer done()
		api := &lcqlSearchAPI{pages: 2, rowsPerPage: 2, padBytes: 300 << 10}
		fakeAPI.Handle(t, api.handler(t))
		text, isError := callWithLimit(t, "run_lcql_query", map[string]interface{}{"query": "-1h | * | * | *"})
		noAnswer(t, text, isError)
		assert.NotContains(t, text, "too busy")
		assert.Equal(t, int32(1), api.cancels.Load())
	})
	for _, tool := range []string{"run_lcql_query", "run_lcql_query_free"} {
		t.Run("while the query is checked/"+tool, func(t *testing.T) {
			api := &lcqlSearchAPI{pages: 1, rowsPerPage: 1}
			rest := api.handler(t)
			ends := time.After(slowSearchEnds)
			fakeAPI.Handle(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/search/validate" {
					hang(r, ends)
				}
				rest(w, r)
			})
			text, isError := callWithLimit(t, tool, map[string]interface{}{"query": "-1h | * | * | *"})
			noAnswer(t, text, isError)
			assert.NotContains(t, text, "invalid LCQL query", "nothing is wrong with the query")
			assert.Zero(t, api.pageGets.Load(), "no search was started")
		})
	}
}

// A search that ends in time answers as it does without a limit.
func TestLCQLToolsInTimeAreUnchanged(t *testing.T) {
	args := map[string]interface{}{"query": "-1h | * | * | *"}
	fakeAPI.Handle(t, (&lcqlSearchAPI{pages: 2, rowsPerPage: 2}).handler(t))
	ctx := fakeAPI.Context(t, auth.AuthModeUIDOAuth, queryTestOID)
	unlimited, err := tools.CallTool(ctx, "run_lcql_query", args)
	require.NoError(t, err)

	api := &lcqlSearchAPI{pages: 2, rowsPerPage: 2}
	fakeAPI.Handle(t, api.handler(t))
	text, isError := callWithLimit(t, "run_lcql_query", args)

	assert.False(t, isError)
	assert.JSONEq(t, `{"results":[{"data":{"i":0,"page":1}},{"data":{"i":1,"page":1}},{"data":{"i":0,"page":2}},{"data":{"i":1,"page":2}}],"has_more":false}`, text)
	assert.Equal(t, lcqlResultText(unlimited), text)
	assert.Zero(t, api.cancels.Load())
}

// A caller who leaves is not a search that ran out of time, and a search that fails
// before the deadline is reported as failed.
func TestLCQLToolsOtherEndsAreNotTheTimeLimit(t *testing.T) {
	t.Run("the caller leaves", func(t *testing.T) {
		api := slowSearch(t, 1, 3, slowWays["the request for the page hangs"])
		ctx, leave := context.WithCancel(fakeAPI.Context(t, auth.AuthModeUIDOAuth, queryTestOID))
		defer leave()
		time.AfterFunc(testTimeLimit/2, leave)
		res, err := tools.CallTool(tools.WithLCQLDeadline(ctx, time.Now().Add(time.Hour)), "run_lcql_query", map[string]interface{}{"query": "-1h | * | * | *"})
		require.NoError(t, err)
		assert.True(t, res.IsError)
		assert.Contains(t, lcqlResultText(res), context.Canceled.Error())
		assert.Equal(t, int32(1), api.cancels.Load())
	})
	t.Run("the search fails", func(t *testing.T) {
		slowSearch(t, 1, 3, func(w http.ResponseWriter, _ *http.Request, _ <-chan time.Time) {
			_, _ = w.Write([]byte(`{"completed":true,"error":"Search timed out."}`))
		})
		text, isError := callWithLimit(t, "run_lcql_query", map[string]interface{}{"query": "-1h | * | * | *"})
		assert.True(t, isError)
		assert.Contains(t, text, "Search timed out.")
	})
}
