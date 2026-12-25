package historical

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
	"github.com/refractionpoint/lc-mcp-go/internal/auth"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	hour     = 3600
	day      = 24 * hour
	rangeEnd = 1700000000
	// gaveUpBody is the answer of the API to a search it gave up on.
	gaveUpBody = `{"error":"timeout: detections query hard deadline reached"}`
)

// quietAPI answers searches for detections as the API does: from the newest to the
// oldest, a page at a time, and with an error when it reads quiet seconds of data
// without a match. It finds detections by the time they were stored, up to 3 minutes
// outside of the range, and returns those with an event in the range. at are the times
// they were made and stored, the newest first.
type quietAPI struct {
	at []int
	// lateBy is how long before that the event of a detection was.
	lateBy  map[int]int
	quiet   int
	perPage int
	// slow, when set, answers instead of the API from the page numbered slowFrom.
	slow     http.HandlerFunc
	slowFrom int

	mu       sync.Mutex
	searches [][2]int // the range of each first page
	pages    int
}

func (s *quietAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	start, _ := strconv.Atoi(q.Get("start"))
	end, _ := strconv.Atoi(q.Get("end"))
	const slack = 3 * 60
	oldest, newest := start-slack, end+slack
	position := newest
	next := 0
	s.mu.Lock()
	s.pages++
	page := s.pages
	if c := q.Get("cursor"); c == "-" {
		s.searches = append(s.searches, [2]int{start, end})
	} else {
		next, _ = strconv.Atoi(c)
		position = s.at[next-1]
	}
	s.mu.Unlock()
	if s.slow != nil && page >= s.slowFrom {
		s.slow(w, r)
		return
	}
	detects := []map[string]any{}
	for ; next < len(s.at) && s.at[next] >= oldest && len(detects) < s.perPage; next++ {
		stored := s.at[next]
		event := stored - s.lateBy[stored]
		if stored > newest || event < start || event > end {
			continue
		}
		if position-stored > s.quiet {
			oldest = stored
			break
		}
		position = stored
		detects = append(detects, map[string]any{"detect_id": fmt.Sprintf("d-%d", stored), "gen_time": int64(stored) * 1000,
			"routing": map[string]any{"event_time": int64(event) * 1000}})
	}
	resp := map[string]any{"detects": detects}
	if len(detects) == s.perPage {
		resp["next_cursor"] = strconv.Itoa(next)
	} else if position-oldest > s.quiet {
		// The page read on for more: the ones it has are lost.
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(gaveUpBody))
		return
	}
	_ = json.NewEncoder(w).Encode(resp)
}

// made returns the ranges searched, first pages only.
func (s *quietAPI) made() [][2]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][2]int(nil), s.searches...)
}

type detectionsAnswer struct {
	Detections []struct {
		DetectID string `json:"detect_id"`
	} `json:"detections"`
	Count   int    `json:"count"`
	HasMore bool   `json:"has_more"`
	Reason  string `json:"truncated_reason"`
	Note    string `json:"note"`
}

// searchFor calls get_historic_detections. It returns the text of an error result.
func searchFor(t *testing.T, ctx context.Context, start, end int, args map[string]interface{}) (detectionsAnswer, string) {
	t.Helper()
	all := map[string]interface{}{"start": float64(start), "end": float64(end), "cat": "rare"}
	for k, v := range args {
		all[k] = v
	}
	res, err := tools.CallTool(ctx, "get_historic_detections", all)
	require.NoError(t, err)
	text := lcqlResultText(res)
	var out detectionsAnswer
	if res.IsError {
		return out, text
	}
	require.NoError(t, json.Unmarshal([]byte(text), &out))
	require.Len(t, out.Detections, out.Count)
	return out, ""
}

func detectionsContext(t *testing.T) context.Context {
	return fakeAPI.Context(t, auth.AuthModeUIDOAuth, queryTestOID)
}

var goOnRange = regexp.MustCompile(`search with start (\d+) and end (\d+) `)

// nextRange is the range that a note says to search next.
func nextRange(t *testing.T, note string) (start, end int) {
	t.Helper()
	m := goOnRange.FindStringSubmatch(note)
	require.NotNil(t, m, note)
	start, _ = strconv.Atoi(m[1])
	end, _ = strconv.Atoi(m[2])
	return start, end
}

func TestDetectionSearchThatFindsNothingInTime(t *testing.T) {
	t.Run("searches the newest part and says that it found nothing there", func(t *testing.T) {
		api := &quietAPI{quiet: 2 * day, perPage: 10}
		fakeAPI.Handle(t, api.ServeHTTP)
		logs := captureLogs(t)

		out, failed := searchFor(t, detectionsContext(t), rangeEnd-10*day, rangeEnd, nil)

		require.Empty(t, failed)
		assert.Equal(t, [][2]int{{rangeEnd - 10*day, rangeEnd}, {rangeEnd - day, rangeEnd}}, api.made())
		assert.Zero(t, out.Count)
		assert.True(t, out.HasMore)
		assert.Equal(t, tools.TruncatedTimeLimit, out.Reason)
		assert.Contains(t, out.Note, "only the newest part of the time range was searched, from 2023-11-13T22:13:20Z (1699913600) to 2023-11-14T22:13:20Z (1700000000)")
		assert.Contains(t, out.Note, "Nothing was found in that part. The time before it was not searched")
		start, end := nextRange(t, out.Note)
		assert.Equal(t, [2]int{rangeEnd - 2*day, rangeEnd - day + overlap}, [2]int{start, end})
		assert.Equal(t, 1, strings.Count(logs.String(), `"tool":"get_historic_detections","outcome":"cut","limit":"time","limit_value":0,"returned_rows":0,`), logs.String())
	})

	t.Run("returns what is in the newest part", func(t *testing.T) {
		// The API finds the first two, and loses them when it gives up on the page.
		api := &quietAPI{quiet: 2 * day, perPage: 10, at: []int{rangeEnd - hour, rangeEnd - 2*hour, rangeEnd - 9*day}}
		fakeAPI.Handle(t, api.ServeHTTP)

		out, failed := searchFor(t, detectionsContext(t), rangeEnd-10*day, rangeEnd, nil)

		require.Empty(t, failed)
		assert.Equal(t, 2, out.Count)
		assert.True(t, out.HasMore)
		assert.Equal(t, tools.TruncatedTimeLimit, out.Reason)
		assert.Contains(t, out.Note, "What was found in that part is returned (2 detections).")
	})

	t.Run("searches a smaller part when the first gives up too", func(t *testing.T) {
		api := &quietAPI{quiet: 3 * hour, perPage: 10}
		fakeAPI.Handle(t, api.ServeHTTP)

		out, failed := searchFor(t, detectionsContext(t), rangeEnd-10*day, rangeEnd, nil)

		require.Empty(t, failed)
		assert.Equal(t, [][2]int{{rangeEnd - 10*day, rangeEnd}, {rangeEnd - day, rangeEnd}, {rangeEnd - day/10, rangeEnd}}, api.made())
		assert.Zero(t, out.Count)
		start, end := nextRange(t, out.Note)
		assert.Equal(t, [2]int{rangeEnd - 2*day/10, rangeEnd - day/10 + overlap}, [2]int{start, end})
	})

	t.Run("is an error when no part ends in time", func(t *testing.T) {
		api := &quietAPI{quiet: 60, perPage: 10}
		fakeAPI.Handle(t, api.ServeHTTP)
		logs := captureLogs(t)

		_, failed := searchFor(t, detectionsContext(t), rangeEnd-10*day, rangeEnd, nil)

		assert.Contains(t, failed, "The search did not finish")
		assert.Contains(t, failed, "does not mean that nothing matches")
		assert.Contains(t, failed, "A search of only the newest part, from 2023-11-14T19:49:20Z (1699991360), did not finish either.")
		assert.Contains(t, failed, "The same search again is likely to end the same way")
		assert.Contains(t, failed, "search a shorter time range")
		assert.NotContains(t, failed, "hard deadline")
		assert.Len(t, api.made(), 1+smallerSearches, "no more searches than that")
		assert.Equal(t, 1, strings.Count(logs.String(), `"limit":"time"`), logs.String())
	})

	t.Run("does not split a range that is short already", func(t *testing.T) {
		api := &quietAPI{quiet: 60, perPage: 10}
		fakeAPI.Handle(t, api.ServeHTTP)

		_, failed := searchFor(t, detectionsContext(t), rangeEnd-8*60, rangeEnd, nil)

		assert.Contains(t, failed, "The search did not finish")
		assert.NotContains(t, failed, "newest part")
		assert.Len(t, api.made(), 1)
	})

	// A result cut for its rows still says that not all of the time was searched.
	for name, c := range map[string]struct {
		found        int
		limit        float64 // 0 for none
		rows         int
		reason, note string
	}{
		"the caller's own limit": {found: 2, limit: 1, rows: 1, reason: tools.TruncatedTimeLimit, note: "because that is the limit asked for"},
		"the default limit":      {found: tools.DefaultRowLimit + 1, rows: tools.DefaultRowLimit, reason: tools.TruncatedDefaultRowLimit, note: "because no limit was given"},
	} {
		t.Run("says so in a result cut at "+name, func(t *testing.T) {
			api := &quietAPI{quiet: 2 * day, perPage: 10}
			for i := range c.found {
				api.at = append(api.at, rangeEnd-hour-i)
			}
			// The first search finds nothing before it is given up.
			api.slow = func(w http.ResponseWriter, _ *http.Request) {
				api.slow = nil
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(gaveUpBody))
			}
			fakeAPI.Handle(t, api.ServeHTTP)
			args := map[string]interface{}{}
			if c.limit > 0 {
				args["limit"] = c.limit
			}

			out, failed := searchFor(t, detectionsContext(t), rangeEnd-10*day, rangeEnd, args)

			require.Empty(t, failed)
			assert.Equal(t, c.rows, out.Count)
			assert.True(t, out.HasMore)
			assert.Equal(t, c.reason, out.Reason)
			assert.Contains(t, out.Note, c.note)
			assert.Contains(t, out.Note, "only the newest part of the time range was searched, from 2023-11-13T22:13:20Z (1699913600)")
			assert.Contains(t, out.Note, "The time before it was not searched")
			assert.NotContains(t, out.Note, "To go on", "the rest of the part comes first")
		})
	}
}

func TestDetectionSearchStoppedAfterSomePages(t *testing.T) {
	t.Run("returns their detections as incomplete", func(t *testing.T) {
		// Those of the last page read come from a sensor that was offline for days.
		api := &quietAPI{quiet: 20 * day, perPage: 2, at: []int{rangeEnd - hour, rangeEnd - 2*hour, rangeEnd - 3*hour, rangeEnd - 4*hour}, slowFrom: 3,
			lateBy: map[int]int{rangeEnd - 3*hour: 8 * day, rangeEnd - 4*hour: 8 * day},
			slow: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(gaveUpBody))
			}}
		fakeAPI.Handle(t, api.ServeHTTP)
		logs := captureLogs(t)

		out, failed := searchFor(t, detectionsContext(t), rangeEnd-10*day, rangeEnd, nil)

		require.Empty(t, failed)
		assert.Equal(t, 4, out.Count)
		assert.True(t, out.HasMore)
		assert.Equal(t, tools.TruncatedTimeLimit, out.Reason)
		assert.Contains(t, out.Note, "This result is incomplete")
		assert.Contains(t, out.Note, "All it had found by then is returned (4 detections)")
		assert.Contains(t, out.Note, "had got to about 2023-11-14T19:13:20Z (1699989200)")
		_, end := nextRange(t, out.Note)
		assert.Equal(t, rangeEnd-3*hour+overlap, end, "not from the time of the late events: that would leave days out")
		assert.Len(t, api.made(), 1, "no other search")
		assert.Equal(t, 1, strings.Count(logs.String(), `"outcome":"cut","limit":"time","limit_value":0,"returned_rows":4,`), logs.String())
	})

	t.Run("does not name the same range again", func(t *testing.T) {
		api := &quietAPI{quiet: 4 * 60, perPage: 1, at: []int{rangeEnd - 30}}
		fakeAPI.Handle(t, api.ServeHTTP)

		out, failed := searchFor(t, detectionsContext(t), rangeEnd-8*60, rangeEnd, nil)

		require.Empty(t, failed)
		assert.Equal(t, 1, out.Count)
		assert.Equal(t, tools.TruncatedTimeLimit, out.Reason)
		assert.NotContains(t, out.Note, "To go on")
		assert.Contains(t, out.Note, "search a shorter time range")
	})
}

// A caller that does what the notes say finds every detection, whatever the data looks
// like, and gets to the start of the range.
func TestDetectionSearchNotesLeadToTheRest(t *testing.T) {
	start := rangeEnd - 10*day
	lastHour := &quietAPI{quiet: 17 * 60, perPage: 2, at: []int{rangeEnd - 20*60, rangeEnd - 50*60}}
	for name, api := range map[string]*quietAPI{
		"nothing":                   {quiet: 2 * day, perPage: 2},
		"one, far back":             {quiet: 2 * day, perPage: 2, at: []int{rangeEnd - 9*day}},
		"groups with quiet between": {quiet: 9 * hour, perPage: 2, at: []int{rangeEnd - 5, rangeEnd - 10, rangeEnd - 11, rangeEnd - 3*day, rangeEnd - 3*day - 1, rangeEnd - 3*day - 2, rangeEnd - 7*day, start}},
		// The first part searched starts a day before the end.
		"stored 4 minutes after the event, across the start of a part": {quiet: 2 * day, perPage: 2, at: []int{rangeEnd - day + 4*60}, lateBy: map[int]int{rangeEnd - day + 4*60: 5 * 60}},
		// Nothing longer than the shortest part ends in time.
		"an hour in the shortest parts": lastHour,
		"one page, then quiet":          {quiet: day, perPage: 1, at: []int{rangeEnd - hour, rangeEnd - 8*day}},
	} {
		t.Run(name, func(t *testing.T) {
			start := start
			if api == lastHour {
				start = rangeEnd - hour
			}
			fakeAPI.Handle(t, api.ServeHTTP)
			ctx := detectionsContext(t)
			seen := map[string]bool{}
			from, to := start, rangeEnd
			for calls := 1; ; calls++ {
				require.LessOrEqual(t, calls, 100, "the notes lead nowhere")
				out, failed := searchFor(t, ctx, from, to, nil)
				require.Empty(t, failed)
				for _, d := range out.Detections {
					seen[d.DetectID] = true
				}
				if out.HasMore {
					next, end := nextRange(t, out.Note)
					require.NotEqual(t, [2]int{from, to}, [2]int{next, end}, "the same search again")
					from, to = next, end
					continue
				}
				if from == start {
					break
				}
				from, to = max(from-2*(to-from), start), from+overlap // a longer part, as the note says
			}
			for _, at := range api.at {
				assert.Contains(t, seen, "d-"+strconv.Itoa(at))
			}
			assert.Len(t, seen, len(api.at))
		})
	}
}

func TestDetectionSearchStopsAtTheTimeLimit(t *testing.T) {
	ends := make(chan time.Time)
	timer := time.AfterFunc(slowSearchEnds, func() { close(ends) })
	defer timer.Stop()
	hangs := func(_ http.ResponseWriter, r *http.Request) { hang(r, ends) }

	t.Run("with the detections of the pages read", func(t *testing.T) {
		api := &quietAPI{quiet: 20 * day, perPage: 2, at: []int{rangeEnd - hour, rangeEnd - 2*hour, rangeEnd - 3*hour, rangeEnd - 4*hour}, slow: hangs, slowFrom: 2}
		fakeAPI.Handle(t, api.ServeHTTP)
		deadline := time.Now().Add(testTimeLimit)

		out, failed := searchFor(t, tools.WithLCQLDeadline(detectionsContext(t), deadline), rangeEnd-10*day, rangeEnd, nil)

		require.Empty(t, failed)
		assert.Less(t, time.Since(deadline), answersWithin)
		assert.Equal(t, 2, out.Count)
		assert.True(t, out.HasMore)
		assert.Equal(t, tools.TruncatedTimeLimit, out.Reason)
		assert.Contains(t, out.Note, "All it had found by then is returned (2 detections)")
	})

	t.Run("with an error when there are none", func(t *testing.T) {
		api := &quietAPI{slow: hangs}
		fakeAPI.Handle(t, api.ServeHTTP)
		deadline := time.Now().Add(testTimeLimit)

		_, failed := searchFor(t, tools.WithLCQLDeadline(detectionsContext(t), deadline), rangeEnd-10*day, rangeEnd, nil)

		assert.Less(t, time.Since(deadline), answersWithin)
		assert.Contains(t, failed, "The search did not finish")
		assert.NotContains(t, failed, "newest part", "no other search was made")
	})

	t.Run("and the smaller searches have one of their own", func(t *testing.T) {
		defer func(limit time.Duration) { smallerSearchTime = limit }(smallerSearchTime)
		smallerSearchTime = testTimeLimit
		api := &quietAPI{quiet: 60, perPage: 10, slow: hangs, slowFrom: 2}
		fakeAPI.Handle(t, api.ServeHTTP)
		started := time.Now()

		_, failed := searchFor(t, detectionsContext(t), rangeEnd-10*day, rangeEnd, nil)

		assert.Less(t, time.Since(started), smallerSearches*testTimeLimit+answersWithin)
		assert.Contains(t, failed, "The search did not finish")
		assert.Len(t, api.made(), 1+smallerSearches)
	})

	t.Run("in a smaller search, and names only the one that was made", func(t *testing.T) {
		api := &quietAPI{quiet: 60, perPage: 10, slow: hangs, slowFrom: 2}
		fakeAPI.Handle(t, api.ServeHTTP)
		deadline := time.Now().Add(testTimeLimit)

		_, failed := searchFor(t, tools.WithLCQLDeadline(detectionsContext(t), deadline), rangeEnd-10*day, rangeEnd, nil)

		assert.Less(t, time.Since(deadline), answersWithin)
		assert.Contains(t, failed, "from 2023-11-13T22:13:20Z (1699913600), did not finish either")
		assert.Len(t, api.made(), 2)
	})

	t.Run("and an ordinary call ends before a client that waits 60 seconds gives up", func(t *testing.T) {
		assert.Less(t, 25*time.Second+smallerSearches*smallerSearchTime, 60*time.Second)
	})
}

// The client gives a page up after a time of its own.
func TestDetectionSearchPageThatDoesNotCome(t *testing.T) {
	asked := lc.HistoricalDetectionsRequest{Start: rangeEnd - 10*day, End: rangeEnd}
	var starts []int
	found, err := searchDetections(context.Background(), asked, 10, func(_ context.Context, req lc.HistoricalDetectionsRequest, _ lc.PageLimits) (*lc.LimitedRecords, error) {
		starts = append(starts, req.Start)
		if req.Start == asked.Start {
			return nil, fmt.Errorf("error reading response: %w", context.DeadlineExceeded)
		}
		return &lc.LimitedRecords{Records: []json.RawMessage{[]byte(`{"detect_id":"d-1"}`)}}, nil
	})
	require.NoError(t, err)
	assert.Equal(t, []int{rangeEnd - 10*day, rangeEnd - day}, starts)
	assert.Equal(t, 1, found.rows.Len())
	assert.Contains(t, found.note(asked), "only the newest part of the time range was searched")
}

// The SDK makes a request that failed again, up to four times. An API that is slow to fail
// does not hold the caller for all of them, and is not taken for a slow search: a search of
// a part would fail as well.
func TestDetectionSearchOfAnAPIThatIsSlowToFail(t *testing.T) {
	_, _ = searchDetections(t.Context(), lc.HistoricalDetectionsRequest{Start: 1, End: 2}, 10, func(ctx context.Context, _ lc.HistoricalDetectionsRequest, _ lc.PageLimits) (*lc.LimitedRecords, error) {
		deadline, ok := ctx.Deadline()
		assert.True(t, ok, "a page has a time limit")
		assert.LessOrEqual(t, time.Until(deadline), 55*time.Second)
		return &lc.LimitedRecords{}, nil
	})

	var requests atomic.Int32
	failsThenHangs := func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) > 1 {
			<-r.Context().Done()
			return
		}
		time.Sleep(300 * time.Millisecond)
		w.WriteHeader(http.StatusInternalServerError)
	}

	t.Run("with nothing read", func(t *testing.T) {
		requests.Store(0)
		fakeAPI.Handle(t, failsThenHangs)
		logs := captureLogs(t)

		_, failed := searchFor(t, tools.WithLCQLDeadline(detectionsContext(t), time.Now().Add(1500*time.Millisecond)), rangeEnd-10*day, rangeEnd, nil)

		assert.Contains(t, failed, "failed to get historical detections: a request for this data failed")
		assert.Equal(t, int32(2), requests.Load())
		assert.NotContains(t, logs.String(), `"limit":"time"`)
	})

	t.Run("after a page, which is returned", func(t *testing.T) {
		requests.Store(0)
		api := &quietAPI{at: []int{rangeEnd - 60, rangeEnd - 120, rangeEnd - 180}, quiet: 20 * day, perPage: 2, slow: failsThenHangs, slowFrom: 2}
		fakeAPI.Handle(t, api.ServeHTTP)

		out, failed := searchFor(t, tools.WithLCQLDeadline(detectionsContext(t), time.Now().Add(1500*time.Millisecond)), rangeEnd-10*day, rangeEnd, nil)

		require.Empty(t, failed)
		assert.Equal(t, int32(2), requests.Load())
		assert.Contains(t, out.Note, "All it had found by then is returned (2 detections)")
		assert.Contains(t, out.Note, "To go on, search with start")
	})
}

// Detections that do not say when they were made give no place to go on from.
func TestDetectionSearchStoppedAtAnUnknownPlace(t *testing.T) {
	asked := lc.HistoricalDetectionsRequest{Start: rangeEnd - 10*day, End: rangeEnd}
	found, err := searchDetections(context.Background(), asked, 10, func(_ context.Context, req lc.HistoricalDetectionsRequest, _ lc.PageLimits) (*lc.LimitedRecords, error) {
		if req.Cursor != "" {
			return nil, context.DeadlineExceeded
		}
		return &lc.LimitedRecords{Records: []json.RawMessage{[]byte(`{"detect_id":"d-1"}`)}, NextCursor: "next"}, nil
	})
	require.NoError(t, err)
	note := found.note(asked)
	assert.Contains(t, note, "All it had found by then is returned (1 detection)")
	assert.Contains(t, note, "search a shorter time range")
	assert.NotContains(t, note, "To go on")
	assert.NotContains(t, note, "1970")
}

// The place reached is that of the last page that says so.
func TestDetectionSearchKeepsThePlaceReached(t *testing.T) {
	pages := map[string]*lc.LimitedRecords{
		"":  {Records: []json.RawMessage{[]byte(fmt.Sprintf(`{"detect_id":"d-1","gen_time":%d}`, int64(rangeEnd-hour)*1000))}, NextCursor: "2"},
		"2": {Records: []json.RawMessage{[]byte(`{"detect_id":"d-2"}`)}, NextCursor: "3"},
		"3": {NextCursor: "4"},
	}
	found, err := searchDetections(context.Background(), lc.HistoricalDetectionsRequest{Start: rangeEnd - 10*day, End: rangeEnd}, 10, func(_ context.Context, req lc.HistoricalDetectionsRequest, _ lc.PageLimits) (*lc.LimitedRecords, error) {
		if page := pages[req.Cursor]; page != nil {
			return page, nil
		}
		return nil, context.DeadlineExceeded
	})
	require.NoError(t, err)
	assert.Equal(t, 2, found.rows.Len())
	assert.Equal(t, rangeEnd-hour, found.reached)
}

// A range that ends in the future has nothing in it after now.
func TestDetectionSearchThatEndsInTheFuture(t *testing.T) {
	now := int(time.Now().Unix())
	asked := lc.HistoricalDetectionsRequest{Start: now - 10*day, End: now + 365*day}
	found := detectionSearch{rows: tools.NewBoundedRows(1, 0), start: now - day, end: asked.End}
	start, end := nextRange(t, found.note(asked))
	assert.InDelta(t, now-2*day, start, 60, "as long as the part searched, and not a year")
	assert.Equal(t, now-day+overlap, end)
}

// The range to go on with is never wider than the one that took too long.
func TestDetectionSearchOfAShortPartStopped(t *testing.T) {
	asked := lc.HistoricalDetectionsRequest{Start: rangeEnd - hour, End: rangeEnd, SID: "a-sensor"}
	rows := tools.NewBoundedRows(100, 1)
	_, err := rows.Add("a row")
	require.NoError(t, err)
	found := detectionSearch{rows: rows, tooLong: true, start: rangeEnd - shortestPart, end: rangeEnd, reached: rangeEnd - 30}
	note := found.note(asked)
	assert.NotContains(t, note, "To go on")
	assert.Contains(t, note, "search a shorter time range")
	assert.NotContains(t, note, "give a sid", "it has one")
}

// The time-out is what the caller has to know, whatever happens to the smaller search.
func TestDetectionSearchWhenTheSmallerOneFails(t *testing.T) {
	api := &quietAPI{quiet: 2 * day, perPage: 10, slowFrom: 2, slow: func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"something else"}`))
	}}
	fakeAPI.Handle(t, api.ServeHTTP)

	_, failed := searchFor(t, detectionsContext(t), rangeEnd-10*day, rangeEnd, nil)

	assert.Contains(t, failed, "The search did not finish")
	assert.Contains(t, failed, "search a shorter time range")
	assert.Contains(t, failed, `A search of only the newest part, from 2023-11-13T22:13:20Z (1699913600), failed: api error: 403 Forbidden: {"error":"something else"}.`)
	assert.NotContains(t, failed, "did not finish either")
	assert.Len(t, api.made(), 2)
}

// Only a search that took too long is searched again or explained as one.
func TestDetectionSearchOtherFailures(t *testing.T) {
	for name, body := range map[string]string{
		"a refused request":      `{"error":"time period too long"}`,
		"a missing permission":   `{"error":"lc_error_code:UNAUTHORIZED - access to x requires insight.det.get"}`,
		"a request with no text": ``,
	} {
		t.Run(name, func(t *testing.T) {
			api := &quietAPI{slow: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(body))
			}}
			fakeAPI.Handle(t, api.ServeHTTP)
			logs := captureLogs(t)

			_, failed := searchFor(t, detectionsContext(t), rangeEnd-10*day, rangeEnd, nil)

			assert.Equal(t, "failed to get historical detections: api error: 400 Bad Request: "+body, failed)
			assert.Len(t, api.made(), 1)
			assert.NotContains(t, logs.String(), `"limit":"time"`)
		})
	}

	t.Run("a caller who leaves", func(t *testing.T) {
		ctx, leave := context.WithCancel(detectionsContext(t))
		defer leave()
		api := &quietAPI{slow: func(_ http.ResponseWriter, r *http.Request) {
			leave()
			<-r.Context().Done()
		}}
		fakeAPI.Handle(t, api.ServeHTTP)
		logs := captureLogs(t)

		_, failed := searchFor(t, tools.WithLCQLDeadline(ctx, time.Now().Add(time.Hour)), rangeEnd-10*day, rangeEnd, nil)

		assert.Contains(t, failed, "context canceled")
		assert.Len(t, api.made(), 1)
		assert.NotContains(t, logs.String(), `"limit":"time"`)
	})
}

func TestSmallerSearchStarts(t *testing.T) {
	const now = rangeEnd
	for name, c := range map[string]struct {
		start, end int
		want       []int
	}{
		"ten days":     {now - 10*day, now, []int{now - day, now - day/10}},
		"an hour":      {now - hour, now, []int{now - shortestPart}},
		"half an hour": {now - hour/2, now, []int{now - shortestPart}},
		"what a note names after a shortest part": {now - shortestPart - overlap, now, []int{now - shortestPart}},
		"eight minutes":              {now - 8*60, now, nil},
		"years are taken as 30 days": {0, now, []int{now - 3*day, now - 3*day/10}},
		"an end in the future":       {now - 10*day, now + 365*day, []int{now - day, now - day/10}},
		"all in the future":          {now + day, now + 2*day, nil},
		"an end before the start":    {now, now - day, nil},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, c.want, smallerSearchStarts(c.start, c.end, now))
		})
	}
}
