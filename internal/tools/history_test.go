package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	historyHour = 3600
	historyDay  = 24 * historyHour
	historyEnd  = 1700000000
)

var historyGoOn = regexp.MustCompile(`search with start (\d+) and end (\d+) `)

// quietHistory is a search over records made at these times, by an API that gives a page
// up when it reads quiet seconds of data without a match, and so loses that page.
func quietHistory(at []int64, start, end, quiet int64, newestFirst bool) HistorySearch {
	at = slices.Clone(at)
	slices.Sort(at)
	if newestFirst {
		slices.Reverse(at)
	}
	distance := func(a, b int64) int64 { return max(a-b, b-a) }
	return HistorySearch{What: "event", Start: start, End: end, NewestFirst: newestFirst,
		Time: func(r json.RawMessage) int64 {
			n, _ := strconv.ParseInt(string(r), 10, 64)
			return n
		},
		Fetch: func(_ context.Context, cursor string, _ lc.PageLimits) (*lc.LimitedRecords, error) {
			position, last := start, end
			if newestFirst {
				position, last = end, start
			}
			next, _ := strconv.Atoi(cursor)
			if next > 0 {
				position = at[next-1]
			}
			page := &lc.LimitedRecords{}
			for ; next < len(at) && len(page.Records) < 2; next++ {
				if at[next] < start || at[next] > end {
					continue
				}
				if distance(position, at[next]) > quiet {
					return nil, context.DeadlineExceeded
				}
				position = at[next]
				page.Records = append(page.Records, []byte(strconv.FormatInt(position*1000, 10)))
			}
			if len(page.Records) == 2 {
				page.NextCursor = strconv.Itoa(next)
			} else if distance(position, last) > quiet {
				return nil, context.DeadlineExceeded
			}
			return page, nil
		}}
}

// A caller that does what the notes say finds every record and gets to the other end of
// the range, whichever way the search goes.
func TestHistoryNotesLeadToTheRest(t *testing.T) {
	const start = historyEnd - 10*historyDay
	at := []int64{start, start + 1, start + 2*historyDay, start + 2*historyDay + 60, start + 5*historyDay, start + 9*historyDay, historyEnd - 60, historyEnd - 5}
	for _, newestFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("newest first %t", newestFirst), func(t *testing.T) {
			seen := map[string]bool{}
			from, to := int64(start), int64(historyEnd)
			for calls := 1; ; calls++ {
				require.LessOrEqual(t, calls, 100, "the notes lead nowhere")
				search := quietHistory(at, from, to, historyDay+historyHour, newestFirst)
				found := CollectHistory[int64](t.Context(), search)
				require.Empty(t, search.NoAnswer(found))
				for _, r := range found.Rows.Rows {
					seen[string(r)] = true
				}
				out := map[string]interface{}{}
				search.SetIncomplete(t.Context(), out, found)
				if note, _ := out["note"].(string); note != "" {
					m := historyGoOn.FindStringSubmatch(note)
					require.NotNil(t, m, note)
					wasFrom, wasTo := from, to
					from, _ = strconv.ParseInt(m[1], 10, 64)
					to, _ = strconv.ParseInt(m[2], 10, 64)
					require.Less(t, to-from, wasTo-wasFrom)
					continue
				}
				if (newestFirst && from == start) || (!newestFirst && to == historyEnd) {
					break
				}
				if newestFirst { // each part joins the one before it, as the note says
					from, to = max(from-historyDay, start), from
				} else {
					from, to = to, min(to+historyDay, historyEnd)
				}
			}
			assert.Len(t, seen, len(at))
		})
	}
}

func TestHistoryNextRange(t *testing.T) {
	const now = historyEnd
	for name, c := range map[string]struct {
		start, end, reached int64
		newestFirst, moving bool
		want                [2]int64
	}{
		"back":                         {now - 10*historyDay, now, now - 100, true, false, [2]int64{now - historyDay, now}},
		"forward":                      {now - 10*historyDay, now, now - 10*historyDay + 300, false, false, [2]int64{now - 10*historyDay, now - 9*historyDay}},
		"not past the start":           {now - historyHour, now, now - historyHour + 60, true, false, [2]int64{now - historyHour, now - historyHour + 360}},
		"not past the end":             {now - historyHour, now, now - 60, false, false, [2]int64{now - 360, now}},
		"no end is now":                {now - historyHour, 0, now - 60, false, false, [2]int64{now - 360, now}},
		"an end in the future is now":  {now - 10*historyDay, now + 365*historyDay, now - 9*historyDay, false, false, [2]int64{now - 9*historyDay - 300, now - 9*historyDay - 300 + (9*historyDay+300)/10}},
		"years are taken as 30 days":   {0, now, now - 300, true, false, [2]int64{now - 3*historyDay, now}},
		"all of the rest, back":        {now - 10*historyDay, now, now - historyDay, true, true, [2]int64{now - 10*historyDay, now - historyDay + 300}},
		"all of the rest, forward":     {now - 10*historyDay, now, now - historyDay, false, true, [2]int64{now - historyDay - 300, now}},
		"hardly any of it was read":    {now - 10*historyDay, now, now - 30, true, true, [2]int64{}},
		"the place is not known":       {now - 10*historyDay, now, 0, true, false, [2]int64{}},
		"it would be no shorter":       {now - 10*60, now, now - 30, true, false, [2]int64{}},
		"a record after the range":     {now - historyDay, now - historyHour, now, false, false, [2]int64{}},
		"a record long before a range": {now - historyDay, now, now - 9*historyDay, true, false, [2]int64{}},
	} {
		t.Run(name, func(t *testing.T) {
			start, end := HistorySearch{Start: c.start, End: c.end, NewestFirst: c.newestFirst}.next(HistoryRecords{Reached: c.reached, moving: c.moving}, now)
			assert.Equal(t, c.want, [2]int64{start, end})
		})
	}
}

// Records that do not say when they were made give no place to go on from.
func TestHistoryStoppedAtAnUnknownPlace(t *testing.T) {
	search := quietHistory([]int64{historyEnd - 1, historyEnd - 2}, historyEnd-10*historyDay, historyEnd, historyDay, true)
	search.Time = func(json.RawMessage) int64 { return 0 }
	out := map[string]interface{}{}
	search.SetIncomplete(t.Context(), out, CollectHistory[int64](t.Context(), search))
	assert.Contains(t, out["note"], "(2 events)")
	assert.Contains(t, out["note"], "search a shorter time range")
	assert.NotContains(t, out["note"], "To go on")
	assert.NotContains(t, out["note"], "1970")
}

func shortHistoryTime(t *testing.T, limit time.Duration) {
	previous := historyTime
	historyTime = limit
	t.Cleanup(func() { historyTime = previous })
}

// A search ends, with what it found, while a client that waits 60 seconds is still there.
// A page has more time than the API takes to give it up.
func TestHistorySearchEndsInTime(t *testing.T) {
	assert.Greater(t, historyTime, 50*time.Second)
	assert.LessOrEqual(t, historyTime, 55*time.Second)

	shortHistoryTime(t, time.Second)
	for name, c := range map[string]struct {
		quick  int // pages that come
		each   time.Duration
		moving bool
	}{
		"the first page never comes":    {0, 0, false},
		"the second page never comes":   {1, 50 * time.Millisecond, false},
		"many pages, each well in time": {1000, 50 * time.Millisecond, true},
		"a slow page before the cut":    {1000, 700 * time.Millisecond, false},
	} {
		t.Run(name, func(t *testing.T) {
			pages := 0
			search := HistorySearch{What: "event", Start: historyEnd - historyDay, End: historyEnd, NewestFirst: true,
				Time: func(json.RawMessage) int64 { return int64(historyEnd-pages*historyHour) * 1000 },
				Fetch: func(ctx context.Context, _ string, _ lc.PageLimits) (*lc.LimitedRecords, error) {
					wait := c.each
					if pages >= c.quick {
						wait = 10 * time.Second
					}
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-time.After(wait):
					}
					if wait > time.Second {
						return nil, errors.New("the search had no time limit")
					}
					pages++
					return &lc.LimitedRecords{Records: []json.RawMessage{[]byte(`1`)}, NextCursor: "next"}, nil
				}}
			begun := time.Now()
			found := CollectHistory[int64](t.Context(), search)
			assert.Less(t, time.Since(begun), 5*time.Second)
			assert.NoError(t, found.Failure)
			assert.Equal(t, TruncatedTimeLimit, found.Stopped)
			assert.Equal(t, pages, found.Rows.Len())
			assert.Equal(t, c.moving, found.moving)
			assert.Equal(t, pages == 0, search.NoAnswer(found) != "")
			out := map[string]interface{}{}
			search.SetIncomplete(t.Context(), out, found)
			assert.Equal(t, c.moving, strings.Contains(out["note"].(string), "the rest of the range"))
		})
	}
}

// The place to go on from is that of the last page kept whole: the records after a cut
// inside a page were not returned.
func TestHistoryStoppedInsideAPage(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	pages := 0
	search := HistorySearch{What: "event", Start: 1, End: historyEnd, Time: func(r json.RawMessage) int64 {
		n, _ := strconv.ParseInt(string(r), 10, 64)
		return n
	}, Fetch: func(context.Context, string, lc.PageLimits) (*lc.LimitedRecords, error) {
		if pages++; pages == 1 {
			return &lc.LimitedRecords{Records: []json.RawMessage{[]byte(`1000000`)}, NextCursor: "2"}, nil
		}
		return &lc.LimitedRecords{Records: []json.RawMessage{[]byte(`2000000`), []byte(`not JSON`), []byte(`9000000`)}}, nil
	}}
	found := CollectHistory[int64](ctx, search)
	assert.Error(t, found.Failure)
	assert.Equal(t, 2, found.Rows.Len())
	assert.Equal(t, int64(1000), found.Reached)
}

// A service that fails is not a slow search: a shorter time range is no help.
func TestHistoryOfAFailingService(t *testing.T) {
	shortHistoryTime(t, 1500*time.Millisecond)
	const retried = "a request for this data failed"
	for name, c := range map[string]struct {
		failures int           // requests that fail before the one that never ends
		after    time.Duration // how long each takes to fail
		failed   bool
	}{
		"it never answers":                  {0, 0, false},
		"it fails at once, then is slow":    {1, 0, false},
		"it fails late, and is asked again": {1, 600 * time.Millisecond, true},
	} {
		t.Run(name, func(t *testing.T) {
			var requests atomic.Int32
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if int(requests.Add(1)) <= c.failures {
					time.Sleep(c.after)
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				<-r.Context().Done()
			}))
			defer api.Close()
			search := HistorySearch{What: "event", Start: 1, End: historyEnd, Time: func(json.RawMessage) int64 { return 0 },
				Fetch: func(ctx context.Context, _ string, _ lc.PageLimits) (*lc.LimitedRecords, error) {
					for {
						r, err := http.NewRequestWithContext(ctx, http.MethodGet, api.URL+"/v1/insight/x", nil)
						if err != nil {
							return nil, err
						}
						resp, err := http.DefaultClient.Do(r)
						if err != nil {
							return nil, err
						}
						_ = resp.Body.Close()
					}
				}}
			found := CollectHistory[int64](t.Context(), search)
			assert.Equal(t, int32(c.failures+1), requests.Load())
			assert.Equal(t, c.failed, found.Failure != nil)
			assert.Equal(t, c.failed, strings.Contains(search.NoAnswer(found), retried))
			assert.Equal(t, !c.failed, strings.Contains(search.NoAnswer(found), "shorter time range"))
		})
	}
}

func TestTookTooLong(t *testing.T) {
	const history = "https://api.example.com/v1/insight/x/audit"
	timedOut := func(op, at string) error {
		return &url.Error{Op: "Get", URL: at, Err: &net.OpError{Op: op, Net: "tcp", Err: context.DeadlineExceeded}}
	}
	assert.False(t, TookTooLong(t.Context(), timedOut("dial", history)), "the API cannot be reached")
	assert.True(t, TookTooLong(t.Context(), timedOut("read", history)))
	assert.False(t, TookTooLong(t.Context(), timedOut("read", "https://jwt.example.com")), "the token did not come")
	assert.False(t, TookTooLong(t.Context(), errors.New(searchGaveUp)), "only the API says so")
	left, leave := context.WithCancel(t.Context())
	leave()
	assert.False(t, TookTooLong(left, context.DeadlineExceeded), "the caller left")
}
