package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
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
				if newestFirst { // the part before it, as the note says
					from, to = max(from-historyDay, start), from+historyOverlap
				} else {
					from, to = to-historyOverlap, min(to+historyDay, historyEnd)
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
		newestFirst         bool
		want                [2]int64
	}{
		"back":                         {now - 10*historyDay, now, now - 100, true, [2]int64{now - historyDay, now}},
		"forward":                      {now - 10*historyDay, now, now - 10*historyDay + 300, false, [2]int64{now - 10*historyDay, now - 9*historyDay}},
		"not past the start":           {now - historyHour, now, now - historyHour + 60, true, [2]int64{now - historyHour, now - historyHour + 360}},
		"not past the end":             {now - historyHour, now, now - 60, false, [2]int64{now - 360, now}},
		"no end is now":                {now - historyHour, 0, now - 60, false, [2]int64{now - 360, now}},
		"an end in the future is now":  {now - 10*historyDay, now + 365*historyDay, now - 9*historyDay, false, [2]int64{now - 9*historyDay - 300, now - 9*historyDay - 300 + (9*historyDay+300)/10}},
		"years are taken as 30 days":   {0, now, now - 300, true, [2]int64{now - 3*historyDay, now}},
		"the place is not known":       {now - 10*historyDay, now, 0, true, [2]int64{}},
		"it would be no shorter":       {now - 10*60, now, now - 30, true, [2]int64{}},
		"a record after the range":     {now - historyDay, now - historyHour, now, false, [2]int64{}},
		"a record long before a range": {now - historyDay, now, now - 9*historyDay, true, [2]int64{}},
	} {
		t.Run(name, func(t *testing.T) {
			start, end := HistorySearch{Start: c.start, End: c.end, NewestFirst: c.newestFirst}.next(c.reached, now)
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

// A page that never comes ends the search while a client that waits 60 seconds is still
// there, and after the API would have given the page up.
func TestHistoryPageThatNeverComes(t *testing.T) {
	assert.Greater(t, historyPageTime, 50*time.Second)
	assert.LessOrEqual(t, historyPageTime, 55*time.Second)

	defer func(limit time.Duration) { historyPageTime = limit }(historyPageTime)
	historyPageTime = 50 * time.Millisecond
	for _, rows := range []int{0, 1} {
		pages := 0
		search := HistorySearch{What: "event", Start: 1, End: 2, Time: func(json.RawMessage) int64 { return 0 },
			Fetch: func(ctx context.Context, _ string, _ lc.PageLimits) (*lc.LimitedRecords, error) {
				if pages++; pages <= rows {
					return &lc.LimitedRecords{Records: []json.RawMessage{[]byte(`1`)}, NextCursor: "2"}, nil
				}
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(10 * time.Second):
					return nil, errors.New("the page had no time limit")
				}
			}}
		found := CollectHistory[int64](t.Context(), search)
		assert.NoError(t, found.Failure)
		assert.Equal(t, TruncatedTimeLimit, found.Stopped)
		assert.Equal(t, rows, found.Rows.Len())
		assert.Equal(t, rows == 0, search.NoAnswer(found) != "")
	}
}

func TestTookTooLong(t *testing.T) {
	timedOut := func(op string) error {
		return &url.Error{Op: "Get", URL: "x", Err: &net.OpError{Op: op, Net: "tcp", Err: context.DeadlineExceeded}}
	}
	assert.False(t, TookTooLong(t.Context(), timedOut("dial")), "the API cannot be reached")
	assert.True(t, TookTooLong(t.Context(), timedOut("read")))
	assert.False(t, TookTooLong(t.Context(), errors.New(searchGaveUp)), "only the API says so")
	left, leave := context.WithCancel(t.Context())
	leave()
	assert.False(t, TookTooLong(left, context.DeadlineExceeded), "the caller left")
}
