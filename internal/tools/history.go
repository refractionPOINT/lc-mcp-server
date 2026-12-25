package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"time"

	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
)

// searchGaveUp is in the error of a page that the API gave up on: it does so when it
// reads for a time (25 seconds for detections, 50 for events and audit logs) without a
// match. Asking again reads the same data to the same end.
const searchGaveUp = "query hard deadline reached"

// TookTooLong is whether a search that failed with err did so for the time it took: the
// API gave up on it, a page did not come in time, or ctx reached its deadline. A caller
// who left is none of these, and neither is an API that cannot be reached, or a token
// for it that did not come.
func TookTooLong(ctx context.Context, err error) bool {
	if FailedAgain(err) {
		return false
	}
	if ctx.Err() != nil {
		return errors.Is(ctx.Err(), context.DeadlineExceeded)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		var request *url.Error
		if errors.As(err, &request) && !strings.Contains(request.URL, "/insight/") {
			return false // not a request for history
		}
		var network *net.OpError
		return !errors.As(err, &network) || network.Op != "dial"
	}
	var refused lc.RESTError
	return errors.As(err, &refused) && refused.StatusCode() == http.StatusBadRequest && strings.Contains(refused.Error(), searchGaveUp)
}

// historyTime bounds a search of CollectHistory, and a page of HistoryPage. Some MCP
// clients give up on a call after 60 seconds, and what was found is then lost: the search
// ends before that, with what it has and how to go on. It is above the 50 seconds after
// which the API gives a page up. Only tests change it.
var historyTime = 55 * time.Second

// errFailedAgain is for a page whose request failed, and was made again with too little
// time left for an answer. The search was not slow, and a shorter one is no help.
var errFailedAgain = errors.New("a request for this data failed, and the next one had no answer in time")

// FailedAgain is whether err is that of a page whose request failed, and was made again
// with too little time left for an answer.
func FailedAgain(err error) bool { return errors.Is(err, errFailedAgain) }

// HistoryPage gets one page of history with fetch, for historyTime at most. The SDK makes
// a request that failed again, up to four times: an API that is slow to fail would
// otherwise hold the caller for minutes. The error then says that it failed, and not only
// that the time ran out.
func HistoryPage(ctx context.Context, fetch func(ctx context.Context) (*lc.LimitedRecords, error)) (*lc.LimitedRecords, error) {
	ctx, cancel := context.WithTimeout(ctx, historyTime)
	defer cancel()
	begun := time.Now()
	var asked time.Time // when the last request was made
	page, err := fetch(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GetConn: func(string) { asked = time.Now() }}))
	if err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) && asked.Sub(begun) > time.Since(begun)/10 {
		return nil, errFailedAgain // it was not the first request for this page
	}
	return page, err
}

// HistorySearch is a search for the records of a time range, as a tool that returns
// them page by page makes it.
type HistorySearch struct {
	// What is one record, such as "event". An s makes it more than one.
	What string
	// Start and End are the range asked for, in seconds. An End of 0 is now.
	Start, End int64
	// NewestFirst is true when the API goes back in time from End, and false when it
	// goes forward from Start.
	NewestFirst bool
	// Time is when a record was made, in milliseconds, or 0 when it does not say.
	Time func(record json.RawMessage) int64
	// Limit is the most records to return. There is none when it is not positive.
	Limit int
	// Fetch gets the page at cursor.
	Fetch func(ctx context.Context, cursor string, limits lc.PageLimits) (*lc.LimitedRecords, error)
}

// HistoryRecords is what CollectHistory read.
type HistoryRecords struct {
	Rows *BoundedRows
	// Stopped is as CollectRecords returns it, or TruncatedTimeLimit when the search was
	// stopped for the time it took. Rows are then those of the pages before that.
	Stopped string
	// Reached is about how far the search had got, in seconds, or 0 when that is not
	// known: when the newest record of the last page that is whole in Rows was made. In
	// a search that goes back in time, an older one can come from a sensor that was
	// offline, and be far from the place reached.
	Reached int64
	// moving is true when the time ran out and no page had taken much of it. The rest is
	// then only more of the same, and not a part that takes too long.
	moving bool
	// Failure is why a page failed, when that was not for the time it took. Rows are
	// then those of the pages before it.
	Failure error
}

// CollectHistory reads the records of a search with CollectRecords, for historyTime at
// most. It stops at the deadline of WithLCQLDeadline when that is earlier.
func CollectHistory[T any](ctx context.Context, s HistorySearch) HistoryRecords {
	ctx, cancel := LCQLSearchContext(ctx)
	defer cancel()
	ctx, cancelTime := context.WithTimeout(ctx, historyTime)
	defer cancelTime()

	var found HistoryRecords
	begun, newest, slowest := time.Now(), int64(0), time.Duration(0)
	found.Rows, found.Stopped, found.Failure = CollectRecords[T](ctx, s.Limit, func(cursor string, limits lc.PageLimits) (*lc.LimitedRecords, error) {
		if newest > 0 { // the page before this one was kept whole
			found.Reached = newest / 1000
		}
		pageBegun := time.Now()
		page, err := HistoryPage(ctx, func(ctx context.Context) (*lc.LimitedRecords, error) { return s.Fetch(ctx, cursor, limits) })
		slowest = max(slowest, time.Since(pageBegun))
		if err != nil {
			found.moving = ctx.Err() != nil && slowest < time.Since(begun)/4
			return nil, err
		}
		newest = 0
		for _, record := range page.Records {
			newest = max(newest, s.Time(record))
		}
		return page, nil
	})
	if found.Failure != nil && TookTooLong(ctx, found.Failure) {
		found.Stopped, found.Failure = TruncatedTimeLimit, nil
		LogTimeLimit(ctx, found.Rows)
	}
	return found
}

// NoAnswer is the error text of a search that failed before it read a record, or "" for
// any other. It is not an empty result: that would read as "no such record".
func (s HistorySearch) NoAnswer(found HistoryRecords) string {
	switch {
	case found.Rows.Len() > 0:
		return ""
	case found.Failure != nil:
		return fmt.Sprintf("failed to get %ss: %v", s.What, found.Failure)
	case found.Stopped == TruncatedTimeLimit:
		return "The search did not finish: it took too long and was stopped. Nothing that it read by then can be returned, " +
			"and it had not searched all of the data, so this does not mean that nothing matches. " +
			"The same search again is likely to end the same way. To get an answer, " + shorterRange + "."
	}
	return ""
}

// SetIncomplete adds to a tool result with the records found that some are missing, for
// the time the search took or for a page that failed. It does nothing for any other.
func (s HistorySearch) SetIncomplete(ctx context.Context, out map[string]interface{}, found HistoryRecords) {
	if found.Failure != nil {
		NotePartError(ctx, found.Failure)
		noteIncomplete(ctx, IncompletePageFailed)
		out["truncated"] = true
		out["error"] = found.Failure.Error()
		return
	}
	if found.Stopped == TruncatedTimeLimit {
		out["has_more"] = true
		out["truncated_reason"] = TruncatedTimeLimit
		out["note"] = s.timeLimitNote(found, time.Now().Unix())
	}
}

const (
	// shorterRange is how the caller gets a search that ends in time. A filter is no
	// help: the API reads the same data, and finds less in it.
	shorterRange = "search a shorter time range (to cover a long period, run one search for each part of it)"

	// The range to go on with is a tenth of the rest, taken as at most 30 days, and at
	// least 15 minutes. It is all of the rest when no page took too long. It covers again
	// the last 5 minutes before the place reached, because records are stored a little
	// after they are made.
	historyPart        = 10
	historyLongestRest = 30 * 24 * 60 * 60
	historyShortest    = 15 * 60
	historyOverlap     = 5 * 60
)

func (s HistorySearch) timeLimitNote(found HistoryRecords, now int64) string {
	count := "1 " + s.What
	if n := found.Rows.Len(); n != 1 {
		count = fmt.Sprintf("%d %ss", n, s.What)
	}
	note := "This result is incomplete: the search took too long and was stopped before it finished. " +
		"What it had read by then is returned (" + count + "), but not the part it was still reading, so one that is missing here may still exist. "
	start, end := s.next(found, now)
	if start == end {
		return note + "To see the rest, " + shorterRange + "."
	}
	from, onward, join := "forward in time from the start", "further forward", "Start each part at the end of the one before it"
	if s.NewestFirst {
		from, onward, join = "back in time from the end", "further back", "End each part at the start of the one before it"
	}
	note += fmt.Sprintf("It goes %s of the range, and had got to about %s. To go on, search with start %d and end %d (%s to %s)",
		from, SecondsText(found.Reached), start, end, TimeText(start), TimeText(end))
	if found.moving {
		note += ", which is the rest of the range. "
	} else {
		note += fmt.Sprintf(", then %s in the same way, one part at a time, and in longer parts when the answers are quick. %s. ", onward, join)
	}
	return note + fmt.Sprintf("Some %ss can come back twice. The same search again is not likely to get further. "+
		"Data that was stored late, for example from a sensor that was offline, can be missing from a search over a part of the time.", s.What)
}

// next is the range to go on with from the place reached. It is empty when that is not
// known, or when it would be no shorter than the one that took too long.
func (s HistorySearch) next(found HistoryRecords, now int64) (start, end int64) {
	reached, part := found.Reached, historyPartOf
	if found.moving {
		part = func(rest int64) int64 { return rest }
	}
	last := s.End
	if last <= 0 || last > now {
		last = now
	}
	if reached <= 0 {
		return 0, 0
	}
	if s.NewestFirst {
		end = min(reached+historyOverlap, last)
		start = max(end-part(end-s.Start), s.Start)
	} else {
		start = max(reached-historyOverlap, s.Start)
		end = min(start+part(last-start), last)
	}
	if start >= end || end-start >= last-s.Start {
		return 0, 0
	}
	return start, end
}

func historyPartOf(rest int64) int64 {
	return max(min(rest, historyLongestRest)/historyPart, historyShortest)
}

// TimeText is a time in seconds as people read it.
func TimeText[T int | int64](seconds T) string {
	return time.Unix(int64(seconds), 0).UTC().Format(time.RFC3339)
}

// SecondsText is TimeText with the number that a tool takes.
func SecondsText[T int | int64](seconds T) string {
	return fmt.Sprintf("%s (%d)", TimeText(seconds), seconds)
}
