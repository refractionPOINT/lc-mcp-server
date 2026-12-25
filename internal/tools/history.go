package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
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
// who left is none of these, and neither is an API that cannot be reached.
func TookTooLong(ctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return errors.Is(ctx.Err(), context.DeadlineExceeded)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		var network *net.OpError
		return !errors.As(err, &network) || network.Op != "dial"
	}
	var refused lc.RESTError
	return errors.As(err, &refused) && refused.StatusCode() == http.StatusBadRequest && strings.Contains(refused.Error(), searchGaveUp)
}

// historyPageTime bounds one page of CollectHistory. It is above the 50 seconds after
// which the API gives a page up. Some MCP clients give up on a call after 60 seconds: a
// search whose first page does not come ends before that, with an answer that says so.
// Only tests change it.
var historyPageTime = 55 * time.Second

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
	// known: when the newest record of the last page was made. In a search that goes
	// back in time, an older one can come from a sensor that was offline, and be far
	// from the place reached.
	Reached int64
	// Failure is why a page failed, when that was not for the time it took. Rows are
	// then those of the pages before it.
	Failure error
}

// CollectHistory reads the records of a search with CollectRecords. It stops at the
// deadline of WithLCQLDeadline.
func CollectHistory[T any](ctx context.Context, s HistorySearch) HistoryRecords {
	ctx, cancel := LCQLSearchContext(ctx)
	defer cancel()
	var found HistoryRecords
	found.Rows, found.Stopped, found.Failure = CollectRecords[T](ctx, s.Limit, func(cursor string, limits lc.PageLimits) (*lc.LimitedRecords, error) {
		pageCtx, cancel := context.WithTimeout(ctx, historyPageTime)
		defer cancel()
		page, err := s.Fetch(pageCtx, cursor, limits)
		if err != nil {
			return nil, err
		}
		newest := int64(0)
		for _, record := range page.Records {
			newest = max(newest, s.Time(record))
		}
		if newest > 0 {
			found.Reached = newest / 1000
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
		return "The search did not finish: it took too long and was stopped. It had nothing to return by then, " +
			"but it had not searched all of the data, so this does not mean that nothing matches. " +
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
	// least 15 minutes. It covers again the last 5 minutes before the place reached,
	// because records are stored a little after they are made.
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
		"All it had found by then is returned (" + count + "), and one that is missing here may still exist. "
	start, end := s.next(found.Reached, now)
	if start == end {
		return note + "To see the rest, " + shorterRange + "."
	}
	from, onward := "forward in time from the start", "further forward"
	if s.NewestFirst {
		from, onward = "back in time from the end", "further back"
	}
	return note + fmt.Sprintf("It goes %s of the range, and had got to about %s. "+
		"To go on, search with start %d and end %d (%s to %s), then %s in the same way, one part at a time, and in longer parts when the answers are quick. "+
		"Some %ss can come back twice. The same search again is not likely to get further. "+
		"Data that was stored late, for example from a sensor that was offline, can be missing from a search over a part of the time.",
		from, SecondsText(found.Reached), start, end, TimeText(start), TimeText(end), onward, s.What)
}

// next is the range to go on with from the place reached. It is empty when that is not
// known, or when it would be no shorter than the one that took too long.
func (s HistorySearch) next(reached, now int64) (start, end int64) {
	last := s.End
	if last <= 0 || last > now {
		last = now
	}
	if reached <= 0 {
		return 0, 0
	}
	if s.NewestFirst {
		end = min(reached+historyOverlap, last)
		start = max(end-historyPartOf(end-s.Start), s.Start)
	} else {
		start = max(reached-historyOverlap, s.Start)
		end = min(start+historyPartOf(last-start), last)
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
