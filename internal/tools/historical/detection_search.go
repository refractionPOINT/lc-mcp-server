package historical

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
)

// The API reads detections from the newest to the oldest, and gives a page up with an
// error when it goes 25 seconds without a match. A long range with a rare category, or
// with none of it, ends that way, and asking again reads the same data to the same end. So when a search gives up with nothing to return, only the newest part of
// its range is searched instead, and the answer says which part that was.
//
// The rest of the range is left to the caller, on purpose. The API finds detections by
// the time they were stored, and then filters them by the time of their event. One that
// was stored late is found by a search over the whole range, but can fall between two
// searches over parts of it. An answer put together from parts could therefore say that
// nothing matches when something does.
const (
	// smallerSearches is the most searches made after the one asked for gave up. Each
	// covers a tenth of the time of the one before.
	smallerSearches     = 2
	smallerSearchFactor = 10
	// longestSplitRange is the longest range that the tenth is taken of. A tenth of
	// years would only give up again.
	longestSplitRange = 30 * 24 * 60 * 60
	// shortestPart is the shortest part searched: a shorter one is hardly faster.
	shortestPart = 5 * 60
	// storedWithin is more than it takes to store a detection once it is made.
	storedWithin = 5 * 60
)

// smallerSearchesTime bounds the smaller searches together. Only tests change it.
var smallerSearchesTime = 60 * time.Second

// searchGaveUp is in the error of a page that the API gave up on.
const searchGaveUp = "query hard deadline reached"

// fetchDetections gets one page of detections.
type fetchDetections func(ctx context.Context, req lc.HistoricalDetectionsRequest, limits lc.PageLimits) (*lc.LimitedRecords, error)

// detectionSearch is what one search for detections found.
type detectionSearch struct {
	rows    *tools.BoundedRows
	stopped string // as CollectRecords returns it
	// start and end are the range searched, in seconds.
	start, end int
	// tooLong is true when the search was stopped for the time it took. The rows are
	// then those of the pages read before that.
	tooLong bool
	// reached is about how far back the search had got, in seconds, or 0 when that is not
	// known. Everything stored later was read. It is when the newest detection of the
	// last page was made: the time of its event can be much earlier.
	reached int
}

// searchDetections searches for the detections req asks for. When that takes too long
// and finds nothing to return, it searches the newest part of the range instead: the
// start of the result is then later than that of req.
func searchDetections(ctx context.Context, req lc.HistoricalDetectionsRequest, maxRows int, fetch fetchDetections) (detectionSearch, error) {
	ctx, cancel := tools.LCQLSearchContext(ctx)
	defer cancel()
	found, err := searchDetectionsOnce(ctx, req, maxRows, fetch)
	if err != nil || !found.tooLong || found.rows.Len() > 0 {
		return found, err
	}
	ctx, cancelSmaller := context.WithTimeout(ctx, smallerSearchesTime)
	defer cancelSmaller()
	for _, start := range smallerSearchStarts(req.Start, req.End, int(time.Now().Unix())) {
		req.Start = start
		found, err = searchDetectionsOnce(ctx, req, maxRows, fetch)
		if err != nil || !found.tooLong || found.rows.Len() > 0 {
			return found, err
		}
	}
	return found, nil
}

func searchDetectionsOnce(ctx context.Context, req lc.HistoricalDetectionsRequest, maxRows int, fetch fetchDetections) (detectionSearch, error) {
	found := detectionSearch{start: req.Start, end: req.End}
	var err error
	found.rows, found.stopped, err = tools.CollectRecords[lc.Detect](ctx, maxRows, func(cursor string, limits lc.PageLimits) (*lc.LimitedRecords, error) {
		req.Cursor = cursor
		page, err := fetch(ctx, req, limits)
		if err != nil {
			return nil, err
		}
		if made := newestMade(page.Records); made != 0 {
			found.reached = made
		}
		return page, nil
	})
	if err != nil && tookTooLong(ctx, err) {
		found.tooLong, err = true, nil
	}
	return found, err
}

// tookTooLong is whether a search that failed with err did so for the time it took: the
// API gave up on it, a page did not come in time, or ctx reached its deadline. A caller
// who left is none of these.
func tookTooLong(ctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return errors.Is(ctx.Err(), context.DeadlineExceeded)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var refused lc.RESTError
	return errors.As(err, &refused) && refused.StatusCode() == http.StatusBadRequest && strings.Contains(refused.Error(), searchGaveUp)
}

// smallerSearchStarts are the starts of the smaller searches to make, in order, for a
// range that takes too long. They end where the range does. There is none for a range
// that is short already.
func smallerSearchStarts(start, end, now int) []int {
	end = min(end, now) // there is nothing to find after now
	var starts []int
	length := min(end-start, longestSplitRange)
	for len(starts) < smallerSearches {
		part := max(length/smallerSearchFactor, shortestPart)
		if part > length/2 {
			break
		}
		starts = append(starts, end-part)
		length = part
	}
	return starts
}

// newestMade is when the newest of these detections was made, in seconds, or 0 when none
// of them says.
func newestMade(detections []json.RawMessage) int {
	newest := int64(0)
	for _, raw := range detections {
		var d struct {
			GenTime int64 `json:"gen_time"` // milliseconds
		}
		if json.Unmarshal(raw, &d) == nil {
			newest = max(newest, d.GenTime)
		}
	}
	return int(newest / 1000)
}

const (
	searchLessTime = "search a shorter time range (to cover a long period, run one search for each part of it), or give a sid to search one sensor"
	storedLate     = "A detection that was stored late, for example from a sensor that was offline, can be missing from a search over a part of the time."
)

// noAnswer is the error for a search that was stopped with nothing to return. It is not
// an empty result: that would read as "no such detection".
func (s detectionSearch) noAnswer(asked lc.HistoricalDetectionsRequest) string {
	smaller := ""
	if s.start > asked.Start {
		smaller = fmt.Sprintf(" A search of only the newest part, from %s, did not finish either.", secondsText(s.start))
	}
	return "The search did not finish: it took too long and was stopped. It had nothing to return by then, " +
		"but it had not searched all of the data, so this does not mean that nothing matches." + smaller +
		" The same search again is likely to end the same way. To get an answer, " + searchLessTime + "."
}

// note says what a search that did not cover all of the range asked for did cover, and
// how to go on. It is "" for one that did.
func (s detectionSearch) note(asked lc.HistoricalDetectionsRequest) string {
	n := s.rows.Len()
	switch {
	case s.tooLong:
		found := fmt.Sprintf("This result is incomplete: the search took too long and was stopped before it finished. "+
			"Only the %d detections found by then are returned, and one that is missing here may still exist. ", n)
		end := min(s.reached+storedWithin, s.end)
		start := max(end-max((end-s.start)/smallerSearchFactor, storedWithin+shortestPart), asked.Start)
		if s.reached == 0 || (start == asked.Start && end == asked.End) { // nowhere, or the same search again
			return found + "To see the rest, " + searchLessTime + "."
		}
		return found + fmt.Sprintf("It goes back in time from the end of the range, and had got to about %s. ", secondsText(s.reached)) +
			goOn(start, end)
	case s.start > asked.Start:
		length := min(s.end, int(time.Now().Unix())) - s.start
		what := "Nothing was found in that part."
		if n > 0 {
			what = fmt.Sprintf("The %d detections returned are those of that part.", n)
		}
		return fmt.Sprintf("This result is incomplete: only the newest part of the time range was searched, from %s to %s, because a search of all of it took too long. ",
			secondsText(s.start), secondsText(s.end)) + what + " The time before it was not searched, so this does not mean that nothing matches there. " +
			goOn(max(s.start-length, asked.Start), s.start)
	}
	return ""
}

// goOn tells the caller what to search next.
func goOn(start, end int) string {
	return fmt.Sprintf("To go on, search with start %d and end %d (%s to %s), then further back in the same way, one part at a time, and in longer parts when the answers are quick; "+
		"a detection can come back twice, with the same detect_id. Or give a sid to search one sensor, which is faster. "+
		"The same search again is not likely to get further. ", start, end, timeText(start), timeText(end)) + storedLate
}

func timeText(seconds int) string {
	return time.Unix(int64(seconds), 0).UTC().Format(time.RFC3339)
}

func secondsText(seconds int) string {
	return fmt.Sprintf("%s (%d)", timeText(seconds), seconds)
}
