package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
)

// LCQLDefaultRowLimit is how many rows an LCQL tool returns when the caller
// gives no limit.
const LCQLDefaultRowLimit = DefaultRowLimit

// lcqlNarrow is how a caller asks an LCQL tool a smaller question.
const lcqlNarrow = "narrow the time range or filter, select fewer fields, or aggregate (for example COUNT ... GROUP BY)"

// lcqlFaster is how a caller gives an LCQL tool a search that ends in time. An
// aggregation is no help here: it has to read all of the data before it answers.
const lcqlFaster = "use a shorter time range (to cover a long period, run one search for each part of it), " +
	"or a narrower sensor selector, event type or filter"

// lcqlOutOfTimeNoRows is the error for a search stopped at its deadline with no rows
// to return. It is not an empty result: that would read as "no such event".
const lcqlOutOfTimeNoRows = "The search did not finish: it reached the time limit for one call and was stopped. " +
	"It had no rows to return by then, but it had not searched all of the data, so this does not mean that nothing matches. " +
	"To get an answer, " + lcqlFaster + "."

type lcqlDeadlineKey struct{}

// errLCQLDeadline is the cause of a context that ended at the deadline of
// WithLCQLDeadline, as opposed to a caller who left.
var errLCQLDeadline = errors.New("the LCQL time limit was reached")

// WithLCQLDeadline makes the LCQL tools and get_historic_detections, called with ctx,
// stop their search at deadline and answer with what they have. So do get_historic_events
// and list_audit_logs, when it is before the end of their own time (see CollectHistory).
// A server that cuts requests off sets it, early enough for the answer to be sent. When
// ctx already has one, the earlier applies.
func WithLCQLDeadline(ctx context.Context, deadline time.Time) context.Context {
	if set, ok := ctx.Value(lcqlDeadlineKey{}).(time.Time); ok && set.Before(deadline) {
		return ctx
	}
	return context.WithValue(ctx, lcqlDeadlineKey{}, deadline)
}

// LCQLSearchContext is the context for every request of one search: ctx, ended
// at the deadline of WithLCQLDeadline when there is one.
func LCQLSearchContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if deadline, ok := ctx.Value(lcqlDeadlineKey{}).(time.Time); ok {
		return context.WithDeadlineCause(ctx, deadline, errLCQLDeadline)
	}
	return context.WithCancel(ctx)
}

// lcqlOutOfTime is whether ctx, from LCQLSearchContext, ended at its deadline.
func lcqlOutOfTime(ctx context.Context) bool {
	return errors.Is(context.Cause(ctx), errLCQLDeadline)
}

// LCQLLimitDescription documents the limit argument of the LCQL tools.
var LCQLLimitDescription = fmt.Sprintf("Maximum number of results to return, must be greater than 0. "+
	"Defaults to %d when omitted. Results are also cut at %d MiB of row data whatever the limit; "+
	"a cut result has has_more true, a 'truncated_reason' and a 'note' saying how to get the rest. "+
	"So does the result of a search stopped because it ran for too long (truncated_reason '%s'): it is incomplete, whatever the limit.",
	LCQLDefaultRowLimit, MaxResultBytes>>20, TruncatedTimeLimit)

// LCQLLimit is the row limit an LCQL tool collects up to.
type LCQLLimit struct {
	// Rows is the most rows to return; positive.
	Rows int
	// Default is true when the caller gave no limit and Rows is
	// LCQLDefaultRowLimit.
	Default bool
}

// LCQLLimitArg reads the optional "limit" argument of an LCQL tool. It returns
// an error result for a limit that is not positive.
func LCQLLimitArg(args map[string]interface{}) (LCQLLimit, *mcp.CallToolResult) {
	f, ok := args["limit"].(float64)
	if !ok {
		return LCQLLimit{Rows: LCQLDefaultRowLimit, Default: true}, nil
	}
	if !(f >= 1) { // also refuses NaN
		return LCQLLimit{}, ErrorResultf("limit must be greater than 0 (got %v); omit it for the default of %d", f, LCQLDefaultRowLimit)
	}
	if f >= math.MaxInt {
		return LCQLLimit{Rows: math.MaxInt}, nil
	}
	return LCQLLimit{Rows: int(f)}, nil
}

// LCQLPageIterator is the part of *lc.QueryIterator that CollectLCQLRows reads.
type LCQLPageIterator interface {
	HasMore() bool
	NextLimited(lc.PageLimits) (*lc.LimitedPage, error)
}

// LCQLRows is what CollectLCQLRows read from an LCQL query.
type LCQLRows struct {
	// Rows are the result rows in page order, at most the limit, each already
	// encoded as JSON (see BoundedRows).
	Rows []json.RawMessage
	// Bytes is the total encoded size of Rows.
	Bytes int
	// HasMore is true when rows exist past the ones returned: rows dropped from
	// the last page read, or pages not fetched.
	HasMore bool
	// Truncated is why rows were left out other than the caller's own limit:
	// TruncatedDefaultRowLimit, TruncatedMaxResultBytes, TruncatedTimeLimit, or ""
	// when they were not.
	Truncated string
	// Partial is set when any page read was known to be non-exhaustive (batch
	// fetch errors, oversized events, batches abandoned as too slow). Its
	// reasons are the union over those pages and its counts their sum. A tool
	// must return it to the caller: without it a partial search reads as a
	// complete one, and a missing match reads as "no such event".
	Partial *lc.SearchPartialInfo
	// PartialUnknown is true when the last page was too large to read to its
	// end, where the Search API says whether that page is partial.
	PartialUnknown bool
}

// CollectLCQLRows reads pages from iter until it has limit.Rows rows, the rows
// reach maxBytes encoded, or the query has no more pages. It fetches no page
// past the one that reaches a bound, so a caller that stops here should Close
// the iterator to cancel the search. The first row is kept whatever maxBytes
// is, up to maxPageBytes. No page takes more memory than maxPageBytes of rows,
// one of them decoded, whatever its size, and large rows are decoded one at a
// time across all calls. When ctx, from LCQLSearchContext, reaches its deadline,
// between pages or inside one, the rows read by then are returned as cut for
// TruncatedTimeLimit, not as an error.
func CollectLCQLRows(ctx context.Context, iter LCQLPageIterator, limit LCQLLimit, maxBytes int) (LCQLRows, error) {
	rows := NewBoundedRows(maxBytes, limit.Rows)
	var out LCQLRows
	stopped := ""
	outOfTime := func() (LCQLRows, error) {
		logCut(ctx, limitTime, 0, rows.Len(), rows.Bytes)
		out.Rows, out.Bytes = rows.Rows, rows.Bytes
		out.HasMore, out.Truncated = true, TruncatedTimeLimit
		return out, nil
	}
	for stopped == "" && iter.HasMore() {
		page, err := iter.NextLimited(lc.PageLimits{MaxRows: limit.Rows - rows.Len(), MaxBytes: maxPageBytes})
		if err != nil {
			if lcqlOutOfTime(ctx) {
				return outOfTime()
			}
			out.Rows, out.Bytes = rows.Rows, rows.Bytes
			return out, err
		}
		if page == nil {
			break
		}
		out.Partial = mergeLCQLPartial(out.Partial, page.Partial)
		out.PartialUnknown = page.RestUnread
		for i, raw := range page.Rows {
			page.Rows[i] = nil // not held twice: as received, and as encoded in rows
			kept, err := addRow[lc.Dict](ctx, rows, raw)
			if err != nil {
				if lcqlOutOfTime(ctx) {
					return outOfTime()
				}
				out.Rows, out.Bytes = rows.Rows, rows.Bytes
				return out, err
			}
			if !kept {
				logCut(ctx, limitResultBytes, int64(maxBytes), rows.Len(), rows.Bytes)
				stopped = TruncatedMaxResultBytes
				break
			}
		}
		switch {
		case stopped != "":
		case rows.Len() >= limit.Rows && (page.RowsOmitted || iter.HasMore()):
			stopped = "limit"
		case page.RowsOmitted:
			logCut(ctx, limitPageBytes, maxPageBytes, rows.Len(), rows.Bytes)
			stopped = TruncatedMaxResultBytes
		}
	}
	out.Rows, out.Bytes = rows.Rows, rows.Bytes
	out.HasMore = stopped != "" || iter.HasMore()
	switch {
	case stopped == TruncatedMaxResultBytes:
		out.Truncated = TruncatedMaxResultBytes
	case stopped == "limit" && limit.Default:
		LogDefaultRowLimit(ctx, rows)
		out.Truncated = TruncatedDefaultRowLimit
	}
	return out, nil
}

// mergeLCQLPartial folds one page's partial info into the running total without
// modifying page.
func mergeLCQLPartial(into, page *lc.SearchPartialInfo) *lc.SearchPartialInfo {
	if page == nil {
		return into
	}
	if into == nil {
		merged := *page
		merged.Reasons = append([]string(nil), page.Reasons...)
		return &merged
	}
	for _, r := range page.Reasons {
		seen := false
		for _, have := range into.Reasons {
			if have == r {
				seen = true
				break
			}
		}
		if !seen {
			into.Reasons = append(into.Reasons, r)
		}
	}
	into.BatchFetchErrors += page.BatchFetchErrors
	into.EventsSkippedTooLarge += page.EventsSkippedTooLarge
	into.BatchesAbandonedTooSlow += page.BatchesAbandonedTooSlow
	return into
}

// LCQLOutOfTime is the answer of an LCQL tool that failed before it could read any
// rows because ctx, from LCQLSearchContext, reached its deadline. It is nil when ctx
// did not.
func LCQLOutOfTime(ctx context.Context) *mcp.CallToolResult {
	if !lcqlOutOfTime(ctx) {
		return nil
	}
	logCut(ctx, limitTime, 0, 0, 0)
	return ErrorResult(lcqlOutOfTimeNoRows)
}

// LCQLResult is the answer of an LCQL tool for rows read by CollectLCQLRows: the
// result of LCQLRowsResult, or an error when the search was stopped at its deadline
// before it returned a row. A tool that runs a query its caller did not write gives it
// as "query_str" in extra; the error then says how to run a changed copy.
func LCQLResult(r LCQLRows, extra map[string]interface{}) *mcp.CallToolResult {
	if r.Truncated == TruncatedTimeLimit && len(r.Rows) == 0 {
		if query, ok := extra["query_str"].(string); ok {
			return ErrorResultf("%s This tool runs the saved query as it is: run a changed copy of it with run_lcql_query. The saved query is: %s", lcqlOutOfTimeNoRows, query)
		}
		return ErrorResult(lcqlOutOfTimeNoRows)
	}
	return SuccessResult(LCQLRowsResult(r, extra))
}

// LCQLRowsResult is the tool result for rows read by CollectLCQLRows: "results"
// and "has_more", plus "partial" when the search was non-exhaustive, and
// "truncated_reason" with a "note" when a bound other than the caller's limit
// cut the rows short. The note also says when it is not known whether the search
// was non-exhaustive. extra adds tool-specific fields.
func LCQLRowsResult(r LCQLRows, extra map[string]interface{}) map[string]interface{} {
	out := map[string]interface{}{
		"results":  r.Rows,
		"has_more": r.HasMore,
	}
	if r.Partial != nil {
		out["partial"] = r.Partial
	}
	narrow := lcqlNarrow
	if r.Truncated == TruncatedTimeLimit {
		narrow = lcqlFaster
	}
	SetTruncation(out, r.Truncated, len(r.Rows), narrow)
	if r.PartialUnknown {
		note, _ := out["note"].(string)
		out["note"] = strings.TrimSpace(note + " The search returned far more data than could be read, " +
			"so it is not known whether it also skipped some of the data it searched.")
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}
