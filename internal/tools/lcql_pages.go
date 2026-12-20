package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
)

// LCQLDefaultRowLimit is how many rows an LCQL tool returns when the caller
// gives no limit.
const LCQLDefaultRowLimit = DefaultRowLimit

// lcqlNarrow is how a caller asks an LCQL tool a smaller question.
const lcqlNarrow = "narrow the time range or filter, select fewer fields, or aggregate (for example COUNT ... GROUP BY)"

// LCQLLimitDescription documents the limit argument of the LCQL tools.
var LCQLLimitDescription = fmt.Sprintf("Maximum number of results to return, must be greater than 0. "+
	"Defaults to %d when omitted. Results are also cut at %d MiB of row data whatever the limit; "+
	"a cut result has has_more true, a 'truncated_reason' and a 'note' saying how to get the rest.",
	LCQLDefaultRowLimit, MaxResultBytes>>20)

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
	// TruncatedDefaultRowLimit, TruncatedMaxResultBytes, or "" when they were
	// not.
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
// time across all calls.
func CollectLCQLRows(ctx context.Context, iter LCQLPageIterator, limit LCQLLimit, maxBytes int) (LCQLRows, error) {
	rows := NewBoundedRows(maxBytes, limit.Rows)
	var out LCQLRows
	stopped := ""
	for stopped == "" && iter.HasMore() {
		page, err := iter.NextLimited(lc.PageLimits{MaxRows: limit.Rows - rows.Len(), MaxBytes: maxPageBytes})
		if err != nil {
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
	SetTruncation(out, r.Truncated, len(r.Rows), lcqlNarrow)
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
