package tools

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"sync"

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

// maxLCQLPageBytes is how many bytes of rows one page may bring into memory,
// and so also the largest single row an LCQL tool returns. The Search API
// bounds a page by rows, not bytes, and returns an aggregation in one page, so
// a page can be hundreds of MB: decoded whole, one took a 4 GiB instance down.
// It is twice MaxResultBytes because rows arrive with <, > and & escaped, which
// makes them larger than they are in the answer: the answer stops at
// MaxResultBytes, not here.
const maxLCQLPageBytes = 2 * MaxResultBytes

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
// is, up to maxLCQLPageBytes. No page takes more memory than maxLCQLPageBytes
// of rows, one of them decoded, whatever its size, and large rows are decoded
// one at a time across all calls (see largeLCQLRowBytes).
func CollectLCQLRows(iter LCQLPageIterator, limit LCQLLimit, maxBytes int) (LCQLRows, error) {
	rows := NewBoundedRows(maxBytes, limit.Rows)
	var out LCQLRows
	stopped := ""
	for stopped == "" && iter.HasMore() {
		page, err := iter.NextLimited(lc.PageLimits{MaxRows: limit.Rows - rows.Len(), MaxBytes: maxLCQLPageBytes})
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
			kept, err := addLCQLRow(rows, raw)
			if err != nil {
				out.Rows, out.Bytes = rows.Rows, rows.Bytes
				return out, err
			}
			if !kept {
				stopped = TruncatedMaxResultBytes
				break
			}
		}
		switch {
		case stopped != "":
		case rows.Len() >= limit.Rows && (page.RowsOmitted || iter.HasMore()):
			stopped = "limit"
		case page.RowsOmitted:
			stopped = TruncatedMaxResultBytes
		}
	}
	out.Rows, out.Bytes = rows.Rows, rows.Bytes
	out.HasMore = stopped != "" || iter.HasMore()
	switch {
	case stopped == TruncatedMaxResultBytes:
		out.Truncated = TruncatedMaxResultBytes
	case stopped == "limit" && limit.Default:
		out.Truncated = TruncatedDefaultRowLimit
	}
	return out, nil
}

// largeLCQLRowBytes is the size from which rows are decoded one at a time. A row
// can take 60 times its size once decoded: 15 MiB for one of this size, and
// 500 MiB for one of maxLCQLPageBytes.
const largeLCQLRowBytes = 256 << 10

// largeLCQLRow is held while a large row is decoded, so that the whole process
// decodes one at a time. Twenty of them at once took more memory than an
// instance has. Rows this large are rare, and the largest take about a second.
var largeLCQLRow sync.Mutex

// addLCQLRow adds one row as the Search API sent it. The row is decoded and
// encoded again so that the answer has one form (sorted keys, no HTML
// escaping) whatever form the Search API used.
func addLCQLRow(rows *BoundedRows, raw json.RawMessage) (bool, error) {
	if len(raw) >= largeLCQLRowBytes {
		largeLCQLRow.Lock()
		defer largeLCQLRow.Unlock()
	}
	var row lc.Dict
	if err := json.Unmarshal(raw, &row); err != nil {
		return false, fmt.Errorf("failed to decode result row: %w", err)
	}
	return rows.Add(row)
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
	if r.Truncated == TruncatedMaxResultBytes && len(r.Rows) == 0 {
		out["note"] = fmt.Sprintf("No rows are returned because the first one alone is larger than %d MiB. "+
			"To see results, %s.", maxLCQLPageBytes>>20, lcqlNarrow)
	}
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
