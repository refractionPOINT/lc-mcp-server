package tools

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"

	"github.com/mark3labs/mcp-go/mcp"
	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
)

// LCQLDefaultRowLimit is how many rows an LCQL tool returns when the caller
// gives no limit. Without it a broad query read every page into memory: one
// such call took a 4 GiB server instance down, and every other call on it.
// Interactive results are rarely more than a few KB, and aggregations return
// few rows, so this leaves them untouched while bounding the rest.
const LCQLDefaultRowLimit = 1000

// LCQLMaxResultBytes caps the encoded size of the rows one LCQL tool call
// returns, whatever limit the caller gave. 4 MiB is about a million tokens,
// more than any model can read in one tool result, and keeps one instance's
// concurrent calls far from its memory limit.
const LCQLMaxResultBytes = 4 << 20

// Reasons an LCQL tool stopped short of the rows the query matched, other than
// the caller's own limit.
const (
	// LCQLTruncatedRowLimit: the caller gave no limit and the default row
	// limit was reached.
	LCQLTruncatedRowLimit = "default_row_limit"
	// LCQLTruncatedByteLimit: the rows reached LCQLMaxResultBytes.
	LCQLTruncatedByteLimit = "max_result_bytes"
)

// LCQLLimitDescription documents the limit argument of the LCQL tools.
var LCQLLimitDescription = fmt.Sprintf("Maximum number of results to return, must be greater than 0. "+
	"Defaults to %d when omitted. Results are also cut at %d MiB of row data whatever the limit; "+
	"a cut result has has_more true, a 'truncated' reason and a 'note' saying how to get the rest.",
	LCQLDefaultRowLimit, LCQLMaxResultBytes>>20)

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
	Next() (*lc.QueryResponse, error)
}

// LCQLRows is what CollectLCQLRows read from an LCQL query.
type LCQLRows struct {
	// Rows are the result rows in page order, at most the limit, each already
	// encoded as JSON. Holding the encoding rather than the decoded maps keeps
	// a call's memory close to the size of its answer.
	Rows []json.RawMessage
	// Bytes is the total encoded size of Rows.
	Bytes int
	// HasMore is true when rows exist past the ones returned: rows dropped from
	// the last page read, or pages not fetched.
	HasMore bool
	// Truncated is why rows were left out other than the caller's own limit:
	// LCQLTruncatedRowLimit, LCQLTruncatedByteLimit, or "" when they were not.
	Truncated string
	// Partial is set when any page read was known to be non-exhaustive (batch
	// fetch errors, oversized events, batches abandoned as too slow). Its
	// reasons are the union over those pages and its counts their sum. A tool
	// must return it to the caller: without it a partial search reads as a
	// complete one, and a missing match reads as "no such event".
	Partial *lc.SearchPartialInfo
}

// CollectLCQLRows reads pages from iter until it has limit.Rows rows, the rows
// reach maxBytes encoded, or the query has no more pages. It fetches no page
// past the one that reaches a bound, so a caller that stops here should Close
// the iterator to cancel the search. The first row is always kept, so a single
// row larger than maxBytes is returned rather than an empty answer that says
// there is more.
func CollectLCQLRows(iter LCQLPageIterator, limit LCQLLimit, maxBytes int) (LCQLRows, error) {
	out := LCQLRows{Rows: make([]json.RawMessage, 0, min(limit.Rows, 100))}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // as ToJSON, so the answer reads the same
	stopped := ""
	for stopped == "" && iter.HasMore() {
		resp, err := iter.Next()
		if err != nil {
			return out, err
		}
		if resp == nil {
			break
		}
		out.Partial = mergeLCQLPartial(out.Partial, resp.Partial)
		for _, row := range resp.Results {
			if len(out.Rows) >= limit.Rows {
				stopped = "limit"
				break
			}
			buf.Reset()
			if err := enc.Encode(row); err != nil {
				return out, fmt.Errorf("failed to encode result row: %w", err)
			}
			b := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
			if len(out.Rows) > 0 && out.Bytes+len(b) > maxBytes {
				stopped = LCQLTruncatedByteLimit
				break
			}
			out.Rows = append(out.Rows, append(json.RawMessage(nil), b...))
			out.Bytes += len(b)
		}
		if stopped == "" && len(out.Rows) >= limit.Rows && iter.HasMore() {
			// The limit landed on this page's last row; more pages exist.
			stopped = "limit"
		}
	}
	out.HasMore = stopped != "" || iter.HasMore()
	switch {
	case stopped == LCQLTruncatedByteLimit:
		out.Truncated = LCQLTruncatedByteLimit
	case stopped == "limit" && limit.Default:
		out.Truncated = LCQLTruncatedRowLimit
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
// "truncated" with a "note" when a bound other than the caller's limit cut the
// rows short. extra adds tool-specific fields.
func LCQLRowsResult(r LCQLRows, extra map[string]interface{}) map[string]interface{} {
	out := map[string]interface{}{
		"results":  r.Rows,
		"has_more": r.HasMore,
	}
	if r.Partial != nil {
		out["partial"] = r.Partial
	}
	if note := lcqlTruncatedNote(r); note != "" {
		out["truncated"] = r.Truncated
		out["note"] = note
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func lcqlTruncatedNote(r LCQLRows) string {
	switch r.Truncated {
	case LCQLTruncatedRowLimit:
		return fmt.Sprintf("Only the first %d rows are returned because no limit was given; the query matched more. "+
			"To see the rest, narrow the time range or filter, aggregate (for example COUNT ... GROUP BY), "+
			"or pass a larger limit (results stay capped at %d MiB).", len(r.Rows), LCQLMaxResultBytes>>20)
	case LCQLTruncatedByteLimit:
		return fmt.Sprintf("Only the first %d rows are returned because they reached the %d MiB result size cap; "+
			"the query matched more. To see the rest, narrow the time range or filter, select fewer fields, "+
			"or aggregate (for example COUNT ... GROUP BY).", len(r.Rows), LCQLMaxResultBytes>>20)
	}
	return ""
}
