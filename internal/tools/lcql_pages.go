package tools

import (
	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
)

// LCQLPageIterator is the part of *lc.QueryIterator that CollectLCQLRows reads.
type LCQLPageIterator interface {
	HasMore() bool
	Next() (*lc.QueryResponse, error)
}

// LCQLRows is what CollectLCQLRows read from an LCQL query.
type LCQLRows struct {
	// Rows are the result rows in page order, at most the limit.
	Rows []lc.Dict
	// HasMore is true when rows exist past the ones returned: rows dropped from
	// the last page read, or pages not fetched.
	HasMore bool
	// Partial is set when any page read was known to be non-exhaustive (batch
	// fetch errors, oversized events, batches abandoned as too slow). Its
	// reasons are the union over those pages and its counts their sum. A tool
	// must return it to the caller: without it a partial search reads as a
	// complete one, and a missing match reads as "no such event".
	Partial *lc.SearchPartialInfo
}

// CollectLCQLRows reads pages from iter until it has limit rows or the query has
// no more pages. It fetches no page past the one that reaches the limit, so a
// caller that stops here should Close the iterator to cancel the search.
//
// limit must be positive; pass math.MaxInt for no limit.
func CollectLCQLRows(iter LCQLPageIterator, limit int) (LCQLRows, error) {
	out := LCQLRows{Rows: make([]lc.Dict, 0, min(limit, 100))}
	truncated := false
	for iter.HasMore() && len(out.Rows) < limit {
		resp, err := iter.Next()
		if err != nil {
			return out, err
		}
		if resp == nil {
			break
		}
		out.Partial = mergeLCQLPartial(out.Partial, resp.Partial)
		for _, row := range resp.Results {
			if len(out.Rows) >= limit {
				truncated = true
				break
			}
			out.Rows = append(out.Rows, row)
		}
	}
	out.HasMore = truncated || iter.HasMore()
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
// and "has_more", plus "partial" when the search was non-exhaustive. extra adds
// tool-specific fields.
func LCQLRowsResult(r LCQLRows, extra map[string]interface{}) map[string]interface{} {
	out := map[string]interface{}{
		"results":  r.Rows,
		"has_more": r.HasMore,
	}
	if r.Partial != nil {
		out["partial"] = r.Partial
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}
