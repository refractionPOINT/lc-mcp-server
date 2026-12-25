package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"

	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
	"github.com/refractionpoint/lc-mcp-go/internal/largebody"
)

// MaxResultBytes caps the encoded size of the rows one tool call collects from
// a paged source (LCQL, historic detections, historic events), whatever limit
// the caller gave. 4 MiB is about a million tokens, more than any model can
// read in one tool result, and keeps one instance's concurrent calls far from
// its memory limit. Without it a broad read held every page in memory: one
// such call took a 4 GiB server instance down, and every other call on it.
const MaxResultBytes = 4 << 20

// DefaultRowLimit is how many rows a paged tool returns when the caller gives
// no limit. Interactive results are rarely more than a few KB, and
// aggregations return few rows, so this leaves them untouched while bounding
// the rest.
const DefaultRowLimit = 1000

// maxPageBytes is how many bytes of rows one page may bring into memory, and so
// also the largest single row a paged tool returns. The API bounds a page by
// rows, not bytes, so a page can be hundreds of MB: decoded whole, one took a
// 4 GiB instance down. It is twice MaxResultBytes because rows arrive with <, >
// and & escaped, which makes them larger than they are in the answer: the answer
// stops at MaxResultBytes, not here.
const maxPageBytes = 2 * MaxResultBytes

// Reasons a paged tool stopped short of the rows its source had, other than
// the caller's own limit. A result cut for one of them carries
// "truncated_reason" with the reason, "has_more": true and a "note".
//
// These are deliberate, complete answers to a bounded question. They are not
// the "truncated": true that get_historic_events and list_audit_logs set when a
// page failed and their events are a partial result.
const (
	// TruncatedDefaultRowLimit: the caller gave no limit and DefaultRowLimit
	// was reached.
	TruncatedDefaultRowLimit = "default_row_limit"
	// TruncatedMaxResultBytes: the rows reached MaxResultBytes.
	TruncatedMaxResultBytes = "max_result_bytes"
	// TruncatedTimeLimit: a search was stopped at its deadline (see
	// WithLCQLDeadline), or the API gave it up. Unlike the others it is not a complete
	// answer: the search did not get to all of the data.
	TruncatedTimeLimit = "time_limit"
)

// BoundedRows collects rows as their encoded JSON up to a byte ceiling.
// Holding the encoding rather than decoded values keeps a call's memory close
// to the size of its answer, and the encoding is what the answer is made of:
// rows are encoded without HTML escaping, as ToJSON does, so the answer reads
// the same as when the rows were encoded there.
type BoundedRows struct {
	// Rows are the rows kept, in the order added.
	Rows []json.RawMessage
	// Bytes is the total encoded size of Rows.
	Bytes int

	maxBytes int
	buf      bytes.Buffer
	enc      *json.Encoder
}

// NewBoundedRows returns an empty BoundedRows that keeps rows until they would
// pass maxBytes. capHint sizes the first allocation.
func NewBoundedRows(maxBytes, capHint int) *BoundedRows {
	b := &BoundedRows{Rows: make([]json.RawMessage, 0, min(max(capHint, 0), 100)), maxBytes: maxBytes}
	b.enc = json.NewEncoder(&b.buf)
	b.enc.SetEscapeHTML(false)
	return b
}

// Len is how many rows are kept.
func (b *BoundedRows) Len() int { return len(b.Rows) }

// Add encodes row and keeps it, unless keeping it would take the rows past the
// byte ceiling: then it keeps nothing and returns false. The first row is
// always kept, so a single row larger than the ceiling is returned rather than
// an empty answer that says there is more.
func (b *BoundedRows) Add(row any) (bool, error) {
	b.buf.Reset()
	if err := b.enc.Encode(row); err != nil {
		return false, fmt.Errorf("failed to encode result row: %w", err)
	}
	enc := bytes.TrimSuffix(b.buf.Bytes(), []byte("\n"))
	if len(b.Rows) > 0 && b.Bytes+len(enc) > b.maxBytes {
		return false, nil
	}
	b.Rows = append(b.Rows, append(json.RawMessage(nil), enc...))
	b.Bytes += len(enc)
	return true, nil
}

// addRow adds one row as the API sent it, decoded as a T. The row is decoded and
// encoded again so that the answer has one form (sorted keys, no HTML escaping)
// whatever form the API used. Large rows are decoded one at a time across all
// calls.
func addRow[T any](ctx context.Context, rows *BoundedRows, raw json.RawMessage) (bool, error) {
	done, err := largebody.BeforeDecode(ctx, len(raw))
	if err != nil {
		return false, err
	}
	defer done()
	var row T
	if err := json.Unmarshal(raw, &row); err != nil {
		return false, fmt.Errorf("failed to decode result row: %w", err)
	}
	return rows.Add(row)
}

// StoppedAtLimit is why CollectRecords stopped when it reached maxRows before the
// end of the records. The API can end a page right after the last record there is, and
// still name a next one, so there may be more records and not always are.
const StoppedAtLimit = "limit"

// CollectRecords reads pages of records from the first one until it has maxRows
// of them (no limit when not positive), they reach MaxResultBytes encoded, or
// there are no more pages. Each is decoded as a T and kept as its encoding. It
// returns why it stopped short of the records there are: StoppedAtLimit,
// TruncatedMaxResultBytes, or "" when it did not. It fetches no page past the one
// that reaches a bound, and no page takes more memory than maxPageBytes of
// records, whatever its size. On an error it returns the records read before it.
func CollectRecords[T any](ctx context.Context, maxRows int, fetch func(cursor string, limits lc.PageLimits) (*lc.LimitedRecords, error)) (*BoundedRows, string, error) {
	rows := NewBoundedRows(MaxResultBytes, maxRows)
	cursor := ""
	for {
		limits := lc.PageLimits{MaxBytes: maxPageBytes}
		if maxRows > 0 {
			limits.MaxRows = maxRows - rows.Len()
		}
		page, err := fetch(cursor, limits)
		if err != nil {
			return rows, "", err
		}
		for i, raw := range page.Records {
			page.Records[i] = nil // not held twice: as received, and as encoded in rows
			kept, err := addRow[T](ctx, rows, raw)
			if err != nil {
				return rows, "", err
			}
			if !kept {
				logCut(ctx, limitResultBytes, MaxResultBytes, rows.Len(), rows.Bytes)
				return rows, TruncatedMaxResultBytes, nil
			}
		}
		more := page.Omitted || page.NextCursor != ""
		switch {
		case !more:
			return rows, "", nil
		case maxRows > 0 && rows.Len() >= maxRows:
			return rows, StoppedAtLimit, nil
		case page.Omitted:
			logCut(ctx, limitPageBytes, maxPageBytes, rows.Len(), rows.Bytes)
			return rows, TruncatedMaxResultBytes, nil
		}
		cursor = page.NextCursor
	}
}

// TruncationNote is the plain note for a result cut for reason with rows rows
// kept. narrow says how to ask a smaller question of this tool (for example
// "narrow the time range or filter"). It is "" when reason is "".
func TruncationNote(reason string, rows int, narrow string) string {
	switch reason {
	case TruncatedDefaultRowLimit:
		return fmt.Sprintf("Only the first %d rows are returned because no limit was given; there may be more. "+
			"To see the rest, %s, or pass a larger limit (results stay capped at %d MiB).",
			rows, narrow, MaxResultBytes>>20)
	case StoppedAtLimit:
		return fmt.Sprintf("Only the first %d rows are returned because that is the limit asked for; there may be more. "+
			"To see the rest, %s, or pass a larger limit (results stay capped at %d MiB).",
			rows, narrow, MaxResultBytes>>20)
	case TruncatedMaxResultBytes:
		if rows == 0 {
			return fmt.Sprintf("No rows are returned because the first one alone is larger than %d MiB. "+
				"To see results, %s.", maxPageBytes>>20, narrow)
		}
		return fmt.Sprintf("Only the first %d rows are returned because the result is too large to return whole (the result size cap is %d MiB); "+
			"there are more. To see the rest, %s.", rows, MaxResultBytes>>20, narrow)
	case TruncatedTimeLimit:
		return fmt.Sprintf("This result is incomplete: the search reached the time limit for one call and was stopped before it finished. "+
			"Only the %d rows found by then are returned. It had not searched all of the data, so there may be more matches, "+
			"and one that is missing here may still exist. To see the rest, %s.", rows, narrow)
	}
	return ""
}

// SetPartsMissing adds "truncated" and a note to a tool result that lacks parts which
// failed. The link to a stored result carries both, but not the list of those parts:
// field is the name of that list, and parts says in a few words what is missing.
func SetPartsMissing(out map[string]interface{}, parts, field string) {
	out["truncated"] = true
	out["note"] = fmt.Sprintf("This result is incomplete: it lacks %s. Its %q field says which and why.", parts, field)
}

// SetTruncation adds "has_more", "truncated_reason" and "note" to a tool
// result cut for reason. It does nothing when reason is "".
func SetTruncation(out map[string]interface{}, reason string, rows int, narrow string) {
	if reason == "" {
		return
	}
	out["has_more"] = true
	out["truncated_reason"] = reason
	out["note"] = TruncationNote(reason, rows, narrow)
}
