package tools

import (
	"bytes"
	"encoding/json"
	"fmt"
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

// Reasons a paged tool stopped short of the rows its source had, other than
// the caller's own limit. A result cut for one of them carries
// "truncated_reason" with the reason, "has_more": true and a "note".
//
// These are deliberate, complete answers to a bounded question. They are not
// the "truncated": true that get_historic_events sets when a page failed and
// its events are a partial result.
const (
	// TruncatedDefaultRowLimit: the caller gave no limit and DefaultRowLimit
	// was reached.
	TruncatedDefaultRowLimit = "default_row_limit"
	// TruncatedMaxResultBytes: the rows reached MaxResultBytes.
	TruncatedMaxResultBytes = "max_result_bytes"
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

// TruncationNote is the plain note for a result cut for reason with rows rows
// kept. narrow says how to ask a smaller question of this tool (for example
// "narrow the time range or filter"). It is "" when reason is "".
func TruncationNote(reason string, rows int, narrow string) string {
	switch reason {
	case TruncatedDefaultRowLimit:
		return fmt.Sprintf("Only the first %d rows are returned because no limit was given; there are more. "+
			"To see the rest, %s, or pass a larger limit (results stay capped at %d MiB).",
			rows, narrow, MaxResultBytes>>20)
	case TruncatedMaxResultBytes:
		return fmt.Sprintf("Only the first %d rows are returned because the result is too large to return whole (the result size cap is %d MiB); "+
			"there are more. To see the rest, %s.", rows, MaxResultBytes>>20, narrow)
	}
	return ""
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
