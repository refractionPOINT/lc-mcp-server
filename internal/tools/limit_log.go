package tools

import (
	"context"
	"log/slog"
	"strconv"
)

// The limits a "Tool answer limited" log line can name.
const (
	limitResultBytes   = "result_bytes"      // the rows of a result: MaxResultBytes
	limitPageBytes     = "page_bytes"        // the records read from one page: maxPageBytes
	limitSensorsBytes  = "sensor_list_bytes" // MaxSensorsBytes
	limitDefaultRows   = "default_rows"      // the rows returned when the caller gives no limit
	limitResponseBytes = "response_bytes"    // an API answer read whole
	limitDownloadBytes = "download_bytes"    // MaxInlineDownloadBytes
)

type invokedToolKey struct{}

// withInvokedTool records which tool ctx serves. In an indirect dispatch the
// target's name replaces the dispatcher's.
func withInvokedTool(ctx context.Context, name string) context.Context {
	return context.WithValue(ctx, invokedToolKey{}, name)
}

// logCut writes the one line by which answers cut short are counted. max is the
// limit in its own unit, and rows and bytes are what is returned. The size of the
// whole answer is not known: reading stops at the limit. Nothing of the request or
// of the answer may be added here: they are the customer's.
func logCut(ctx context.Context, limit string, max int64, rows, bytes int) {
	logLimited(ctx, "cut", limit, max, rows, bytes)
}

// LogDefaultRowLimit is logCut for rows cut at the number returned when the caller
// gives no limit. Only the tool knows whether the caller gave one.
func LogDefaultRowLimit(ctx context.Context, rows *BoundedRows) {
	logCut(ctx, limitDefaultRows, int64(rows.Len()), rows.Len(), rows.Bytes)
}

// logRefused is logCut for an answer of which nothing is returned.
func logRefused(ctx context.Context, limit string, max int64) {
	logLimited(ctx, "refused", limit, max, 0, 0)
}

func logLimited(ctx context.Context, outcome, limit string, max int64, rows, bytes int) {
	tool, _ := ctx.Value(invokedToolKey{}).(string)
	slog.InfoContext(ctx, "Tool answer limited", "tool", tool, "outcome", outcome,
		"limit", limit, "limit_value", max, "returned_rows", rows, "returned_bytes", bytes)
}

// responseLimit is the limit, in bytes, that an error matched by tooLargeText
// names.
func responseLimit(match []string) int64 {
	n, _ := strconv.ParseInt(match[1], 10, 64) // only digits match
	if match[2] == "MiB" {
		n <<= 20
	}
	return n
}
