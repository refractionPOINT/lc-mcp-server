package tools

import (
	"context"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/refractionpoint/lc-mcp-go/internal/largebody"
)

// The limits a "Tool answer limited" log line can name.
const (
	limitResultBytes   = "result_bytes"      // the rows of a result: MaxResultBytes
	limitPageBytes     = "page_bytes"        // the records read from one page: maxPageBytes
	limitSensorsBytes  = "sensor_list_bytes" // MaxSensorsBytes
	limitDefaultRows   = "default_rows"      // the rows returned when the caller gives no limit
	limitResponseBytes = "response_bytes"    // an API answer read whole
	limitDownloadBytes = "download_bytes"    // MaxInlineDownloadBytes
	limitExportBytes   = "export_bytes"      // a CSV export; 0 when the caller chose the size
	limitMemory        = "memory"            // no room in time to decode a large answer
	limitTime          = "time"              // the time a search took: see TruncatedTimeLimit
)

// limitValues are the values this server sets for each limit. Only these are
// logged: any other number came from the caller or from the API.
var limitValues = map[string][]int64{
	limitResultBytes:   {MaxResultBytes},
	limitPageBytes:     {maxPageBytes},
	limitSensorsBytes:  {MaxSensorsBytes},
	limitDefaultRows:   {DefaultRowLimit},
	limitResponseBytes: largebody.Limits,
	limitDownloadBytes: {MaxInlineDownloadBytes},
	limitExportBytes:   {DefaultExportBytes, MaxExportBytes},
}

// What became of an answer that a log line is about.
const (
	outcomeCut     = "cut"     // returned in part
	outcomeRefused = "refused" // not returned, for its size
	outcomeBusy    = "busy"    // not returned, for want of room in time
	outcomePartial = "partial" // returned without one or more parts that were refused
)

// invocation is one run of a tool.
type invocation struct {
	tool string
	args map[string]interface{}
	// caller is the run that this one is an indirect dispatch of, or nil.
	caller *invocation
	// logged is true once the answer has its log line.
	logged atomic.Bool
	// part is the first limit met by a part of the answer.
	part atomic.Pointer[metLimit]
}

type metLimit struct {
	name  string
	value int64
}

// Why an answer that is not an error lacks some of what was asked for, other than by
// a limit on its size.
const (
	IncompleteTimeLimit  = "time_limit"  // the search was stopped for the time it took
	IncompletePageFailed = "page_failed" // a page after the first failed
)

type incompleteKey struct{}

// WithIncomplete is for a server that logs what became of each call. After a tool ran
// with the context returned, incomplete says why its answer is incomplete, or "" when no
// tool said that it is.
func WithIncomplete(ctx context.Context) (_ context.Context, incomplete func() string) {
	why := &atomic.Pointer[string]{}
	return context.WithValue(ctx, incompleteKey{}, why), func() string {
		if reason := why.Load(); reason != nil {
			return *reason
		}
		return ""
	}
}

func noteIncomplete(ctx context.Context, reason string) {
	if why, ok := ctx.Value(incompleteKey{}).(*atomic.Pointer[string]); ok {
		why.CompareAndSwap(nil, &reason)
	}
}

type invocationKey struct{}

// withInvocation records which tool ctx serves.
func withInvocation(ctx context.Context, tool string, args map[string]interface{}) (context.Context, *invocation) {
	inv := &invocation{tool: tool, args: args, caller: invocationFrom(ctx)}
	return context.WithValue(ctx, invocationKey{}, inv), inv
}

func invocationFrom(ctx context.Context) *invocation {
	inv, _ := ctx.Value(invocationKey{}).(*invocation)
	return inv
}

// logCut writes the one line by which answers cut short are counted. max is the
// limit in its own unit, and rows and bytes are what is returned. The size of the
// whole answer is not known: reading stops at the limit. Nothing of the request or
// of the answer may be added here: they are the customer's.
func logCut(ctx context.Context, limit string, max int64, rows, bytes int) {
	logLimited(ctx, outcomeCut, metLimit{limit, max}, rows, bytes)
}

// LogDefaultRowLimit is logCut for rows cut at the number returned when the caller
// gives no limit. Only the tool knows whether the caller gave one.
func LogDefaultRowLimit(ctx context.Context, rows *BoundedRows) {
	logCut(ctx, limitDefaultRows, int64(rows.Len()), rows.Len(), rows.Bytes)
}

// LogTimeLimit is logCut for a search that was stopped for the time it took.
func LogTimeLimit(ctx context.Context, rows *BoundedRows) {
	logCut(ctx, limitTime, 0, rows.Len(), rows.Bytes)
}

// logRefused is logCut for an answer of which nothing is returned.
func logRefused(ctx context.Context, limit string, max int64) {
	logLimited(ctx, outcomeRefused, metLimit{limit, max}, 0, 0)
}

// rowsUnknown is for a line about an answer whose rows are not counted. The line then
// has no returned_rows.
const rowsUnknown = -1

// logLimited writes one line for each answer, whatever the number of limits it met.
func logLimited(ctx context.Context, outcome string, met metLimit, rows, bytes int) {
	if met.name == limitTime {
		noteIncomplete(ctx, IncompleteTimeLimit)
	}
	tool := ""
	if inv := invocationFrom(ctx); inv != nil {
		if inv.logged.Swap(true) {
			return
		}
		// What an indirect dispatch returns is its caller's answer too.
		for c := inv.caller; c != nil; c = c.caller {
			c.logged.Store(true)
		}
		tool = inv.tool
	}
	if !slices.Contains(limitValues[met.name], met.value) {
		met.value = 0
	}
	fields := []any{"tool", tool, "outcome", outcome, "limit", met.name, "limit_value", met.value}
	if rows != rowsUnknown {
		fields = append(fields, "returned_rows", rows)
	}
	slog.InfoContext(ctx, "Tool answer limited", append(fields, "returned_bytes", bytes)...)
}

// LogExportCut is logCut for a CSV export cut at maxBytes, with rows rows in bytes
// bytes left. LogExportRefused is logRefused for one.
func LogExportCut(ctx context.Context, maxBytes, rows, bytes int) {
	logCut(ctx, limitExportBytes, int64(maxBytes), rows, bytes)
}

func LogExportRefused(ctx context.Context, maxBytes int) {
	logRefused(ctx, limitExportBytes, int64(maxBytes))
}

// NotePartError is for a tool that goes on without a part of its answer that failed
// with err. When the part was refused for its size, or for want of room, the answer
// is counted as partial, and NotePartError returns true: err then says why, and has
// to be in the answer.
func NotePartError(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}
	inv := invocationFrom(ctx)
	met, _ := inv.limitInError(err.Error())
	if met == nil {
		return false
	}
	if inv != nil {
		inv.part.CompareAndSwap(nil, met)
	}
	return true
}

// tooLargeText is in the error of every API answer refused for its size: the SDK's
// lc.ResponseTooLargeError, and largebody.TooLargeError from this server's own
// clients.
var tooLargeText = regexp.MustCompile(`the response is larger than the limit of (\d+) (MiB|bytes)`)

// limitInError is the limit that an error is about, with what it did to the answer,
// or nil when it is about something else. It goes by the text, because each tool puts
// errors into its result in its own way. Errors also quote the arguments, such as an
// unknown name, so text that is in the arguments says nothing about a limit.
func (inv *invocation) limitInError(text string) (met *metLimit, outcome string) {
	if m := tooLargeText.FindStringSubmatch(text); m != nil && !inv.hasArg(m[0]) {
		n, _ := strconv.ParseInt(m[1], 10, 64) // only digits match
		if m[2] == "MiB" {
			n <<= 20
		}
		return &metLimit{limitResponseBytes, n}, outcomeRefused
	}
	if busy := largebody.ErrBusy.Error(); strings.Contains(text, busy) && !inv.hasArg(busy) {
		return &metLimit{name: limitMemory}, outcomeBusy
	}
	return nil, ""
}

// hasArg is whether the caller wrote text in an argument, at any depth. Tools change
// the case of some arguments before they quote them.
func (inv *invocation) hasArg(text string) bool {
	return inv != nil && strings.Contains(strings.ToLower(fmt.Sprint(inv.args)), strings.ToLower(text))
}

// tooLargeNote tells the caller what an answer refused for its size means.
const tooLargeNote = "The request was carried out, but its answer is too large to return. " +
	"To get an answer, ask for less: narrow the filters, the time range or the page size."

// explainLimits adds tooLargeNote to an error result that needs it, and logs an
// answer that was refused or is partial. It is done here because any tool can meet
// such an answer.
func (inv *invocation) explainLimits(ctx context.Context, result *mcp.CallToolResult) {
	if result == nil {
		return
	}
	if !result.IsError {
		if met := inv.part.Load(); met != nil && !gaveUpWaiting(ctx, met) {
			size := 0
			for _, c := range result.Content {
				if text, ok := c.(mcp.TextContent); ok {
					size += len(text.Text)
				}
			}
			logLimited(ctx, outcomePartial, *met, rowsUnknown, size)
		}
		return
	}
	for i, c := range result.Content {
		text, ok := c.(mcp.TextContent)
		if !ok {
			continue
		}
		met, outcome := inv.limitInError(text.Text)
		if met == nil || gaveUpWaiting(ctx, met) {
			continue
		}
		logLimited(ctx, outcome, *met, 0, 0)
		// An indirect dispatch comes through here twice.
		if outcome == outcomeRefused && !strings.Contains(text.Text, tooLargeNote) {
			text.Text += ". " + tooLargeNote
			result.Content[i] = text
		}
	}
}

// gaveUpWaiting is whether the caller left while an answer waited for room. The wait
// then ends with ErrBusy too, but the server may have had room in time.
func gaveUpWaiting(ctx context.Context, met *metLimit) bool {
	return met.name == limitMemory && ctx.Err() != nil
}
