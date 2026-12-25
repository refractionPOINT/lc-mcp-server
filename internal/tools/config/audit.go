package config

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/mark3labs/mcp-go/mcp"
	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
)

func init() {
	RegisterListAuditLogs()
}

// auditTime is when an audit log was made, in milliseconds, or 0 when it does not say.
func auditTime(entry json.RawMessage) int64 {
	var e struct {
		Time int64 `json:"time"`
	}
	if json.Unmarshal(entry, &e) != nil {
		return 0
	}
	return e.Time
}

// RegisterListAuditLogs registers the list_audit_logs tool
func RegisterListAuditLogs() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "list_audit_logs",
		Description: "List org audit logs",
		Profile:     "platform_admin",
		RequiresOID: true,
		Schema: mcp.NewTool("list_audit_logs",
			mcp.WithDescription("List org audit logs. Returns {events, count}; a result cut short by the result size cap also has has_more true, a 'truncated_reason' and a 'note' saying how to get the rest. So does the result of a search that took too long (truncated_reason 'time_limit'): it is incomplete, and its note says how far the search got and what to search next. If a page after the first fails it returns truncated=true and error instead, and the events are a partial result."),
			mcp.WithNumber("start",
				mcp.Description("Start of the window to query, in unix seconds")),
			mcp.WithNumber("end",
				mcp.Description("End of the window to query, in unix seconds")),
			mcp.WithNumber("limit",
				mcp.Description(fmt.Sprintf("Cap on the total number of audit entries returned (0 = no cap). Results are also cut at %d MiB of entries whatever the limit.", tools.MaxResultBytes>>20))),
			mcp.WithString("event_type",
				mcp.Description("Restrict the results to a single audit event type")),
			mcp.WithString("sid",
				mcp.Description("Restrict the results to a single sensor ID")),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			org, err := getOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			opts := lc.GetAuditLogsOptions{}
			if v, ok := args["start"].(float64); ok {
				opts.Start = int64(v)
			}
			if v, ok := args["end"].(float64); ok {
				opts.End = int64(v)
			}
			if v, ok := args["limit"].(float64); ok {
				opts.Limit = int(v)
			}
			if v, ok := args["event_type"].(string); ok {
				opts.EventType = v
			}
			if v, ok := args["sid"].(string); ok {
				opts.SID = v
			}

			search := tools.HistorySearch{
				What: "audit log", Start: opts.Start, End: opts.End, Time: auditTime, Limit: opts.Limit,
				Fetch: func(ctx context.Context, cursor string, limits lc.PageLimits) (*lc.LimitedRecords, error) {
					opts.Cursor = cursor
					return org.AuditLogsLimited(ctx, opts, limits)
				},
			}
			found := tools.CollectHistory[lc.Dict](ctx, search)
			if failed := search.NoAnswer(found); failed != "" {
				return tools.ErrorResult(failed), nil
			}

			result := map[string]interface{}{
				"events": found.Rows.Rows,
				"count":  found.Rows.Len(),
			}
			if found.Stopped == tools.TruncatedMaxResultBytes { // the caller's own limit adds nothing
				tools.SetTruncation(result, found.Stopped, found.Rows.Len(), "narrow the time range, or filter by event_type or sid")
			}
			search.SetIncomplete(ctx, result, found)
			return tools.SuccessResult(result), nil
		},
	})
}
