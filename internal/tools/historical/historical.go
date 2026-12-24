package historical

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
)

func init() {
	// Register historical data tools
	RegisterRunLCQLQuery()
	RegisterRunLCQLQueryFree()
	RegisterValidateLCQLQuery()
	RegisterEstimateLCQLQuery()
	RegisterAnalyzeLCQLQuery()
	RegisterGetHistoricDetections()
	RegisterGetDetection()
	RegisterSearchIOCs()
	RegisterBatchSearchIOCs()
	RegisterGetTimeWhenSensorHasData()
	RegisterGetEventByAtom()
	RegisterGetAtomChildren()
}

// relativeTimeframePattern matches LCQL relative timeframe patterns like -24h, -30m, -1h30m
// Uses Go's time.ParseDuration format which supports: ns, us (µs), ms, s, m, h.
// Note: days (d) are not supported - use hours instead (e.g., -720h for 30 days).
// Supports mixed units like "-1h30m" or "-90s".
var relativeTimeframePattern = regexp.MustCompile(`^-([^\s|]+)\s*\|`)

// absoluteDateRangePattern matches LCQL absolute date range patterns like "2025-01-01 to 2025-01-15"
// The dates must be in YYYY-MM-DD format.
var absoluteDateRangePattern = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2})\s+to\s+(\d{4}-\d{2}-\d{2})\s*\|`)

// timeframeType indicates the type of timeframe detected in a query
type timeframeType int

const (
	timeframeNone     timeframeType = iota // No timeframe detected
	timeframeRelative                      // Relative timeframe like -24h
	timeframeAbsolute                      // Absolute date range like "2025-01-01 to 2025-01-15"
)

// parseTimeframe extracts and validates a timeframe from an LCQL query.
// LCQL supports both relative timeframes (-24h, -720h, -1h30m) and absolute date ranges
// (2025-01-01 to 2025-01-15).
//
// Parameters:
//   - query: The LCQL query string to parse
//
// Returns:
//   - timeframeType: the type of timeframe detected
//   - daysEquivalent: the timeframe span converted to days for limit checking
//   - error: error if parsing fails
func parseTimeframe(query string) (timeframeType, float64, error) {
	query = strings.TrimSpace(query)

	// Check for relative timeframe first (-24h, -720h, -1h30m, etc.)
	relMatches := relativeTimeframePattern.FindStringSubmatch(query)
	if len(relMatches) > 0 {
		durationStr := relMatches[1]

		// Use Go's time.ParseDuration to parse the duration string.
		// Supports: ns, us (µs), ms, s, m, h and combinations like "1h30m".
		duration, err := time.ParseDuration(durationStr)
		if err != nil {
			// Not a valid Go duration - treat as no timeframe (could be something
			// like "-30d" which is not supported by Go's duration parser)
			return timeframeNone, 0, nil
		}

		// Convert duration to days for limit checking
		days := duration.Hours() / 24

		return timeframeRelative, days, nil
	}

	// Check for absolute date range (2025-01-01 to 2025-01-15)
	absMatches := absoluteDateRangePattern.FindStringSubmatch(query)
	if len(absMatches) > 0 {
		startDate, err := time.Parse("2006-01-02", absMatches[1])
		if err != nil {
			return timeframeNone, 0, fmt.Errorf("invalid start date '%s': %v", absMatches[1], err)
		}

		endDate, err := time.Parse("2006-01-02", absMatches[2])
		if err != nil {
			return timeframeNone, 0, fmt.Errorf("invalid end date '%s': %v", absMatches[2], err)
		}

		// Validate end date is after start date
		if endDate.Before(startDate) {
			return timeframeNone, 0, fmt.Errorf("end date '%s' is before start date '%s'", absMatches[2], absMatches[1])
		}

		// Calculate span in days
		days := endDate.Sub(startDate).Hours() / 24

		return timeframeAbsolute, days, nil
	}

	// No timeframe detected
	return timeframeNone, 0, nil
}

// validateAndPrepareQuery validates the timeframe is within 30 days and prepares the query.
// Supports both relative timeframes (-24h, -720h) and absolute date ranges (2025-01-01 to 2025-01-15).
// For absolute date ranges, the entire range must fall within the past 30 days from now.
// LCQL only supports hours (h) and minutes (m) for relative timeframes, so 30 days = 720 hours.
//
// Parameters:
//   - query: The LCQL query string to validate and prepare
//
// Returns:
//   - string: The prepared query with timeframe
//   - error: Error if validation fails
func validateAndPrepareQuery(query string) (string, error) {
	return validateAndPrepareQueryWithTime(query, time.Now())
}

// validateAndPrepareQueryWithTime is the internal implementation that accepts a time parameter
// for testing purposes.
//
// Parameters:
//   - query: The LCQL query string to validate and prepare
//   - now: The current time to use for validation
//
// Returns:
//   - string: The prepared query with timeframe
//   - error: Error if validation fails
func validateAndPrepareQueryWithTime(query string, now time.Time) (string, error) {
	tfType, days, err := parseTimeframe(query)
	if err != nil {
		return "", err
	}

	switch tfType {
	case timeframeRelative:
		// Validate relative timeframe is within 30 days
		if days > 30 {
			return "", fmt.Errorf("timeframe exceeds free tier limit of 30 days (%.1f days specified). Use 'run_lcql_query' for longer timeframes or reduce to -720h (30 days) or less", days)
		}
		// Query already has a valid timeframe, use as-is
		return query, nil

	case timeframeAbsolute:
		// For absolute date ranges, validate:
		// 1. The date range span is at most 30 days
		// 2. The start date is within the last 30 days from now
		if days > 30 {
			return "", fmt.Errorf("date range span exceeds free tier limit of 30 days (%.1f days specified). Use 'run_lcql_query' for longer timeframes or specify a date range of 30 days or less", days)
		}

		// Parse the start date to validate it's within the past 30 days
		startDate, err := parseAbsoluteStartDate(query)
		if err != nil {
			return "", err
		}

		// Calculate how many days ago the start date is
		thirtyDaysAgo := now.AddDate(0, 0, -30)
		if startDate.Before(thirtyDaysAgo) {
			return "", fmt.Errorf("start date '%s' is more than 30 days ago. The free tier only supports queries within the past 30 days. Use 'run_lcql_query' for older data", startDate.Format("2006-01-02"))
		}

		// Query already has a valid timeframe, use as-is
		return query, nil

	default:
		// No timeframe detected, prepend -720h (30 days in hours)
		return "-720h | " + query, nil
	}
}

// parseAbsoluteStartDate extracts the start date from an absolute date range query.
//
// Parameters:
//   - query: The LCQL query string with absolute date range
//
// Returns:
//   - time.Time: The parsed start date
//   - error: Error if parsing fails
func parseAbsoluteStartDate(query string) (time.Time, error) {
	query = strings.TrimSpace(query)
	matches := absoluteDateRangePattern.FindStringSubmatch(query)
	if len(matches) < 2 {
		return time.Time{}, fmt.Errorf("failed to parse start date from query")
	}
	return time.Parse("2006-01-02", matches[1])
}

// RegisterRunLCQLQuery registers the run_lcql_query tool
func RegisterRunLCQLQuery() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "run_lcql_query",
		Description: "Run a LimaCharlie Query Language (LCQL) query on the organization",
		Profile:     "historical_data",
		RequiresOID: true,
		Schema: mcp.NewTool("run_lcql_query",
			mcp.WithDescription("Run a LimaCharlie Query Language (LCQL) query on the organization. A result with a 'partial' field is incomplete: the search could not read all of the data, and 'partial.reasons' says why."),
			mcp.WithString("query",
				mcp.Required(),
				mcp.Description("The LCQL query to run")),
			mcp.WithNumber("limit",
				mcp.Description(tools.LCQLLimitDescription)),
			mcp.WithString("stream",
				mcp.Description("Stream to query: 'event', 'detect', or 'audit' (default: 'event')")),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			// Extract query
			query, ok := args["query"].(string)
			if !ok || query == "" {
				return tools.ErrorResult("query parameter is required"), nil
			}

			// Extract limit (a default row limit applies if not specified)
			limit, errRes := tools.LCQLLimitArg(args)
			if errRes != nil {
				return errRes, nil
			}

			// Extract stream (default "event")
			stream := "event"
			if streamStr, ok := args["stream"].(string); ok && streamStr != "" {
				stream = streamStr
			}

			// Validate stream parameter
			if stream != "event" && stream != "detect" && stream != "audit" {
				return tools.ErrorResultf("invalid stream '%s' specified. Must be one of: 'event', 'detect', 'audit'", stream), nil
			}

			// Get organization
			org, err := tools.GetOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			ctx, cancel := tools.LCQLSearchContext(ctx)
			defer cancel()

			// Validate the LCQL query before executing
			if valid, errMsg := tools.ValidateLCQLQuery(ctx, org, query); !valid {
				if errRes := tools.LCQLOutOfTime(ctx); errRes != nil {
					return errRes, nil
				}
				return tools.ErrorResultf("invalid LCQL query: %s", errMsg), nil
			}

			// Create query request with cursor-based pagination
			queryReq := lc.QueryRequest{
				Query:  query,
				Stream: stream,
				Cursor: "-", // Enable cursor-based pagination
			}

			// Get query iterator. The tool's context bounds every page fetch, and
			// Close cancels the search server-side when the loop below stops before
			// the last page (a limit reached, or an error).
			iter, err := org.QueryAllWithContext(ctx, queryReq)
			if err != nil {
				return tools.ErrorResultf("failed to create query iterator: %v", err), nil
			}
			defer func() { _ = iter.Close() }() // always nil: Close cancels best effort

			rows, err := tools.CollectLCQLRows(ctx, iter, limit, tools.MaxResultBytes)
			if err != nil {
				return tools.ErrorResultf("failed to fetch query results: %v", err), nil
			}

			return tools.LCQLResult(rows, nil), nil
		},
	})
}

// RegisterRunLCQLQueryFree registers the run_lcql_query_free tool (limited to 30 days)
func RegisterRunLCQLQueryFree() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "run_lcql_query_free",
		Description: "Run a LimaCharlie Query Language (LCQL) query limited to the last 30 days (free tier)",
		Profile:     "historical_data",
		RequiresOID: true,
		Schema: mcp.NewTool("run_lcql_query_free",
			mcp.WithDescription("Run a LimaCharlie Query Language (LCQL) query limited to the last 30 days (free tier). Supports both relative timeframes (-24h, -720h) and absolute date ranges (2025-01-01 to 2025-01-15). Automatically adds '-720h' (30 days) timeframe if not specified. If a timeframe is provided, it must span <= 30 days. Note: LCQL uses hours (h) and minutes (m) for relative timeframes, not days. A result with a 'partial' field is incomplete: the search could not read all of the data, and 'partial.reasons' says why."),
			mcp.WithString("query",
				mcp.Required(),
				mcp.Description("The LCQL query to run (without timeframe, or with timeframe <= 720h/30 days)")),
			mcp.WithNumber("limit",
				mcp.Description(tools.LCQLLimitDescription)),
			mcp.WithString("stream",
				mcp.Description("Stream to query: 'event', 'detect', or 'audit' (default: 'event')")),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			// Extract query
			query, ok := args["query"].(string)
			if !ok || query == "" {
				return tools.ErrorResult("query parameter is required"), nil
			}

			// Validate and prepare query with timeframe
			preparedQuery, err := validateAndPrepareQuery(query)
			if err != nil {
				return tools.ErrorResult(err.Error()), nil
			}

			// Extract limit (a default row limit applies if not specified)
			limit, errRes := tools.LCQLLimitArg(args)
			if errRes != nil {
				return errRes, nil
			}

			// Extract stream (default "event")
			stream := "event"
			if streamStr, ok := args["stream"].(string); ok && streamStr != "" {
				stream = streamStr
			}

			// Validate stream parameter
			if stream != "event" && stream != "detect" && stream != "audit" {
				return tools.ErrorResultf("invalid stream '%s' specified. Must be one of: 'event', 'detect', 'audit'", stream), nil
			}

			// Get organization
			org, err := tools.GetOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			ctx, cancel := tools.LCQLSearchContext(ctx)
			defer cancel()

			// Validate the LCQL query before executing
			if valid, errMsg := tools.ValidateLCQLQuery(ctx, org, preparedQuery); !valid {
				if errRes := tools.LCQLOutOfTime(ctx); errRes != nil {
					return errRes, nil
				}
				// The positions in a parse error count in preparedQuery, which may
				// start with the default time range added above; report them in
				// the query the caller wrote.
				return tools.ErrorResultf("invalid LCQL query: %s", lc.RelocateLCQLErrorToCallerQuery(errMsg, query, preparedQuery)), nil
			}

			// Create query request with cursor-based pagination
			queryReq := lc.QueryRequest{
				Query:  preparedQuery,
				Stream: stream,
				Cursor: "-", // Enable cursor-based pagination
			}

			// Get query iterator. The tool's context bounds every page fetch, and
			// Close cancels the search server-side when the loop below stops before
			// the last page (a limit reached, or an error).
			iter, err := org.QueryAllWithContext(ctx, queryReq)
			if err != nil {
				return tools.ErrorResultf("failed to create query iterator: %v", err), nil
			}
			defer func() { _ = iter.Close() }() // always nil: Close cancels best effort

			rows, err := tools.CollectLCQLRows(ctx, iter, limit, tools.MaxResultBytes)
			if err != nil {
				return tools.ErrorResultf("failed to fetch query results: %v", err), nil
			}

			return tools.LCQLResult(rows, nil), nil
		},
	})
}

// RegisterValidateLCQLQuery registers the validate_lcql_query tool.
// This tool validates LCQL query syntax without executing the query.
func RegisterValidateLCQLQuery() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "validate_lcql_query",
		Description: "Validate an LCQL query syntax without executing it",
		Profile:     "historical_data",
		RequiresOID: true,
		Schema: mcp.NewTool("validate_lcql_query",
			mcp.WithDescription("Validate an LCQL (LimaCharlie Query Language) query syntax without executing it. Returns whether the query is valid and any syntax errors. Use analyze_lcql_query if you also need resource estimates."),
			mcp.WithString("query",
				mcp.Required(),
				mcp.Description("The LCQL query to validate")),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]any) (*mcp.CallToolResult, error) {
			// Extract query
			query, ok := args["query"].(string)
			if !ok || query == "" {
				return tools.ErrorResult("query parameter is required"), nil
			}

			// Get organization client (supports both real and mock implementations)
			org, err := tools.GetOrganizationClient(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			// Validate the LCQL query
			valid, errMsg := tools.ValidateLCQLQuery(ctx, org, query)

			response := map[string]any{
				"valid": valid,
				"query": query,
			}

			if !valid {
				response["error"] = errMsg
			}

			return tools.SuccessResult(response), nil
		},
	})
}

// RegisterEstimateLCQLQuery registers the estimate_lcql_query tool.
// This tool returns billing estimates for an LCQL query without executing it.
func RegisterEstimateLCQLQuery() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "estimate_lcql_query",
		Description: "Get billing estimates for an LCQL query without executing it",
		Profile:     "historical_data",
		RequiresOID: true,
		Schema: mcp.NewTool("estimate_lcql_query",
			mcp.WithDescription("Get billing estimates for an LCQL (LimaCharlie Query Language) query without executing it. Returns estimated number of billed events, free events, and cost in USD. Use this to understand query cost before running."),
			mcp.WithString("query",
				mcp.Required(),
				mcp.Description("The LCQL query to estimate")),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]any) (*mcp.CallToolResult, error) {
			// Extract query
			query, ok := args["query"].(string)
			if !ok || query == "" {
				return tools.ErrorResult("query parameter is required"), nil
			}

			// Get organization client (supports both real and mock implementations)
			org, err := tools.GetOrganizationClient(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			// Get full validation result including billing estimates
			result := tools.ValidateLCQLQueryFull(ctx, org, query)

			// Build response with consistent structure (matching analyze_lcql_query)
			response := map[string]any{
				"query": query,
				"valid": result.Valid,
				// D&R validation fields
				"num_evals":  result.NumEvals,
				"num_events": result.NumEvents,
				"eval_time":  result.EvalTime,
				// Billing estimate fields
				"billed_events":      result.BilledEvents,
				"free_events":        result.FreeEvents,
				"estimated_cost_usd": result.EstimatedPriceUSD,
			}

			// Include error message if query is invalid
			if !result.Valid {
				response["error"] = result.Error
			}

			return tools.SuccessResult(response), nil
		},
	})
}

// RegisterAnalyzeLCQLQuery registers the analyze_lcql_query tool.
// This tool validates and estimates an LCQL query without executing it.
func RegisterAnalyzeLCQLQuery() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "analyze_lcql_query",
		Description: "Validate and estimate an LCQL query without executing it",
		Profile:     "historical_data",
		RequiresOID: true,
		Schema: mcp.NewTool("analyze_lcql_query",
			mcp.WithDescription("Analyze an LCQL (LimaCharlie Query Language) query without executing it. Returns both validation status and billing estimates (billed events, free events, estimated cost). Use this for complete query analysis before running."),
			mcp.WithString("query",
				mcp.Required(),
				mcp.Description("The LCQL query to analyze")),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]any) (*mcp.CallToolResult, error) {
			// Extract query
			query, ok := args["query"].(string)
			if !ok || query == "" {
				return tools.ErrorResult("query parameter is required"), nil
			}

			// Get organization client (supports both real and mock implementations)
			org, err := tools.GetOrganizationClient(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			// Get full validation result including billing estimates
			result := tools.ValidateLCQLQueryFull(ctx, org, query)

			response := map[string]any{
				"query": query,
				"valid": result.Valid,
				// D&R validation fields
				"num_evals":  result.NumEvals,
				"num_events": result.NumEvents,
				"eval_time":  result.EvalTime,
				// Billing estimate fields
				"billed_events":      result.BilledEvents,
				"free_events":        result.FreeEvents,
				"estimated_cost_usd": result.EstimatedPriceUSD,
			}

			if !result.Valid {
				response["error"] = result.Error
			}

			return tools.SuccessResult(response), nil
		},
	})
}

// RegisterGetHistoricDetections registers the get_historic_detections tool
func RegisterGetHistoricDetections() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "get_historic_detections",
		Description: "Get historic detections for the organization between two timestamps",
		Profile:     "historical_data",
		RequiresOID: true,
		Schema: mcp.NewTool("get_historic_detections",
			mcp.WithDescription("Get historic detections for the organization between two epoch timestamps. Returns {detections, count}; a result cut short by the default row limit or the result size cap also has has_more true, a 'truncated_reason' and a 'note' saying how to get the rest. So does the result of a search that took too long (truncated_reason 'time_limit'): it is incomplete, even when it is empty, and its note says which part of the time range was searched and what to search next."),
			mcp.WithNumber("start",
				mcp.Required(),
				mcp.Description("Start timestamp in Unix epoch SECONDS (not milliseconds - millisecond values are rejected)")),
			mcp.WithNumber("end",
				mcp.Required(),
				mcp.Description("End timestamp in Unix epoch SECONDS (not milliseconds - millisecond values are rejected)")),
			mcp.WithString("sid",
				mcp.Description("Optional sensor ID to filter detections by")),
			mcp.WithString("cat",
				mcp.Description("Detection category to filter by")),
			mcp.WithNumber("limit",
				mcp.Description(fmt.Sprintf("Maximum number of detections to return. Defaults to %d when omitted. "+
					"Results are also cut at %d MiB of detection data whatever the limit.", tools.DefaultRowLimit, tools.MaxResultBytes>>20))),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			// Extract start and end timestamps
			startFloat, ok := args["start"].(float64)
			if !ok {
				return tools.ErrorResult("start parameter is required"), nil
			}
			start := int(startFloat)

			endFloat, ok := args["end"].(float64)
			if !ok {
				return tools.ErrorResult("end parameter is required"), nil
			}
			end := int(endFloat)

			// Get organization
			org, err := tools.GetOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			// Extract optional parameters
			sid := ""
			if sidStr, ok := args["sid"].(string); ok {
				sid = sidStr
			}

			cat := ""
			if catStr, ok := args["cat"].(string); ok {
				cat = catStr
			}

			// limit is sent to the API as it always was (0 when omitted). A
			// limit that is not positive asks for no limit, so the default row
			// limit applies here instead.
			limit := 0
			rowLimit := tools.LCQLLimit{Rows: tools.DefaultRowLimit, Default: true}
			if limitFloat, ok := args["limit"].(float64); ok {
				limit = int(limitFloat)
				switch {
				case limitFloat >= math.MaxInt: // int() would overflow
					rowLimit = tools.LCQLLimit{Rows: math.MaxInt}
				case limitFloat >= 1:
					rowLimit = tools.LCQLLimit{Rows: int(limitFloat)}
				}
			}

			// Create the request
			req := lc.HistoricalDetectionsRequest{
				SID:   sid,
				Cat:   cat,
				Start: start,
				End:   end,
				Limit: limit,
			}

			// Fetch detections page by page, and stop at the row limit or the
			// result size cap.
			found, err := searchDetections(ctx, req, rowLimit.Rows, org.HistoricalDetectionsLimited)
			if err != nil {
				return tools.ErrorResultf("failed to get historical detections: %v", err), nil
			}
			detects := found.rows
			if found.tooLong && detects.Len() == 0 {
				tools.LogTimeLimit(ctx, detects)
				return tools.ErrorResult(found.noAnswer(req)), nil
			}

			result := map[string]interface{}{
				"detections": detects.Rows,
				"count":      detects.Len(),
			}
			// The caller's own limit reached adds nothing, as before.
			reason := found.stopped
			if reason == tools.StoppedAtLimit {
				reason = ""
				if rowLimit.Default {
					reason = tools.TruncatedDefaultRowLimit
					tools.LogDefaultRowLimit(ctx, detects)
				}
			}
			const narrow = "narrow the time range, or filter by sid or cat"
			tools.SetTruncation(result, reason, detects.Len(), narrow)
			note := ""
			if found.stopped == "" {
				note = found.note(req)
			} else if part := found.cutNote(req); part != "" {
				note = tools.TruncationNote(cmp.Or(reason, found.stopped), detects.Len(), narrow) + part
			}
			if note != "" {
				tools.LogTimeLimit(ctx, detects)
				result["has_more"] = true
				result["note"] = note
				if reason == "" {
					result["truncated_reason"] = tools.TruncatedTimeLimit
				}
			}

			return tools.SuccessResult(result), nil
		},
	})
}

// RegisterGetDetection registers the get_detection tool
func RegisterGetDetection() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "get_detection",
		Description: "Get a specific detection by its detection ID",
		Profile:     "historical_data",
		RequiresOID: true,
		Schema: mcp.NewTool("get_detection",
			mcp.WithDescription("Get a specific detection by its detection ID (detect_id/atom)"),
			mcp.WithString("detection_id",
				mcp.Required(),
				mcp.Description("The detection ID (detect_id/atom) to retrieve")),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			// Extract detection_id parameter
			detectionID, ok := args["detection_id"].(string)
			if !ok || detectionID == "" {
				return tools.ErrorResult("detection_id parameter is required"), nil
			}

			// Get organization
			org, err := tools.GetOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			// Make GET request to /insight/{oid}/detections/{detection_id}
			path := fmt.Sprintf("insight/%s/detections/%s", org.GetOID(), url.PathEscape(detectionID))
			var response lc.Dict
			if err := org.GenericGETRequest(path, nil, &response); err != nil {
				return tools.ErrorResultf("failed to get detection: %v", err), nil
			}

			return tools.SuccessResult(map[string]interface{}{
				"detection": response,
			}), nil
		},
	})
}

// RegisterSearchIOCs registers the search_iocs tool
func RegisterSearchIOCs() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "search_iocs",
		Description: "Search for Indicators of Compromise (IOCs) across the organization",
		Profile:     "historical_data",
		RequiresOID: true,
		Schema: mcp.NewTool("search_iocs",
			mcp.WithDescription("Search for Indicators of Compromise (IOCs) across the organization. Supports wildcards using '%' character (e.g., '%svchost.exe' for prefix match)."),
			mcp.WithString("ioc_type",
				mcp.Required(),
				mcp.Description("Type of IOC: 'file_hash', 'domain', 'ip', 'file_path', 'file_name', 'user', 'service_name', 'package_name', 'hostname'")),
			mcp.WithString("ioc_value",
				mcp.Required(),
				mcp.Description("The IOC value to search for (supports wildcards with % character, e.g., '%svchost.exe')")),
			mcp.WithString("info_type",
				mcp.Required(),
				mcp.Description("Type of information to retrieve: 'summary' (occurrence counts) or 'locations' (specific sensor locations)")),
			mcp.WithBoolean("case_sensitive",
				mcp.Description("Whether the search should be case-sensitive. Defaults to FALSE here (the limacharlie CLI defaults to true, so the same search can return more rows through this tool). Forced to false for info_type='locations'.")),
			mcp.WithNumber("limit",
				mcp.Description("Maximum number of results to return (server default applies when omitted)")),
			mcp.WithBoolean("per_object",
				mcp.Description("Return one entry per matched object rather than one aggregate. Defaults to true for a wildcard summary search and false otherwise; set it explicitly to override.")),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			// Extract parameters
			iocType, ok := args["ioc_type"].(string)
			if !ok || iocType == "" {
				return tools.ErrorResult("ioc_type parameter is required"), nil
			}

			iocValue, ok := args["ioc_value"].(string)
			if !ok || iocValue == "" {
				return tools.ErrorResult("ioc_value parameter is required"), nil
			}

			infoType, ok := args["info_type"].(string)
			if !ok || infoType == "" {
				return tools.ErrorResult("info_type parameter is required"), nil
			}

			caseSensitive := false
			if cs, ok := args["case_sensitive"].(bool); ok {
				caseSensitive = cs
			}

			// Get organization
			org, err := tools.GetOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			// Handle hostname specially (different endpoint)
			if iocType == "hostname" {
				results, err := org.SearchHostname(iocValue)
				if err != nil {
					return tools.ErrorResultf("failed to search hostname: %v", err), nil
				}

				// Format results for better readability
				formattedResults := make([]map[string]interface{}, len(results))
				for i, result := range results {
					formattedResults[i] = map[string]interface{}{
						"sensor_id": result.SID,
						"hostname":  result.Hostname,
					}
				}

				return tools.SuccessResult(map[string]interface{}{
					"ioc_type":  "hostname",
					"ioc_value": iocValue,
					"count":     len(results),
					"results":   formattedResults,
				}), nil
			}

			// Map IOC type to InsightObjectType
			var objectType lc.InsightObjectType
			switch iocType {
			case "hash", "file_hash":
				objectType = lc.InsightObjectTypes.FileHash
			case "domain":
				objectType = lc.InsightObjectTypes.Domain
			case "ip":
				objectType = lc.InsightObjectTypes.IP
			case "file_path":
				objectType = lc.InsightObjectTypes.FilePath
			case "file_name":
				objectType = lc.InsightObjectTypes.FileName
			case "user", "username":
				objectType = lc.InsightObjectTypes.Username
			case "service_name":
				objectType = lc.InsightObjectTypes.ServiceName
			case "package_name":
				objectType = lc.InsightObjectTypes.PackageName
			default:
				return tools.ErrorResultf("unsupported ioc_type '%s'. Valid types: file_hash, domain, ip, file_path, file_name, user, service_name, package_name, hostname", iocType), nil
			}

			// The SDK's SearchIOCSummary / SearchIOCLocations cannot forward
			// limit or per_object (IOCSearchParams has no such fields), so the
			// query is built here. The derived defaults below are exactly the
			// ones those two methods apply.
			hasWildcards := strings.Contains(iocValue, "%")
			params := lc.Dict{
				"name":           iocValue,
				"case_sensitive": caseSensitive,
				"with_wildcards": hasWildcards,
			}
			if limit, ok := args["limit"].(float64); ok {
				if int(limit) <= 0 {
					return tools.ErrorResultf("limit must be greater than 0 (got %d); omit it for the server default", int(limit)), nil
				}
				params["limit"] = int(limit)
			}
			endpoint := fmt.Sprintf("insight/%s/objects/%s", org.GetOID(), url.PathEscape(string(objectType)))

			// Execute search based on info type
			switch infoType {
			case "summary":
				params["info"] = "summary"
				// per_object is true only for wildcard searches.
				params["per_object"] = hasWildcards
				if perObject, ok := args["per_object"].(bool); ok {
					params["per_object"] = perObject
				}

				resp := &lc.IOCSummaryResponse{}
				if err := org.GenericGETRequest(endpoint, params, resp); err != nil {
					return tools.ErrorResultf("failed to search IOC summary: %v", err), nil
				}

				// Format response for better readability
				result := map[string]interface{}{
					"ioc_type":   string(resp.Type),
					"ioc_value":  resp.Name,
					"from_cache": resp.FromCache,
				}

				// Handle time range counts (can be number or map)
				if resp.Last1Days != nil {
					if resp.Last1Days.IsWildcard() {
						result["last_1_days"] = resp.Last1Days.AsMap()
					} else {
						result["last_1_days"] = resp.Last1Days.AsNumber()
					}
				}

				if resp.Last7Days != nil {
					if resp.Last7Days.IsWildcard() {
						result["last_7_days"] = resp.Last7Days.AsMap()
					} else {
						result["last_7_days"] = resp.Last7Days.AsNumber()
					}
				}

				if resp.Last30Days != nil {
					if resp.Last30Days.IsWildcard() {
						result["last_30_days"] = resp.Last30Days.AsMap()
					} else {
						result["last_30_days"] = resp.Last30Days.AsNumber()
					}
				}

				if resp.Last365Days != nil {
					if resp.Last365Days.IsWildcard() {
						result["last_365_days"] = resp.Last365Days.AsMap()
					} else {
						result["last_365_days"] = resp.Last365Days.AsNumber()
					}
				}

				return tools.SuccessResult(result), nil

			case "locations", "location":
				params["info"] = "locations"
				// ALWAYS false for location searches (per web app).
				params["case_sensitive"] = false
				params["per_object"] = false
				if perObject, ok := args["per_object"].(bool); ok {
					params["per_object"] = perObject
				}

				resp := &lc.IOCLocationsResponse{}
				if err := org.GenericGETRequest(endpoint, params, resp); err != nil {
					return tools.ErrorResultf("failed to search IOC locations: %v", err), nil
				}
				// The API may omit name and type from the locations response, so
				// populate them from the request parameters like the web app does.
				if resp.Name == "" {
					resp.Name = iocValue
				}
				if resp.Type == "" {
					resp.Type = objectType
				}

				// Format locations as an array for easier consumption
				locations := make([]map[string]interface{}, 0, len(resp.Locations))
				for sensorID, loc := range resp.Locations {
					locations = append(locations, map[string]interface{}{
						"sensor_id": sensorID,
						"hostname":  loc.Hostname,
						"first_ts":  loc.FirstTS,
						"last_ts":   loc.LastTS,
					})
				}

				result := map[string]interface{}{
					"ioc_type":   string(resp.Type),
					"ioc_value":  resp.Name,
					"from_cache": resp.FromCache,
					"count":      len(locations),
					"locations":  locations,
				}

				return tools.SuccessResult(result), nil

			default:
				return tools.ErrorResultf("unsupported info_type '%s'. Valid types: summary, locations", infoType), nil
			}
		},
	})
}

// RegisterBatchSearchIOCs registers the batch_search_iocs tool
func RegisterBatchSearchIOCs() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "batch_search_iocs",
		Description: "Batch search for multiple IOCs at once",
		Profile:     "historical_data",
		RequiresOID: true,
		Schema: mcp.NewTool("batch_search_iocs",
			mcp.WithDescription("Batch search for multiple IOCs at once"),
			mcp.WithString("iocs",
				mcp.Required(),
				mcp.Description("JSON array of IOC objects with type and value fields")),
			mcp.WithString("info_type",
				mcp.Required(),
				mcp.Description("Type of information to retrieve: 'summary' (hit counts per time bucket) or 'locations' (per-indicator sensor locations)")),
			mcp.WithNumber("limit",
				mcp.Description("Per-indicator location cap, only used when info_type='locations' (default 100, max 1000)")),
			mcp.WithBoolean("case_sensitive",
				mcp.Description("Whether the search should be case-sensitive (default: false)")),
			mcp.WithBoolean("with_wildcards",
				mcp.Description("Treat each IOC value as a SQL LIKE pattern, e.g. '10.10.%'. Only valid when info_type='locations'.")),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			// Extract parameters
			iocsJSON, ok := args["iocs"].(string)
			if !ok || iocsJSON == "" {
				return tools.ErrorResult("iocs parameter is required"), nil
			}

			infoType, ok := args["info_type"].(string)
			if !ok || infoType == "" {
				return tools.ErrorResult("info_type parameter is required"), nil
			}
			switch infoType {
			case "summary", "locations", "location":
			default:
				return tools.ErrorResultf("unsupported info_type '%s'. Valid types: summary, locations", infoType), nil
			}
			if infoType == "location" {
				infoType = "locations"
			}

			// Get organization
			org, err := tools.GetOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			// Parse IOCs JSON array
			var iocList []map[string]string
			if err := json.Unmarshal([]byte(iocsJSON), &iocList); err != nil {
				return tools.ErrorResultf("failed to parse iocs JSON: %v", err), nil
			}

			// Build the objects map for batch request
			objects := make(map[lc.InsightObjectType][]string)
			for _, ioc := range iocList {
				iocType, ok := ioc["type"]
				if !ok {
					return tools.ErrorResult("each IOC must have a 'type' field"), nil
				}
				iocValue, ok := ioc["value"]
				if !ok {
					return tools.ErrorResult("each IOC must have a 'value' field"), nil
				}

				// Map IOC type to InsightObjectType
				var objectType lc.InsightObjectType
				switch iocType {
				case "hash", "file_hash":
					objectType = lc.InsightObjectTypes.FileHash
				case "domain":
					objectType = lc.InsightObjectTypes.Domain
				case "ip":
					objectType = lc.InsightObjectTypes.IP
				case "file_path":
					objectType = lc.InsightObjectTypes.FilePath
				case "file_name":
					objectType = lc.InsightObjectTypes.FileName
				case "user", "username":
					objectType = lc.InsightObjectTypes.Username
				case "service_name":
					objectType = lc.InsightObjectTypes.ServiceName
				case "package_name":
					objectType = lc.InsightObjectTypes.PackageName
				default:
					return tools.ErrorResultf("unsupported ioc_type '%s'. Valid types: hash, domain, ip, file_path, file_name, user, service_name, package_name", iocType), nil
				}

				// Add to objects map
				objects[objectType] = append(objects[objectType], iocValue)
			}

			// The SDK's InsightObjectsBatch never sends info/limit/with_wildcards
			// (InsightObjectsBatchRequest carries only objects and
			// case_sensitive), so a request for locations silently came back as
			// summary counts. This route reads form params, so the
			// form-encoding GenericPOSTRequest is the right transport.
			data := lc.Dict{
				"objects": objects,
				"info":    infoType,
			}

			caseSensitive := false
			if cs, ok := args["case_sensitive"].(bool); ok {
				caseSensitive = cs
			}
			data["case_sensitive"] = caseSensitive

			if limit, ok := args["limit"].(float64); ok {
				if int(limit) <= 0 {
					return tools.ErrorResultf("limit must be greater than 0 (got %d); omit it for the server default", int(limit)), nil
				}
				data["limit"] = int(limit)
			}

			if withWildcards, ok := args["with_wildcards"].(bool); ok {
				if withWildcards && infoType != "locations" {
					return tools.ErrorResult("with_wildcards is only valid when info_type='locations'"), nil
				}
				data["with_wildcards"] = withWildcards
			}

			resp := lc.Dict{}
			path := fmt.Sprintf("insight/%s/objects", org.GetOID())
			if err := org.GenericPOSTRequest(path, data, &resp); err != nil {
				return tools.ErrorResultf("failed to batch search IOCs: %v", err), nil
			}

			return tools.SuccessResult(resp), nil
		},
	})
}

// RegisterGetTimeWhenSensorHasData registers the get_time_when_sensor_has_data tool
func RegisterGetTimeWhenSensorHasData() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "get_time_when_sensor_has_data",
		Description: "Get the time range when a sensor has telemetry data",
		Profile:     "historical_data",
		RequiresOID: true,
		Schema: mcp.NewTool("get_time_when_sensor_has_data",
			mcp.WithDescription("Get the time range when a sensor has telemetry data. Time range must be less than 30 days."),
			mcp.WithString("sid",
				mcp.Required(),
				mcp.Description("Sensor ID (UUID)")),
			mcp.WithNumber("start",
				mcp.Required(),
				mcp.Description("Start timestamp in Unix epoch SECONDS (not milliseconds - millisecond values are rejected)")),
			mcp.WithNumber("end",
				mcp.Required(),
				mcp.Description("End timestamp in Unix epoch SECONDS (not milliseconds - millisecond values are rejected)")),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			sid, ok := args["sid"].(string)
			if !ok {
				return tools.ErrorResult("sid parameter is required"), nil
			}

			startFloat, ok := args["start"].(float64)
			if !ok {
				return tools.ErrorResult("start parameter is required"), nil
			}
			start := int64(startFloat)

			endFloat, ok := args["end"].(float64)
			if !ok {
				return tools.ErrorResult("end parameter is required"), nil
			}
			end := int64(endFloat)

			// Validate time range (must be less than 30 days)
			if end-start > 30*24*3600 {
				return tools.ErrorResult("time range must be less than 30 days"), nil
			}

			// Get organization
			org, err := tools.GetOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			// Use the SDK method which handles the correct API path and parameters
			timeline, err := org.GetTimeWhenSensorHasData(sid, start, end)
			if err != nil {
				return tools.ErrorResultf("failed to get sensor timeline: %v", err), nil
			}

			// Return the response
			resp := map[string]interface{}{
				"sid":        timeline.SID,
				"start":      timeline.Start,
				"end":        timeline.End,
				"timestamps": timeline.Timestamps,
			}

			return tools.SuccessResult(resp), nil
		},
	})
}

// RegisterGetEventByAtom registers the get_event_by_atom tool
func RegisterGetEventByAtom() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "get_event_by_atom",
		Description: "Get a specific event by its atom identifier",
		Profile:     "historical_data",
		RequiresOID: true,
		Schema: mcp.NewTool("get_event_by_atom",
			mcp.WithDescription("Retrieve a specific event from Insight using its atom identifier. Requires both the sensor ID and atom."),
			mcp.WithString("sid",
				mcp.Required(),
				mcp.Description("Sensor ID (UUID) where the event originated")),
			mcp.WithString("atom",
				mcp.Required(),
				mcp.Description("The atom identifier of the event to retrieve")),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			// Extract and validate SID
			sid, err := tools.ExtractAndValidateSID(args)
			if err != nil {
				return tools.ErrorResult(err.Error()), nil
			}

			// Extract atom parameter
			atom, ok := args["atom"].(string)
			if !ok || atom == "" {
				return tools.ErrorResult("atom parameter is required"), nil
			}

			// Get organization
			org, err := tools.GetOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			// Make GET request to /insight/{oid}/{sid}/{atom}
			path := fmt.Sprintf("insight/%s/%s/%s", org.GetOID(), sid, url.PathEscape(atom))
			var response lc.Dict
			if err := org.GenericGETRequest(path, nil, &response); err != nil {
				return tools.ErrorResultf("failed to get event: %v", err), nil
			}

			return tools.SuccessResult(response), nil
		},
	})
}

// RegisterGetAtomChildren registers the get_atom_children tool
func RegisterGetAtomChildren() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "get_atom_children",
		Description: "Get all children (descendants) of a specific atom",
		Profile:     "historical_data",
		RequiresOID: true,
		Schema: mcp.NewTool("get_atom_children",
			mcp.WithDescription("Retrieve all child events (descendants) of a specific atom from Insight. This is useful for tracing the process tree and understanding the full execution chain from a parent event."),
			mcp.WithString("sid",
				mcp.Required(),
				mcp.Description("Sensor ID (UUID) where the events originated")),
			mcp.WithString("atom",
				mcp.Required(),
				mcp.Description("The parent atom identifier to get children for")),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			// Extract and validate SID
			sid, err := tools.ExtractAndValidateSID(args)
			if err != nil {
				return tools.ErrorResult(err.Error()), nil
			}

			// Extract atom parameter
			atom, ok := args["atom"].(string)
			if !ok || atom == "" {
				return tools.ErrorResult("atom parameter is required"), nil
			}

			// Get organization
			org, err := tools.GetOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			// Make GET request to /insight/{oid}/{sid}/{atom}/children
			path := fmt.Sprintf("insight/%s/%s/%s/children", org.GetOID(), sid, url.PathEscape(atom))
			var response lc.Dict
			if err := org.GenericGETRequest(path, nil, &response); err != nil {
				return tools.ErrorResultf("failed to get atom children: %v", err), nil
			}

			return tools.SuccessResult(response), nil
		},
	})
}
