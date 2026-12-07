package hive

import (
	"context"
	"fmt"
	"math"

	"github.com/mark3labs/mcp-go/mcp"
	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
)

func init() {
	// Register saved query management tools
	RegisterListSavedQueries()
	RegisterGetSavedQuery()
	RegisterSetSavedQuery()
	RegisterDeleteSavedQuery()
	RegisterRunSavedQuery()
}

// RegisterListSavedQueries registers the list_saved_queries tool
func RegisterListSavedQueries() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "list_saved_queries",
		Description: "List all saved LCQL queries",
		Profile:     "historical_data",
		RequiresOID: true,
		Schema: mcp.NewTool("list_saved_queries",
			mcp.WithDescription("List all saved LCQL queries. Returns one page at a time: when has_more is true, pass next_cursor as cursor to get the next page."),
			withMetadataOnlyParam(),
			WithListPagingParams(),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			listReq, err := ParseListArgs(args, false)
			if err != nil {
				return tools.ErrorResult(err.Error()), nil
			}

			org, err := getOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			resp, err := ListRecords(NewClient(org), "query", org.GetOID(), "queries", listReq, nil)
			if err != nil {
				return tools.ErrorResultf("failed to list saved queries: %v", err), nil
			}

			return tools.SuccessResult(resp), nil
		},
	})
}

// RegisterGetSavedQuery registers the get_saved_query tool
func RegisterGetSavedQuery() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "get_saved_query",
		Description: "Get a specific saved query",
		Profile:     "historical_data",
		RequiresOID: true,
		Schema: mcp.NewTool("get_saved_query",
			mcp.WithDescription("Get a specific saved query"),
			mcp.WithString("query_name",
				mcp.Required(),
				mcp.Description("Name of the saved query to retrieve")),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			queryName, ok := args["query_name"].(string)
			if !ok || queryName == "" {
				return tools.ErrorResult("query_name parameter is required"), nil
			}

			org, err := getOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			// Create hive client for saved queries
			hive := NewClient(org)

			// Get saved query
			query, err := hive.Get(lc.HiveArgs{
				HiveName:     "query",
				PartitionKey: org.GetOID(),
				Key:          queryName,
			})
			if err != nil {
				return tools.ErrorResultf("failed to get saved query '%s': %v", queryName, err), nil
			}

			return tools.SuccessResult(map[string]interface{}{
				"query": map[string]interface{}{
					"name":    queryName,
					"data":    query.Data,
					"enabled": query.UsrMtd.Enabled,
					"tags":    query.UsrMtd.Tags,
					"comment": query.UsrMtd.Comment,
					"metadata": map[string]interface{}{
						"created_at":  query.SysMtd.CreatedAt,
						"created_by":  query.SysMtd.CreatedBy,
						"last_mod":    query.SysMtd.LastMod,
						"last_author": query.SysMtd.LastAuthor,
						"guid":        query.SysMtd.GUID,
					},
				},
			}), nil
		},
	})
}

// RegisterSetSavedQuery registers the set_saved_query tool
func RegisterSetSavedQuery() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "set_saved_query",
		Description: "Save an LCQL query for later use",
		Profile:     "historical_data",
		RequiresOID: true,
		Schema: mcp.NewTool("set_saved_query",
			mcp.WithDescription("Save an LCQL query for later use. Updating an existing saved query preserves its metadata (enabled state, tags, comment) unless enabled/tags/comment are given."),
			mcp.WithString("query_name",
				mcp.Required(),
				mcp.Description("Name for the saved query")),
			mcp.WithString("lcql_query",
				mcp.Required(),
				mcp.Description("The LCQL query string")),
			mcp.WithString("description",
				mcp.Description("Optional description of what the query does")),
			WithMetadataOverrideParams(),
			mcp.WithDestructiveHintAnnotation(false),
			mcp.WithIdempotentHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			queryName, ok := args["query_name"].(string)
			if !ok || queryName == "" {
				return tools.ErrorResult("query_name parameter is required"), nil
			}

			lcqlQuery, ok := args["lcql_query"].(string)
			if !ok || lcqlQuery == "" {
				return tools.ErrorResult("lcql_query parameter is required"), nil
			}

			description, _ := args["description"].(string)

			overrides, err := ParseMetadataOverrides(args)
			if err != nil {
				return tools.ErrorResultf("%v", err), nil
			}

			org, err := getOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			// Create query data
			queryData := lc.Dict{
				"query": lcqlQuery,
			}
			if description != "" {
				queryData["description"] = description
			}

			warning, err := SetRecord(org, RecordWrite{
				HiveName:  "query",
				Key:       queryName,
				Data:      queryData,
				Overrides: overrides,
			})
			if err != nil {
				return tools.ErrorResultf("failed to save query '%s': %v", queryName, err), nil
			}

			result := map[string]interface{}{
				"success": true,
				"message": fmt.Sprintf("Successfully saved query '%s'", queryName),
			}
			if warning != "" {
				result["warning"] = warning
			}
			return tools.SuccessResult(result), nil
		},
	})
}

// RegisterDeleteSavedQuery registers the delete_saved_query tool
func RegisterDeleteSavedQuery() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "delete_saved_query",
		Description: "Delete a saved query",
		Profile:     "historical_data",
		RequiresOID: true,
		Schema: mcp.NewTool("delete_saved_query",
			mcp.WithDescription("Delete a saved query"),
			mcp.WithString("query_name",
				mcp.Required(),
				mcp.Description("Name of the saved query to delete")),
			mcp.WithDestructiveHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			queryName, ok := args["query_name"].(string)
			if !ok || queryName == "" {
				return tools.ErrorResult("query_name parameter is required"), nil
			}

			org, err := getOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			// Create hive client for saved queries
			hive := NewClient(org)

			// Delete saved query
			_, err = hive.Remove(lc.HiveArgs{
				HiveName:     "query",
				PartitionKey: org.GetOID(),
				Key:          queryName,
			})
			if err != nil {
				return tools.ErrorResultf("failed to delete saved query '%s': %v", queryName, err), nil
			}

			return tools.SuccessResult(map[string]interface{}{
				"success": true,
				"message": fmt.Sprintf("Successfully deleted saved query '%s'", queryName),
			}), nil
		},
	})
}

// RegisterRunSavedQuery registers the run_saved_query tool
func RegisterRunSavedQuery() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "run_saved_query",
		Description: "Execute a saved query",
		Profile:     "historical_data",
		RequiresOID: true,
		Schema: mcp.NewTool("run_saved_query",
			mcp.WithDescription("Execute a saved query"),
			mcp.WithString("query_name",
				mcp.Required(),
				mcp.Description("Name of the saved query to run")),
			mcp.WithNumber("limit",
				mcp.Description("Maximum number of results to return (unlimited if not specified)")),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			queryName, ok := args["query_name"].(string)
			if !ok || queryName == "" {
				return tools.ErrorResult("query_name parameter is required"), nil
			}

			limit := math.MaxInt
			if limitParam, ok := args["limit"].(float64); ok {
				limit = int(limitParam)
				if limit <= 0 {
					return tools.ErrorResultf("limit must be greater than 0 (got %d); omit it for no limit", limit), nil
				}
			}

			org, err := getOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			// Create hive client to get the saved query
			hive := NewClient(org)

			// Get saved query
			savedQuery, err := hive.Get(lc.HiveArgs{
				HiveName:     "query",
				PartitionKey: org.GetOID(),
				Key:          queryName,
			})
			if err != nil {
				return tools.ErrorResultf("failed to get saved query '%s': %v", queryName, err), nil
			}

			// Extract the query string from the data
			queryStr, ok := savedQuery.Data["query"].(string)
			if !ok {
				return tools.ErrorResult("saved query does not contain a valid query string"), nil
			}

			// Execute the query page by page and stop at the limit. A whole-query
			// call would fetch every page before the limit could apply. Close cancels
			// the search server-side when the loop stops before its last page.
			iter, err := org.QueryAllWithContext(ctx, lc.QueryRequest{
				Query:  queryStr,
				Cursor: "-",
			})
			if err != nil {
				return tools.ErrorResultf("failed to execute query: %v", err), nil
			}
			defer func() { _ = iter.Close() }() // always nil: Close cancels best effort

			events := make([]interface{}, 0)
			truncated := false
			for iter.HasMore() && len(events) < limit {
				resp, err := iter.Next()
				if err != nil {
					return tools.ErrorResultf("failed to execute query: %v", err), nil
				}
				if resp == nil {
					break
				}
				for _, evt := range resp.Results {
					if len(events) >= limit {
						truncated = true
						break
					}
					events = append(events, evt)
				}
			}
			hasMore := truncated || iter.HasMore()

			return tools.SuccessResult(map[string]interface{}{
				"results":   events,
				"count":     len(events),
				"has_more":  hasMore,
				"query_str": queryStr,
			}), nil
		},
	})
}
