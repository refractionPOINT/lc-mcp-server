package ai

import (
	"context"
	"log/slog"

	"github.com/mark3labs/mcp-go/mcp"
	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
)

func init() {
	// Register AI session / usage / chat management tools.
	RegisterStartAISession()
	RegisterListAISessions()
	RegisterGetAISession()
	RegisterGetAISessionHistory()
	RegisterTerminateAISession()
	RegisterListAIUsage()
	RegisterGetAIUsage()
	RegisterListAIChats()
	RegisterGetAIChat()
	RegisterGetAIChatHistory()
}

// stringArg returns the trimmed string at key, requiring it to be non-empty.
func optString(args map[string]interface{}, key string) (string, bool) {
	v, ok := args[key].(string)
	if !ok || v == "" {
		return "", false
	}
	return v, true
}

// optIntPtr returns a *int when the arg is a JSON number, else nil.
func optIntPtr(args map[string]interface{}, key string) *int {
	switch n := args[key].(type) {
	case float64:
		i := int(n)
		return &i
	case int:
		i := n
		return &i
	}
	return nil
}

// startAISessionUnavailable is start_ai_session's answer to every call.
// Starting a saved agent needs the customer's own AI provider credentials,
// and this server never fetches or carries them, so the tool refuses before
// reading anything or calling AI Sessions.
const startAISessionUnavailable = "Starting saved AI agents through the LimaCharlie MCP server is not available. " +
	"Start the agent from a D&R rule, the LimaCharlie web console or the LimaCharlie CLI instead. " +
	"The other AI session tools (list, get, history, terminate, usage) work as before."

// RegisterStartAISession registers the start_ai_session tool. It stays listed
// so a client that calls it learns where to start the agent instead, but it
// never starts one: see startAISessionUnavailable.
func RegisterStartAISession() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "start_ai_session",
		Description: "Not available: saved AI agents cannot be started through this server",
		Profile:     "ai_powered",
		RequiresOID: true,
		Schema: mcp.NewTool("start_ai_session",
			mcp.WithDescription("Not available through this server: starting a saved AI agent (an ai_agent Hive definition) "+
				"needs the organization's own AI provider credentials, which this server never reads. "+
				"Every call is refused without starting anything. Start the agent from a D&R rule, "+
				"the LimaCharlie web console or the LimaCharlie CLI."),
			mcp.WithString("definition_name",
				mcp.Description("The ai_agent Hive record key. Accepted but not used: the call is always refused.")),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			definitionName, _ := optString(args, "definition_name")
			slog.Info("Tool called: start_ai_session", toolCallAttrs(ctx, "definition_name_len", len(definitionName), "refused", true)...)
			return tools.ErrorResult(startAISessionUnavailable), nil
		},
	})
}

// RegisterListAISessions registers the list_ai_sessions tool.
func RegisterListAISessions() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "list_ai_sessions",
		Description: "List org AI sessions",
		Profile:     "ai_powered",
		RequiresOID: true,
		Schema: mcp.NewTool("list_ai_sessions",
			mcp.WithDescription("List the organization's AI sessions (one page)"),
			mcp.WithString("status",
				mcp.Description("Filter by session status (running, starting, ended)")),
			mcp.WithNumber("limit",
				mcp.Description("Maximum results per page (1-200)")),
			mcp.WithString("cursor",
				mcp.Description("Pagination cursor from a previous response")),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			org, err := tools.GetOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			opts := &lc.ListSessionsOptions{}
			if s, ok := optString(args, "status"); ok {
				opts.Status = s
			}
			if p := optIntPtr(args, "limit"); p != nil {
				opts.Limit = *p
			}
			if c, ok := optString(args, "cursor"); ok {
				opts.Cursor = c
			}

			resp, err := org.AI().ListSessions(ctx, opts)
			if err != nil {
				return tools.ErrorResultf("failed to list AI sessions: %v", err), nil
			}

			return tools.SuccessResult(map[string]interface{}(resp)), nil
		},
	})
}

// RegisterGetAISession registers the get_ai_session tool.
func RegisterGetAISession() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "get_ai_session",
		Description: "Get one AI session",
		Profile:     "ai_powered",
		RequiresOID: true,
		Schema: mcp.NewTool("get_ai_session",
			mcp.WithDescription("Get details of a specific org AI session"),
			mcp.WithString("session_id",
				mcp.Required(),
				mcp.Description("The AI session ID")),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			sessionID, ok := optString(args, "session_id")
			if !ok {
				return tools.ErrorResult("session_id parameter is required"), nil
			}

			org, err := tools.GetOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			resp, err := org.AI().GetSession(ctx, sessionID)
			if err != nil {
				return tools.ErrorResultf("failed to get AI session '%s': %v", sessionID, err), nil
			}

			return tools.SuccessResult(map[string]interface{}(resp)), nil
		},
	})
}

// RegisterGetAISessionHistory registers the get_ai_session_history tool.
func RegisterGetAISessionHistory() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "get_ai_session_history",
		Description: "Get an AI session's conversation history",
		Profile:     "ai_powered",
		RequiresOID: true,
		Schema: mcp.NewTool("get_ai_session_history",
			mcp.WithDescription("Get the conversation history of an org AI session"),
			mcp.WithString("session_id",
				mcp.Required(),
				mcp.Description("The AI session ID")),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			sessionID, ok := optString(args, "session_id")
			if !ok {
				return tools.ErrorResult("session_id parameter is required"), nil
			}

			org, err := tools.GetOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			resp, err := org.AI().GetSessionHistory(ctx, sessionID)
			if err != nil {
				return tools.ErrorResultf("failed to get AI session history '%s': %v", sessionID, err), nil
			}

			return tools.SuccessResult(map[string]interface{}(resp)), nil
		},
	})
}

// RegisterTerminateAISession registers the terminate_ai_session tool.
func RegisterTerminateAISession() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "terminate_ai_session",
		Description: "Terminate a live AI session",
		Profile:     "ai_powered",
		RequiresOID: true,
		Schema: mcp.NewTool("terminate_ai_session",
			mcp.WithDescription("Terminate a running org AI session"),
			mcp.WithString("session_id",
				mcp.Required(),
				mcp.Description("The AI session ID to terminate")),
			mcp.WithDestructiveHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			sessionID, ok := optString(args, "session_id")
			if !ok {
				return tools.ErrorResult("session_id parameter is required"), nil
			}

			org, err := tools.GetOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			resp, err := org.AI().TerminateSession(ctx, sessionID)
			if err != nil {
				return tools.ErrorResultf("failed to terminate AI session '%s': %v", sessionID, err), nil
			}

			return tools.SuccessResult(map[string]interface{}(resp)), nil
		},
	})
}

// RegisterListAIUsage registers the list_ai_usage tool.
func RegisterListAIUsage() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "list_ai_usage",
		Description: "List AI usage identities",
		Profile:     "ai_powered",
		RequiresOID: true,
		Schema: mcp.NewTool("list_ai_usage",
			mcp.WithDescription("List all API key identities with AI session usage data"),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			org, err := tools.GetOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			resp, err := org.AI().ListUsageIdentities(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to list AI usage identities: %v", err), nil
			}

			return tools.SuccessResult(map[string]interface{}(resp)), nil
		},
	})
}

// RegisterGetAIUsage registers the get_ai_usage tool.
func RegisterGetAIUsage() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "get_ai_usage",
		Description: "Get AI usage for an identity",
		Profile:     "ai_powered",
		RequiresOID: true,
		Schema: mcp.NewTool("get_ai_usage",
			mcp.WithDescription("Get hourly token and cost usage for a specific API key identity"),
			mcp.WithString("identity",
				mcp.Required(),
				mcp.Description("The API key identity to get usage for")),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			identity, ok := optString(args, "identity")
			if !ok {
				return tools.ErrorResult("identity parameter is required"), nil
			}

			org, err := tools.GetOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			resp, err := org.AI().GetUsage(ctx, identity)
			if err != nil {
				return tools.ErrorResultf("failed to get AI usage for '%s': %v", identity, err), nil
			}

			return tools.SuccessResult(map[string]interface{}(resp)), nil
		},
	})
}

// RegisterListAIChats registers the list_ai_chats tool.
func RegisterListAIChats() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "list_ai_chats",
		Description: "List user AI chats",
		Profile:     "ai_powered",
		RequiresOID: true,
		Schema: mcp.NewTool("list_ai_chats",
			mcp.WithDescription("List the caller's user-owned AI chat sessions (one page)"),
			mcp.WithString("status",
				mcp.Description("Filter by session status (running, starting, ended)")),
			mcp.WithNumber("limit",
				mcp.Description("Maximum results per page (1-200)")),
			mcp.WithString("cursor",
				mcp.Description("Pagination cursor from a previous response")),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			org, err := tools.GetOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			opts := &lc.ListSessionsOptions{}
			if s, ok := optString(args, "status"); ok {
				opts.Status = s
			}
			if p := optIntPtr(args, "limit"); p != nil {
				opts.Limit = *p
			}
			if c, ok := optString(args, "cursor"); ok {
				opts.Cursor = c
			}

			resp, err := org.AI().ListUserSessions(ctx, opts)
			if err != nil {
				return tools.ErrorResultf("failed to list AI chats: %v", err), nil
			}

			return tools.SuccessResult(map[string]interface{}(resp)), nil
		},
	})
}

// RegisterGetAIChat registers the get_ai_chat tool.
func RegisterGetAIChat() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "get_ai_chat",
		Description: "Get one user AI chat",
		Profile:     "ai_powered",
		RequiresOID: true,
		Schema: mcp.NewTool("get_ai_chat",
			mcp.WithDescription("Get details of a specific user-owned AI chat session"),
			mcp.WithString("session_id",
				mcp.Required(),
				mcp.Description("The user AI chat session ID")),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			sessionID, ok := optString(args, "session_id")
			if !ok {
				return tools.ErrorResult("session_id parameter is required"), nil
			}

			org, err := tools.GetOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			resp, err := org.AI().GetUserSession(ctx, sessionID)
			if err != nil {
				return tools.ErrorResultf("failed to get AI chat '%s': %v", sessionID, err), nil
			}

			return tools.SuccessResult(map[string]interface{}(resp)), nil
		},
	})
}

// RegisterGetAIChatHistory registers the get_ai_chat_history tool.
func RegisterGetAIChatHistory() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "get_ai_chat_history",
		Description: "Get a user AI chat's conversation history",
		Profile:     "ai_powered",
		RequiresOID: true,
		Schema: mcp.NewTool("get_ai_chat_history",
			mcp.WithDescription("Get the conversation history of a user-owned AI chat session"),
			mcp.WithString("session_id",
				mcp.Required(),
				mcp.Description("The user AI chat session ID")),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			sessionID, ok := optString(args, "session_id")
			if !ok {
				return tools.ErrorResult("session_id parameter is required"), nil
			}

			org, err := tools.GetOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			resp, err := org.AI().GetUserSessionHistory(ctx, sessionID)
			if err != nil {
				return tools.ErrorResultf("failed to get AI chat history '%s': %v", sessionID, err), nil
			}

			return tools.SuccessResult(map[string]interface{}(resp)), nil
		},
	})
}
