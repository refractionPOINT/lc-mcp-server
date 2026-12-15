package ai

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/google/uuid"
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

// optStringPtr returns a *string when the arg is a non-empty string, else nil.
func optStringPtr(args map[string]interface{}, key string) *string {
	if v, ok := args[key].(string); ok && v != "" {
		return &v
	}
	return nil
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

// optFloatPtr returns a *float64 when the arg is a number, else nil.
func optFloatPtr(args map[string]interface{}, key string) *float64 {
	switch n := args[key].(type) {
	case float64:
		f := n
		return &f
	case int:
		f := float64(n)
		return &f
	}
	return nil
}

// optBoolPtr returns a *bool when the arg is a bool, else nil.
func optBoolPtr(args map[string]interface{}, key string) *bool {
	if b, ok := args[key].(bool); ok {
		return &b
	}
	return nil
}

// optStringSlice returns a []string from an array arg, else nil.
func optStringSlice(args map[string]interface{}, key string) []string {
	raw, ok := args[key].([]interface{})
	if !ok || len(raw) == 0 {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// aiAgentRefPrefix is the URI form of an ai_agent record the SDK accepts in
// place of its bare key.
const aiAgentRefPrefix = "hive://ai_agent/"

// effortLevels are the reasoning effort values the ai-sessions service accepts.
// The service validates the value; the tool offers these as its choices.
var effortLevels = []string{"low", "medium", "high", "xhigh", "max"}

// startSessionOptions maps start_ai_session arguments onto the SDK's
// overrides. An absent or empty argument keeps the agent's saved value. No
// argument supplies a credential, a key or an environment value: the agent's
// own are always used, read in the organization's datacenter.
func startSessionOptions(args map[string]interface{}) (*lc.StartSessionOptions, error) {
	opts := &lc.StartSessionOptions{
		Prompt:             optStringPtr(args, "prompt"),
		Name:               optStringPtr(args, "name"),
		IdempotentKey:      optStringPtr(args, "idempotent_key"),
		Model:              optStringPtr(args, "model"),
		Effort:             optStringPtr(args, "effort"),
		MaxTurns:           optIntPtr(args, "max_turns"),
		MaxBudgetUSD:       optFloatPtr(args, "max_budget_usd"),
		TaskBudgetTokens:   optIntPtr(args, "task_budget_tokens"),
		TTLSeconds:         optIntPtr(args, "ttl_seconds"),
		OneShot:            optBoolPtr(args, "one_shot"),
		PermissionMode:     optStringPtr(args, "permission_mode"),
		AllowedTools:       optStringSlice(args, "allowed_tools"),
		DeniedTools:        optStringSlice(args, "denied_tools"),
		Plugins:            optStringSlice(args, "plugins"),
		SystemPromptSuffix: optStringPtr(args, "system_prompt_suffix"),
	}
	switch d := args["data"].(type) {
	case nil:
	case map[string]interface{}:
		if len(d) != 0 {
			opts.Data = lc.Dict(d)
		}
	default:
		return nil, errors.New("data must be a JSON object")
	}
	return opts, nil
}

// startRefusalMessages are the plain answers for the codes the LimaCharlie API
// refuses an agent start with. A code missing here is reported with the API's
// own fixed message.
var startRefusalMessages = map[string]string{
	lc.AISessionStartInvalidRequest:         "The request is not valid: check the agent name and the values given.",
	lc.AISessionStartUnauthorized:           "You are not allowed to run this AI agent (running it needs the ai_agent.exec permission).",
	lc.AISessionStartOverrideNotPermitted:   "Changing this agent's model, effort, token budget, permission mode, tools, plugins or system prompt suffix, or raising one of its limits, needs permission to edit the agent (ai_agent.set). Retry without those values, or with limits no looser than the agent's.",
	lc.AISessionStartAgentNotFound:          "No AI agent with this name in this organization.",
	lc.AISessionStartAgentDisabled:          "This AI agent is disabled.",
	lc.AISessionStartAgentACLRestricted:     "This AI agent is restricted by an access scope you do not hold.",
	lc.AISessionStartAgentSegmentRestricted: "This AI agent is outside the records you may run.",
	lc.AISessionStartAgentLookupFailed:      "The AI agent could not be read just now. Try again shortly.",
	lc.AISessionStartSecretUnavailable:      "A secret this AI agent uses is missing or disabled. Fix the agent's secrets, then try again.",
	lc.AISessionStartNoCredentials:          "This AI agent has no AI provider credentials configured.",
	lc.AISessionStartNoLCAPIKey:             "This AI agent has no LimaCharlie API key (lc_api_key_secret) configured.",
	lc.AISessionStartInvalidAgent:           "This AI agent's configuration could not be turned into a session. Check the agent's settings.",
	lc.AISessionStartRejected:               "AI Sessions refused to start the session.",
	lc.AISessionStartConflict:               "A session with this idempotent_key is being created. Try again shortly with the same key.",
	lc.AISessionStartRateLimited:            "Too many AI session starts. Try again shortly.",
	lc.AISessionStartCapacity:               "AI Sessions has no capacity for this session now. Try again shortly.",
	lc.AISessionStartUnavailable:            "AI Sessions did not answer. Try again shortly.",
	lc.AISessionStartNotConfigured:          "AI Sessions is not available in this organization's region.",
}

// The API answers "unavailable" for three different things (AI Sessions did
// not answer, the start was not confirmed, or the region cannot start agents
// this way yet); its fixed message tells them apart.
const (
	// startNotInRegionAPIText is the API's message when the organization's
	// datacenter cannot start agents this way yet.
	startNotInRegionAPIText = "not available yet in this datacenter"
	// startUnconfirmedAPIText is part of the API's message when the start was
	// not confirmed and may have happened.
	startUnconfirmedAPIText = "may have happened"

	startNotInRegionMessage = "Starting AI agents this way is not available yet in this organization's region. Start the agent from a D&R rule or the LimaCharlie web console meanwhile."
	startDebouncedMessage   = "No new session: the agent already has a session running for its debounce key, and this request was queued behind it."
	startWasExistingMessage = "A session was already started with this idempotent_key; this is that session."
	// startUnconfirmedMessage and startUnknownOutcomeMessage take the start's
	// idempotent key, which the caller may not have chosen itself.
	startUnconfirmedMessage    = "The start was not confirmed and may have happened. Call again with idempotent_key %q: it returns that session instead of starting another."
	startUnknownOutcomeMessage = "The start failed before an answer came back, so the session may have started. Call again with idempotent_key %q to find out."
)

// startRefusalText turns an SDK error from StartSession into the tool's plain
// answer. idempotentKey is the start's key, for the answers that say to send
// it again.
func startRefusalText(err error, idempotentKey string) string {
	var refusal *lc.AISessionStartError
	if !errors.As(err, &refusal) {
		// The start may have reached the API: the SDK says so in its error.
		return fmt.Sprintf(startUnknownOutcomeMessage, idempotentKey)
	}
	switch {
	case isUnavailableAnswer(refusal) && strings.Contains(refusal.Message, startNotInRegionAPIText):
		return startNotInRegionMessage
	case isUnavailableAnswer(refusal) && strings.Contains(refusal.Message, startUnconfirmedAPIText):
		return fmt.Sprintf(startUnconfirmedMessage, idempotentKey)
	case refusal.Code == lc.AISessionStartRejected && refusal.UpstreamCode != "":
		return fmt.Sprintf("%s (AI Sessions code: %s)", startRefusalMessages[lc.AISessionStartRejected], refusal.UpstreamCode)
	case refusal.Code == lc.AISessionStartInvalidRequest && refusal.Message != "" &&
		!strings.EqualFold(strings.TrimSuffix(refusal.Message, "."), "the request is not valid"):
		// The API names the value it refused, in a fixed text of its own.
		return fmt.Sprintf("The request is not valid: %s.", strings.TrimSuffix(refusal.Message, "."))
	case refusal.Code == "" && (refusal.HTTPStatus == http.StatusUnauthorized || refusal.HTTPStatus == http.StatusForbidden):
		// Refused before the start was looked at: the caller may not run agents here.
		return startRefusalMessages[lc.AISessionStartUnauthorized]
	}
	if msg, ok := startRefusalMessages[refusal.Code]; ok {
		return msg
	}
	if refusal.OutcomeUnknown() {
		return fmt.Sprintf(startUnknownOutcomeMessage, idempotentKey)
	}
	if refusal.Code != "" {
		return fmt.Sprintf("Failed to start the AI agent (HTTP %d, code %s).", refusal.HTTPStatus, refusal.Code)
	}
	return fmt.Sprintf("Failed to start the AI agent (HTTP %d).", refusal.HTTPStatus)
}

// isUnavailableAnswer reports an "unavailable" refusal, or a server-side one
// with no code at all, whose message then says which of them it is.
func isUnavailableAnswer(refusal *lc.AISessionStartError) bool {
	return refusal.Code == lc.AISessionStartUnavailable || (refusal.Code == "" && refusal.HTTPStatus >= 500)
}

// startSessionResult is the tool's answer for a start the API accepted.
func startSessionResult(resp lc.Dict) map[string]interface{} {
	sessionID, _ := resp["session_id"].(string)
	wasExisting, _ := resp["was_existing"].(bool)
	wasDebounced, _ := resp["was_debounced"].(bool)
	out := map[string]interface{}{
		"session_id":    sessionID,
		"was_existing":  wasExisting,
		"was_debounced": wasDebounced,
	}
	switch {
	case wasDebounced:
		out["message"] = startDebouncedMessage
	case wasExisting:
		out["message"] = startWasExistingMessage
	}
	return out
}

// RegisterStartAISession registers the start_ai_session tool. The SDK asks the
// LimaCharlie API to start the saved agent; the organization's own datacenter
// reads the agent and its credentials and creates the session. This server
// reads no agent record and no secret, and never sees a key.
func RegisterStartAISession() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "start_ai_session",
		Description: "Start a saved AI agent (ai_agent Hive definition) as a new session (spends AI budget)",
		Profile:     "ai_powered",
		RequiresOID: true,
		Schema: mcp.NewTool("start_ai_session",
			mcp.WithDescription("Start an AI session from a saved AI agent (an ai_agent Hive definition). This spends AI budget on the "+
				"agent's own AI provider account. The agent runs with its own saved credentials, read in the organization's "+
				"datacenter; they never pass through this server. Running an agent needs the ai_agent.exec permission. "+
				"Adding to the prompt, passing data, naming the session and tightening its limits (a lower budget, TTL or "+
				"turn count, or one_shot true) need nothing more. Changing model, effort, task_budget_tokens, "+
				"permission_mode, allowed_tools, denied_tools, plugins or system_prompt_suffix, or a limit looser than the "+
				"agent's own, also needs permission to edit the agent (ai_agent.set); without it the start is refused, "+
				"never quietly capped. An agent with a debounce key that already has a session running queues the request "+
				"instead of starting a new session: the answer then has was_debounced true and no session_id."),
			mcp.WithString("definition_name",
				mcp.Required(),
				mcp.Description("The ai_agent Hive record key (bare key or hive://ai_agent/<name> form) of the agent to start")),
			mcp.WithString("prompt",
				mcp.Description("Text appended to the agent's saved prompt (it does not replace it)")),
			mcp.WithObject("data",
				mcp.Description("Data for the session, given to the agent as untrusted input the same way a D&R detection's data is")),
			mcp.WithString("name",
				mcp.Description("The session's display name (default: the agent's name)")),
			mcp.WithString("idempotent_key",
				mcp.Description("Deduplication key: a start with the key of a session already started returns that session (was_existing true). "+
					"Letters, digits and _.:- only. One is made per call when omitted.")),
			mcp.WithString("model",
				mcp.Description("Replace the agent's model (e.g. claude-sonnet-4-6). Needs ai_agent.set.")),
			mcp.WithString("effort",
				mcp.Enum(effortLevels...),
				mcp.Description("Replace the reasoning effort. Higher levels think longer: better on hard investigations, but slower and more tokens on the AI provider's bill. Needs ai_agent.set. Omit to keep the agent's value.")),
			mcp.WithNumber("max_turns",
				mcp.Description("Maximum number of agent turns (1-10000). More than the agent allows needs ai_agent.set.")),
			mcp.WithNumber("max_budget_usd",
				mcp.Description("Hard USD cost cap (above 0, at most 1000). Above the agent's own cap needs ai_agent.set.")),
			mcp.WithNumber("task_budget_tokens",
				mcp.Description("Replace the per-task token budget. Needs ai_agent.set.")),
			mcp.WithNumber("ttl_seconds",
				mcp.Description("Session time-to-live in seconds (1-86400). Longer than the agent's needs ai_agent.set.")),
			mcp.WithBoolean("one_shot",
				mcp.Description("Force one_shot mode on or off. Turning it off on an agent saved with one_shot needs ai_agent.set.")),
			mcp.WithString("permission_mode",
				mcp.Description("Replace the permission mode (acceptEdits, plan, bypassPermissions). Needs ai_agent.set.")),
			mcp.WithArray("allowed_tools",
				mcp.Description("Replace the allowed tools list. Needs ai_agent.set.")),
			mcp.WithArray("denied_tools",
				mcp.Description("Replace the denied tools list. Needs ai_agent.set.")),
			mcp.WithArray("plugins",
				mcp.Description("Replace the enabled plugins list. Needs ai_agent.set.")),
			mcp.WithString("system_prompt_suffix",
				mcp.Description("Replace the text appended to the end of the session's system prompt. Needs ai_agent.set.")),
			mcp.WithDestructiveHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			definitionName, ok := optString(args, "definition_name")
			if !ok {
				return tools.ErrorResult("definition_name parameter is required"), nil
			}

			slog.Info("Tool called: start_ai_session", toolCallAttrs(ctx, "definition_name_len", len(definitionName))...)

			if err := tools.ValidateHiveRecordKey(strings.TrimPrefix(definitionName, aiAgentRefPrefix)); err != nil {
				return tools.ErrorResultf("definition_name: %v", err), nil
			}
			opts, err := startSessionOptions(args)
			if err != nil {
				return tools.ErrorResult(err.Error()), nil
			}
			// The key is made here rather than in the SDK so that an answer
			// saying "send it again" can name it.
			if opts.IdempotentKey == nil {
				key := uuid.NewString()
				opts.IdempotentKey = &key
			}

			org, err := tools.GetOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			resp, err := org.AI().StartSession(ctx, definitionName, opts)
			if err != nil {
				return tools.ErrorResult(startRefusalText(err, *opts.IdempotentKey)), nil
			}

			return tools.SuccessResult(startSessionResult(resp)), nil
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
