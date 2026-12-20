package ai

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
	"github.com/refractionpoint/lc-mcp-go/internal/auth"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const startTestOID = "00000000-0000-4000-8000-0000000000c2"

var startRoutePath = fmt.Sprintf("/v1/orgs/%s/ui_actions/execute", startTestOID)

func strp(s string) *string     { return &s }
func intp(i int) *int           { return &i }
func floatp(f float64) *float64 { return &f }
func boolp(b bool) *bool        { return &b }

// Every start_ai_session argument lands on its StartSessionOptions field, and
// an absent or empty one keeps the agent's value.
func TestStartSessionOptionsMapping(t *testing.T) {
	opts, err := startSessionOptions(map[string]interface{}{
		"definition_name":      "agent",
		"prompt":               "also look at host-1",
		"name":                 "triage of host-1",
		"idempotent_key":       "case-42",
		"data":                 map[string]interface{}{"sid": "s-1", "n": float64(3)},
		"model":                "claude-sonnet-4-6",
		"effort":               "high",
		"max_turns":            float64(12),
		"max_budget_usd":       2.5,
		"task_budget_tokens":   float64(50000),
		"ttl_seconds":          float64(600),
		"one_shot":             false,
		"permission_mode":      "plan",
		"allowed_tools":        []interface{}{"Read", "Grep"},
		"denied_tools":         []interface{}{"Bash"},
		"plugins":              []interface{}{"lc-essentials"},
		"system_prompt_suffix": "Answer in English.",
	})
	require.NoError(t, err)
	assert.Equal(t, &lc.StartSessionOptions{
		Prompt:             strp("also look at host-1"),
		Name:               strp("triage of host-1"),
		IdempotentKey:      strp("case-42"),
		Data:               lc.Dict{"sid": "s-1", "n": float64(3)},
		Model:              strp("claude-sonnet-4-6"),
		Effort:             strp("high"),
		MaxTurns:           intp(12),
		MaxBudgetUSD:       floatp(2.5),
		TaskBudgetTokens:   intp(50000),
		TTLSeconds:         intp(600),
		OneShot:            boolp(false),
		PermissionMode:     strp("plan"),
		AllowedTools:       []string{"Read", "Grep"},
		DeniedTools:        []string{"Bash"},
		Plugins:            []string{"lc-essentials"},
		SystemPromptSuffix: strp("Answer in English."),
	}, opts)

	opts, err = startSessionOptions(map[string]interface{}{
		"definition_name": "agent",
		"prompt":          "",
		"data":            map[string]interface{}{},
		"allowed_tools":   []interface{}{},
	})
	require.NoError(t, err)
	assert.Equal(t, &lc.StartSessionOptions{}, opts, "absent or empty arguments keep the agent's values")

	_, err = startSessionOptions(map[string]interface{}{"data": "not an object"})
	require.Error(t, err)
}

// A list item that is not text, or a list given as something else, is refused
// rather than dropped: dropping a denied_tools item would loosen the session's
// restrictions without the caller knowing.
func TestStartSessionOptionsRefusesNonTextListItems(t *testing.T) {
	for _, c := range []struct {
		key   string
		value interface{}
		want  string
	}{
		{"denied_tools", []interface{}{"Bash", float64(5)}, "denied_tools[1] must be a string"},
		{"denied_tools", []interface{}{map[string]interface{}{"name": "Bash"}}, "denied_tools[0] must be a string"},
		{"allowed_tools", []interface{}{"Read", nil}, "allowed_tools[1] must be a string"},
		{"plugins", []interface{}{true}, "plugins[0] must be a string"},
		{"denied_tools", "Bash", "denied_tools must be an array of strings"},
		{"plugins", map[string]interface{}{"lc-essentials": true}, "plugins must be an array of strings"},
	} {
		opts, err := startSessionOptions(map[string]interface{}{c.key: c.value})
		require.Error(t, err, "%s=%v", c.key, c.value)
		assert.Nil(t, opts)
		assert.EqualError(t, err, c.want)
	}
}

// startGateway answers the start route with status and body, and serves an
// agent record and a secret on the hive paths so that a tool reading either
// would be seen doing it.
func startGateway(t *testing.T, status int, body string) {
	fakeAPI.Handle(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == startRoutePath:
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		case strings.HasPrefix(r.URL.Path, "/v1/hive/ai_agent/"):
			_, _ = w.Write([]byte(`{"data":{"prompt":"triage","anthropic_secret":"hive://secret/anthropic-key"}}`))
		case strings.HasPrefix(r.URL.Path, "/v1/hive/secret/"):
			_, _ = w.Write([]byte(`{"data":{"secret":"sk-ant-test"}}`))
		case r.URL.Path == fmt.Sprintf("/v1/orgs/%s/url", startTestOID):
			fmt.Fprintf(w, `{"url":{"ai":%q}}`, fakeAPI.Server.URL)
		case r.URL.Path == "/v1/api/sessions":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"session_id":"direct-session","status":"starting"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
}

// requireOnlyStartRoute checks that the tool made exactly the one start call
// and nothing else: no agent record, no secret, no direct AI Sessions create.
func requireOnlyStartRoute(t *testing.T) map[string]interface{} {
	t.Helper()
	reqs := fakeAPI.Requests()
	for _, r := range reqs {
		assert.NotContains(t, r.Path, "/hive/", "no hive record may be read")
		assert.NotEqual(t, "/v1/api/sessions", r.Path, "no session may be created directly")
	}
	require.Len(t, reqs, 1, "one request: the start route")
	require.Equal(t, http.MethodPost, reqs[0].Method)
	require.Equal(t, startRoutePath, reqs[0].Path)
	var body map[string]interface{}
	require.NoError(t, json.Unmarshal(reqs[0].Body, &body))
	return body
}

func callStart(t *testing.T, args map[string]interface{}) *mcp.CallToolResult {
	t.Helper()
	tool, ok := tools.GetTool("start_ai_session")
	require.True(t, ok)
	result, err := tool.Handler(fakeAPI.Context(t, auth.AuthModeUIDOAuth, startTestOID), args)
	require.NoError(t, err)
	return result
}

func resultText(result *mcp.CallToolResult) string {
	return result.Content[0].(mcp.TextContent).Text
}

// start_ai_session starts the agent through the API's start route, with the
// overrides the caller gave, and reads nothing itself: the organization's
// datacenter reads the agent and its credentials.
func TestStartAISessionUsesStartRoute(t *testing.T) {
	startGateway(t, http.StatusOK, `{"session_id":"sess-1","was_existing":false,"was_debounced":false,"idempotent_key":"case-42"}`)

	result := callStart(t, map[string]interface{}{
		"definition_name": "hive://ai_agent/triage-agent",
		"prompt":          "also look at host-1",
		"data":            map[string]interface{}{"sid": "s-1"},
		"idempotent_key":  "case-42",
		"model":           "claude-sonnet-4-6",
		"max_turns":       float64(5),
	})
	require.False(t, result.IsError, resultText(result))

	body := requireOnlyStartRoute(t)
	assert.Equal(t, map[string]interface{}{
		"source_hive":    "ai_agent",
		"record_name":    "triage-agent",
		"idempotent_key": "case-42",
		"trigger_source": "api",
		"overrides": map[string]interface{}{
			"prompt":    "also look at host-1",
			"data":      map[string]interface{}{"sid": "s-1"},
			"model":     "claude-sonnet-4-6",
			"max_turns": float64(5),
		},
	}, body)

	var out map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(resultText(result)), &out))
	assert.Equal(t, map[string]interface{}{"session_id": "sess-1", "was_existing": false, "was_debounced": false, "idempotent_key": "case-42"}, out)
}

// The answer names the key the start was sent with, including the one the tool
// made when the caller gave none, so a later call can find the same session.
func TestStartAISessionAnswerNamesIdempotentKey(t *testing.T) {
	startGateway(t, http.StatusOK, `{"session_id":"sess-1","was_existing":true,"was_debounced":false}`)

	result := callStart(t, map[string]interface{}{"definition_name": "triage-agent"})
	require.False(t, result.IsError, resultText(result))
	body := requireOnlyStartRoute(t)
	sent, _ := body["idempotent_key"].(string)
	require.NotEmpty(t, sent)

	var out map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(resultText(result)), &out))
	assert.Equal(t, sent, out["idempotent_key"])
	assert.Equal(t, startWasExistingMessage, out["message"])
}

// A start queued behind the agent's running session says so plainly, with no
// session id.
func TestStartAISessionReportsDebounced(t *testing.T) {
	startGateway(t, http.StatusOK, `{"session_id":"","was_existing":false,"was_debounced":true}`)

	result := callStart(t, map[string]interface{}{"definition_name": "triage-agent"})
	require.False(t, result.IsError, resultText(result))
	requireOnlyStartRoute(t)

	var out map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(resultText(result)), &out))
	assert.Equal(t, true, out["was_debounced"])
	assert.Equal(t, "", out["session_id"])
	assert.Equal(t, startDebouncedMessage, out["message"])
}

// The API's refusals come back as short plain messages, never as the raw
// answer.
func TestStartAISessionRefusalMessages(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"not found", 404, `{"error":"no AI agent with this name in this organization","code":"agent_not_found"}`, "No AI agent with this name"},
		{"disabled", 400, `{"error":"this AI agent is disabled","code":"agent_disabled"}`, "This AI agent is disabled."},
		{"secret", 400, `{"error":"a secret this AI agent uses is missing, disabled or not readable","code":"secret_unavailable"}`, "A secret this AI agent uses is missing or disabled"},
		{"no LC key", 400, `{"error":"this AI agent has no LimaCharlie API key (lc_api_key_secret)","code":"no_lc_api_key"}`, "no LimaCharlie API key"},
		{"no credentials", 400, `{"error":"this AI agent has no AI provider credentials","code":"no_credentials"}`, "no AI provider credentials"},
		{"needs edit", 403, `{"error":"changing this setting of the AI agent, or raising one of its limits, needs the ai_agent.set permission","code":"override_not_permitted"}`, "needs permission to edit the agent (ai_agent.set)"},
		{"not exec", 403, `{"error":"you are not allowed to run this AI agent","code":"unauthorized"}`, "ai_agent.exec"},
		{"forbidden without code", 403, `{"error":"unauthorized"}`, "ai_agent.exec"},
		{"region", 503, `{"error":"not available yet in this datacenter","code":"unavailable"}`, "not available yet in this organization's region"},
		{"region without code", 503, `{"error":"not available yet in this datacenter"}`, "not available yet in this organization's region"},
		{"unconfirmed", 503, `{"error":"the start was not confirmed: it may have started; retry with the same idempotent_key to get that session instead of a new one","code":"unavailable","outcome_unknown":true,"idempotent_key":"case-42"}`, `may have happened. Call again with idempotent_key "case-42"`},
		{"rejected, outcome unknown", 400, `{"error":"AI Sessions refused to start the session","code":"rejected","upstream_code":"internal_error","outcome_unknown":true,"idempotent_key":"case-42"}`, `may have happened. Call again with idempotent_key "case-42"`},
		{"region, keyed", 503, `{"error":"not available yet in this datacenter","code":"unavailable","idempotent_key":"case-42"}`, "not available yet in this organization's region"},
		{"no answer", 503, `{"error":"AI Sessions did not answer, try again shortly","code":"unavailable"}`, "AI Sessions did not answer"},
		{"rejected", 400, `{"error":"AI Sessions refused to start the session","code":"rejected","upstream_code":"provider_key_rejected"}`, "AI Sessions code: provider_key_rejected"},
		{"invalid with detail", 400, `{"error":"overrides.max_turns must be an integer from 1 to 10000","code":"invalid_request"}`, "The request is not valid: overrides.max_turns must be an integer from 1 to 10000."},
		{"proxy page", 502, `<html>backend-internal-detail</html>`, `may have happened. Call again with idempotent_key "case-42"`},
		{"unreadable success", 200, `{"session_id":`, `may have happened. Call again with idempotent_key "case-42"`},
		{"unknown code", 400, `{"error":"backend-internal-detail","code":"something_new"}`, "HTTP 400, code something_new"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			startGateway(t, c.status, c.body)
			result := callStart(t, map[string]interface{}{"definition_name": "triage-agent", "idempotent_key": "case-42"})
			require.True(t, result.IsError)
			requireOnlyStartRoute(t)
			msg := resultText(result)
			assert.Contains(t, msg, c.want)
			assert.NotContains(t, msg, "backend-internal-detail", "a proxy's answer is not relayed")
		})
	}
}

// A code's plain message is the tool's own: the API's text is not relayed
// (only invalid_request names the value it refused).
func TestStartAISessionDoesNotRelayAPIText(t *testing.T) {
	startGateway(t, 400, `{"error":"backend-internal-detail","code":"agent_disabled"}`)
	result := callStart(t, map[string]interface{}{"definition_name": "triage-agent"})
	require.True(t, result.IsError)
	assert.Equal(t, "This AI agent is disabled.", resultText(result))
}

// No answer at all (the connection drops after the start was sent) is a start
// that may have happened: the tool names the key to call again with.
func TestStartAISessionLostAnswerIsOutcomeUnknown(t *testing.T) {
	fakeAPI.Handle(t, func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		require.True(t, ok)
		conn, _, err := hj.Hijack()
		require.NoError(t, err)
		_ = conn.Close()
	})
	result := callStart(t, map[string]interface{}{"definition_name": "triage-agent", "idempotent_key": "case-42"})
	require.True(t, result.IsError)
	requireOnlyStartRoute(t)
	assert.Equal(t, fmt.Sprintf(startOutcomeUnknownMessage, "case-42"), resultText(result))
}

// An SDK error that is not an *AISessionStartError means nothing was sent: the
// tool does not tell the caller the session may exist.
func TestStartRefusalTextNotSent(t *testing.T) {
	assert.Equal(t, startNotSentMessage, startRefusalText(errors.New("ai session start not sent: could not get a token"), "case-42"))
}

// A bad definition name or data is refused before any request.
func TestStartAISessionValidatesBeforeAnyRequest(t *testing.T) {
	startGateway(t, http.StatusOK, `{"session_id":"sess-1"}`)
	for _, c := range []struct {
		args map[string]interface{}
		want string
	}{
		{map[string]interface{}{}, "definition_name parameter is required"},
		{map[string]interface{}{"definition_name": "hive://ai_agent/"}, "definition_name: record key is required"},
		{map[string]interface{}{"definition_name": ".."}, "is not allowed"},
		{map[string]interface{}{"definition_name": "triage-agent", "data": "not an object"}, "data must be a JSON object"},
		{map[string]interface{}{"definition_name": "triage-agent", "denied_tools": []interface{}{"Bash", float64(5)}}, "denied_tools[1] must be a string"},
	} {
		result := callStart(t, c.args)
		require.True(t, result.IsError, "%v", c.args)
		assert.Contains(t, resultText(result), c.want)
	}
	assert.Empty(t, fakeAPI.Requests())
}

// Without an idempotent_key the tool makes one, sends it, and names it when
// the outcome is unknown, so the caller can find out whether the agent started.
func TestStartAISessionNamesItsOwnIdempotentKey(t *testing.T) {
	startGateway(t, 503, `{"error":"the start was not confirmed: it may have started; retry with the same idempotent_key to get that session instead of a new one","code":"unavailable","outcome_unknown":true}`)
	result := callStart(t, map[string]interface{}{"definition_name": "triage-agent"})
	require.True(t, result.IsError)
	body := requireOnlyStartRoute(t)
	key, _ := body["idempotent_key"].(string)
	require.NotEmpty(t, key)
	assert.Contains(t, resultText(result), fmt.Sprintf("idempotent_key %q", key))
}

// Clients see that the list arguments take strings and that an empty value
// keeps the agent's saved setting (it does not clear it).
func TestStartAISessionSchemaSaysEmptyKeepsSaved(t *testing.T) {
	reg, ok := tools.GetTool("start_ai_session")
	require.True(t, ok)
	props := reg.ToolSchema().InputSchema.Properties
	for _, key := range []string{"allowed_tools", "denied_tools", "plugins"} {
		prop, ok := props[key].(map[string]interface{})
		require.True(t, ok, key)
		assert.Equal(t, map[string]interface{}{"type": "string"}, prop["items"], key)
		assert.Contains(t, prop["description"], "An empty list keeps the agent's saved list.", key)
	}
	for _, key := range []string{"model", "permission_mode", "system_prompt_suffix"} {
		prop, ok := props[key].(map[string]interface{})
		require.True(t, ok, key)
		assert.Contains(t, prop["description"], "An empty value keeps the agent's saved value.", key)
	}
}
