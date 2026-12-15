package ai

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/refractionpoint/lc-mcp-go/internal/auth"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const startRefusalTestOID = "00000000-0000-4000-8000-0000000000c2"

// start_ai_session never starts a saved agent: that needs the organization's
// own AI provider credentials, which this server never reads. Every call is
// refused with a message that says where to start the agent instead, before
// any request: no agent record, no secret and no AI Sessions call. The fake
// gateway serves the organization's AI Sessions URL, an Anthropic agent with
// its key, and answers an AI Sessions create the way the session manager does
// (201 Created), so a tool that went ahead would be seen doing it.
func TestStartAISessionRefusesWithoutAnyRequest(t *testing.T) {
	fakeAPI.Handle(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == fmt.Sprintf("/v1/orgs/%s/url", startRefusalTestOID):
			fmt.Fprintf(w, `{"url":{"ai":%q}}`, fakeAPI.Server.URL)
		case strings.HasPrefix(r.URL.Path, "/v1/hive/ai_agent/"):
			_, _ = w.Write([]byte(`{"data":{"prompt":"triage","anthropic_secret":"hive://secret/anthropic-key"}}`))
		case strings.HasPrefix(r.URL.Path, "/v1/hive/secret/"):
			_, _ = w.Write([]byte(`{"data":{"secret":"sk-ant-test"}}`))
		case r.URL.Path == "/v1/api/sessions":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"session_id":"sess-1","status":"starting"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	ctx := fakeAPI.Context(t, auth.AuthModeUIDOAuth, startRefusalTestOID)

	tool, ok := tools.GetTool("start_ai_session")
	require.True(t, ok)

	for _, args := range []map[string]interface{}{
		{"definition_name": "anthropic-agent"},
		{"definition_name": "hive://ai_agent/anthropic-agent", "prompt": "look at this", "effort": "high"},
		{},
	} {
		result, err := tool.Handler(ctx, args)
		require.NoError(t, err)
		require.True(t, result.IsError, "start_ai_session must refuse: %v", args)
		msg := result.Content[0].(mcp.TextContent).Text
		assert.Contains(t, msg, "not available")
		assert.Contains(t, msg, "D&R rule")
		assert.Contains(t, msg, "CLI")
	}

	for _, r := range fakeAPI.Requests() {
		assert.NotContains(t, r.Path, "/hive/secret/", "no secret may be read")
		assert.NotContains(t, r.Path, "/hive/ai_agent/", "no agent record may be read")
		assert.NotEqual(t, "/v1/api/sessions", r.Path, "no session may be created")
	}
	assert.Empty(t, fakeAPI.Requests(), "start_ai_session makes no request at all")
}
