package feedback

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFeedbackToolRegistration(t *testing.T) {
	expectedTools := []string{
		"request_feedback_approval",
		"request_feedback_ack",
		"request_feedback_question",
		"list_feedback_channels",
		"add_feedback_channel",
		"remove_feedback_channel",
	}

	t.Run("all feedback tools are registered", func(t *testing.T) {
		for _, toolName := range expectedTools {
			tool, exists := tools.GetTool(toolName)
			assert.True(t, exists, "Tool %s should be registered", toolName)
			require.NotNil(t, tool, "Tool %s should not be nil", toolName)
			assert.Equal(t, "platform_admin", tool.Profile,
				"Tool %s should be in platform_admin profile", toolName)
		}
	})

	t.Run("tools have correct metadata", func(t *testing.T) {
		for _, toolName := range expectedTools {
			t.Run(toolName, func(t *testing.T) {
				tool, exists := tools.GetTool(toolName)
				require.True(t, exists)
				assert.True(t, tool.RequiresOID,
					"Tool %s RequiresOID should be true", toolName)
				assert.NotEmpty(t, tool.Description)
				assert.NotNil(t, tool.Handler)
				assert.NotNil(t, tool.Schema)
			})
		}
	})
}

func TestFeedbackPlaybookCredentials(t *testing.T) {
	const ref = "hive://secret/playbook-api-key"
	data := feedbackRequestData(map[string]interface{}{
		"playbook_name":        "contain-host",
		"playbook_credentials": ref,
	}, "web", "Isolate?", "playbook")
	assert.Equal(t, ref, data["playbook_credentials"])

	data = feedbackRequestData(map[string]interface{}{"playbook_name": "contain-host"}, "web", "Isolate?", "playbook")
	assert.NotContains(t, data, "playbook_credentials")

	for _, name := range []string{"request_feedback_approval", "request_feedback_ack", "request_feedback_question"} {
		tool, exists := tools.GetTool(name)
		require.True(t, exists)
		assert.Contains(t, tool.Schema.InputSchema.Properties, "playbook_credentials", name)
		assert.NotContains(t, tool.Schema.InputSchema.Required, "playbook_credentials", name)
	}
}

func TestFeedbackPlaybookCredentialsRefused(t *testing.T) {
	const key = "11111111-2222-3333-4444-555555555555"
	for name, tc := range map[string]struct {
		value       interface{}
		destination string
		want        string
	}{
		"a raw key":           {key, "playbook", "never the key itself"},
		"a key in an object":  {map[string]interface{}{"key": key}, "playbook", "never the key itself"},
		"no secret name":      {"hive://secret/ ", "playbook", "never the key itself"},
		"another destination": {"hive://secret/playbook-api-key", "case", "only be used when feedback_destination is 'playbook'"},
	} {
		for _, toolName := range []string{"request_feedback_approval", "request_feedback_ack", "request_feedback_question"} {
			t.Run(name+"/"+toolName, func(t *testing.T) {
				tool, exists := tools.GetTool(toolName)
				require.True(t, exists)
				// Refused before the organization is looked up, which would
				// fail with another error here.
				result, err := tool.Handler(context.Background(), map[string]interface{}{
					"channel":              "web",
					"question":             "Isolate?",
					"feedback_destination": tc.destination,
					"playbook_credentials": tc.value,
				})
				require.NoError(t, err)
				require.True(t, result.IsError)
				text, err := json.Marshal(result)
				require.NoError(t, err)
				assert.Contains(t, string(text), tc.want)
				assert.NotContains(t, string(text), key)
			})
		}
	}
}
