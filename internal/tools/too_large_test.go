package tools

import (
	"context"
	"strings"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
	"github.com/refractionpoint/lc-mcp-go/internal/largebody"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Each way an answer is refused for its size tells the caller that the request
// was carried out, and how to get an answer.
func TestInvokeExplainsAnAnswerThatIsTooLarge(t *testing.T) {
	invoke := func(result *mcp.CallToolResult) string {
		tool := &ToolRegistration{Handler: func(context.Context, map[string]interface{}) (*mcp.CallToolResult, error) {
			return result, nil
		}}
		// An indirect dispatch runs the result through Invoke twice.
		_, err := tool.Invoke(context.Background(), nil)
		require.NoError(t, err)
		got, err := tool.Invoke(context.Background(), nil)
		require.NoError(t, err)
		return got.Content[0].(mcp.TextContent).Text
	}
	for name, text := range map[string]string{
		"SDK":         lc.ResponseTooLargeError{Limit: 5}.Error(),
		"this server": largebody.TooLargeError{Limit: largebody.MaxBytes}.Error(),
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, 1, strings.Count(invoke(ErrorResultf("failed to list: %s", text)), tooLargeNote))
			assert.NotContains(t, invoke(mcp.NewToolResultText(text)), tooLargeNote, "a result that quotes the text is not an error")
		})
	}
	for _, text := range []string{"not found", "HTTP 502: upstream response exceeded 30s"} {
		assert.NotContains(t, invoke(ErrorResult(text)), tooLargeNote)
	}
}
