package gcs_test

import (
	"context"
	"strings"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/refractionpoint/lc-mcp-go/internal/auth"
	"github.com/refractionpoint/lc-mcp-go/internal/gcs"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A large result reached through lc_call_tool is stored once, by the transport
// that answers the caller.
func TestLargeResultThroughLCCallToolIsStoredOnce(t *testing.T) {
	const probe = "zz_large_result"
	tools.RegisterTool(&tools.ToolRegistration{
		Name:    probe,
		Profile: "core",
		Schema:  mcp.NewTool(probe, mcp.WithReadOnlyHintAnnotation(true)),
		Handler: func(context.Context, map[string]interface{}) (*mcp.CallToolResult, error) {
			return tools.SuccessResult(map[string]any{"rows": strings.Repeat("x", 4<<20)}), nil
		},
	})
	t.Cleanup(func() { tools.UnregisterTool(probe) })

	manager, stored := gcs.NewFakeManager(t)
	ctx := auth.WithAuthContext(context.Background(), &auth.AuthContext{
		Mode: auth.AuthModeNormal, OID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", APIKey: "k",
	})
	ctx = gcs.WithGCSManager(ctx, manager)
	dispatcher, ok := tools.GetTool("lc_call_tool")
	require.True(t, ok)

	// As internal/http does for tools/call.
	result, err := dispatcher.Invoke(ctx, map[string]interface{}{"tool_name": probe, "parameters": map[string]interface{}{}})
	require.NoError(t, err)
	require.False(t, result.IsError)
	assert.Zero(t, stored(), "nothing would link to it")
	answer := gcs.WrapMCPResult(ctx, result, "lc_call_tool")
	assert.Equal(t, 1, stored())
	assert.IsType(t, map[string]interface{}{}, answer, "the answer links to the stored result")
}
