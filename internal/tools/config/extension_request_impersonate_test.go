package config

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/refractionpoint/lc-mcp-go/internal/auth"
	"github.com/refractionpoint/lc-mcp-go/internal/exttest"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/appcontrol"
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/mitigation"
	"github.com/refractionpoint/lc-mcp-go/internal/tools/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// callExtensionRequest runs extension_request and returns its result and the
// forms of the requests it sent to ext.
func callExtensionRequest(t *testing.T, ext, action string, extra map[string]interface{}) (*mcp.CallToolResult, []url.Values) {
	t.Helper()
	args := map[string]interface{}{"extension_name": ext, "action": action, "data": map[string]interface{}{}}
	for k, v := range extra {
		args[k] = v
	}
	res, err := tools.CallTool(fakeAPI.Context(t, auth.AuthModeUIDOAuth, exttest.OID), "extension_request", args)
	require.NoError(t, err)
	require.NotNil(t, res)
	var forms []url.Values
	for _, r := range fakeAPI.ExtensionRequestsTo(ext) {
		form, err := url.ParseQuery(string(r.Body))
		require.NoError(t, err)
		forms = append(forms, form)
	}
	return res, forms
}

func resultText(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()
	return res.Content[0].(mcp.TextContent).Text
}

// An action that runs with the caller's own permissions is refused when the
// caller did not ask for its token to be sent. The answer must say how to
// succeed, and the tool must not send the token by itself.
func TestExtensionRequestExplainsMissingCallerToken(t *testing.T) {
	for _, c := range []struct {
		name, ext, action, dedicated string
		extra                        map[string]interface{}
	}{
		{name: "no dedicated tool", ext: "ext-example", action: "do_something"},
		{name: "impersonate false", ext: "ext-example", action: "do_something", extra: map[string]interface{}{"impersonate": false}},
		{name: "a dedicated tool exists", ext: "ext-mitigation", action: "status", dedicated: "mitigation_get_status"},
		{name: "an action without one, in an extension with others", ext: "ext-mitigation", action: "no_such_action"},
		{name: "a dedicated tool that does not send the token", ext: "ext-app-control", action: "get_status"},
	} {
		t.Run(c.name, func(t *testing.T) {
			fakeAPI.RefuseExtensionRequests(t, http.StatusBadRequest, testutil.CallerTokenRequiredBody(c.ext))
			res, sent := callExtensionRequest(t, c.ext, c.action, c.extra)
			require.True(t, res.IsError)
			text := resultText(t, res)
			assert.Contains(t, text, `runs with your own permissions`)
			assert.Contains(t, text, "Call extension_request again with the same arguments and impersonate set to true.")
			assert.Contains(t, text, " Details: failed to call extension '"+c.ext+"' action '"+c.action+"'")
			assert.Contains(t, text, "IMPERSONATOR_JWT_REQUIRED", "the original error is kept")
			if c.dedicated != "" {
				assert.Contains(t, text, "Or call "+c.dedicated+", if that tool is available")
			} else {
				assert.NotContains(t, text, "Or call ")
			}
			require.Len(t, sent, 1, "the tool must not retry by itself")
			assert.NotContains(t, sent[0], "impersonator_jwt", "the caller did not ask for its token to be sent")
		})
	}
}

// With impersonate already true, telling the caller to set it would loop.
func TestExtensionRequestDoesNotRepeatImpersonateAdvice(t *testing.T) {
	fakeAPI.RefuseExtensionRequests(t, http.StatusBadRequest, testutil.CallerTokenRequiredBody("ext-example"))
	res, sent := callExtensionRequest(t, "ext-example", "do_something", map[string]interface{}{"impersonate": true})
	require.True(t, res.IsError)
	assert.NotContains(t, resultText(t, res), "impersonate set to true")
	assert.Contains(t, resultText(t, res), "IMPERSONATOR_JWT_REQUIRED")
	require.Len(t, sent, 1)
	assert.NotEmpty(t, sent[0].Get("impersonator_jwt"))
}

// An API key caller has no token until the first one is minted. The first
// request must already carry it, from the generic tool and from the dedicated
// ones, or a caller who set impersonate is refused all the same.
func TestCallerTokenIsMintedBeforeItIsSent(t *testing.T) {
	const minted = "minted-token"
	for _, c := range []struct {
		tool string
		args map[string]interface{}
	}{
		{"extension_request", map[string]interface{}{"extension_name": "ext-mitigation", "action": "status", "data": map[string]interface{}{}, "impersonate": true}},
		{"mitigation_get_status", map[string]interface{}{}},
	} {
		t.Run(c.tool, func(t *testing.T) {
			fakeAPI.Handle(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if strings.HasPrefix(r.URL.Path, testutil.ExtensionRequestPathPrefix) {
					_, _ = w.Write([]byte(`{"data":{}}`))
					return
				}
				_, _ = w.Write([]byte(`{"jwt":"` + minted + `"}`))
			})
			t.Setenv("LC_JWT_URL", fakeAPI.Server.URL)
			cache := auth.NewSDKCache(time.Minute, nil)
			t.Cleanup(cache.Close)
			ctx := auth.WithAuthContext(auth.WithSDKCache(context.Background(), cache),
				&auth.AuthContext{Mode: auth.AuthModeNormal, OID: exttest.OID, APIKey: "00000000-0000-0000-0000-000000000000"})

			res, err := tools.CallTool(ctx, c.tool, c.args)
			require.NoError(t, err)
			require.False(t, res.IsError, resultText(t, res))
			sent := fakeAPI.ExtensionRequestsTo("ext-mitigation")
			require.Len(t, sent, 1)
			form, err := url.ParseQuery(string(sent[0].Body))
			require.NoError(t, err)
			assert.Equal(t, minted, form.Get("impersonator_jwt"))
		})
	}
}

// An agent can only set impersonate right the first time if the tool says where
// to find out which actions need it, and what setting it does.
func TestExtensionRequestDescribesImpersonate(t *testing.T) {
	tool, ok := tools.GetTool("extension_request")
	require.True(t, ok)
	for _, description := range []string{tool.Description, tool.Schema.Description} {
		assert.Contains(t, description, "get_extension_schema")
		assert.Contains(t, description, "is_impersonated")
		assert.Contains(t, description, "set impersonate to true")
	}
	schemaTool, ok := tools.GetTool("get_extension_schema")
	require.True(t, ok)
	assert.Contains(t, schemaTool.Schema.Description, "request_schema", "the tool the agent is sent to says it lists the actions")
	param, ok := tool.Schema.InputSchema.Properties["impersonate"].(map[string]interface{})
	require.True(t, ok)
	assert.Contains(t, param["description"], "is_impersonated")
	assert.Contains(t, param["description"], "IMPERSONATOR_JWT_REQUIRED")
	assert.Contains(t, param["description"], "sends your own LimaCharlie token to the extension")
	assert.NotContains(t, tool.Schema.InputSchema.Required, "impersonate")
}
