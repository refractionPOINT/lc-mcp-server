// Package exttest checks that tools backed by an extension explain the
// refusals a caller can act on: the organization is not subscribed to the
// extension, or the credentials lack ext.request.
package exttest

import (
	"net/http"
	"strings"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/refractionpoint/lc-mcp-go/internal/auth"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/refractionpoint/lc-mcp-go/internal/tools/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// OID is the organization the calls run against.
const OID = "11111111-2222-3333-4444-555555555555"

// Call is one tool call that makes a request to an extension.
type Call struct {
	Tool string
	Args map[string]interface{}
}

// AssertRefusalsExplained runs each call three times against api, with the
// gateway refusing every extension request: as for an organization not
// subscribed to ext, as for credentials without ext.request, and with an
// unrelated refusal. The first two must come back as a plain explanation with
// the next step and the original error after "Details:"; the third must come
// back unchanged.
func AssertRefusalsExplained(t *testing.T, api *testutil.FakeAPI, ext string, calls []Call) {
	t.Helper()
	ctx := api.Context(t, auth.AuthModeUIDOAuth, OID)
	for _, c := range calls {
		call := func(t *testing.T, status int, body string) string {
			t.Helper()
			api.RefuseExtensionRequests(t, status, body)
			res, err := tools.CallTool(ctx, c.Tool, c.Args)
			require.NoError(t, err)
			require.NotNil(t, res)
			require.True(t, res.IsError, "%s did not fail", c.Tool)
			require.NotEmpty(t, api.ExtensionRequestsTo(ext), "%s sent no request to %s", c.Tool, ext)
			return res.Content[0].(mcp.TextContent).Text
		}

		t.Run(c.Tool+"/not_subscribed", func(t *testing.T) {
			text := call(t, http.StatusBadRequest, testutil.ExtensionNotSubscribedBody(OID, ext))
			assert.True(t, strings.HasPrefix(text, `The organization is not subscribed to the "`+ext+`" extension`), text)
			assert.Contains(t, text, `Call subscribe_to_extension with extension_name "`+ext+`"`)
			assert.Contains(t, text, " Details: ")
			assert.Contains(t, text, "failed to generate jwt for extension "+ext, "the original error is kept")
		})

		t.Run(c.Tool+"/missing_ext_request", func(t *testing.T) {
			text := call(t, http.StatusUnauthorized, testutil.MissingExtRequestBody)
			assert.True(t, strings.HasPrefix(text, "The credentials in use lack the ext.request permission on this organization"), text)
			assert.Contains(t, text, `"`+ext+`"`)
			assert.Contains(t, text, " Details: ")
			assert.Contains(t, text, "unauthorized: missing permission ext.request", "the original error is kept")
		})

		t.Run(c.Tool+"/unrelated_refusal_unchanged", func(t *testing.T) {
			text := call(t, http.StatusBadRequest, testutil.ExtensionUnrelatedNotFoundBody(ext))
			assert.NotContains(t, text, "not subscribed")
			assert.NotContains(t, text, "Details:")
			assert.Contains(t, text, "invalid request to "+ext)
		})
	}
}
