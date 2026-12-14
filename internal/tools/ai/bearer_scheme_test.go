package ai

import (
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/refractionpoint/lc-mcp-go/internal/auth"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/refractionpoint/lc-mcp-go/internal/tools/testutil"
	"github.com/stretchr/testify/require"
)

// fakeAPI is the local stand-in for the LimaCharlie gateway (and here also the
// AI Sessions service) that the tool handlers are driven against. It must be
// installed before any test touches the SDK.
var fakeAPI *testutil.FakeAPI

func TestMain(m *testing.M) {
	api, stop := testutil.InstallFakeAPI()
	fakeAPI = api
	code := m.Run()
	stop()
	os.Exit(code)
}

const bearerTestOID = "00000000-0000-4000-8000-0000000000b1"

// strictAISessionsService answers the org URL lookup with the fake server
// itself as the "ai" service root, and serves the AI Sessions routes the way
// the session manager does: an Authorization header that does not start with
// the standard "Bearer " scheme gets a 401.
type strictAISessionsService struct {
	mu   sync.Mutex
	auth map[string]string
}

func (s *strictAISessionsService) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == fmt.Sprintf("/v1/orgs/%s/url", bearerTestOID) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"url":{"ai":%q}}`, fakeAPI.Server.URL)
			return
		}
		var body string
		switch r.URL.Path {
		case "/v1/org/sessions", "/v1/sessions":
			body = `{"sessions":[]}`
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		authz := r.Header.Get("Authorization")
		s.mu.Lock()
		s.auth[r.URL.Path] = authz
		s.mu.Unlock()
		if !strings.HasPrefix(authz, "Bearer ") {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}
}

// The hosted MCP server calls AI Sessions with the caller's LimaCharlie JWT
// (OAuth mode). The session manager accepts only the standard "Bearer"
// scheme, so the AI Sessions tools must send exactly that: with the SDK's old
// lowercase "bearer" every one of them failed with a 401.
func TestAISessionsToolsSendStandardBearerScheme(t *testing.T) {
	svc := &strictAISessionsService{auth: map[string]string{}}
	fakeAPI.Handle(t, svc.handler(t))
	ctx := fakeAPI.Context(t, auth.AuthModeUIDOAuth, bearerTestOID)
	ac, err := auth.FromContext(ctx)
	require.NoError(t, err)
	jwt := ac.JWTToken

	for _, c := range []struct {
		tool string
		path string
	}{
		{tool: "list_ai_sessions", path: "/v1/org/sessions"},
		{tool: "list_ai_chats", path: "/v1/sessions"},
	} {
		t.Run(c.tool, func(t *testing.T) {
			tool, ok := tools.GetTool(c.tool)
			require.True(t, ok)
			result, err := tool.Handler(ctx, map[string]interface{}{})
			require.NoError(t, err)
			require.False(t, result.IsError, "%s failed: %s", c.tool, result.Content[0].(mcp.TextContent).Text)

			svc.mu.Lock()
			got := svc.auth[c.path]
			svc.mu.Unlock()
			require.Equal(t, "Bearer "+jwt, got)
		})
	}
}
