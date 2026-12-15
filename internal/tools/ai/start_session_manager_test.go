package ai

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/refractionpoint/lc-mcp-go/internal/auth"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const startManagerTestOID = "00000000-0000-4000-8000-0000000000c2"

// fakeSessionManager serves the hive records start_ai_session reads and the AI
// Sessions create route the way the session manager does (cmd/session-manager
// and internal/sessionmanager/handler_api.go in ai-sessions): only the
// standard "Bearer" scheme with an X-LC-OID passes, the body must carry a
// prompt and exactly one way to reach the provider (an anthropic_key, or a
// provider-agnostic credentials map, which needs a provider and excludes
// anthropic_key), and a new session is answered with 201 Created.
type fakeSessionManager struct {
	records map[string]map[string]interface{} // ai_agent key -> data
	secrets map[string]string                 // secret name -> value

	mu      sync.Mutex
	creates []map[string]interface{}
}

func (m *fakeSessionManager) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		hivePrefix := func(hive string) string { return fmt.Sprintf("/v1/hive/%s/%s/", hive, startManagerTestOID) }
		switch {
		case r.URL.Path == fmt.Sprintf("/v1/orgs/%s/url", startManagerTestOID):
			fmt.Fprintf(w, `{"url":{"ai":%q}}`, fakeAPI.Server.URL)
		case strings.HasPrefix(r.URL.Path, hivePrefix("ai_agent")):
			key := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, hivePrefix("ai_agent")), "/data")
			data, ok := m.records[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":"record not found"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"data": data})
		case strings.HasPrefix(r.URL.Path, hivePrefix("secret")):
			name := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, hivePrefix("secret")), "/data")
			value, ok := m.secrets[name]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":"record not found"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"data": map[string]interface{}{"secret": value}})
		case r.URL.Path == "/v1/api/sessions" && r.Method == http.MethodPost:
			m.create(w, r)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}
}

func (m *fakeSessionManager) create(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") || r.Header.Get("X-LC-OID") != startManagerTestOID {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"unauthorized","message":"Missing or invalid Authorization header"}`))
		return
	}
	raw, _ := io.ReadAll(r.Body)
	var body map[string]interface{}
	if err := json.Unmarshal(raw, &body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_request","message":"Invalid JSON body"}`))
		return
	}
	m.mu.Lock()
	m.creates = append(m.creates, body)
	n := len(m.creates)
	m.mu.Unlock()

	if msg := validateCreate(body); msg != "" {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_request", "message": msg})
		return
	}
	w.WriteHeader(http.StatusCreated)
	fmt.Fprintf(w, `{"session_id":"sess-%d","status":"starting","created_at":"2026-12-15T08:09:05Z"}`, n)
}

// validateCreate is the part of the manager's SessionRequest.Validate a
// start_ai_session request reaches, for the Anthropic provider.
func validateCreate(body map[string]interface{}) string {
	if p, _ := body["prompt"].(string); p == "" {
		return "prompt is required"
	}
	provider, _ := body["provider"].(string)
	key, _ := body["anthropic_key"].(string)
	creds, hasCreds := body["credentials"].(map[string]interface{})
	if hasCreds {
		if provider == "" {
			return "credentials requires provider"
		}
		if key != "" {
			return "credentials cannot be combined with typed credential fields"
		}
	}
	if provider != "" && provider != "anthropic" {
		return "" // other providers are not exercised here
	}
	if key == "" && len(creds) == 0 {
		return "one of anthropic_key, federation, bedrock, or vertex is required"
	}
	return ""
}

func (m *fakeSessionManager) createRequests() []map[string]interface{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]map[string]interface{}(nil), m.creates...)
}

// start_ai_session through the hosted server (OAuth mode) against a manager
// that answers a new session with 201 Created. Before the SDK fix the tool
// reported "failed to start AI session" for that 201 and sent the create four
// times, so one call started four sessions.
func TestStartAISessionAgainstSessionManager(t *testing.T) {
	mgr := &fakeSessionManager{
		records: map[string]map[string]interface{}{
			"anthropic-agent": {
				"prompt":           "triage the detection",
				"anthropic_secret": "hive://secret/anthropic-key",
			},
			"bedrock-agent": {
				"prompt": "triage the detection",
				"bedrock": map[string]interface{}{
					"region":              "us-east-1",
					"bearer_token_secret": "hive://secret/bedrock-token",
				},
			},
		},
		secrets: map[string]string{
			"anthropic-key": "sk-ant-test",
			"bedrock-token": "bedrock-test-token",
		},
	}

	tool, ok := tools.GetTool("start_ai_session")
	require.True(t, ok)
	text := func(r *mcp.CallToolResult) string { return r.Content[0].(mcp.TextContent).Text }

	for _, c := range []struct {
		definition string
		check      func(t *testing.T, body map[string]interface{})
	}{
		{
			definition: "anthropic-agent",
			check: func(t *testing.T, body map[string]interface{}) {
				assert.Equal(t, "sk-ant-test", body["anthropic_key"])
				assert.NotContains(t, body, "credentials")
			},
		},
	} {
		t.Run(c.definition, func(t *testing.T) {
			fakeAPI.Handle(t, mgr.handler(t))
			mgr.mu.Lock()
			mgr.creates = nil
			mgr.mu.Unlock()
			ctx := fakeAPI.Context(t, auth.AuthModeUIDOAuth, startManagerTestOID)

			result, err := tool.Handler(ctx, map[string]interface{}{"definition_name": c.definition})
			require.NoError(t, err)
			if result.IsError {
				t.Fatalf("start_ai_session failed: %s", text(result))
			}
			var out map[string]interface{}
			require.NoError(t, json.Unmarshal([]byte(text(result)), &out))
			assert.Equal(t, "sess-1", out["session_id"])
			assert.Equal(t, "starting", out["status"])

			creates := mgr.createRequests()
			require.Len(t, creates, 1, "one tool call must send the create once")
			c.check(t, creates[0])
		})
	}
}

// The SDK forwards only an Anthropic API key. An agent set up another way (here
// a Bedrock block) used to reach the manager with an empty key and come back
// as its 400 "one of anthropic_key, federation, bedrock, or vertex is
// required"; now the tool says plainly that this agent can't be started here,
// and nothing is sent.
func TestStartAISessionExplainsUnsupportedProvider(t *testing.T) {
	mgr := &fakeSessionManager{
		records: map[string]map[string]interface{}{
			"bedrock-agent": {
				"prompt": "triage the detection",
				"bedrock": map[string]interface{}{
					"region":              "us-east-1",
					"bearer_token_secret": "hive://secret/bedrock-token",
				},
			},
		},
		secrets: map[string]string{},
	}
	fakeAPI.Handle(t, mgr.handler(t))
	ctx := fakeAPI.Context(t, auth.AuthModeUIDOAuth, startManagerTestOID)

	tool, ok := tools.GetTool("start_ai_session")
	require.True(t, ok)
	result, err := tool.Handler(ctx, map[string]interface{}{"definition_name": "bedrock-agent"})
	require.NoError(t, err)
	require.True(t, result.IsError)
	msg := result.Content[0].(mcp.TextContent).Text
	assert.Contains(t, msg, "Amazon Bedrock credentials")
	assert.Contains(t, msg, "cannot be started this way; start it from a D&R rule or the LimaCharlie CLI")
	assert.Empty(t, mgr.createRequests(), "nothing may be sent for an agent the SDK cannot start")
	for _, r := range fakeAPI.Requests() {
		assert.NotContains(t, r.Path, "/hive/secret/", "no secret may be read for it")
	}
}
