package http

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/refractionpoint/lc-mcp-go/internal/tools/workflows"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Workflows are behind WORKFLOWS_ENABLED. These tests run with it unset (the default, and what a release without that
// variable runs with) and check that nothing of Workflows is reachable. Gate-on behaviour is covered by the tests of
// internal/tools/workflows and internal/tools.

var workflowProfiles = []string{workflows.Profile, workflows.ReadonlyProfile, workflows.PolicyProfile, workflows.ApprovalProfile}

func requireWorkflowsGateOff(t *testing.T) {
	t.Helper()
	require.False(t, tools.WorkflowsEnabled(), "run these tests without %s", tools.EnvWorkflows)
}

func postGateJSONRPC(t *testing.T, srv *Server, path, method string, params map[string]interface{}, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(map[string]interface{}{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	srv.mux.ServeHTTP(w, req)
	return w
}

func TestWorkflowsGateOffRegistersNoTool(t *testing.T) {
	requireWorkflowsGateOff(t)

	held := tools.HeldToolNames()
	for _, name := range []string{"workflow_start_run", "workflow_decide", "workflow_rollback", "workflow_status", "workflow_list_queue"} {
		assert.Contains(t, held, name)
		_, ok := tools.GetTool(name)
		assert.False(t, ok, "%s is in the registry with the gate off", name)
	}
	for _, name := range tools.GetAllRegisteredToolNames() {
		assert.False(t, strings.HasPrefix(name, "workflow_"), "%s is registered with the gate off", name)
	}
	assert.Error(t, tools.ValidateToolNames([]string{"workflow_get_run"}), "X-MCP-Tools must not be able to name a gated tool")
	for _, profile := range workflowProfiles {
		_, defined := tools.ProfileDefinitions[profile]
		assert.False(t, defined, "profile %s is defined with the gate off", profile)
		assert.Empty(t, tools.GetToolsForProfile(profile), profile)
	}
	for _, name := range tools.GetToolsForProfile("all") {
		assert.False(t, strings.HasPrefix(name, "workflow_"), "the all profile lists %s with the gate off", name)
	}
}

func TestWorkflowsGateOffHidesTheToolsOverHTTP(t *testing.T) {
	requireWorkflowsGateOff(t)
	paths := []string{"/mcp", "/mcp/all", "/mcp/v1/all"}
	for _, p := range workflowProfiles {
		paths = append(paths, "/mcp/"+p, "/mcp/v1/"+p)
	}
	for _, path := range paths {
		t.Run("list "+path, func(t *testing.T) {
			srv := createTestServer(t)
			t.Cleanup(srv.sdkCache.Close)
			srv.profile = ""
			w := postGateJSONRPC(t, srv, path, "tools/list", map[string]interface{}{}, nil)
			if strings.Contains(path, "workflows") {
				assert.Equal(t, http.StatusNotFound, w.Code, path)
				return
			}
			require.Equal(t, http.StatusOK, w.Code)
			var resp struct {
				Result struct {
					Tools []struct {
						Name string `json:"name"`
					} `json:"tools"`
				} `json:"result"`
			}
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
			assert.NotEmpty(t, resp.Result.Tools)
			for _, tool := range resp.Result.Tools {
				assert.False(t, strings.HasPrefix(tool.Name, "workflow_"), "%s is listed with the gate off", tool.Name)
			}
		})
	}
}

func TestWorkflowsGateOffRefusesCalls(t *testing.T) {
	requireWorkflowsGateOff(t)
	creds := map[string]string{"X-LC-OID": "11111111-2222-3333-4444-555555555555", "X-LC-API-KEY": "local-test-key-for-gate-check"}
	srv := createTestServer(t)
	t.Cleanup(srv.sdkCache.Close)
	srv.profile = ""
	fakeAPI.Handle(t, nil) // clears the request log
	for _, name := range []string{"workflow_start_run", "workflow_decide", "workflow_rollback", "workflow_get_run"} {
		w := postGateJSONRPC(t, srv, "/mcp", "tools/call", map[string]interface{}{"name": name, "arguments": map[string]interface{}{}}, creds)
		var resp struct {
			Error struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp), name)
		assert.Equal(t, -32602, resp.Error.Code, name)
		assert.Equal(t, "Unknown tool: "+name, resp.Error.Message, name)
	}

	headers := map[string]string{"X-MCP-Tools": "workflow_get_run"}
	for k, v := range creds {
		headers[k] = v
	}
	w := postGateJSONRPC(t, srv, "/mcp", "tools/list", map[string]interface{}{}, headers)
	assert.NotContains(t, w.Body.String(), `"name":"workflow_get_run"`)
	assert.Contains(t, w.Body.String(), "invalid tool names")
	assert.Empty(t, fakeAPI.Requests(), "no call reached the API")
}
