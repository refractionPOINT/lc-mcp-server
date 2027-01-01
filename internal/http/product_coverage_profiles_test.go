package http

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/appcontrol"
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/deception"
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/mitigation"
)

func listProfileTools(t *testing.T, path string) []string {
	t.Helper()
	srv := createTestServer(t)
	t.Cleanup(srv.sdkCache.Close)
	srv.profile = ""
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.mux.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	var response struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response))
	names := make([]string, 0, len(response.Result.Tools))
	for _, tool := range response.Result.Tools {
		names = append(names, tool.Name)
	}
	return names
}

// The Deception, Mitigations and Endpoint Control endpoints serve their own tools, and their read-only
// endpoints none of the writes (nor Deception's drop paste values).
func TestProductCoverageProfileDiscovery(t *testing.T) {
	for _, c := range []struct {
		profile         string
		reads, writes   []string
		foreign         string
		readonlyWithout []string
	}{
		{
			profile: "deception",
			reads:   []string{"deception_get_coverage", "deception_list_hits", "deception_get_fleet_summary"},
			writes:  []string{"deception_deploy", "deception_create_drop", "deception_uninstall", "deception_set_config"},
			foreign: "mitigation_approve", readonlyWithout: []string{"deception_get_drop"},
		},
		{
			profile: "mitigation",
			reads:   []string{"mitigation_get_exposure", "mitigation_list_proposals", "mitigation_get_record"},
			writes:  []string{"mitigation_approve", "mitigation_promote", "mitigation_install_catalog_record", "mitigation_set_record_status"},
			foreign: "deception_deploy",
		},
		{
			profile: "app_control",
			reads:   []string{"app_control_list_observations", "app_control_list_policies", "app_control_check", "app_control_get_impact"},
			writes:  []string{"app_control_allow_observations", "app_control_set_policy", "app_control_set_rule"},
			foreign: "mitigation_approve",
		},
	} {
		t.Run(c.profile, func(t *testing.T) {
			names := listProfileTools(t, "/mcp/"+c.profile)
			for _, name := range append(append([]string{}, c.reads...), c.writes...) {
				assert.Contains(t, names, name)
			}
			assert.NotContains(t, names, c.foreign)

			readonly := listProfileTools(t, "/mcp/"+c.profile+"_readonly")
			for _, name := range c.reads {
				assert.Contains(t, readonly, name)
			}
			for _, name := range append(append([]string{}, c.writes...), c.readonlyWithout...) {
				assert.NotContains(t, readonly, name)
			}
		})
	}
}
