package appcontrol

import (
	"strings"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/refractionpoint/lc-mcp-go/internal/auth"
	"github.com/refractionpoint/lc-mcp-go/internal/exttest"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/refractionpoint/lc-mcp-go/internal/tools/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAppControlActionsAreWellFormed(t *testing.T) {
	exttest.AssertActionsWellFormed(t, fakeAPI, extension)
}

func TestAppControlProfiles(t *testing.T) {
	exttest.AssertProfileCoverage(t, profile, "app_control_readonly")
}

func run(t *testing.T, name string, args map[string]interface{}) (*mcp.CallToolResult, string) {
	t.Helper()
	ctx := fakeAPI.Context(t, auth.AuthModeUIDOAuth, exttest.OID)
	res, err := tools.CallTool(ctx, name, args)
	require.NoError(t, err)
	var b strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return res, b.String()
}

// Each record tool reaches its own hive, and only it.
func TestRecordToolsReachTheirHive(t *testing.T) {
	for _, c := range []struct{ hive, list, get, set, del string }{
		{"app_control_policy", "app_control_list_policies", "app_control_get_policy", "app_control_set_policy", "app_control_delete_policy"},
		{"app_control_rule", "app_control_list_rules", "app_control_get_rule", "app_control_set_rule", "app_control_delete_rule"},
		{"network_control_policy", "network_control_list_policies", "network_control_get_policy", "network_control_set_policy", "network_control_delete_policy"},
		{"network_control_rule", "network_control_list_rules", "network_control_get_rule", "network_control_set_rule", "network_control_delete_rule"},
	} {
		t.Run(c.hive, func(t *testing.T) {
			g := testutil.NewProductGateway(t, fakeAPI, exttest.OID)
			g.Seed(c.hive, "r1", map[string]interface{}{"mode": "monitor"}, nil, "e1")

			res, text := run(t, c.list, map[string]interface{}{})
			require.False(t, res.IsError, text)
			assert.Contains(t, text, "r1")

			res, text = run(t, c.get, map[string]interface{}{"name": "r1"})
			require.False(t, res.IsError, text)
			assert.Contains(t, text, `"etag":"e1"`)

			res, text = run(t, c.set, map[string]interface{}{"name": "r1", "data": map[string]interface{}{"mode": "enforce"}, "etag": "e1"})
			require.False(t, res.IsError, text)
			_, writes := g.Snapshot()
			require.Len(t, writes, 1)
			assert.Equal(t, c.hive, writes[0].Hive)
			assert.Equal(t, "e1", writes[0].Etag)
			assert.Equal(t, map[string]interface{}{"mode": "enforce"}, writes[0].Data)

			res, _ = run(t, c.set, map[string]interface{}{"name": "..", "data": map[string]interface{}{}})
			assert.True(t, res.IsError, "a dot-segment record name is refused")

			res, text = run(t, c.del, map[string]interface{}{"name": "r1"})
			require.False(t, res.IsError, text)
			assert.Nil(t, g.Record(c.hive, "r1"))
			for _, call := range g.HiveCalls {
				assert.True(t, strings.Contains(call, " "+c.hive+"/"), call)
			}
		})
	}
}
