package deception

import (
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/refractionpoint/lc-mcp-go/internal/auth"
	"github.com/refractionpoint/lc-mcp-go/internal/exttest"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/refractionpoint/lc-mcp-go/internal/tools/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDeceptionActionsAreWellFormed(t *testing.T) {
	exttest.AssertActionsWellFormed(t, fakeAPI, extension)
}

func TestDeceptionProfiles(t *testing.T) {
	// deception_get_drop returns a drop's paste values (the lures themselves): kept out of the read-only profile.
	exttest.AssertProfileCoverage(t, profile, "deception_readonly", "deception_get_drop")
}

func runTool(t *testing.T, enforce bool, name string, args map[string]interface{}) (*mcp.CallToolResult, map[string]interface{}, string) {
	t.Helper()
	ctx := fakeAPI.Context(t, auth.AuthModeUIDOAuth, exttest.OID)
	ctx = auth.WithPermissionEnforcement(ctx, enforce)
	cache := auth.NewPermissionCache(time.Minute, slog.Default())
	t.Cleanup(cache.Close)
	ctx = auth.WithPermissionCache(ctx, cache)
	res, err := tools.CallTool(ctx, name, args)
	require.NoError(t, err)
	var b strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	var body map[string]interface{}
	_ = json.Unmarshal([]byte(b.String()), &body)
	return res, body, b.String()
}

const fleetRoute = "deception/fleet/summary"

func TestFleetSummaryMapsTheBoardQuery(t *testing.T) {
	g := testutil.NewProductGateway(t, fakeAPI, exttest.OID)
	g.Route(fleetRoute, map[string]interface{}{"orgs": []interface{}{}})
	res, _, text := runTool(t, false, "deception_get_fleet_summary", map[string]interface{}{
		"group": "grp-1", "sort": "hits24h", "dir": "asc", "query": "acme", "issue": "stale_rollout", "cursor": "c1",
		"status": []interface{}{"ok", "attention"}, "only": []interface{}{"hits"}, "site": []interface{}{"usa", "eu"},
		"include_no_deception": true, "limit": float64(9000),
	})
	require.False(t, res.IsError, text)
	q := g.Queries[fleetRoute]
	assert.Equal(t, "grp-1", q.Get("group"))
	assert.Equal(t, "hits24h", q.Get("sort"))
	assert.Equal(t, "asc", q.Get("dir"))
	assert.Equal(t, "acme", q.Get("q"), "query is sent as q")
	assert.Equal(t, "stale_rollout", q.Get("issue"))
	assert.Equal(t, "c1", q.Get("cursor"))
	assert.Equal(t, "ok,attention", q.Get("status"), "lists are comma-separated")
	assert.Equal(t, "hits", q.Get("only"))
	assert.Equal(t, "usa,eu", q.Get("site"))
	assert.Equal(t, "1", q.Get("nodec"))
	assert.Equal(t, "500", q.Get("limit"), "the limit is capped at the board's maximum")
}

func TestFleetSummaryRefusesBadArguments(t *testing.T) {
	for _, args := range []map[string]interface{}{
		{"status": []interface{}{"a,b"}},
		{"site": "usa"},
		{"limit": float64(0)},
		{"limit": 1.5},
		{"sort": float64(1)},
		{"include_no_deception": "yes"},
	} {
		g := testutil.NewProductGateway(t, fakeAPI, exttest.OID)
		g.Route(fleetRoute, map[string]interface{}{"orgs": []interface{}{}})
		res, _, _ := runTool(t, false, "deception_get_fleet_summary", args)
		assert.True(t, res.IsError, "%v accepted", args)
		assert.Empty(t, g.Queries, "%v reached the gateway", args)
	}
}

func TestFleetSummaryWithholdsOrgsWithoutAIAgentOperate(t *testing.T) {
	const allowed, denied = "aaaaaaaa-0000-0000-0000-000000000001", "aaaaaaaa-0000-0000-0000-000000000002"
	g := testutil.NewProductGateway(t, fakeAPI, exttest.OID)
	g.Route("who", map[string]interface{}{"user_perms": map[string]interface{}{
		allowed: []interface{}{"ai_agent.operate", "ext.request"},
		denied:  []interface{}{"ext.request"},
	}})
	g.Route(fleetRoute, map[string]interface{}{
		"orgs":           []interface{}{map[string]interface{}{"oid": allowed, "name": "A"}, map[string]interface{}{"oid": denied, "name": "B"}},
		"pending_failed": []interface{}{map[string]interface{}{"oid": denied, "error": "x"}},
		"rollups":        map[string]interface{}{"orgs": float64(2)},
		"skipped":        map[string]interface{}{"lookup_failed": float64(0)},
	})
	res, body, text := runTool(t, true, "deception_get_fleet_summary", map[string]interface{}{})
	require.False(t, res.IsError, text)
	assert.NotContains(t, text, denied)
	orgs := body["orgs"].([]interface{})
	require.Len(t, orgs, 1)
	assert.Equal(t, allowed, orgs[0].(map[string]interface{})["oid"])
	assert.Empty(t, body["pending_failed"])
	assert.Nil(t, body["rollups"], "rollups over withheld organizations are dropped")
	assert.Equal(t, true, body["rollups_withheld"])
	skipped := body["skipped"].(map[string]interface{})
	assert.Equal(t, float64(1), skipped["ai_agent_operate_denied"], "one organization withheld, counted once")
	assert.Equal(t, float64(0), skipped["lookup_failed"], "the board's own skipped counts are kept")
}

// A denied organization on another page is named nowhere on this one, but the scope-wide numbers count it.
func TestFleetSummaryWithholdsScopeNumbersWhenAnyVisibleOrgIsDenied(t *testing.T) {
	const allowed, offPage = "aaaaaaaa-0000-0000-0000-000000000001", "aaaaaaaa-0000-0000-0000-000000000003"
	g := testutil.NewProductGateway(t, fakeAPI, exttest.OID)
	g.Route("who", map[string]interface{}{"user_perms": map[string]interface{}{
		allowed: []interface{}{"ai_agent.operate", "ext.request"},
		offPage: []interface{}{"ext.request"},
	}})
	g.Route(fleetRoute, map[string]interface{}{
		"orgs":              []interface{}{map[string]interface{}{"oid": allowed, "name": "A"}},
		"order":             []interface{}{allowed, offPage},
		"pending":           []interface{}{offPage},
		"not_subscribed":    []interface{}{offPage},
		"unavailable_sites": []interface{}{map[string]interface{}{"site": "eu", "org_count": float64(2), "oids": []interface{}{allowed, offPage}}},
		"rollups":           map[string]interface{}{"orgs": float64(2)},
		"total_orgs":        float64(2),
		"matched":           float64(2),
		"sites":             []interface{}{map[string]interface{}{"site": "eu", "org_count": float64(2)}},
		"next_cursor":       allowed,
	})
	res, body, text := runTool(t, true, "deception_get_fleet_summary", map[string]interface{}{"limit": float64(1)})
	require.False(t, res.IsError, text)
	assert.NotContains(t, text, offPage)
	assert.Len(t, body["orgs"], 1)
	assert.Equal(t, []interface{}{allowed}, body["order"])
	assert.Empty(t, body["pending"])
	assert.Empty(t, body["not_subscribed"])
	site := body["unavailable_sites"].([]interface{})[0].(map[string]interface{})
	assert.Equal(t, []interface{}{allowed}, site["oids"])
	assert.Equal(t, float64(1), site["org_count"])
	for _, key := range []string{"rollups", "total_orgs", "matched", "sites"} {
		assert.NotContains(t, body, key)
	}
	assert.Equal(t, true, body["rollups_withheld"])
	assert.Equal(t, allowed, body["next_cursor"], "paging is untouched")
}

func TestFleetSummaryUntouchedWhenEveryVisibleOrgAllows(t *testing.T) {
	const allowed = "aaaaaaaa-0000-0000-0000-000000000001"
	g := testutil.NewProductGateway(t, fakeAPI, exttest.OID)
	g.Route("who", map[string]interface{}{"user_perms": map[string]interface{}{allowed: []interface{}{"ai_agent.operate"}}})
	g.Route(fleetRoute, map[string]interface{}{"orgs": []interface{}{map[string]interface{}{"oid": allowed}}, "rollups": map[string]interface{}{"orgs": float64(1)}, "total_orgs": float64(1)})
	res, body, text := runTool(t, true, "deception_get_fleet_summary", map[string]interface{}{})
	require.False(t, res.IsError, text)
	assert.Contains(t, body, "rollups")
	assert.Equal(t, float64(1), body["total_orgs"])
	assert.NotContains(t, body, "rollups_withheld")
}

func TestDeceptionConfigIsTheExtensionConfigRecord(t *testing.T) {
	g := testutil.NewProductGateway(t, fakeAPI, exttest.OID)
	g.Seed("extension_config", extension, map[string]interface{}{"policies": []interface{}{}}, nil, "c1")
	res, body, text := runTool(t, false, "deception_get_config", map[string]interface{}{})
	require.False(t, res.IsError, text)
	assert.Equal(t, "c1", body["etag"])
	res, _, text = runTool(t, false, "deception_set_config", map[string]interface{}{"enabled": false})
	require.False(t, res.IsError, text)
	_, writes := g.Snapshot()
	require.Len(t, writes, 1)
	assert.Equal(t, "mtd", writes[0].Kind, "without data only the record's metadata changes")
	assert.Equal(t, "extension_config", writes[0].Hive)
	assert.Equal(t, extension, writes[0].Key)
}
