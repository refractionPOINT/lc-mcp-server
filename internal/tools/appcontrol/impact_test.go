package appcontrol

import (
	"net/http"
	"testing"

	"github.com/refractionpoint/lc-mcp-go/internal/exttest"
	"github.com/refractionpoint/lc-mcp-go/internal/tools/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type dict = map[string]interface{}

// impactAnswer is an answer of the extension where losing machines lose the network area.
func impactAnswer(losing int) dict {
	return dict{"data": dict{
		"total_sensors": 40,
		"programs":      dict{"losing": 0, "changing_policy": 3, "gaining": 1},
		"network":       dict{"losing": losing, "changing_policy": 0, "gaining": 0},
	}}
}

// policy is an enabled policy's data with some fields changed.
func policy(changes dict) dict {
	data := dict{
		"priority": 100, "platforms": []interface{}{"windows", "linux"}, "tags": []interface{}{"a", "b"},
		"programs": dict{"mode": "enforcing", "default": "block"},
	}
	for key, value := range changes {
		data[key] = value
	}
	return data
}

func policyGateway(t *testing.T, enabled bool) *testutil.ProductGateway {
	g := testutil.NewProductGateway(t, fakeAPI, exttest.OID)
	g.Seed(policyHive, "p1", policy(nil), dict{"enabled": enabled}, "e1")
	return g
}

func impactRequests(g *testutil.ProductGateway) []map[string]interface{} {
	calls, _ := g.Snapshot()
	var out []map[string]interface{}
	for _, call := range calls {
		if call.Extension == extension && call.Action == "impact" && call.Impersonated {
			out = append(out, call.Data)
		}
	}
	return out
}

func requireUntouched(t *testing.T, g *testutil.ProductGateway) {
	t.Helper()
	_, writes := g.Snapshot()
	assert.Empty(t, writes)
	require.NotNil(t, g.Record(policyHive, "p1"), "the policy must still be there")
}

func TestDeletePolicyAnswersWithTheImpactFirst(t *testing.T) {
	g := policyGateway(t, true)
	g.Reply("impact", http.StatusOK, impactAnswer(7))

	res, text := run(t, "app_control_delete_policy", dict{"name": "p1"})
	require.False(t, res.IsError, text)
	assert.Contains(t, text, `"losing":7`)
	assert.Contains(t, text, `"changed":false`)
	requireUntouched(t, g)
	assert.Equal(t, []map[string]interface{}{{"policy": "p1", "change": "delete"}}, impactRequests(g))

	res, text = run(t, "app_control_delete_policy", dict{"name": "p1", "confirm": true})
	require.False(t, res.IsError, text)
	assert.Contains(t, text, `"deleted":"p1"`)
	assert.Contains(t, text, `"losing":7`, "the impact is said again with the delete")
	assert.Nil(t, g.Record(policyHive, "p1"))
}

func TestSetPolicyNeedsConfirmWhenMachinesLoseProtection(t *testing.T) {
	retargeted := policy(dict{"tags": []interface{}{"a", "b", "c"}})
	for name, c := range map[string]struct {
		args    dict
		request dict
	}{
		"disable":             {dict{"enabled": false}, dict{"policy": "p1", "change": "disable"}},
		"disable with data":   {dict{"enabled": false, "data": retargeted}, dict{"policy": "p1", "change": "disable"}},
		"retarget":            {dict{"data": retargeted}, dict{"policy": "p1", "change": "update"}},
		"another priority":    {dict{"data": policy(dict{"priority": 5})}, dict{"policy": "p1", "change": "update"}},
		"every platform":      {dict{"data": policy(dict{"platforms": []interface{}{}})}, dict{"policy": "p1", "change": "update"}},
		"excluded tags":       {dict{"data": policy(dict{"exclude_tags": []interface{}{"lab"}})}, dict{"policy": "p1", "change": "update"}},
		"another area":        {dict{"data": policy(dict{"network": dict{"mode": "audit"}})}, dict{"policy": "p1", "change": "update"}},
		"a list that is none": {dict{"data": policy(dict{"tags": "a"})}, dict{"policy": "p1", "change": "update"}},
	} {
		t.Run(name, func(t *testing.T) {
			g := policyGateway(t, true)
			g.Reply("impact", http.StatusOK, impactAnswer(1))
			c.args["name"] = "p1"
			res, text := run(t, "app_control_set_policy", c.args)
			require.False(t, res.IsError, text)
			assert.Contains(t, text, `"changed":false`)
			requireUntouched(t, g)
			requests := impactRequests(g)
			require.Len(t, requests, 1)
			if c.request["change"] == "update" {
				assert.NotEmpty(t, requests[0]["data"], "the policy as it would be")
				delete(requests[0], "data")
			}
			assert.Equal(t, c.request, requests[0])

			c.args["confirm"] = true
			res, text = run(t, "app_control_set_policy", c.args)
			require.False(t, res.IsError, text)
			_, writes := g.Snapshot()
			require.Len(t, writes, 1)
			assert.Equal(t, "e1", writes[0].Etag, "what was counted is what gets replaced")
		})
	}
}

func TestSetPolicyGoesOnWhenNobodyLosesProtection(t *testing.T) {
	t.Run("no machine loses", func(t *testing.T) {
		g := policyGateway(t, true)
		g.Reply("impact", http.StatusOK, impactAnswer(0))
		res, text := run(t, "app_control_set_policy", dict{"name": "p1", "enabled": false})
		require.False(t, res.IsError, text)
		assert.Contains(t, text, `"changing_policy":3`)
		_, writes := g.Snapshot()
		assert.Len(t, writes, 1)
	})
	for name, c := range map[string]struct {
		enabled bool
		args    dict
	}{
		"same machines": {true, dict{"name": "p1", "data": policy(dict{
			"platforms": []interface{}{"linux", "windows"}, "tags": []interface{}{"b", "a"}, "exclude_tags": []interface{}{},
			"programs": dict{"mode": "audit", "default": "allow"}})}},
		"comment":             {true, dict{"name": "p1", "comment": "c"}},
		"the policy is off":   {false, dict{"name": "p1", "data": policy(dict{"tags": []interface{}{}})}},
		"the policy is new":   {true, dict{"name": "p2", "data": policy(nil)}},
		"new and not enabled": {true, dict{"name": "p2", "data": policy(nil), "enabled": false}},
	} {
		t.Run(name, func(t *testing.T) {
			g := policyGateway(t, c.enabled)
			res, text := run(t, "app_control_set_policy", c.args)
			require.False(t, res.IsError, text)
			_, writes := g.Snapshot()
			assert.Len(t, writes, 1)
			assert.Empty(t, impactRequests(g))
		})
	}
}

// An answer that fails or lacks a count is an error, never a zero, also with confirm.
func TestNothingChangesWithoutEveryCount(t *testing.T) {
	complete := dict{"losing": 0, "changing_policy": 0, "gaining": 0}
	for name, c := range map[string]struct {
		status int
		body   interface{}
	}{
		"refused":         {http.StatusBadRequest, dict{"error": "the sensor list could not be read"}},
		"empty":           {http.StatusOK, dict{"data": dict{}}},
		"no data":         {http.StatusOK, dict{}},
		"an area missing": {http.StatusOK, dict{"data": dict{"total_sensors": 4, "programs": complete}}},
		"no total":        {http.StatusOK, dict{"data": dict{"programs": complete, "network": complete}}},
		"not a count":     {http.StatusOK, dict{"data": dict{"total_sensors": 4, "programs": complete, "network": dict{"losing": "many", "changing_policy": 0, "gaining": 0}}}},
	} {
		t.Run(name, func(t *testing.T) {
			g := policyGateway(t, true)
			g.Reply("impact", c.status, c.body)
			for tool, args := range map[string]dict{
				"app_control_delete_policy": {"name": "p1", "confirm": true},
				"app_control_set_policy":    {"name": "p1", "confirm": true, "enabled": false},
			} {
				res, text := run(t, tool, args)
				assert.True(t, res.IsError, text)
				assert.Contains(t, text, "nothing was changed")
			}
			requireUntouched(t, g)
		})
	}
}

func TestConfirmMustBeABoolean(t *testing.T) {
	g := policyGateway(t, true)
	res, text := run(t, "app_control_delete_policy", dict{"name": "p1", "confirm": "yes"})
	assert.True(t, res.IsError, text)
	requireUntouched(t, g)
}
