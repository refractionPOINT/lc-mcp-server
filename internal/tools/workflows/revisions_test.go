package workflows

import (
	"fmt"
	"strings"
	"testing"

	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// src is a distinct valid source per n.
func src(n int) string {
	return fmt.Sprintf(`{"schema":1,"inputs":{},"steps":[{"id":"s%d","use":"transform","with":{}}]}`, n)
}

func anyList(ss ...string) []any {
	out := make([]any, 0, len(ss))
	for _, s := range ss {
		out = append(out, s)
	}
	return out
}

// A replace is a draft: the approved source moves into revisions and keeps running, and no policy is touched.
func TestSetKeepsTheApprovedSourceAsARevision(t *testing.T) {
	g := newGateway(t)
	g.seed(workflowHive, "inventory", map[string]any{"source": src(1)}, "w1")
	g.seed(policyHive, "inventory", map[string]any{"sha256": sum(src(1))}, "p1")

	res, out := run(t, "workflow_set", map[string]any{"name": "inventory", "source": src(2), "etag": "w1"})
	require.False(t, res.IsError, text(res))
	_, _, writes := g.snapshot()
	require.Len(t, writes, 1)
	assert.Equal(t, workflowHive, writes[0].hive)
	assert.Equal(t, map[string]any{"source": src(2), "revisions": anyList(src(1))}, writes[0].data)
	assert.Equal(t, sum(src(1)), out["approved_sha256"])
	assert.Contains(t, out["approval"], "approves a kept revision")
	assert.Equal(t, []any{map[string]any{"sha256": sum(src(1)), "source_bytes": float64(len(src(1)))}}, out["revisions"])

	// workflow_get shows each revision with its digest; workflow_list shows the digests only.
	res, out = run(t, "workflow_get", map[string]any{"name": "inventory"})
	require.False(t, res.IsError, text(res))
	revs := out["revisions"].([]any)
	require.Len(t, revs, 1)
	assert.Equal(t, sum(src(1)), revs[0].(map[string]any)["sha256"])
	assert.Equal(t, src(1), revs[0].(map[string]any)["source"])
	assert.Equal(t, map[string]any{"sha256": sum(src(2)), "source_bytes": len(src(2)), "revisions": []string{sum(src(1))}},
		sourceSummary(false)(map[string]any{"source": src(2), "revisions": anyList(src(1))}))
}

// Revisions are deduplicated by digest, the new source never repeats as a revision, and the oldest revision the
// policy does not approve is evicted first.
func TestSetDeduplicatesAndEvictsTheOldestUnapprovedRevision(t *testing.T) {
	g := newGateway(t)
	stored := []string{}
	for i := 1; i <= maxRevisions; i++ {
		stored = append(stored, src(i))
	}
	// The policy approves the oldest revision.
	g.seed(workflowHive, "inventory", map[string]any{"source": src(0), "revisions": anyList(stored...)}, "w1")
	g.seed(policyHive, "inventory", map[string]any{"sha256": sum(src(maxRevisions))}, "p1")

	res, out := run(t, "workflow_set", map[string]any{"name": "inventory", "source": src(99), "etag": "w1"})
	require.False(t, res.IsError, text(res))
	_, _, writes := g.snapshot()
	require.Len(t, writes, 1)
	want := append([]string{src(0)}, stored[:maxRevisions-2]...)
	want = append(want, src(maxRevisions))
	assert.Equal(t, anyList(want...), writes[0].data["revisions"], "src(9) is evicted, the approved src(10) is kept")
	assert.Equal(t, []any{sum(src(maxRevisions - 1))}, out["evicted_revisions"])

	// Saving a source that is already a revision moves it out of the list rather than keeping it twice.
	g.seed(workflowHive, "dedupe", map[string]any{"source": src(1), "revisions": anyList(src(2), src(3))}, "d1")
	res, _ = run(t, "workflow_set", map[string]any{"name": "dedupe", "source": src(3), "etag": "d1"})
	require.False(t, res.IsError, text(res))
	_, _, writes = g.snapshot()
	assert.Equal(t, map[string]any{"source": src(3), "revisions": anyList(src(1), src(2))}, writes[1].data)
}

func TestKeepRevisionsNeverEvictsTheApprovedSource(t *testing.T) {
	big := strings.Repeat("a", 300*1024)
	approved := strings.Repeat("b", 300*1024)
	_, _, err := keepRevisions(big, []string{approved}, digest(approved), true)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "nothing was written")

	// When the approval is unknown the oldest is evicted, and Hive's own check refuses the write if it was approved.
	revs, evicted, err := keepRevisions(big, []string{approved}, "", false)
	require.NoError(t, err)
	assert.Empty(t, revs)
	assert.Equal(t, []string{digest(approved)}, evicted)
}

// An author without workflow_policy.get can still save a draft; the revisions are written explicitly so Hive checks it.
func TestSetWithAnUnreadablePolicyStillKeepsRevisions(t *testing.T) {
	g := newGateway(t)
	g.seed(workflowHive, "inventory", map[string]any{"source": src(1)}, "w1")
	g.denied[policyHive+"/inventory"] = true
	res, out := run(t, "workflow_set", map[string]any{"name": "inventory", "source": src(2), "etag": "w1"})
	require.False(t, res.IsError, text(res))
	_, _, writes := g.snapshot()
	require.Len(t, writes, 1)
	assert.Equal(t, anyList(src(1)), writes[0].data["revisions"])
	assert.Contains(t, out["approval"], "unknown")
	assert.NotContains(t, out, "approved_sha256")
}

func TestSetRefusesCredentialsAndPolicyFieldsInTheSource(t *testing.T) {
	g := newGateway(t)
	for _, s := range []string{
		`{"schema":1,"inputs":{},"steps":[{"id":"a","use":"http.get","url":"https://x.example.com","with":{"k":"hive://secret/key"}}]}`,
		`{"schema":1,"inputs":{},"identity":"x","steps":[{"id":"a","use":"transform","with":{}}]}`,
		`{"schema":1,"inputs":{},"connections":{},"steps":[{"id":"a","use":"transform","with":{}}]}`,
	} {
		res, _ := run(t, "workflow_set", map[string]any{"name": "inventory", "source": s})
		assert.True(t, res.IsError, s)
	}
	_, _, writes := g.snapshot()
	assert.Empty(t, writes)
	assert.Empty(t, fakeAPI.Requests(), "refused before any call")
}

func TestRollbackRestoresARevisionAsADraftAndNeverTouchesThePolicy(t *testing.T) {
	g := newGateway(t)
	g.seed(workflowHive, "inventory", map[string]any{"source": src(2), "revisions": anyList(src(1), src(0))}, "w1")
	g.seed(policyHive, "inventory", map[string]any{"sha256": sum(src(2))}, "p1")

	for _, args := range []map[string]any{
		{"name": "inventory", "sha256": sum(src(1))},                                // no etag
		{"name": "inventory", "sha256": sum(src(1)), "etag": "stale"},               // stale etag
		{"name": "inventory", "sha256": sum(src(2)), "etag": "w1"},                  // already the source
		{"name": "inventory", "sha256": sum(src(7)), "etag": "w1"},                  // not a revision
		{"name": "inventory", "sha256": strings.ToUpper(sum(src(1))), "etag": "w1"}, // not lowercase
	} {
		res, _ := run(t, "workflow_rollback", args)
		assert.True(t, res.IsError, "%v", args)
	}
	_, _, writes := g.snapshot()
	require.Empty(t, writes)

	res, out := run(t, "workflow_rollback", map[string]any{"name": "inventory", "sha256": sum(src(1)), "etag": "w1"})
	require.False(t, res.IsError, text(res))
	_, _, writes = g.snapshot()
	require.Len(t, writes, 1)
	assert.Equal(t, workflowHive, writes[0].hive, "a rollback never writes a policy")
	assert.Equal(t, "w1", writes[0].etag)
	assert.Equal(t, map[string]any{"source": src(1), "revisions": anyList(src(2), src(0))}, writes[0].data)
	assert.Equal(t, sum(src(1)), out["sha256"])
	assert.Contains(t, out["approval"], "approves a kept revision", "the approved source keeps running; the restored one is a draft")
	calls, _, _ := g.snapshot()
	assert.Empty(t, calls, "no workflows route is called")
}

func TestPolicySetGrantsConnectionsAndTriggersExactlyAsGiven(t *testing.T) {
	g := newGateway(t)
	g.seed(workflowHive, "inventory", map[string]any{"source": src(2), "revisions": anyList(src(1))}, "w1")
	conns := map[string]any{
		"team":  map[string]any{"host": "slack.com", "secret": "hive://secret/slack-bot", "kind": "bearer"},
		"okta":  map[string]any{"host": "acme.okta.com", "secret": "hive://secret/okta", "kind": "api_key", "header": "Authorization"},
		"graph": map[string]any{"host": "graph.microsoft.com", "secret": "hive://secret/graph", "kind": "oauth2", "token_url": "https://login.microsoftonline.com/t/oauth2/v2.0/token"},
	}
	hosts := []any{"slack.com", "acme.okta.com", "graph.microsoft.com", "login.microsoftonline.com"}
	res, out := run(t, "workflow_policy_set", map[string]any{
		"name": "inventory", "sha256": sum(src(1)), "allow_schedule": true, "allow_subflow": false,
		"webhook_secret": "hive://secret/hook", "http_hosts": hosts, "connections": conns,
	})
	require.False(t, res.IsError, text(res))
	_, _, writes := g.snapshot()
	require.Len(t, writes, 1)
	assert.Equal(t, map[string]any{
		"sha256": sum(src(1)), "allow_schedule": true, "webhook_secret": "hive://secret/hook", "http_hosts": hosts, "connections": conns,
	}, writes[0].data, "allow_subflow false is absent, nothing is added")
	assert.Equal(t, false, out["matches_stored_source"])
	assert.Equal(t, true, out["matches_revision"])
	grants := strings.Join(toStrings(out["grants"]), "\n")
	for _, want := range []string{"allow_schedule", "webhook_secret: webhook starts signed with hive://secret/hook", "connection team: sends hive://secret/slack-bot (bearer) to slack.com", "http_hosts: adds slack.com"} {
		assert.Contains(t, grants, want)
	}

	// A narrowing replacement grants nothing and lists what it takes away.
	_, pol := run(t, "workflow_policy_get", map[string]any{"name": "inventory"})
	res, out = run(t, "workflow_policy_set", map[string]any{"name": "inventory", "sha256": sum(src(1)), "etag": pol["etag"],
		"http_hosts": []any{"slack.com"}, "connections": map[string]any{"team": conns["team"]}})
	require.False(t, res.IsError, text(res))
	assert.Empty(t, out["grants"])
	revokes := strings.Join(toStrings(out["revokes"]), "\n")
	for _, want := range []string{"allow_schedule turned off", "webhook_secret: no longer hive://secret/hook", "connection okta removed", "http_hosts: removes acme.okta.com"} {
		assert.Contains(t, revokes, want)
	}
}

func toStrings(v any) []string {
	var out []string
	for _, s := range v.([]any) {
		out = append(out, s.(string))
	}
	return out
}

func TestPolicySetRefusesUnsafeConnections(t *testing.T) {
	g := newGateway(t)
	hosts := []any{"api.example.com", "login.example.com"}
	conn := func(c map[string]any) map[string]any {
		return map[string]any{"name": "inventory", "sha256": sum(source), "http_hosts": hosts, "connections": map[string]any{"c": c}}
	}
	many := map[string]any{}
	for i := 0; i <= maxConnections; i++ {
		many[fmt.Sprintf("c%d", i)] = map[string]any{"host": "api.example.com", "secret": "hive://secret/s", "kind": "bearer"}
	}
	for name, args := range map[string]map[string]any{
		"host not in http_hosts":       conn(map[string]any{"host": "other.example.com", "secret": "hive://secret/s", "kind": "bearer"}),
		"api_key without header":       conn(map[string]any{"host": "api.example.com", "secret": "hive://secret/s", "kind": "api_key"}),
		"header on bearer":             conn(map[string]any{"host": "api.example.com", "secret": "hive://secret/s", "kind": "bearer", "header": "X-Key"}),
		"oauth2 without token_url":     conn(map[string]any{"host": "api.example.com", "secret": "hive://secret/s", "kind": "oauth2"}),
		"token_url over http":          conn(map[string]any{"host": "api.example.com", "secret": "hive://secret/s", "kind": "oauth2", "token_url": "http://login.example.com/t"}),
		"token_url with port":          conn(map[string]any{"host": "api.example.com", "secret": "hive://secret/s", "kind": "oauth2", "token_url": "https://login.example.com:8443/t"}),
		"token_url host not allowed":   conn(map[string]any{"host": "api.example.com", "secret": "hive://secret/s", "kind": "oauth2", "token_url": "https://evil.example.net/t"}),
		"token_url on bearer":          conn(map[string]any{"host": "api.example.com", "secret": "hive://secret/s", "kind": "bearer", "token_url": "https://login.example.com/t"}),
		"literal secret":               conn(map[string]any{"host": "api.example.com", "secret": "xoxb-123", "kind": "bearer"}),
		"secret with a slash":          conn(map[string]any{"host": "api.example.com", "secret": "hive://secret/a/b", "kind": "bearer"}),
		"unknown kind":                 conn(map[string]any{"host": "api.example.com", "secret": "hive://secret/s", "kind": "cookie"}),
		"unknown field":                conn(map[string]any{"host": "api.example.com", "secret": "hive://secret/s", "kind": "bearer", "password": "x"}),
		"non-string field":             conn(map[string]any{"host": "api.example.com", "secret": "hive://secret/s", "kind": 3}),
		"too many connections":         {"name": "inventory", "sha256": sum(source), "http_hosts": hosts, "connections": many},
		"connections not an object":    {"name": "inventory", "sha256": sum(source), "connections": []any{}},
		"bad connection name":          {"name": "inventory", "sha256": sum(source), "http_hosts": hosts, "connections": map[string]any{"Bad Name": map[string]any{"host": "api.example.com", "secret": "hive://secret/s", "kind": "bearer"}}},
		"ip host":                      {"name": "inventory", "sha256": sum(source), "http_hosts": []any{"10.0.0.1"}},
		"metadata host":                {"name": "inventory", "sha256": sum(source), "http_hosts": []any{"metadata.google.internal"}},
		"hex ip host":                  {"name": "inventory", "sha256": sum(source), "http_hosts": []any{"a.0x7f"}},
		"host with scheme":             {"name": "inventory", "sha256": sum(source), "http_hosts": []any{"https://api.example.com"}},
		"webhook_secret not a ref":     {"name": "inventory", "sha256": sum(source), "webhook_secret": "raw-key"},
		"allow_schedule not a boolean": {"name": "inventory", "sha256": sum(source), "allow_schedule": "true"},
		"allow_subflow not a boolean":  {"name": "inventory", "sha256": sum(source), "allow_subflow": 1},
	} {
		res, _ := run(t, "workflow_policy_set", args)
		assert.True(t, res.IsError, name)
	}
	_, _, writes := g.snapshot()
	assert.Empty(t, writes)
}

func TestReplayOnlyReplaysTheRunsDigestAndRedactsOutputs(t *testing.T) {
	g := newGateway(t)
	g.reply("GET runs/r-1", 200, map[string]any{"run_id": "r-1", "state": "completed", "sha256": sum(source)})
	g.reply("POST runs/r-1/replay", 200, map[string]any{"state": "completed", "sha256": sum(source), "issues": []any{},
		"steps": []any{map[string]any{"id": "look", "state": "mocked", "raw_input": "private-host", "output": map[string]any{"hostname": "private-host", "sid": "x"}}}})

	res, out := run(t, "workflow_replay_run", map[string]any{"run_id": "r-1", "mocks": map[string]any{"look": map[string]any{"hostname": "h"}}})
	require.False(t, res.IsError, text(res))
	assert.NotContains(t, text(res), "private-host", "output values are redacted")
	step := out["steps"].([]any)[0].(map[string]any)
	assert.Equal(t, []any{"hostname", "sid"}, step["fields"])
	calls, bodies, writes := g.snapshot()
	assert.Equal(t, []string{"GET runs/r-1", "POST runs/r-1/replay"}, calls)
	assert.Equal(t, map[string]any{"mocks": map[string]any{"look": map[string]any{"hostname": "h"}}}, bodies[1])
	assert.Empty(t, writes)

	// The run's own source is forwarded.
	res, _ = run(t, "workflow_replay_run", map[string]any{"run_id": "r-1", "source": source})
	require.False(t, res.IsError, text(res))
	_, bodies, _ = g.snapshot()
	assert.Equal(t, map[string]any{"source": source}, bodies[3])

	// Another definition is refused before the replay route is called.
	res, _ = run(t, "workflow_replay_run", map[string]any{"run_id": "r-1", "source": src(1)})
	require.True(t, res.IsError)
	assert.Contains(t, text(res), "exact definition")
	calls, _, _ = g.snapshot()
	assert.Equal(t, "GET runs/r-1", calls[len(calls)-1])

	// An answer for another digest is not relayed.
	g.reply("POST runs/r-1/replay", 200, map[string]any{"state": "completed", "sha256": sum(src(1)), "steps": []any{}})
	res, _ = run(t, "workflow_replay_run", map[string]any{"run_id": "r-1"})
	require.True(t, res.IsError)

	// Malformed arguments never reach the gateway.
	before, _, _ := g.snapshot()
	for _, args := range []map[string]any{
		{"run_id": "../x"},
		{"run_id": "r-1", "mocks": map[string]any{"look": "not an object"}},
		{"run_id": "r-1", "mocks": []any{}},
		{"run_id": "r-1", "source": " "},
	} {
		res, _ := run(t, "workflow_replay_run", args)
		assert.True(t, res.IsError, "%v", args)
	}
	after, _, _ := g.snapshot()
	assert.Equal(t, len(before), len(after))
}

func TestRunSearchFiltersAndTraceMetadata(t *testing.T) {
	g := newGateway(t)
	g.reply("POST runs/search", 200, map[string]any{"runs": []any{}})
	g.reply("GET runs/r-1", 200, map[string]any{"run_id": "r-1", "state": "completed", "trace": []any{
		map[string]any{"step": "look", "use": "sensor.get", "state": "completed", "duration_ms": 12, "reason": map[string]any{"hidden": "private-host"}, "fields": map[string]any{"hostname": "private-host"}, "output": map[string]any{"hostname": "private-host"}},
	}})
	res, _ := run(t, "workflow_list_runs", map[string]any{"workflow": "inventory", "step": "look", "state": "completed"})
	require.False(t, res.IsError, text(res))
	_, bodies, _ := g.snapshot()
	assert.Equal(t, map[string]any{"workflow": "inventory", "step": "look", "state": "completed"}, bodies[0])

	res, out := run(t, "workflow_get_run", map[string]any{"run_id": "r-1"})
	require.False(t, res.IsError, text(res))
	assert.NotContains(t, text(res), "private-host")
	assert.Equal(t, []any{map[string]any{"step": "look", "use": "sensor.get", "state": "completed", "duration_ms": float64(12), "fields": []any{"hostname"}}}, out["trace"])

	res, _ = run(t, "workflow_list_runs", map[string]any{"workflow": strings.Repeat("a", maxShortString+1)})
	assert.True(t, res.IsError)
}

// The new tools keep the profile split: replay and rollback are authoring tools, never read-only, and absent from
// the policy, approval and read-only profiles.
func TestNewToolsKeepTheProfileSplit(t *testing.T) {
	for _, name := range []string{"workflow_replay_run", "workflow_rollback"} {
		assert.Contains(t, tools.ProfileDefinitions[Profile], name)
		for _, p := range []string{ReadonlyProfile, PolicyProfile, ApprovalProfile} {
			assert.NotContains(t, tools.ProfileDefinitions[p], name, p)
		}
		a, _ := tools.AnnotationFor(name)
		assert.False(t, a.ReadOnly, name)
	}
}

func TestWorkflowPolicyEnabledChange(t *testing.T) {
	g := newGateway(t)
	g.seed(policyHive, "inventory", map[string]any{"sha256": sum(src(1))}, "p1")
	res, out := run(t, "workflow_policy_set", map[string]any{"name": "inventory", "sha256": sum(src(1)), "etag": "p1", "enabled": false})
	require.False(t, res.IsError, text(res))
	assert.Contains(t, out["revokes"], "policy disabled")
	_, pol := run(t, "workflow_policy_get", map[string]any{"name": "inventory"})
	res, out = run(t, "workflow_policy_set", map[string]any{"name": "inventory", "sha256": sum(src(1)), "etag": pol["etag"], "enabled": true})
	require.False(t, res.IsError, text(res))
	assert.Contains(t, out["grants"], "policy enabled")
}
func TestWorkflowEscapedSecret(t *testing.T) {
	require.Error(t, checkNoCredentials(`{"with":[{"token":"hive\u003a\/\/secret\/test"}]}`))
}
