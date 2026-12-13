package workflows

import (
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const revSHA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// Each studio tool is in the profile whose authority it needs and nowhere else: a policy-side review decision and the
// connection check (which needs secret.get) never reach the authoring profile, and the authoring profile's run
// effects never reach the policy, approval or read-only profiles.
func TestStudioToolsKeepTheProfileSplit(t *testing.T) {
	in := func(p, name string) bool {
		for _, n := range tools.ProfileDefinitions[p] {
			if n == name {
				return true
			}
		}
		return false
	}
	for name, profiles := range map[string][]string{
		"workflow_recover_run":      {Profile},
		"workflow_signal_run":       {Profile},
		"workflow_impact":           {Profile},
		"workflow_add_review":       {Profile},
		"workflow_operations":       {Profile, ReadonlyProfile},
		"workflow_list_reviews":     {Profile, ReadonlyProfile, PolicyProfile},
		"workflow_decide_review":    {PolicyProfile},
		"workflow_check_connection": {PolicyProfile},
	} {
		for _, p := range []string{Profile, ReadonlyProfile, PolicyProfile, ApprovalProfile} {
			assert.Equal(t, oneOf(p, profiles), in(p, name), "%s in %s", name, p)
		}
	}
	assert.ElementsMatch(t, []string{"workflow_get_run", "workflow_list_runs", "workflow_decide"}, tools.ProfileDefinitions[ApprovalProfile])
	for _, name := range []string{"workflow_operations", "workflow_list_reviews"} {
		a, _ := tools.AnnotationFor(name)
		assert.True(t, a.ReadOnly, name)
	}
	for _, name := range []string{"workflow_recover_run", "workflow_signal_run"} {
		a, _ := tools.AnnotationFor(name)
		assert.Equal(t, "Sensitive write", a.MuseClass(), name)
	}
	// Quota-spending and recorded calls are not idempotent: an agent is never told a repeat is free.
	for _, name := range []string{"workflow_impact", "workflow_check_connection", "workflow_add_review", "workflow_decide_review", "workflow_recover_run", "workflow_signal_run"} {
		a, _ := tools.AnnotationFor(name)
		assert.False(t, a.ReadOnly, name)
		assert.False(t, a.Idempotent, name)
	}
	reg, _ := tools.GetTool("workflow_decide_review")
	assert.Contains(t, reg.Description, "never writes, enables or changes a policy")
	assert.Contains(t, reg.Description, "never decide on the user's behalf")
	reg, _ = tools.GetTool("workflow_signal_run")
	assert.Contains(t, reg.Description, "never fulfils an approval")
}

func TestStudioToolsCallTheirRoutesWithOnlyTheirFields(t *testing.T) {
	g := newGateway(t)
	g.reply("POST runs/r-1/recover", 200, map[string]any{"run_id": "r-1", "state": "running", "sha256": revSHA})
	g.reply("POST runs/r-1/signal", 200, map[string]any{"run_id": "r-1", "state": "running", "sha256": revSHA})
	g.reply("POST impact", 200, map[string]any{"sha256": sum(source), "total": 1, "states": map[string]any{"completed": 1}, "steps": []any{}, "results": []any{}})
	g.reply("POST operations", 200, map[string]any{"window": "24h", "as_of": "2026-12-12T00:00:00Z", "partial": false, "total": 0, "workflows": []any{}, "states": map[string]any{}})
	reviews := map[string]any{"events": []any{}, "partial": false}
	g.reply("POST reviews/search", 200, reviews)
	g.reply("POST reviews", 200, reviews)
	g.reply("POST reviews/decide", 200, reviews)
	g.reply("POST connections/check", 200, map[string]any{"status": "ok"})

	rev := func(extra map[string]any) map[string]any {
		m := map[string]any{"workflow": "inventory", "sha256": revSHA}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	samples := map[string]any{"0": map[string]any{"sid": "a"}, "31": map[string]any{"sid": "b"}}
	cases := []struct {
		tool  string
		args  map[string]any
		route string
		body  map[string]any
	}{
		{"workflow_recover_run", map[string]any{"run_id": "r-1", "step": "lookup", "expected_seq": "7"}, "POST runs/r-1/recover",
			map[string]any{"step": "lookup", "expected_seq": "7"}},
		{"workflow_signal_run", map[string]any{"run_id": "r-1", "step": "wait-ack", "signal_id": "sig-1", "data": map[string]any{"ack": true}}, "POST runs/r-1/signal",
			map[string]any{"step": "wait-ack", "signal_id": "sig-1", "data": map[string]any{"ack": true}}},
		{"workflow_impact", map[string]any{"source": source, "samples": samples}, "POST impact", map[string]any{"source": source, "samples": samples}},
		{"workflow_impact", map[string]any{"source": source, "samples": samples, "mocks": map[string]any{"look": map[string]any{"ok": true}}}, "POST impact",
			map[string]any{"source": source, "samples": samples, "mocks": map[string]any{"look": map[string]any{"ok": true}}}},
		{"workflow_operations", map[string]any{}, "POST operations", map[string]any{}},
		{"workflow_operations", map[string]any{"workflow": "inventory", "window": "7d"}, "POST operations", map[string]any{"workflow": "inventory", "window": "7d"}},
		{"workflow_list_reviews", rev(nil), "POST reviews/search", rev(nil)},
		{"workflow_add_review", rev(map[string]any{"action": "comment", "message": "line 1\n\tline 2", "thread": "t-1"}), "POST reviews",
			rev(map[string]any{"action": "comment", "message": "line 1\n\tline 2", "thread": "t-1"})},
		{"workflow_add_review", rev(map[string]any{"action": "request"}), "POST reviews", rev(map[string]any{"action": "request"})},
		{"workflow_decide_review", rev(map[string]any{"decision": "changes", "message": "fix the host"}), "POST reviews/decide",
			rev(map[string]any{"decision": "changes", "message": "fix the host"})},
		{"workflow_check_connection", map[string]any{"workflow": "inventory", "connection": "jira", "action": "jira.get_issue"}, "POST connections/check",
			map[string]any{"workflow": "inventory", "connection": "jira", "action": "jira.get_issue"}},
	}
	for i, c := range cases {
		res, _ := run(t, c.tool, c.args)
		require.False(t, res.IsError, "%s: %s", c.tool, text(res))
		calls, bodies, writes := g.snapshot()
		require.Len(t, calls, i+1, c.tool)
		assert.Equal(t, c.route, calls[i], c.tool)
		assert.Equal(t, c.body, bodies[i], c.tool)
		assert.Empty(t, writes, "%s wrote to a hive", c.tool)
	}
}

func TestStudioArgumentErrorsNeverReachTheGateway(t *testing.T) {
	g := newGateway(t)
	tooMany := map[string]any{}
	for i := 0; i <= maxSamples; i++ {
		tooMany[strconv.Itoa(i)] = map[string]any{}
	}
	rev := func(extra map[string]any) map[string]any {
		m := map[string]any{"workflow": "inventory", "sha256": revSHA}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	for _, c := range []struct {
		tool string
		args map[string]any
	}{
		// Recover: the caller states the run's seq; no default, no number, no leading zero.
		{"workflow_recover_run", map[string]any{"run_id": "r-1", "step": "lookup"}},
		{"workflow_recover_run", map[string]any{"run_id": "r-1", "step": "lookup", "expected_seq": 7}},
		{"workflow_recover_run", map[string]any{"run_id": "r-1", "step": "lookup", "expected_seq": "0"}},
		{"workflow_recover_run", map[string]any{"run_id": "r-1", "step": "lookup", "expected_seq": "07"}},
		{"workflow_recover_run", map[string]any{"run_id": "r-1", "step": "lookup", "expected_seq": strings.Repeat("9", 20)}},
		{"workflow_recover_run", map[string]any{"run_id": "..", "step": "lookup", "expected_seq": "1"}},
		{"workflow_recover_run", map[string]any{"run_id": "r-1", "expected_seq": "1"}},
		// Signal: data is required, an object, and carries no credential.
		{"workflow_signal_run", map[string]any{"run_id": "r-1", "step": "s", "signal_id": "g"}},
		{"workflow_signal_run", map[string]any{"run_id": "r-1", "step": "s", "signal_id": "g", "data": "x"}},
		{"workflow_signal_run", map[string]any{"run_id": "r-1", "step": "s", "signal_id": "../g", "data": map[string]any{}}},
		{"workflow_signal_run", map[string]any{"run_id": "r-1", "step": "s", "data": map[string]any{}}},
		{"workflow_signal_run", map[string]any{"run_id": "r-1", "step": "s", "signal_id": "g", "data": map[string]any{"k": "hive://secret/token"}}},
		// Impact: 1 to 32 samples keyed "0".."31", each an object.
		{"workflow_impact", map[string]any{"source": source}},
		{"workflow_impact", map[string]any{"source": source, "samples": map[string]any{}}},
		{"workflow_impact", map[string]any{"source": source, "samples": []any{map[string]any{}}}},
		{"workflow_impact", map[string]any{"source": source, "samples": map[string]any{"32": map[string]any{}}}},
		{"workflow_impact", map[string]any{"source": source, "samples": map[string]any{"00": map[string]any{}}}},
		{"workflow_impact", map[string]any{"source": source, "samples": map[string]any{"0": "x"}}},
		{"workflow_impact", map[string]any{"source": source, "samples": tooMany}},
		{"workflow_impact", map[string]any{"source": source, "samples": map[string]any{"0": map[string]any{}}, "mocks": map[string]any{"look": "x"}}},
		{"workflow_impact", map[string]any{"source": " ", "samples": map[string]any{"0": map[string]any{}}}},
		// Operations.
		{"workflow_operations", map[string]any{"window": "2h"}},
		{"workflow_operations", map[string]any{"workflow": strings.Repeat("w", maxShortString+1)}},
		// Reviews.
		{"workflow_list_reviews", map[string]any{"workflow": "inventory"}},
		{"workflow_list_reviews", map[string]any{"workflow": "inventory", "sha256": strings.ToUpper(revSHA)}},
		{"workflow_list_reviews", map[string]any{"workflow": "Inventory", "sha256": revSHA}},
		{"workflow_add_review", rev(nil)},
		{"workflow_add_review", rev(map[string]any{"action": "approve"})},
		{"workflow_add_review", rev(map[string]any{"action": "comment", "message": " \n "})},
		{"workflow_add_review", rev(map[string]any{"action": "comment", "message": "a\rb"})},
		{"workflow_add_review", rev(map[string]any{"action": "comment", "message": "a‮b"})},
		{"workflow_add_review", rev(map[string]any{"action": "comment", "message": strings.Repeat("m", maxMessageBytes+1)})},
		{"workflow_add_review", rev(map[string]any{"action": "comment", "message": "use hive://secret/jira"})},
		{"workflow_add_review", rev(map[string]any{"action": "comment", "thread": "a/b"})},
		{"workflow_decide_review", rev(nil)},
		{"workflow_decide_review", rev(map[string]any{"decision": "deny"})},
		{"workflow_decide_review", rev(map[string]any{"decision": "approve", "message": 7})},
		// Connection check: only names, never a URL or credential.
		{"workflow_check_connection", map[string]any{"workflow": "inventory", "connection": "jira"}},
		{"workflow_check_connection", map[string]any{"workflow": "inventory", "connection": "https://x.example.com", "action": "a"}},
		{"workflow_check_connection", map[string]any{"connection": "jira", "action": "a"}},
	} {
		res, _ := run(t, c.tool, c.args)
		assert.True(t, res.IsError, "%s %v", c.tool, c.args)
	}
	calls, _, _ := g.snapshot()
	assert.Empty(t, calls)
}

// Every studio call with an effect or a quota cost is sent once, whatever the answer; an answer that cannot say
// whether it was taken says so.
func TestStudioCallsAreSentOnceAndAnUnknownOutcomeIsReported(t *testing.T) {
	type tc struct {
		tool, route string
		args        map[string]any
	}
	cases := []tc{
		{"workflow_recover_run", "POST runs/r-1/recover", map[string]any{"run_id": "r-1", "step": "lookup", "expected_seq": "7"}},
		{"workflow_signal_run", "POST runs/r-1/signal", map[string]any{"run_id": "r-1", "step": "s", "signal_id": "g", "data": map[string]any{}}},
		{"workflow_impact", "POST impact", map[string]any{"source": source, "samples": map[string]any{"0": map[string]any{}}}},
		{"workflow_add_review", "POST reviews", map[string]any{"workflow": "inventory", "sha256": revSHA, "action": "request"}},
		{"workflow_decide_review", "POST reviews/decide", map[string]any{"workflow": "inventory", "sha256": revSHA, "decision": "approve"}},
		{"workflow_check_connection", "POST connections/check", map[string]any{"workflow": "inventory", "connection": "jira", "action": "a"}},
	}
	for _, status := range []int{http.StatusBadGateway, http.StatusGatewayTimeout, http.StatusInternalServerError, http.StatusRequestTimeout, http.StatusForbidden, http.StatusConflict, http.StatusTooManyRequests} {
		g := newGateway(t)
		for _, c := range cases {
			g.reply(c.route, status, map[string]any{"error": "conflict"})
		}
		for _, c := range cases {
			res, _ := run(t, c.tool, c.args)
			require.True(t, res.IsError, c.tool)
			unknown := status >= 500 || status == http.StatusRequestTimeout
			assert.Equal(t, unknown, strings.Contains(text(res), "outcome is unknown"), "%s %d: %s", c.tool, status, text(res))
		}
		calls, _, _ := g.snapshot()
		assert.Len(t, calls, len(cases), "status %d: every call is sent exactly once", status)
	}
}

// Answers are projected to their documented fields: inputs, mocks, outputs and provider answers never reach an agent.
func TestStudioAnswersCarryNoPayload(t *testing.T) {
	g := newGateway(t)
	g.reply("POST runs/r-1/recover", 200, map[string]any{"run_id": "r-1", "state": "running", "sha256": revSHA, "output": map[string]any{"secret": "private-value"}})
	g.reply("POST runs/r-1/signal", 200, map[string]any{"run_id": "r-1", "state": "waiting", "data": map[string]any{"x": "private-value"}})
	g.reply("POST impact", 200, map[string]any{
		"sha256": sum(source), "total": 2, "states": map[string]any{"completed": 1, "blocked": 1, "leak": "private-value"},
		"inputs": map[string]any{"0": "private-value"},
		"steps": []any{map[string]any{"step": "look", "use": "sensor.get", "visited": 2, "skipped": 0, "blocked": 1,
			"branches": map[string]any{"yes": 1, "no": 1, "values": "private-value"}, "arguments": map[string]any{"sid": "private-value"}}},
		"results": []any{map[string]any{"id": "0", "state": "completed", "output": "private-value"}, map[string]any{"id": "1", "state": "blocked", "step": "look", "reason": "no mock"}},
	})
	g.reply("POST operations", 200, map[string]any{"window": "24h", "as_of": "2026-12-12T00:00:00Z", "partial": true, "total": 5000,
		"states": map[string]any{"completed": 5000}, "runs": []any{map[string]any{"inputs": "private-value"}},
		"workflows": []any{map[string]any{"workflow": "inventory", "total": 5000, "states": map[string]any{"completed": 5000}, "last_run": "2026-12-11T23:59:00Z", "p50_ms": 12, "inputs": "private-value"}}})
	g.reply("POST reviews/search", 200, map[string]any{"partial": false, "source": "private-value",
		"events": []any{map[string]any{"id": "e-1", "at": "2026-12-12T00:00:00Z", "actor": "user:a", "action": "comment", "message": "looks fine", "policy": "private-value"}}})
	g.reply("POST connections/check", 200, map[string]any{"status": "denied", "response": "private-value", "headers": map[string]any{"authorization": "private-value"}})

	for _, c := range []struct {
		tool string
		args map[string]any
	}{
		{"workflow_recover_run", map[string]any{"run_id": "r-1", "step": "lookup", "expected_seq": "7"}},
		{"workflow_signal_run", map[string]any{"run_id": "r-1", "step": "s", "signal_id": "g", "data": map[string]any{}}},
		{"workflow_impact", map[string]any{"source": source, "samples": map[string]any{"0": map[string]any{}, "1": map[string]any{}}}},
		{"workflow_operations", map[string]any{}},
		{"workflow_list_reviews", map[string]any{"workflow": "inventory", "sha256": revSHA}},
		{"workflow_check_connection", map[string]any{"workflow": "inventory", "connection": "jira", "action": "a"}},
	} {
		res, _ := run(t, c.tool, c.args)
		require.False(t, res.IsError, "%s: %s", c.tool, text(res))
		assert.NotContains(t, text(res), "private-value", c.tool)
	}
	_, out := run(t, "workflow_impact", map[string]any{"source": source, "samples": map[string]any{"0": map[string]any{}}})
	assert.Equal(t, []any{map[string]any{"step": "look", "use": "sensor.get", "visited": float64(2), "skipped": float64(0), "blocked": float64(1),
		"branches": map[string]any{"yes": float64(1), "no": float64(1)}}}, out["steps"])
	assert.Equal(t, map[string]any{"completed": float64(1), "blocked": float64(1)}, out["states"])
	_, out = run(t, "workflow_operations", map[string]any{})
	assert.Equal(t, true, out["partial"])
	assert.Equal(t, []any{map[string]any{"workflow": "inventory", "total": float64(5000), "states": map[string]any{"completed": float64(5000)},
		"last_run": "2026-12-11T23:59:00Z", "p50_ms": float64(12)}}, out["workflows"])
	_, out = run(t, "workflow_check_connection", map[string]any{"workflow": "inventory", "connection": "jira", "action": "a"})
	assert.Equal(t, map[string]any{"status": "denied"}, out)
}

// An answer that does not confirm the call is refused rather than relayed as success.
func TestStudioUnverifiedAnswersAreRefused(t *testing.T) {
	g := newGateway(t)
	g.reply("POST runs/r-1/recover", 200, map[string]any{"run_id": "r-2", "state": "running"})
	g.reply("POST runs/r-1/signal", 200, map[string]any{})
	g.reply("POST impact", 200, map[string]any{"sha256": revSHA, "total": 1})
	g.reply("POST reviews", 200, map[string]any{"partial": false})
	g.reply("POST reviews/decide", 200, map[string]any{"partial": false})
	g.reply("POST connections/check", 200, map[string]any{"status": "maybe"})
	for _, c := range []struct {
		tool string
		args map[string]any
	}{
		{"workflow_recover_run", map[string]any{"run_id": "r-1", "step": "lookup", "expected_seq": "7"}},
		{"workflow_signal_run", map[string]any{"run_id": "r-1", "step": "s", "signal_id": "g", "data": map[string]any{}}},
		{"workflow_impact", map[string]any{"source": source, "samples": map[string]any{"0": map[string]any{}}}},
		{"workflow_add_review", map[string]any{"workflow": "inventory", "sha256": revSHA, "action": "request"}},
		{"workflow_decide_review", map[string]any{"workflow": "inventory", "sha256": revSHA, "decision": "approve"}},
		{"workflow_check_connection", map[string]any{"workflow": "inventory", "connection": "jira", "action": "a"}},
	} {
		res, _ := run(t, c.tool, c.args)
		assert.True(t, res.IsError, c.tool)
	}
	calls, _, _ := g.snapshot()
	assert.Equal(t, []string{
		"POST runs/r-1/recover", "POST runs/r-1/signal", "POST impact",
		"POST reviews", "POST reviews/decide", "POST connections/check",
	}, calls, "an unverified answer is never followed by a repeat")
}
