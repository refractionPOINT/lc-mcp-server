package config

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/refractionpoint/lc-mcp-go/internal/tools/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const auditTestOID = "dddddddd-dddd-dddd-dddd-dddddddddddd"

func callAuditLogs(t *testing.T, args map[string]interface{}, n int) ([]map[string]any, uint64) {
	t.Helper()
	answers, failed, peak := fakeAPI.CallAtOnce(t, auditTestOID, n, func(ctx context.Context) (*mcp.CallToolResult, error) {
		return tools.CallTool(ctx, "list_audit_logs", args)
	})
	out := make([]map[string]any, n)
	for i, answer := range answers {
		require.False(t, failed[i], answer)
		require.NoError(t, json.Unmarshal([]byte(answer), &out[i]))
	}
	return out, peak
}

// auditPages serves pages of perPage entries of about size bytes.
func auditPages(t *testing.T, pages, perPage, size int) {
	fakeAPI.Handle(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v1/insight/"+auditTestOID+"/audit", r.URL.Path)
		n := 1
		if c := r.URL.Query().Get("cursor"); c != "-" {
			_, err := fmt.Sscanf(c, "p%d", &n)
			assert.NoError(t, err)
		}
		entries := []map[string]any{}
		for i := range perPage {
			entries = append(entries, map[string]any{"id": n*1000 + i, "msg": strings.Repeat("x", size)})
		}
		next := ""
		if n < pages {
			next = fmt.Sprintf("p%d", n+1)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"events": entries, "next_cursor": next})
	})
}

func TestListAuditLogsBounds(t *testing.T) {
	t.Run("an ordinary answer has every entry of every page", func(t *testing.T) {
		auditPages(t, 3, 600, 10)
		out, _ := callAuditLogs(t, map[string]interface{}{}, 1)
		assert.Equal(t, float64(1800), out[0]["count"])
		assert.Len(t, out[0]["events"], 1800)
		assert.Equal(t, float64(1000), out[0]["events"].([]any)[0].(map[string]any)["id"])
		assert.Len(t, out[0], 2, "only events and count")
	})
	t.Run("no entries is a list", func(t *testing.T) {
		auditPages(t, 1, 0, 0)
		out, _ := callAuditLogs(t, map[string]interface{}{}, 1)
		assert.Equal(t, map[string]any{"events": []any{}, "count": float64(0)}, out[0])
	})
	t.Run("the caller's limit adds nothing", func(t *testing.T) {
		auditPages(t, 3, 5, 10)
		out, _ := callAuditLogs(t, map[string]interface{}{"limit": float64(7)}, 1)
		assert.Equal(t, float64(7), out[0]["count"])
		assert.Len(t, out[0], 2)
		assert.Len(t, fakeAPI.Requests(), 2, "pages past the limit are not fetched")
	})
	t.Run("a huge window stops at the result size cap and says so", func(t *testing.T) {
		auditPages(t, 1000, 10, 100_000)
		out, _ := callAuditLogs(t, map[string]interface{}{"limit": float64(0)}, 1)
		assert.Equal(t, float64(tools.MaxResultBytes/100_000), out[0]["count"])
		assert.Equal(t, true, out[0]["has_more"])
		assert.Equal(t, tools.TruncatedMaxResultBytes, out[0]["truncated_reason"])
		assert.Contains(t, out[0]["note"], "filter by event_type or sid")
		assert.Len(t, fakeAPI.Requests(), tools.MaxResultBytes/100_000/10+1)
	})
	for name, record := range map[string]string{"small entries": testutil.SmallRecord, "1 MiB entries": testutil.DenseRecord(1 << 20)} {
		for _, n := range []int{1, testutil.CallsPerInstance} {
			t.Run(fmt.Sprintf("one page of 200 MB, %s, %d calls", name, n), func(t *testing.T) {
				fakeAPI.Handle(t, func(w http.ResponseWriter, _ *http.Request) {
					testutil.WriteHugeRecordPage(w, "events", record, 200<<20)
				})
				out, peak := callAuditLogs(t, map[string]interface{}{}, n)
				assert.Less(t, peak, uint64(testutil.InstanceBudget))
				for _, o := range out {
					assert.NotEmpty(t, o["events"])
					assert.Equal(t, tools.TruncatedMaxResultBytes, o["truncated_reason"])
				}
			})
		}
	}
}

// What was read before a page that did not end well is returned, with what became of the
// rest.
func TestListAuditLogsIncomplete(t *testing.T) {
	first := `{"events":[{"id":1,"time":1700000500000},{"id":2,"time":1700000600000}],"next_cursor":"p2"}`
	for name, c := range map[string]struct {
		answer           string
		timeLimit        bool
		failedWithoutAny string
	}{
		"it took too long": {`{"error":"timeout: audit query hard deadline reached"}`, true, "The search did not finish"},
		"it failed":        {`{"error":"something else"}`, false, `failed to get audit logs: api error: 400 Bad Request: {"error":"something else"}`},
	} {
		t.Run(name, func(t *testing.T) {
			rows := true
			fakeAPI.Handle(t, func(w http.ResponseWriter, r *http.Request) {
				if rows && r.URL.Query().Get("cursor") == "-" {
					_, _ = w.Write([]byte(first))
					return
				}
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(c.answer))
			})
			args := map[string]interface{}{"start": float64(1700000000), "end": float64(1700090000)}
			out, _ := callAuditLogs(t, args, 1)
			assert.Equal(t, float64(2), out[0]["count"])
			if c.timeLimit {
				assert.Equal(t, true, out[0]["has_more"])
				assert.Equal(t, tools.TruncatedTimeLimit, out[0]["truncated_reason"])
				assert.Contains(t, out[0]["note"], "All it had found by then is returned (2 audit logs)")
				assert.Contains(t, out[0]["note"], "It goes forward in time from the start of the range, and had got to about 2023-11-14T22:23:20Z (1700000600).")
				assert.Contains(t, out[0]["note"], "search with start 1700000300 and end 1700009270 ")
				assert.NotContains(t, out[0], "truncated")
			} else {
				assert.Equal(t, true, out[0]["truncated"])
				assert.Contains(t, out[0]["error"], "something else")
				assert.NotContains(t, out[0], "truncated_reason")
			}

			rows = false
			answers, failed, _ := fakeAPI.CallAtOnce(t, auditTestOID, 1, func(ctx context.Context) (*mcp.CallToolResult, error) {
				return tools.CallTool(ctx, "list_audit_logs", args)
			})
			assert.True(t, failed[0])
			assert.Contains(t, answers[0], c.failedWithoutAny)
		})
	}
}

// A tool that returns an answer as the API sent it, read whole by the SDK as most
// are.
func TestToolsThatReadWholeAnswersMemory(t *testing.T) {
	call := func(ctx context.Context) (*mcp.CallToolResult, error) {
		return tools.CallTool(ctx, "extension_request", map[string]interface{}{
			"extension_name": "ext-x", "action": "a", "data": map[string]interface{}{},
		})
	}
	for name, c := range map[string]struct {
		record  string
		size    int
		refused bool
	}{
		"200 MB is refused":            {testutil.SmallRecord, 200 << 20, true},
		"14 MB of small records":       {testutil.SmallRecord, 14 << 20, false},
		"14 MB that is dear to decode": {testutil.DenseRecord(1 << 20), 14 << 20, false},
		"800 KB":                       {testutil.SmallRecord, 800 << 10, false},
	} {
		t.Run(name, func(t *testing.T) {
			fakeAPI.Handle(t, func(w http.ResponseWriter, _ *http.Request) {
				testutil.WriteHugeRecordPage(w, "data", c.record, c.size)
			})
			answers, failed, peak := fakeAPI.CallAtOnce(t, auditTestOID, testutil.CallsPerInstance, call)
			assert.Less(t, peak, uint64(testutil.InstanceBudget))
			for i, answer := range answers {
				require.Equal(t, c.refused, failed[i], answer[:min(len(answer), 300)])
				if c.refused {
					assert.Equal(t, 1, strings.Count(answer, "ask for less: narrow the filters"), answer)
				}
			}
		})
	}
}
