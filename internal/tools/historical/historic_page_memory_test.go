package historical

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/refractionpoint/lc-mcp-go/internal/tools/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// One page of detections can be any size. Decoded whole, one of 200 MB took more
// memory than an instance has.
func TestHistoricDetectionsMemoryOnOneHugePage(t *testing.T) {
	args := map[string]interface{}{"start": float64(1700000000), "end": float64(1700003600), "limit": float64(1e9)}
	call := func(ctx context.Context) (*mcp.CallToolResult, error) {
		return tools.CallTool(ctx, "get_historic_detections", args)
	}
	small := `{"cat":"c","detect":` + testutil.SmallRecord + `,"ts":1}`
	dense := func(size int) string { return `{"cat":"c","detect":` + testutil.DenseRecord(size) + `,"ts":1}` }
	for name, c := range map[string]struct {
		record string
		least  int
	}{
		"small records":           {small, 5_000},
		"1 MiB records":           {dense(1 << 20), 3},
		"one of the largest size": {dense(8<<20 - 1024), 1},
		"one larger than that":    {dense(16 << 20), 0},
	} {
		for _, n := range []int{1, testutil.CallsPerInstance} {
			t.Run(name, func(t *testing.T) {
				fakeAPI.Handle(t, func(w http.ResponseWriter, _ *http.Request) {
					testutil.WriteHugeRecordPage(w, "detects", c.record, 200<<20)
				})
				answers, failed, peak := fakeAPI.CallAtOnce(t, queryTestOID, n, call)
				assert.Less(t, peak, uint64(testutil.InstanceBudget))
				assert.Len(t, fakeAPI.Requests(), n, "each page is asked for once")
				for i, answer := range answers {
					require.False(t, failed[i], answer)
					var out struct {
						Detections      []json.RawMessage `json:"detections"`
						HasMore         bool              `json:"has_more"`
						TruncatedReason string            `json:"truncated_reason"`
						Note            string            `json:"note"`
					}
					require.NoError(t, json.Unmarshal([]byte(answer), &out))
					assert.GreaterOrEqual(t, len(out.Detections), c.least)
					assert.True(t, out.HasMore)
					assert.Equal(t, tools.TruncatedMaxResultBytes, out.TruncatedReason)
					assert.Contains(t, out.Note, "narrow the time range")
					if c.least == 0 {
						assert.Empty(t, out.Detections)
						assert.Contains(t, out.Note, "No rows are returned")
					}
				}
			})
		}
	}
}

// The answer of a route read whole is refused when it is too large, and large
// ones are decoded one at a time.
func TestExpandInvestigationMemory(t *testing.T) {
	call := func(ctx context.Context) (*mcp.CallToolResult, error) {
		return tools.CallTool(ctx, "expand_investigation", map[string]interface{}{"investigation": map[string]interface{}{"name": "x"}})
	}
	for name, c := range map[string]struct {
		size    int
		refused bool
	}{"200 MB": {200 << 20, true}, "14 MB": {14 << 20, false}} {
		t.Run(name, func(t *testing.T) {
			fakeAPI.Handle(t, func(w http.ResponseWriter, _ *http.Request) {
				testutil.WriteHugeRecordPage(w, "events", testutil.SmallRecord, c.size)
			})
			answers, failed, peak := fakeAPI.CallAtOnce(t, queryTestOID, testutil.CallsPerInstance, call)
			assert.Less(t, peak, uint64(testutil.InstanceBudget))
			for i, answer := range answers {
				require.Equal(t, c.refused, failed[i], answer[:min(len(answer), 300)])
				if c.refused {
					assert.Contains(t, answer, "larger than the limit of 16 MiB. The request was carried out, but its answer is too large to return.")
				}
			}
		})
	}
}
