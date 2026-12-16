package forensics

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

// One page of events can be any size. Decoded whole, one of 200 MB took more
// memory than an instance has.
func TestHistoricEventsMemoryOnOneHugePage(t *testing.T) {
	args := map[string]interface{}{"sid": eventsTestSID, "start": float64(1700000000), "end": float64(1700003600), "limit": float64(1e9)}
	call := func(ctx context.Context) (*mcp.CallToolResult, error) {
		return tools.CallTool(ctx, "get_historic_events", args)
	}
	for name, c := range map[string]struct {
		record string
		least  int
	}{
		"small records":    {testutil.SmallRecord, 5_000},
		"one that is huge": {testutil.DenseRecord(16 << 20), 0},
	} {
		for _, n := range []int{1, testutil.CallsPerInstance} {
			t.Run(name, func(t *testing.T) {
				fakeAPI.Handle(t, func(w http.ResponseWriter, _ *http.Request) {
					testutil.WriteHugeCompressedPage(w, "events", c.record, 200<<20)
				})
				answers, failed, peak := fakeAPI.CallAtOnce(t, eventsTestOID, n, call)
				assert.Less(t, peak, uint64(testutil.InstanceBudget))
				assert.Len(t, fakeAPI.Requests(), n, "each page is asked for once")
				for i, answer := range answers {
					require.False(t, failed[i], answer)
					var out struct {
						Events          []json.RawMessage `json:"events"`
						HasMore         bool              `json:"has_more"`
						Truncated       bool              `json:"truncated"`
						TruncatedReason string            `json:"truncated_reason"`
						Note            string            `json:"note"`
					}
					require.NoError(t, json.Unmarshal([]byte(answer), &out))
					assert.GreaterOrEqual(t, len(out.Events), c.least)
					assert.True(t, out.HasMore)
					assert.False(t, out.Truncated, "a deliberate cut is not a failed page")
					assert.Equal(t, tools.TruncatedMaxResultBytes, out.TruncatedReason)
					assert.Contains(t, out.Note, "narrow the time range")
					if c.least == 0 {
						assert.Contains(t, out.Note, "No rows are returned")
					}
				}
			})
		}
	}
}
