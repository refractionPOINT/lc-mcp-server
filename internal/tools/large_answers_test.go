package tools_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/refractionpoint/lc-mcp-go/internal/tools/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every client that decodes an API's answer takes its turn for a large one. 20
// answers of 1 MB that are dear to decode take over 1 GB decoded together, and
// about 300 MB one at a time.
func TestLargeAnswersAreDecodedOneAtATime(t *testing.T) {
	t.Setenv("LC_API_URL", "") // restored after the test
	api, stop := testutil.InstallFakeAPI()
	defer stop()

	const (
		oid  = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
		id   = "cccccccc-cccc-cccc-cccc-cccccccccccc"
		size = 1 << 20
	)
	for tool, args := range map[string]map[string]interface{}{
		// Through the SDK.
		"get_event_by_atom": {"sid": id, "atom": id},
		// Through this server's own clients.
		"expand_investigation":     {"investigation": map[string]interface{}{"name": "x"}},
		"cloudsec_list_inventory":  {},
		"cloudsec_entity_search":   {"q": "host-1"},
		"cloudsec_code_provenance": {},
		"cloudsec_code_images":     {},
		"mailsec_list_messages":    {},
		"workflow_list_monitors":   {},
		"mitigation_approve":       {"proposal_id": "p", "hash": "h", "digest": "d"},
	} {
		t.Run(tool, func(t *testing.T) {
			api.Handle(t, func(w http.ResponseWriter, _ *http.Request) {
				testutil.WriteHugeRecordPage(w, "events", testutil.DenseRecord(size/2), size)
			})
			answers, failed, peak := api.CallAtOnce(t, oid, testutil.CallsPerInstance, func(ctx context.Context) (*mcp.CallToolResult, error) {
				return tools.CallTool(ctx, tool, args)
			})
			for i, answer := range answers {
				require.False(t, failed[i], answer[:min(len(answer), 300)])
			}
			assert.Len(t, api.Requests(), testutil.CallsPerInstance)
			assert.Less(t, peak, uint64(800<<20))
		})
	}
}
