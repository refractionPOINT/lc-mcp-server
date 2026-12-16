package largebody_test

import (
	"context"
	"net/http"
	"os"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/refractionpoint/lc-mcp-go/internal/auth"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/cloudsec"
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/forensics"
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/historical"
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/mailsec"
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/mitigation"
	"github.com/refractionpoint/lc-mcp-go/internal/tools/testutil"
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/workflows"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var fakeAPI *testutil.FakeAPI

func TestMain(m *testing.M) {
	tools.EnableWorkflowsForTest()
	api, stop := testutil.InstallFakeAPI()
	fakeAPI = api
	if auth.APIRoot() != api.Server.URL {
		panic("the tests would call " + auth.APIRoot())
	}
	code := m.Run()
	stop()
	os.Exit(code)
}

// Every client that decodes an API's answer takes its turn for a large one. 20
// answers of 1 MB that are dear to decode take over 1 GB decoded together, and
// about 300 MB one at a time.
func TestLargeAnswersAreDecodedOneAtATime(t *testing.T) {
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
			fakeAPI.Handle(t, func(w http.ResponseWriter, _ *http.Request) {
				testutil.WriteHugeRecordPage(w, "events", testutil.DenseRecord(size/2), size)
			})
			answers, failed, peak := fakeAPI.CallAtOnce(t, oid, testutil.CallsPerInstance, func(ctx context.Context) (*mcp.CallToolResult, error) {
				return tools.CallTool(ctx, tool, args)
			})
			for i, answer := range answers {
				require.False(t, failed[i], answer[:min(len(answer), 300)])
			}
			assert.Len(t, fakeAPI.Requests(), testutil.CallsPerInstance)
			assert.Less(t, peak, uint64(800<<20))
		})
	}
}
