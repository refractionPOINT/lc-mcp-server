package largebody_test

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"os"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/refractionpoint/lc-mcp-go/internal/auth"
	"github.com/refractionpoint/lc-mcp-go/internal/largebody"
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

const (
	testOID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	testID  = "cccccccc-cccc-cccc-cccc-cccccccccccc"
)

// clientCalls has a tool for each client that decodes an API's answer.
var clientCalls = map[string]map[string]interface{}{
	// Through the SDK.
	"get_event_by_atom": {"sid": testID, "atom": testID},
	// Through this server's own clients.
	"expand_investigation":           {"investigation": map[string]interface{}{"name": "x"}},
	"cloudsec_list_inventory":        {},
	"cloudsec_create_compliance_run": {},
	"cloudsec_entity_search":         {"q": "host-1"},
	"cloudsec_code_provenance":       {},
	"cloudsec_code_images":           {},
	"mailsec_list_messages":          {},
	"workflow_list_monitors":         {},
	"mitigation_approve":             {"proposal_id": "p", "hash": "h", "digest": "d"},
}

// pageField is the array an API answers with, when it is not "events".
var pageField = map[string]string{"workflow_list_monitors": "items"}

func field(tool string) string {
	if f := pageField[tool]; f != "" {
		return f
	}
	return "events"
}

// Every client takes its turn for a large answer. 20 answers of 1 MB that are
// dear to decode take over 1 GB decoded together, and about 300 MB one at a time.
func TestLargeAnswersAreDecodedOneAtATime(t *testing.T) {
	const size = 1 << 20
	for tool, args := range clientCalls {
		t.Run(tool, func(t *testing.T) {
			fakeAPI.Handle(t, func(w http.ResponseWriter, _ *http.Request) {
				testutil.WriteHugeRecordPage(w, field(tool), testutil.DenseRecord(size/2), size)
			})
			answers, failed, peak := fakeAPI.CallAtOnce(t, testOID, testutil.CallsPerInstance, func(ctx context.Context) (*mcp.CallToolResult, error) {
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

// Every client refuses an answer over the limit, without asking for it again, and
// the caller is told that the request was carried out and how to get an answer. The
// log line has the client's limit, so a client with one that is not in
// largebody.Limits fails here.
func TestAnswersOverTheLimitAreRefusedWithANote(t *testing.T) {
	for tool, args := range clientCalls {
		t.Run(tool, func(t *testing.T) {
			fakeAPI.Handle(t, func(w http.ResponseWriter, _ *http.Request) {
				testutil.WriteHugeRecordPage(w, "events", testutil.SmallRecord, 2*largebody.MaxBytes)
			})
			logs := bytes.Buffer{}
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
			answers, failed, _ := fakeAPI.CallAtOnce(t, testOID, 1, func(ctx context.Context) (*mcp.CallToolResult, error) {
				return tools.CallTool(ctx, tool, args)
			})
			slog.SetDefault(previous)
			assert.Regexp(t, `msg="Tool answer limited" tool=`+tool+` outcome=refused limit=response_bytes limit_value=[1-9]`, logs.String())
			answer := answers[0][:min(len(answers[0]), 1000)]
			assert.True(t, failed[0], answer)
			assert.Contains(t, answer, "the response is larger than the limit of ")
			assert.Contains(t, answer, "The request was carried out, but its answer is too large to return.")
			assert.Len(t, fakeAPI.Requests(), 1)
		})
	}
}

// A refusal is told by its status, however long its body, and quoted in part.
func TestLongErrorIsStillAnError(t *testing.T) {
	for _, tool := range []string{"expand_investigation", "mailsec_list_messages", "mitigation_approve", "workflow_list_monitors",
		"cloudsec_entity_search", "cloudsec_create_compliance_run"} {
		t.Run(tool, func(t *testing.T) {
			fakeAPI.Handle(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusForbidden)
				testutil.WriteHugeRecordPage(w, "events", testutil.SmallRecord, 2*largebody.MaxBytes)
			})
			answers, failed, _ := fakeAPI.CallAtOnce(t, testOID, 1, func(ctx context.Context) (*mcp.CallToolResult, error) {
				return tools.CallTool(ctx, tool, clientCalls[tool])
			})
			answer := answers[0][:min(len(answers[0]), 300)]
			assert.True(t, failed[0], answer)
			assert.Contains(t, answer, "403")
			assert.NotContains(t, answers[0], "larger than the limit")
			assert.Less(t, len(answers[0]), 70<<10)
		})
	}
}
