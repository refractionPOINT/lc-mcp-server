package artifacts

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/refractionpoint/lc-mcp-go/internal/tools/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const artifactTestOID = "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee"

var fakeAPI *testutil.FakeAPI

func TestMain(m *testing.M) {
	api, stop := testutil.InstallFakeAPI()
	fakeAPI = api
	code := m.Run()
	stop()
	os.Exit(code)
}

// serveArtifact serves one artifact of size bytes, as a download of its own.
func serveArtifact(t *testing.T, size int) *atomic.Int64 {
	served := &atomic.Int64{}
	chunk := bytes.Repeat([]byte("a"), 1<<20)
	fakeAPI.Handle(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1/insight/"+artifactTestOID+"/artifacts/originals/") {
			_, _ = fmt.Fprintf(w, `{"export":%q}`, fakeAPI.Server.URL+"/download")
			return
		}
		assert.Equal(t, "/download", r.URL.Path)
		for left := size; left > 0; left -= len(chunk) {
			n, err := w.Write(chunk[:min(left, len(chunk))])
			served.Add(int64(n))
			if err != nil {
				return
			}
		}
	})
	return served
}

func getArtifact(ctx context.Context) (*mcp.CallToolResult, error) {
	return tools.CallTool(ctx, "get_artifact", map[string]interface{}{"artifact_id": "a-1"})
}

func TestGetArtifact(t *testing.T) {
	for _, size := range []int{0, 10, tools.MaxInlineDownloadBytes} {
		serveArtifact(t, size)
		answers, failed, _ := fakeAPI.CallAtOnce(t, artifactTestOID, 1, getArtifact)
		require.False(t, failed[0], answers[0])
		var out map[string]any
		require.NoError(t, json.Unmarshal([]byte(answers[0]), &out))
		assert.Equal(t, "a-1", out["artifact_id"])
		assert.Equal(t, float64(size), out["size"])
		data, err := io.ReadAll(base64.NewDecoder(base64.StdEncoding, strings.NewReader(out["data"].(string))))
		require.NoError(t, err)
		assert.Len(t, data, size)
	}
}

func TestGetArtifactMemory(t *testing.T) {
	for _, c := range []struct {
		size    int
		refused bool
	}{
		{200 << 20, true},
		{tools.MaxInlineDownloadBytes, false},
		{15 << 20, false},
	} {
		t.Run(fmt.Sprintf("%d MiB", c.size>>20), func(t *testing.T) {
			served := serveArtifact(t, c.size)
			answers, failed, peak := fakeAPI.CallAtOnce(t, artifactTestOID, testutil.CallsPerInstance, getArtifact)
			assert.Less(t, peak, uint64(testutil.InstanceBudget))
			for i, answer := range answers {
				require.Equal(t, c.refused, failed[i], answer[:min(len(answer), 300)])
				if c.refused {
					assert.Less(t, served.Load(), int64(testutil.CallsPerInstance*2*tools.MaxInlineDownloadBytes), "reading stops at the limit")
					assert.Contains(t, answer, "above the 25 MiB limit for inline retrieval")
					assert.Contains(t, answer, "get_url_only")
				}
			}
		})
	}
}
