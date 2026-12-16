package testutil

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/refractionpoint/lc-mcp-go/internal/auth"
)

// CallsPerInstance is how many calls the hosted server's instances take at once.
const CallsPerInstance = 20

// InstanceBudget is how far the heap may grow when that many calls meet large
// responses: what it leaves of an instance's 4 GiB is for the garbage collector
// and everything else.
const InstanceBudget = 3 << 30

// SmallRecord is a record of the shape most APIs return: a response full of them
// takes about 25 times its size once decoded.
const SmallRecord = `{"routing":{"sid":"s","event_time":1700000000000,"hostname":"host-1"},"event":{"FILE_PATH":"C:\\x\\y.exe","n":{"a":1}}}`

// DenseRecord is a record of about size bytes of the shape that costs most to
// decode: about 60 times its size.
func DenseRecord(size int) string {
	return `{"event":{"list":[{"a":1}` + strings.Repeat(`,{"a":1}`, size/8-4) + `]}}`
}

// CallAtOnce runs call n times at once, each as its own request for organization
// oid, and returns the text and error flag of each answer, and how far the heap
// rose.
func (f *FakeAPI) CallAtOnce(t *testing.T, oid string, n int, call func(ctx context.Context) (*mcp.CallToolResult, error)) ([]string, []bool, uint64) {
	t.Helper()
	texts, failed := make([]string, n), make([]bool, n)
	peak := PeakHeapGrowth(func() {
		var wg sync.WaitGroup
		for i := range n {
			wg.Go(func() {
				res, err := call(f.Context(t, auth.AuthModeUIDOAuth, oid))
				if err != nil {
					t.Error(err)
					return
				}
				failed[i] = res.IsError
				for _, c := range res.Content {
					if tc, ok := c.(mcp.TextContent); ok {
						texts[i] += tc.Text
					}
				}
			})
		}
		wg.Wait()
	})
	t.Logf("%d calls at once: peak heap growth %d MB", n, peak>>20)
	return texts, failed, peak
}
