package core

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/hive"
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/schemas"
	"github.com/refractionpoint/lc-mcp-go/internal/tools/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	sensorsTestOID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	sensorsTestKey = "dddddddd-dddd-dddd-dddd-dddddddddddd"
)

var fakeAPI *testutil.FakeAPI

func TestMain(m *testing.M) {
	api, stop := testutil.InstallFakeAPI()
	fakeAPI = api
	code := m.Run()
	stop()
	os.Exit(code)
}

// sensorsAPI serves an organization's sensors, perPage a page, and counts the
// pages fetched. The last sensor of a page is also the first of the next.
type sensorsAPI struct {
	pages, perPage int
	gets           atomic.Int32
}

func sensorID(i int) string { return fmt.Sprintf("cccccccc-cccc-cccc-cccc-%012d", i) }

func (s *sensorsAPI) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1/hive/") {
			_, _ = fmt.Fprintf(w, `{"data":{"client_options":{"identity":{"installation_key":"%s"}}}}`, sensorsTestKey)
			return
		}
		s.gets.Add(1)
		page, _ := strconv.Atoi(r.URL.Query().Get("continuation_token"))
		sensors := []map[string]any{}
		for i := range s.perPage {
			n := page*s.perPage + i
			if i == 0 && page > 0 {
				n--
			}
			sensors = append(sensors, map[string]any{
				"sid": sensorID(n), "oid": sensorsTestOID, "iid": sensorsTestKey, "hostname": fmt.Sprintf("host-%d", n),
				"alive": "2026-01-02 03:04:05", "int_ip": "10.0.0.1", "ext_ip": "192.0.2.1", "plat": 0x10000000,
			})
		}
		token := ""
		if page+1 < s.pages {
			token = strconv.Itoa(page + 1)
		}
		assert.NoError(t, json.NewEncoder(w).Encode(map[string]any{
			"sensors": testutil.Compressed(sensors), "continuation_token": token,
		}))
	}
}

// The tools that list sensors read page after page until there are no more. An
// organization with hundreds of thousands of them took more memory than 20
// calls have.
func TestSensorListsStopAtTheResultSizeCap(t *testing.T) {
	for tool, args := range map[string]map[string]interface{}{
		"list_sensors":        {},
		"get_online_sensors":  {},
		"search_hosts":        {"hostname_expr": "host-*"},
		"list_with_platform":  {"platform": "windows"},
		"get_adapter_sensors": {"adapter_name": "a"},
	} {
		list := func(t *testing.T, api *sensorsAPI) (out struct {
			Sensors         []map[string]any `json:"sensors"`
			Count           int              `json:"count"`
			HasMore         bool             `json:"has_more"`
			TruncatedReason string           `json:"truncated_reason"`
			Note            string           `json:"note"`
		}, text string) {
			fakeAPI.Handle(t, api.handler(t))
			answers, failed, _ := fakeAPI.CallAtOnce(t, sensorsTestOID, 1, func(ctx context.Context) (*mcp.CallToolResult, error) {
				return tools.CallTool(ctx, tool, args)
			})
			require.False(t, failed[0], answers[0])
			require.NoError(t, json.Unmarshal([]byte(answers[0]), &out))
			assert.Len(t, out.Sensors, out.Count)
			return out, answers[0]
		}
		t.Run(tool, func(t *testing.T) {
			t.Run("every page of an ordinary list", func(t *testing.T) {
				api := &sensorsAPI{pages: 3, perPage: 10}
				out, _ := list(t, api)
				ids := map[any]bool{}
				for _, s := range out.Sensors {
					ids[s["sid"]] = true
				}
				// Two sensors are on two pages, and the two they displaced on none.
				assert.Len(t, ids, 28)
				assert.Equal(t, 28, out.Count, "a sensor on two pages is listed once")
				assert.False(t, out.HasMore)
				assert.Empty(t, out.Note)
			})
			t.Run("no sensors is an empty list", func(t *testing.T) {
				_, text := list(t, &sensorsAPI{pages: 1})
				assert.Contains(t, text, `"sensors":[]`)
			})
			t.Run("a very long one is cut, and says so", func(t *testing.T) {
				api := &sensorsAPI{pages: 1_000_000, perPage: 2_000}
				out, text := list(t, api)
				assert.Greater(t, out.Count, 30_000)
				assert.Less(t, len(text), tools.MaxSensorsBytes+(1<<20))
				assert.Less(t, int(api.gets.Load()), 100, "pages past the cap are not read")
				assert.True(t, out.HasMore)
				assert.Equal(t, tools.TruncatedMaxResultBytes, out.TruncatedReason)
				assert.Contains(t, out.Note, "there are more. To see the rest, ")
			})
		})
	}
}
