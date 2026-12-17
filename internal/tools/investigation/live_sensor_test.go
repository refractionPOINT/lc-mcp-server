package investigation_test

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/refractionpoint/lc-mcp-go/internal/auth"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/forensics"
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/investigation"
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/response"
	"github.com/refractionpoint/lc-mcp-go/internal/tools/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testOID = "11111111-1111-4111-8111-111111111111"
	testSID = "22222222-2222-4222-8222-222222222222"
)

var (
	fakeAPI    *testutil.FakeAPI
	fakeStream *testutil.FakeStream
)

func TestMain(m *testing.M) {
	os.Exit(func() int {
		dir, err := os.MkdirTemp("", "live-sensor")
		if err != nil {
			panic(err)
		}
		defer os.RemoveAll(dir)
		api, stopAPI := testutil.InstallFakeAPI()
		defer stopAPI()
		stream, stopStream, err := testutil.InstallFakeStream(dir)
		if err != nil {
			panic(err)
		}
		defer stopStream()
		fakeAPI, fakeStream = api, stream
		return m.Run()
	}())
}

// fakeSensor is how the sensor behind the fake gateway behaves.
type fakeSensor struct {
	online bool
	// lookup answers the read of the sensor's record; nil answers a normal one.
	lookup http.HandlerFunc
	// task answers a command; nil accepts it, and the sensor stays silent.
	task func(w http.ResponseWriter, investigationID string)
}

func (s fakeSensor) install(t *testing.T) {
	fakeAPI.Handle(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/online/"+testOID):
			fmt.Fprintf(w, `{%q:%t}`, testSID, s.online)
		case strings.HasSuffix(r.URL.Path, "/"+testSID) && r.Method == http.MethodGet:
			if s.lookup != nil {
				s.lookup(w, r)
				return
			}
			fmt.Fprintf(w, `{"info":{"sid":%q,"oid":%q}}`, testSID, testOID)
		case strings.HasSuffix(r.URL.Path, "/"+testSID) && r.Method == http.MethodPost:
			_ = r.ParseForm()
			if s.task != nil {
				s.task(w, r.PostForm.Get("investigation_id"))
				return
			}
			fmt.Fprint(w, `{}`)
		default:
			http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusNotFound)
		}
	})
}

// commands returns the commands the fake gateway was asked to send.
func commands() []string {
	var sent []string
	for _, r := range fakeAPI.Requests() {
		if r.Method == http.MethodPost && strings.HasSuffix(r.Path, "/"+testSID) {
			form, _ := url.ParseQuery(string(r.Body))
			sent = append(sent, form.Get("tasks"))
		}
	}
	return sent
}

func call(t *testing.T, ctx context.Context, tool string, args map[string]interface{}) (string, bool) {
	t.Helper()
	registration, ok := tools.GetTool(tool)
	require.True(t, ok, "tool %s is not registered", tool)
	all := map[string]interface{}{"sid": testSID}
	for k, v := range args {
		all[k] = v
	}
	result, err := registration.Handler(ctx, all)
	require.NoError(t, err)
	require.Len(t, result.Content, 1)
	text, ok := result.Content[0].(mcp.TextContent)
	require.True(t, ok)
	return text.Text, result.IsError
}

func orgContext(t *testing.T) context.Context {
	return fakeAPI.Context(t, auth.AuthModeNormal, testOID)
}

func shortWaits(t *testing.T, quick, scan time.Duration) {
	t.Cleanup(tools.SetSensorWaitsForTest(quick, scan))
}

func noListenerLeft(t *testing.T) {
	t.Helper()
	assert.Eventually(t, func() bool { return fakeStream.Listeners() == 0 }, 5*time.Second, 10*time.Millisecond,
		"the call left its connection to the live stream open")
}

// Every live sensor tool ends with a message that says the sensor did not respond, after the wait meant for it.
func TestSilentSensorEndsEveryLiveTool(t *testing.T) {
	const quick, scan = 400 * time.Millisecond, 700 * time.Millisecond
	rule := "rule r { condition: true }"
	dir := map[string]interface{}{"root_dir": "/tmp", "file_expression": "*"}
	for _, tc := range []struct {
		tool string
		args map[string]interface{}
		wait time.Duration
	}{
		{"get_processes", nil, quick},
		{"get_network_connections", nil, quick},
		{"get_os_version", nil, quick},
		{"get_process_modules", map[string]interface{}{"pid": 4.0}, quick},
		{"get_packages", nil, quick},
		{"get_services", nil, quick},
		{"get_autoruns", nil, quick},
		{"get_drivers", nil, quick},
		{"get_users", nil, quick},
		{"get_registry_keys", map[string]interface{}{"path": `hklm\software`}, quick},
		{"dir_list", dir, quick},
		{"dir_find_hash", map[string]interface{}{"root_dir": "/tmp", "file_expression": "*", "hashes": []interface{}{strings.Repeat("a", 64)}}, scan},
		{"get_process_strings", map[string]interface{}{"pid": 4.0}, scan},
		{"find_strings", map[string]interface{}{"strings": []interface{}{"x"}}, scan},
		{"yara_scan_process", map[string]interface{}{"rule": rule, "pid": 4.0}, scan},
		{"yara_scan_file", map[string]interface{}{"rule": rule, "file_path": "/tmp/a"}, scan},
		{"yara_scan_directory", map[string]interface{}{"rule": rule, "directory": "/tmp"}, scan},
		{"yara_scan_memory", map[string]interface{}{"rule": rule, "process_expression": "x"}, scan},
		// The caller's own timeout, past the cap. 1e300 overflows a duration.
		{"task_sensor", map[string]interface{}{"task": "os_version", "is_sync": true, "timeout_sec": 1e300}, scan},
		{"task_sensor", map[string]interface{}{"task": "os_version", "is_sync": true, "timeout_sec": 0.5}, 500 * time.Millisecond},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			shortWaits(t, quick, scan)
			fakeSensor{online: true}.install(t)
			start := time.Now()
			text, isError := call(t, orgContext(t), tc.tool, tc.args)
			assert.Less(t, time.Since(start), 5*time.Second)
			assert.True(t, isError)
			assert.Contains(t, text, fmt.Sprintf("did not respond within %g seconds, although it is online", tc.wait.Seconds()))
			assert.Contains(t, text, "may still be running")
			assert.Contains(t, text, "What to try next")
			assert.Len(t, commands(), 1, "the command is sent once")
			noListenerLeft(t)
		})
	}
}

// The longest wait, the status check after it and the work around them fit in Cloud Run's 600 seconds.
func TestLongestWaitEndsBeforeTheRequestLimit(t *testing.T) {
	assert.LessOrEqual(t, tools.SensorQuickWait(), tools.SensorScanWait())
	assert.LessOrEqual(t, tools.SensorScanWait(), 9*time.Minute)
}

func TestSilentSensorThatWentOffline(t *testing.T) {
	shortWaits(t, 300*time.Millisecond, time.Second)
	fakeSensor{online: false}.install(t)
	text, isError := call(t, orgContext(t), "get_processes", nil)
	assert.True(t, isError)
	assert.Contains(t, text, "did not respond within 0.3 seconds and is now offline")
	assert.Contains(t, text, "reliable_tasking")
}

// The tasking service refuses a command to an offline sensor at once. The caller reads that the sensor is offline,
// not the service's code.
func TestOfflineSensorIsSaidAtOnce(t *testing.T) {
	fakeSensor{task: func(w http.ResponseWriter, _ string) {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"data":{},"error":"lc_error_code:TASK_SENDING_FAILED - lc_error_code:SENSOR_NOT_CONNECTED","retry":false}`)
	}}.install(t)
	for tool, args := range map[string]map[string]interface{}{
		"get_processes": nil,
		"dir_list":      {"root_dir": "/tmp", "file_expression": "*"},
		"task_sensor":   {"task": "os_version", "is_sync": true},
	} {
		text, isError := call(t, orgContext(t), tool, args)
		assert.True(t, isError)
		assert.Contains(t, text, "the sensor is offline, so the command was not sent", tool)
		assert.NotContains(t, text, "lc_error_code", tool)
	}
}

func TestAnswerIsReturned(t *testing.T) {
	answering := fakeSensor{online: true, task: func(w http.ResponseWriter, investigationID string) {
		fmt.Fprint(w, `{}`)
		fakeStream.Answer(investigationID, "CLOUD_NOTIFICATION", nil)
		fakeStream.Answer(investigationID, "OS_VERSION_REP", map[string]interface{}{"build": "answer-from-sensor"})
	}}
	answering.install(t)
	text, isError := call(t, orgContext(t), "get_os_version", nil)
	assert.False(t, isError, text)
	assert.Contains(t, text, "answer-from-sensor")
	noListenerLeft(t)

	// A credential that can send commands but not read the sensor's record still gets its answer.
	answering.lookup = func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"error":"lc_error_code:UNAUTHORIZED - access to org requires sensor.get"}`)
	}
	answering.install(t)
	text, isError = call(t, orgContext(t), "task_sensor", map[string]interface{}{"task": "os_version", "is_sync": true})
	assert.False(t, isError, text)
	assert.Contains(t, text, "answer-from-sensor")
}

// A lookup that hangs counts against the same wait, and the command is not sent after the caller was answered.
func TestHangingLookupIsBoundedToo(t *testing.T) {
	shortWaits(t, 300*time.Millisecond, time.Second)
	release := make(chan struct{})
	fakeSensor{online: true, lookup: func(w http.ResponseWriter, _ *http.Request) {
		<-release
		fmt.Fprintf(w, `{"info":{"sid":%q,"oid":%q}}`, testSID, testOID)
	}}.install(t)
	start := time.Now()
	text, isError := call(t, orgContext(t), "get_processes", nil)
	assert.Less(t, time.Since(start), 5*time.Second)
	assert.True(t, isError)
	assert.Contains(t, text, "did not respond within 0.3 seconds")
	close(release)
	assert.Never(t, func() bool { return len(commands()) > 0 }, 300*time.Millisecond, 20*time.Millisecond)
}

// A caller that leaves frees the call and its connection at once.
func TestCallerLeavingEndsTheWait(t *testing.T) {
	ctx, cancel := context.WithCancel(orgContext(t))
	defer cancel()
	fakeSensor{online: true, task: func(w http.ResponseWriter, _ string) {
		fmt.Fprint(w, `{}`)
		cancel()
	}}.install(t)
	start := time.Now()
	text, isError := call(t, ctx, "get_processes", nil)
	assert.Less(t, time.Since(start), 5*time.Second)
	assert.True(t, isError)
	assert.Contains(t, text, "stopped waiting")
	noListenerLeft(t)
}
