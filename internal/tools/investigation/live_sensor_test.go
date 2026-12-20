package investigation_test

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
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
			_ = r.ParseForm()
			fmt.Fprintf(w, `{%q:%t}`, r.PostForm.Get("sids"), s.online)
		case r.Method == http.MethodGet:
			if s.lookup != nil {
				s.lookup(w, r)
				return
			}
			fmt.Fprintf(w, `{"info":{"sid":%q,"oid":%q}}`, path.Base(r.URL.Path), testOID)
		case r.Method == http.MethodPost:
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

// commands returns the commands the fake gateway was asked to send to a sensor.
func commands(sid string) []string {
	var sent []string
	for _, r := range fakeAPI.Requests() {
		if r.Method == http.MethodPost && strings.HasSuffix(r.Path, "/"+sid) {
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
	maps.Copy(all, args)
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

func shortWaits(t *testing.T, send, quick, scan time.Duration) {
	t.Cleanup(tools.SetSensorWaitsForTest(send, quick, scan))
}

func noListenerLeft(t *testing.T) {
	t.Helper()
	assert.Eventually(t, func() bool { return fakeStream.Listeners() == 0 }, 5*time.Second, 10*time.Millisecond,
		"the call left its connection to the live stream open")
}

// Every live sensor tool ends with a message that says the sensor did not respond, after the wait meant for it.
func TestSilentSensorEndsEveryLiveTool(t *testing.T) {
	const quick, scan = 400 * time.Millisecond, 700 * time.Millisecond
	shortWaits(t, time.Minute, quick, scan)
	fakeSensor{online: true}.install(t)
	rule := "rule r { condition: true }"
	dir := map[string]interface{}{"root_dir": "/tmp", "file_expression": "*"}
	cases := []struct {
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
	}
	// The group returns once its parallel subtests are done.
	t.Run("tools", func(t *testing.T) {
		for i, tc := range cases {
			t.Run(tc.tool, func(t *testing.T) {
				t.Parallel()
				sid := fmt.Sprintf("33333333-3333-4333-8333-%012d", i)
				args := map[string]interface{}{"sid": sid}
				maps.Copy(args, tc.args)
				text, isError := call(t, orgContext(t), tc.tool, args)
				assert.True(t, isError)
				assert.Contains(t, text, fmt.Sprintf("did not respond within %g seconds, although LimaCharlie still lists it as online", tc.wait.Seconds()))
				assert.Contains(t, text, "may still be running")
				assert.Contains(t, text, "What to try next")
				assert.Len(t, commands(sid), 1, "the command is sent once")
			})
		}
	})
	noListenerLeft(t)
}

// The longest wait, the status check after it and the work around them fit in Cloud Run's 600 seconds.
func TestLongestWaitEndsBeforeTheRequestLimit(t *testing.T) {
	assert.LessOrEqual(t, tools.SensorQuickWait(), tools.SensorScanWait())
	longest := tools.SensorSendWait() + tools.SensorScanWait() + tools.SensorStatusWait()
	assert.LessOrEqual(t, longest, 570*time.Second, "keep 30 seconds for the rest of the request")
}

func TestSilentSensorThatWentOffline(t *testing.T) {
	shortWaits(t, time.Minute, 300*time.Millisecond, time.Second)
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
		assert.Contains(t, text, "the sensor is offline and the command was refused", tool)
		assert.NotContains(t, text, "lc_error_code", tool)
	}
	text, isError := call(t, orgContext(t), "task_sensor", map[string]interface{}{"task": "os_version"})
	assert.True(t, isError)
	assert.Contains(t, text, "the sensor is offline and the command was refused", "without waiting for the answer")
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
		fmt.Fprint(w, `{"error":"unauthorized: missing permission sensor.get"}`)
	}
	answering.install(t)
	text, isError = call(t, orgContext(t), "task_sensor", map[string]interface{}{"task": "os_version", "is_sync": true})
	assert.False(t, isError, text)
	assert.Contains(t, text, "answer-from-sensor")
}

// Time spent before the command is accepted has its own limit, and the caller reads that nothing was sent. Nothing
// is sent after that either.
func TestHangingLookup(t *testing.T) {
	shortWaits(t, 300*time.Millisecond, time.Minute, time.Minute)
	release := make(chan struct{})
	freeLookup := sync.OnceFunc(func() { close(release) })
	t.Cleanup(freeLookup)
	fakeSensor{online: true, lookup: func(w http.ResponseWriter, _ *http.Request) {
		<-release
		fmt.Fprintf(w, `{"info":{"sid":%q,"oid":%q}}`, testSID, testOID)
	}}.install(t)
	text, isError := call(t, orgContext(t), "get_processes", nil)
	assert.True(t, isError)
	assert.Contains(t, text, "within 0.3 seconds, so the command was not sent")
	assert.NotContains(t, text, "did not respond")
	freeLookup()
	assert.Never(t, func() bool { return len(commands(testSID)) > 0 }, 300*time.Millisecond, 20*time.Millisecond)
	noListenerLeft(t)
}

// A send that the API does not confirm is not blamed on the sensor, and may have gone out.
func TestHangingSend(t *testing.T) {
	shortWaits(t, 3*time.Second, time.Minute, time.Minute)
	release := make(chan struct{})
	freeSend := sync.OnceFunc(func() { close(release) })
	t.Cleanup(freeSend)
	fakeSensor{online: true, task: func(w http.ResponseWriter, _ string) {
		<-release
		fmt.Fprint(w, `{}`)
	}}.install(t)
	text, isError := call(t, orgContext(t), "get_processes", nil)
	assert.True(t, isError)
	assert.Contains(t, text, "did not confirm within 3 seconds")
	assert.Contains(t, text, "may still reach it")
	freeSend()
	noListenerLeft(t)
}

// The caller's timeout_sec starts once the command is accepted: a slow lookup does not use it up.
func TestTimeoutStartsWhenTheCommandIsAccepted(t *testing.T) {
	fakeSensor{online: true,
		lookup: func(w http.ResponseWriter, _ *http.Request) {
			time.Sleep(1200 * time.Millisecond)
			fmt.Fprintf(w, `{"info":{"sid":%q,"oid":%q}}`, testSID, testOID)
		},
		task: func(w http.ResponseWriter, investigationID string) {
			fmt.Fprint(w, `{}`)
			fakeStream.Answer(investigationID, "OS_VERSION_REP", map[string]interface{}{"build": "answer-from-sensor"})
		},
	}.install(t)
	text, isError := call(t, orgContext(t), "task_sensor", map[string]interface{}{"task": "os_version", "is_sync": true, "timeout_sec": 1.0})
	assert.False(t, isError, text)
	assert.Contains(t, text, "answer-from-sensor")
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
	assert.Regexp(t, "stopped (waiting for|while the command was being sent to) the sensor", text)
	noListenerLeft(t)
}

// A send that may have reached the sensor is sent once and never reported as not sent: an agent told "not sent"
// would send it again, and could isolate a host or run a shell command twice.
func TestSendThatMayHaveArrived(t *testing.T) {
	gatewayTimeout := func(w http.ResponseWriter, _ string) {
		w.WriteHeader(http.StatusGatewayTimeout)
		fmt.Fprint(w, `upstream request timeout`)
	}
	failedDelivery := func(w http.ResponseWriter, _ string) {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"data":{},"error":"lc_error_code:TASK_SENDING_FAILED - context deadline exceeded","retry":true}`)
	}
	droppedConnection := func(w http.ResponseWriter, _ string) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}
	for name, answer := range map[string]func(http.ResponseWriter, string){
		"gateway timeout": gatewayTimeout, "failed delivery": failedDelivery, "dropped connection": droppedConnection,
	} {
		t.Run(name, func(t *testing.T) {
			shortWaits(t, time.Minute, 300*time.Millisecond, time.Second)
			fakeSensor{online: true, task: answer}.install(t)
			for _, args := range []map[string]interface{}{
				{"task": "os_isolate_network", "is_sync": true},
				{"task": "os_isolate_network"},
			} {
				text, isError := call(t, orgContext(t), "task_sensor", args)
				assert.True(t, isError)
				assert.Contains(t, text, "may have reached the sensor")
				assert.Contains(t, text, "check whether it ran")
				assert.NotContains(t, text, "not sent")
				assert.NotContains(t, text, "refused")
				assert.NotContains(t, text, "safe to try again")
				assert.NotContains(t, text, "failed to task")
				assert.Len(t, commands(testSID), 1, "sent once, never retried")
				fakeSensor{online: true, task: answer}.install(t) // clears the request log
			}
		})
	}
	noListenerLeft(t)
}

// After a send that may have reached the sensor, its answer is still awaited, and returned when it comes.
func TestAnswerAfterAnUncertainSend(t *testing.T) {
	fakeSensor{online: true, task: func(w http.ResponseWriter, investigationID string) {
		fakeStream.Answer(investigationID, "OS_VERSION_REP", map[string]interface{}{"build": "answer-from-sensor"})
		w.WriteHeader(http.StatusGatewayTimeout)
	}}.install(t)
	text, isError := call(t, orgContext(t), "get_os_version", nil)
	assert.False(t, isError, text)
	assert.Contains(t, text, "answer-from-sensor")
	assert.Len(t, commands(testSID), 1)
}

// A command refused before anything was sent says so, and is sent once.
func TestRefusedBeforeSending(t *testing.T) {
	for name, refusal := range map[string]struct {
		status int
		body   string
	}{
		"parsing":          {http.StatusBadRequest, `{"data":{},"error":"lc_error_code:TASK_PARSING_FAILED - lc_error_code:INVALID_REGISTRY_PATH","retry":false}`},
		"rate limit":       {http.StatusBadRequest, `{"data":{},"error":"lc_error_code:TASKS_RATE_LIMIT","retry":true}`},
		"permission":       {http.StatusUnauthorized, `{"error":"unauthorized: missing permission sensor.task"}`},
		"forbidden":        {http.StatusForbidden, `{"error":"forbidden"}`},
		"too many":         {http.StatusTooManyRequests, `{"error":"too many requests"}`},
		"401 from tasking": {http.StatusUnauthorized, `{"error":"lc_error_code:PERMISSION_DENIED"}`},
	} {
		t.Run(name, func(t *testing.T) {
			fakeSensor{online: true, task: func(w http.ResponseWriter, _ string) {
				w.WriteHeader(refusal.status)
				fmt.Fprint(w, refusal.body)
			}}.install(t)
			text, isError := call(t, orgContext(t), "task_sensor", map[string]interface{}{"task": "os_version", "is_sync": true})
			assert.True(t, isError)
			assert.Contains(t, text, "the command was refused and not sent")
			assert.NotContains(t, text, "did not respond")
			assert.Len(t, commands(testSID), 1)
		})
	}
}

// posts returns the commands sent to a sensor as the fake gateway received them.
func posts(sid string) []testutil.RecordedRequest {
	var sent []testutil.RecordedRequest
	for _, r := range fakeAPI.Requests() {
		if r.Method == http.MethodPost && strings.HasSuffix(r.Path, "/"+sid) {
			sent = append(sent, r)
		}
	}
	return sent
}

// A gateway 401 is answered before anything is forwarded, so the command is sent again once, with a fresh token
// and the same idempotency key. A second 401 is a refusal.
func TestResendAfterGateway401(t *testing.T) {
	t.Cleanup(tools.SetExtensionJWTRefreshForTest(func(*lc.Organization) string { return "fresh-token" }))
	for name, secondAnswer := range map[string]struct {
		status int
		text   string
	}{
		"accepted":      {http.StatusOK, ""},
		"refused again": {http.StatusUnauthorized, "the command was refused and not sent"},
	} {
		t.Run(name, func(t *testing.T) {
			var n atomic.Int32
			fakeSensor{online: true, task: func(w http.ResponseWriter, _ string) {
				if n.Add(1) == 1 {
					w.WriteHeader(http.StatusUnauthorized)
					fmt.Fprint(w, `{"error":"unauthorized: token expired"}`)
					return
				}
				w.WriteHeader(secondAnswer.status)
				fmt.Fprint(w, `{"error":"unauthorized"}`)
			}}.install(t)
			text, isError := call(t, orgContext(t), "task_sensor", map[string]interface{}{"task": "os_isolate_network"})
			if secondAnswer.text == "" {
				assert.False(t, isError, text)
			} else {
				assert.True(t, isError)
				assert.Contains(t, text, secondAnswer.text)
			}
			sent := posts(testSID)
			require.Len(t, sent, 2)
			assert.Equal(t, "Bearer fresh-token", sent[1].Header.Get("Authorization"))
			key := sent[0].Header.Get("x-idempotent-key")
			assert.NotEmpty(t, key)
			assert.Equal(t, key, sent[1].Header.Get("x-idempotent-key"))
		})
	}
}
