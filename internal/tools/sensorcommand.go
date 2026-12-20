package tools

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
	"github.com/refractionpoint/lc-mcp-go/internal/auth"
)

// How long a live command may take.
//
// The hosted server runs on Cloud Run, which cuts a request at 600 seconds with a bare 504. The longest of these
// together (send, scan and status check) must end well before that, or the caller never reads why the call failed.
var (
	// sensorSendWait is for everything up to the command being accepted: the sensor lookup, the connection its
	// answer comes back on, and the send, which is never retried (SendSensorTask).
	sensorSendWait = time.Minute
	// sensorQuickWait is for the answer to a command that reads what the sensor has at hand: processes,
	// connections, services, a registry key, a directory listing. Answers take a few seconds, and 89 seconds at the
	// slowest seen.
	sensorQuickWait = 2 * time.Minute
	// sensorScanWait is for the answer to a command that reads through files or memory, and the most task_sensor
	// can wait. The slowest directory scan seen to succeed took 296 seconds.
	sensorScanWait = 8 * time.Minute
)

// sensorStatusWait bounds the look at the sensor's status after it did not answer.
const sensorStatusWait = 10 * time.Second

// SensorSendWait is the limit on everything before a command is accepted.
func SensorSendWait() time.Duration { return sensorSendWait }

// SensorStatusWait is the limit on the look at a sensor's status after it did not answer.
func SensorStatusWait() time.Duration { return sensorStatusWait }

// SensorQuickWait is the wait for a command that answers within seconds on a healthy sensor.
func SensorQuickWait() time.Duration { return sensorQuickWait }

// SensorScanWait is the wait for a command that reads through files or memory. It is also the longest wait any
// live command may ask for.
func SensorScanWait() time.Duration { return sensorScanWait }

// SetSensorWaitsForTest replaces the waits and returns a function restoring them. It panics outside a test binary.
func SetSensorWaitsForTest(send, quick, scan time.Duration) (restore func()) {
	if !testing.Testing() {
		panic("tools.SetSensorWaitsForTest called outside a test binary")
	}
	previousSend, previousQuick, previousScan := sensorSendWait, sensorQuickWait, sensorScanWait
	sensorSendWait, sensorQuickWait, sensorScanWait = send, quick, scan
	return func() { sensorSendWait, sensorQuickWait, sensorScanWait = previousSend, previousQuick, previousScan }
}

const (
	// sensorOfflineCode is the tasking service's code for a sensor that is not connected. It refuses the command at
	// once.
	sensorOfflineCode = "lc_error_code:SENSOR_NOT_CONNECTED"
	// missingSensorGet is the gateway's refusal to read a sensor's record. Sending a command takes another permission.
	missingSensorGet = "unauthorized: missing permission sensor.get"
)

// refusedBeforeSending are the codes of the gateway and the tasking service for a command refused before anything
// was sent to the sensor: it is malformed, over a limit, or for a sensor they do not know.
var refusedBeforeSending = []string{
	"INVALID_TASK_INPUT", "TASK_PARSING_FAILED", "TASKS_EMPTY", "TOO_MANY_TASKS", "TASKS_FORMAT_UNSUPPORTED",
	"TASKS_BAD_FORMAT", "TASKS_RATE_LIMIT", "OVER_HARD_QUOTA", "OVER_SOFT_QUOTA", "EXPIRY_REQUIRED", "SENSOR_NOT_FOUND",
	"OID_SID_MISMATCH", "MISSING_SENSOR_ID", "MISSING_ORG_ID", "sid not found in oid", "tasks required",
}

// maxTaskErrorBytes bounds the gateway's text quoted to the caller.
const maxTaskErrorBytes = 2 << 10

// errTaskOutcomeUnknown marks a send that may have reached the sensor. Telling the caller it was not sent would
// have it send the command again, and run something like an isolation or a shell command twice.
var errTaskOutcomeUnknown = errors.New("the command may have reached the sensor, and may run there. " +
	"Before sending it again, check whether it ran: its answer or receipt is an event of this sensor (get_historic_events). " +
	"Sending it again can run it twice")

var errSensorOffline = errors.New("the sensor is offline and the command was refused. Try again once it is back online " +
	"(wait_sensor_online), or use reliable_tasking, which delivers a command when the sensor comes back")

// SendSensorTask sends a command to a sensor once. When it fails, its error says whether the command was refused
// before anything was sent, or may have reached the sensor (errTaskOutcomeUnknown): only the first is safe to send
// again. The SDK's Sensor.Task retries a gateway timeout, a server error and a lost connection, which can each come
// after the command was sent, so it can neither send once nor say which happened.
//
// investigationID tags the sensor's answer; it may be empty.
func SendSensorTask(ctx context.Context, org *lc.Organization, sid, command, investigationID string) error {
	target := strings.TrimRight(auth.APIRoot(), "/") + "/v1/" + url.PathEscape(sid)
	form := url.Values{"tasks": {command}}
	if investigationID != "" {
		form.Set("investigation_id", investigationID)
	}
	body := form.Encode()
	// The gateway uses it as the message's ID, which the tasking service stamps on the task: a sensor runs a task
	// with a key it has seen once only. A resend below never reached the tasking service, but carries it all the same.
	key := uuid.New().String()
	jwt := org.GetCurrentJWT()
	if jwt == "" {
		jwt = refreshExtensionJWT(org)
	}
	for attempt := 0; ; attempt++ {
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(body))
		if err != nil {
			return fmt.Errorf("failed to build the request, so the command was not sent: %w", err)
		}
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Authorization", "Bearer "+jwt)
		r.Header.Set("User-Agent", "lc-mcp-server")
		r.Header.Set("x-idempotent-key", key)
		response, err := extensionHTTPClient.Do(r)
		if err != nil {
			return fmt.Errorf("%w (the connection failed: %v)", errTaskOutcomeUnknown, err)
		}
		raw, readErr := io.ReadAll(io.LimitReader(response.Body, maxTaskErrorBytes+1))
		response.Body.Close()
		status := response.StatusCode
		if status >= 200 && status <= 299 {
			return nil
		}
		if readErr != nil {
			return fmt.Errorf("%w (reading the answer failed: %v)", errTaskOutcomeUnknown, readErr)
		}
		// The gateway authenticates before it forwards anything.
		if attempt == 0 && resendAfter401(status, raw) {
			if fresh := refreshExtensionJWT(org); fresh != "" {
				jwt = fresh
				continue
			}
		}
		return taskRefusal(status, raw)
	}
}

// taskErrorText is the gateway's answer as the caller reads it: cut to maxTaskErrorBytes on a character boundary,
// and an HTML error page (from a front end) named rather than quoted.
func taskErrorText(status int, raw []byte) string {
	text := strings.TrimSpace(string(raw))
	if strings.HasPrefix(text, "<") {
		return fmt.Sprintf("an error page: %s", http.StatusText(status))
	}
	if len(text) > maxTaskErrorBytes {
		cut := maxTaskErrorBytes
		for cut > 0 && !utf8.RuneStart(text[cut]) {
			cut--
		}
		text = text[:cut] + "…"
	}
	return text
}

// taskRefusal is the error for a send the gateway answered with a status outside 2xx.
func taskRefusal(status int, raw []byte) error {
	text := taskErrorText(status, raw)
	switch {
	case strings.Contains(text, sensorOfflineCode):
		return errSensorOffline
	// The tasking service sets these only after the task was sealed and may have been written to the sensor; a
	// refusal code quoted inside one of them must not turn it into "not sent".
	case strings.Contains(text, "TASK_SENDING_FAILED") || strings.Contains(text, "TASK_DELIVERY_IN_PROGRESS"):
		return fmt.Errorf("%w (%d: %s)", errTaskOutcomeUnknown, status, text)
	// The gateway's own limit, applied before it forwards anything.
	case status == http.StatusTooManyRequests:
		return fmt.Errorf("the command was refused and not sent: too many requests. Try again in a minute (%s)", text)
	// Refused before forwarding: the credential.
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return fmt.Errorf("the command was refused and not sent (%d: %s)", status, text)
	case status >= 400 && status < 500:
		for _, code := range refusedBeforeSending {
			if strings.Contains(text, code) {
				return fmt.Errorf("the command was refused and not sent (%d: %s)", status, text)
			}
		}
	}
	// Anything else, a failed delivery (TASK_SENDING_FAILED) or a timeout among them, can come after the command
	// left for the sensor.
	return fmt.Errorf("%w (%d: %s)", errTaskOutcomeUnknown, status, text)
}

// RunSensorCommand sends one command to a sensor and returns its answer. It fails with an error written for the
// caller when the sensor is offline, or does not answer within wait of the command being accepted.
//
// The SDK's calls take no context, so they run on their own goroutine, which ends soon after this returns.
func RunSensorCommand(ctx context.Context, sid, command string, wait time.Duration) (interface{}, error) {
	org, err := GetOrganization(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get organization: %w", err)
	}

	// Read once: the goroutine below can outlive this call.
	sendWait := sensorSendWait
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c := &sensorCommand{accepted: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(c.done)
		defer func() {
			// Outside the request's goroutine, a panic would stop the server.
			if p := recover(); p != nil {
				c.err = fmt.Errorf("internal error while running the sensor command: %v", p)
			}
		}()
		c.answer, c.err = c.run(ctx, org, sid, command, sendWait+wait)
	}()

	sendTimer := time.NewTimer(sendWait)
	defer sendTimer.Stop()
	select {
	case <-c.done:
		return c.answer, c.err
	case <-c.accepted:
	case <-sendTimer.C:
		if c.giveUp() {
			return nil, fmt.Errorf("could not reach the LimaCharlie API and its live stream within %g seconds, so the command was not sent to the sensor. It is safe to try again", sendWait.Seconds())
		}
		return nil, fmt.Errorf("the LimaCharlie API did not confirm within %g seconds that it sent the command to the sensor. The command may still reach it, and sending it again can run it twice", sendWait.Seconds())
	case <-ctx.Done():
		if c.giveUp() {
			return nil, stoppedBeforeSend(ctx)
		}
		return nil, fmt.Errorf("stopped while the command was being sent to the sensor: %w. It may still run there", ctx.Err())
	}

	answerTimer := time.NewTimer(wait)
	defer answerTimer.Stop()
	select {
	case <-c.done:
		return c.answer, c.err
	case <-answerTimer.C:
		if c.sendErr != nil {
			return nil, fmt.Errorf("%w. No answer came within %g seconds", c.sendErr, wait.Seconds())
		}
		return nil, sensorSilentError(wait, sensorStatus(ctx, org, sid))
	case <-ctx.Done():
		return nil, stoppedWaiting(ctx)
	}
}

// sensorCommand is one command on its way to a sensor and back.
type sensorCommand struct {
	// claimed is set once, by run to send the command or by giveUp: a caller told that the command was not sent can
	// count on it.
	claimed  atomic.Bool
	accepted chan struct{} // closed once the command is accepted, or may have been
	// sendErr is set before accepted is closed when the send may have reached the sensor without the gateway saying
	// so. The answer is still awaited: it may come.
	sendErr error

	// Set before done is closed.
	answer interface{}
	err    error
	done   chan struct{}
}

// giveUp reports whether the command was not sent, and then keeps it from being sent.
func (c *sensorCommand) giveUp() bool { return c.claimed.CompareAndSwap(false, true) }

// run does the exchange. registerFor is how long the stream keeps the answer's place.
func (c *sensorCommand) run(ctx context.Context, org *lc.Organization, sid, command string, registerFor time.Duration) (interface{}, error) {
	// GetSensor always returns a non-nil Sensor and fetches its record inline, recording an unknown SID or an API
	// failure in LastError. Without the permission to read the record, the send decides.
	sensor := org.GetSensor(sid)
	if sensor.LastError != nil && !strings.Contains(sensor.LastError.Error(), missingSensorGet) {
		return nil, fmt.Errorf("failed to look up sensor %s: %w", sid, sensor.LastError)
	}
	if ctx.Err() != nil {
		return nil, stoppedBeforeSend(ctx)
	}

	// The answer is matched on the investigation ID. One stream and one ID for each command keep the answers of
	// concurrent calls apart. This is the SDK's Sensor.SimpleRequest, which does not say when the command is accepted.
	investigationID := uuid.New().String()
	stream, err := lc.NewSpout(org, "event", lc.WithInvestigationID(investigationID))
	if err != nil {
		return nil, fmt.Errorf("failed to open the live stream, so the command was not sent: %w", err)
	}
	if err := stream.Start(); err != nil {
		return nil, fmt.Errorf("failed to open the live stream, so the command was not sent: %w", err)
	}
	defer stream.Shutdown()
	answers := lc.NewFutureResults(100)
	defer answers.Close()
	trackingID := investigationID + "/" + uuid.New().String()
	stream.RegisterFutureResults(trackingID, answers, registerFor+time.Minute)
	// Ends the wait below when the caller is gone.
	defer context.AfterFunc(ctx, answers.Close)()

	if !c.claimed.CompareAndSwap(false, true) {
		return nil, stoppedBeforeSend(ctx)
	}
	if err := SendSensorTask(ctx, org, sensor.SID, command, trackingID); errors.Is(err, errTaskOutcomeUnknown) {
		c.sendErr = err
	} else if err != nil {
		return nil, err
	}
	close(c.accepted)

	for {
		message, ok := answers.Get()
		if !ok && ctx.Err() != nil {
			return nil, stoppedWaiting(ctx)
		}
		if !ok {
			return nil, errors.New("the live stream closed before the sensor answered. The command may still be running on it")
		}
		answer, ok := message.(map[string]interface{})
		if !ok {
			continue
		}
		// A CLOUD_NOTIFICATION is only the receipt for the command.
		if routing, _ := answer["routing"].(map[string]interface{}); routing["event_type"] == "CLOUD_NOTIFICATION" {
			continue
		}
		return answer, nil
	}
}

func stoppedBeforeSend(ctx context.Context) error {
	return fmt.Errorf("stopped before the command was sent to the sensor: %w", ctx.Err())
}

func stoppedWaiting(ctx context.Context) error {
	return fmt.Errorf("stopped waiting for the sensor: %w. The command may still be running on it", ctx.Err())
}

type sensorState int

const (
	sensorStateUnknown sensorState = iota
	sensorStateOnline
	sensorStateOffline
)

// sensorStatus reports whether the sensor is listed as online, or unknown when that cannot be read quickly.
func sensorStatus(ctx context.Context, org *lc.Organization, sid string) sensorState {
	status := make(chan sensorState, 1)
	go func() {
		defer func() {
			if recover() != nil {
				status <- sensorStateUnknown
			}
		}()
		online, err := org.ActiveSensors([]string{sid})
		switch {
		case err != nil:
			status <- sensorStateUnknown
		case online[sid]:
			status <- sensorStateOnline
		default:
			status <- sensorStateOffline
		}
	}()
	select {
	case s := <-status:
		return s
	case <-ctx.Done():
	case <-time.After(sensorStatusWait):
	}
	return sensorStateUnknown
}

func sensorSilentError(wait time.Duration, state sensorState) error {
	silent := fmt.Sprintf("the sensor did not respond within %g seconds", wait.Seconds())
	const late = "An answer that comes later is an event of this sensor: look for it with get_historic_events"
	if state == sensorStateOffline {
		return errors.New(silent + " and is now offline. The command may have reached it and may still run. " +
			"What to try next: try again once it is back online (wait_sensor_online), or use reliable_tasking, which delivers a command when the sensor comes back. " + late)
	}
	if state == sensorStateOnline {
		// The list can lag behind a host that lost its network.
		silent += ", although LimaCharlie still lists it as online"
	}
	return errors.New(silent + ". The command may still be running on it, and sending it again can run it twice. " +
		"What to try next: if the command covers a lot (a large directory, every process), ask for less at a time. " +
		"Otherwise check the sensor with is_online and try again in a few minutes. " + late)
}
