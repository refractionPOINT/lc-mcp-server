package tools

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
)

// How long a live command may take.
//
// The hosted server runs on Cloud Run, which cuts a request at 600 seconds with a bare 504. The longest of these
// together (send, scan and status check) must end well before that, or the caller never reads why the call failed.
var (
	// sensorSendWait is for everything up to the command being accepted: the sensor lookup, the connection its
	// answer comes back on, and the send. It leaves the SDK room for its retries of a rate limit (40 seconds).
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

// SensorTaskError is the error for the caller when sending a command to a sensor failed with err.
func SensorTaskError(err error) error {
	if strings.Contains(err.Error(), sensorOfflineCode) {
		return errors.New("the sensor is offline and the command was refused. Try again once it is back online " +
			"(wait_sensor_online), or use reliable_tasking, which delivers a command when the sensor comes back")
	}
	return fmt.Errorf("failed to send the command: %w", err)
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
		c.answer, c.err = c.run(ctx, org, sid, command, wait)
	}()

	sendTimer := time.NewTimer(sensorSendWait)
	defer sendTimer.Stop()
	select {
	case <-c.done:
		return c.answer, c.err
	case <-c.accepted:
	case <-sendTimer.C:
		if c.giveUp() {
			return nil, fmt.Errorf("could not reach the LimaCharlie API and its live stream within %g seconds, so the command was not sent to the sensor. It is safe to try again", sensorSendWait.Seconds())
		}
		return nil, fmt.Errorf("the LimaCharlie API did not confirm within %g seconds that it sent the command to the sensor. The command may still reach it, and sending it again can run it twice", sensorSendWait.Seconds())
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
	accepted chan struct{} // closed once the command is accepted

	// Set before done is closed.
	answer interface{}
	err    error
	done   chan struct{}
}

// giveUp reports whether the command was not sent, and then keeps it from being sent.
func (c *sensorCommand) giveUp() bool { return c.claimed.CompareAndSwap(false, true) }

func (c *sensorCommand) run(ctx context.Context, org *lc.Organization, sid, command string, wait time.Duration) (interface{}, error) {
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
	stream.RegisterFutureResults(trackingID, answers, sensorSendWait+wait+time.Minute)
	// Ends the wait below when the caller is gone.
	defer context.AfterFunc(ctx, answers.Close)()

	if !c.claimed.CompareAndSwap(false, true) {
		return nil, stoppedBeforeSend(ctx)
	}
	if err := sensor.Task(command, lc.TaskingOptions{InvestigationID: trackingID}); err != nil {
		return nil, SensorTaskError(err)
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
