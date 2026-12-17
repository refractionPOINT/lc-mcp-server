package tools

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
)

// How long a live command waits for the sensor, from the sensor lookup to its answer.
//
// The hosted server runs on Cloud Run, which cuts a request at 600 seconds with a bare 504. Every wait must end
// well before that, or the caller never reads why the call failed.
var (
	// sensorQuickWait is for commands that read what the sensor has at hand: processes, connections, services,
	// a registry key, a directory listing. Answers take a few seconds, and 89 seconds at the slowest seen.
	sensorQuickWait = 2 * time.Minute
	// sensorScanWait is for commands that read through files or memory, and the most task_sensor can wait. The
	// slowest directory scan seen to succeed took 296 seconds.
	sensorScanWait = 8 * time.Minute
	// sensorOnlineCheckWait bounds the look at the sensor's status after it did not answer.
	sensorOnlineCheckWait = 10 * time.Second
)

// SensorQuickWait is the wait for a command that answers within seconds on a healthy sensor.
func SensorQuickWait() time.Duration { return sensorQuickWait }

// SensorScanWait is the wait for a command that reads through files or memory. It is also the longest wait any
// live command may ask for.
func SensorScanWait() time.Duration { return sensorScanWait }

// SetSensorWaitsForTest replaces the waits and returns a function restoring them. It panics outside a test binary.
func SetSensorWaitsForTest(quick, scan time.Duration) (restore func()) {
	if !testing.Testing() {
		panic("tools.SetSensorWaitsForTest called outside a test binary")
	}
	previousQuick, previousScan := sensorQuickWait, sensorScanWait
	sensorQuickWait, sensorScanWait = quick, scan
	return func() { sensorQuickWait, sensorScanWait = previousQuick, previousScan }
}

// sensorOfflineCode is the tasking service's code for a sensor that is not connected. It refuses the command at
// once, without sending it.
const sensorOfflineCode = "lc_error_code:SENSOR_NOT_CONNECTED"

// permissionRefusedCode is the gateway's code for a credential that lacks a permission.
const permissionRefusedCode = "lc_error_code:UNAUTHORIZED"

var errSensorOffline = errors.New("the sensor is offline, so the command was not sent. " +
	"Try again once it is back online (wait_sensor_online), or use reliable_tasking, which delivers a command when the sensor comes back")

// RunSensorCommand sends one command to a sensor and returns its answer, or an error written for the caller when
// the sensor is offline or does not answer within wait.
//
// wait covers the whole exchange. The SDK's own timeout starts only once the command is sent, and its calls take
// no context, so they run on their own goroutine. A call that ends early closes the connection they listen on.
func RunSensorCommand(ctx context.Context, sid, command string, wait time.Duration) (interface{}, error) {
	org, err := GetOrganization(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get organization: %w", err)
	}
	// Interactive mode needs an investigation ID: the answer is matched on it. A new one for each command, on an
	// Organization that is not shared, keeps the answers of concurrent calls apart.
	org = org.WithInvestigationID(uuid.New().String())

	waitCtx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()

	type answer struct {
		response interface{}
		err      error
	}
	answered := make(chan answer, 1)
	go func() {
		defer org.Close()
		response, err := requestSensor(waitCtx, org, sid, command, wait)
		answered <- answer{response, err}
	}()

	select {
	case a := <-answered:
		return a.response, a.err
	case <-waitCtx.Done():
	}
	go org.Close() // Can block while the SDK is still connecting.
	if ctx.Err() != nil {
		return nil, fmt.Errorf("stopped waiting for the sensor: %w. The command may still be running on it", ctx.Err())
	}
	return nil, sensorSilentError(wait, sensorStatus(ctx, sid))
}

func requestSensor(ctx context.Context, org *lc.Organization, sid, command string, wait time.Duration) (interface{}, error) {
	// GetSensor always returns a non-nil Sensor and fetches its record inline, recording an unknown SID or an API
	// failure in LastError.
	sensor := org.GetSensor(sid)
	// Reading the record takes a permission that sending a command does not. Without it, the send decides.
	if sensor.LastError != nil && !strings.Contains(sensor.LastError.Error(), permissionRefusedCode) {
		return nil, fmt.Errorf("failed to look up sensor %s: %w", sid, sensor.LastError)
	}
	if err := ctx.Err(); err != nil {
		return nil, err // The caller was already told: do not send the command after that.
	}
	response, err := sensor.SimpleRequest(command, lc.SimpleRequestOptions{Timeout: wait})
	if err != nil && strings.Contains(err.Error(), sensorOfflineCode) {
		return nil, errSensorOffline
	}
	return response, err
}

type sensorState int

const (
	sensorStateUnknown sensorState = iota
	sensorStateOnline
	sensorStateOffline
)

// sensorStatus reports whether the sensor is connected now, or unknown when that cannot be read quickly.
func sensorStatus(ctx context.Context, sid string) sensorState {
	org, err := GetOrganization(ctx)
	if err != nil {
		return sensorStateUnknown
	}
	status := make(chan sensorState, 1)
	go func() {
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
	case <-time.After(sensorOnlineCheckWait):
	}
	return sensorStateUnknown
}

func sensorSilentError(wait time.Duration, state sensorState) error {
	silent := fmt.Sprintf("the sensor did not respond within %g seconds", wait.Seconds())
	if state == sensorStateOffline {
		return errors.New(silent + " and is now offline. The command may have reached it and may still run. " +
			"Try again once it is back online (wait_sensor_online), or use reliable_tasking, which delivers a command when the sensor comes back")
	}
	if state == sensorStateOnline {
		silent += ", although it is online"
	}
	return errors.New(silent + ". The command may still be running on it, and sending it again can run it twice. " +
		"What to try next: check that the sensor answers (get_os_version), then ask for less at a time, such as a smaller directory, " +
		"a lower depth or a single process. An answer that comes later is an event of this sensor: look for it with get_historic_events")
}
