// Package largebody keeps large API responses from taking more memory than the
// server has.
//
// A decoded response takes many times its size: about 25 times for ordinary
// records, up to 60 for a list of very small objects. An instance serves 20
// calls at once in 4 GiB, so a few responses of tens of MiB decoded together
// took one down, and every other call on it. So no response larger than MaxBytes
// is decoded into records, and large ones are decoded one at a time, each once
// there is room for it. The one kind of body that may be far larger, a raw mail
// message, is read one at a time too.
package largebody

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"runtime/metrics"
	"sync"
	"testing"
	"time"
)

const (
	// MaxBytes is the largest API response decoded whole. Tools whose records can
	// be larger read them in part, or refuse them with a way to ask for less.
	MaxBytes = 16 << 20

	// SmallBytes and ModestBytes are for APIs whose answers are far below MaxBytes,
	// and MailBytes for a raw mail message.
	SmallBytes  = 1 << 20
	ModestBytes = 8 << 20
	MailBytes   = 160 << 20

	// fromBytes is the size from which responses are decoded one at a time.
	// Twenty smaller ones decoded together fit.
	fromBytes = 256 << 10

	// decodeFactor is how many times its size a response is expected to take
	// while it is decoded and turned into an answer.
	decodeFactor = 40

	// copyFactor is the same for content that is only copied: read, encoded in
	// base64, and written into an answer.
	copyFactor = 8

	// budget is how far the heap may grow for a large response to start being
	// decoded. The rest of a 4 GiB instance is for what the runtime needs besides
	// the heap, the calls that do not wait, and responses that take more than
	// expected. The image sets GOMEMLIMIT so that garbage does not fill it.
	budget = 5 << 29 // 2.5 GiB

	// sharedBytes is the largest limit up to which bodies are read side by side:
	// twenty of them fit.
	sharedBytes = 32 << 20

	// maxWait is how long a call waits for its turn and for room. A response of
	// MaxBytes takes about a second. Clients commonly give up on a call after a
	// minute, and have to get ErrBusy before that.
	maxWait = 30 * time.Second

	maxErrorText = 64 << 10

	// pollEvery is how often a call that waits looks for room, and collectEvery
	// the least time between two garbage collections to make some.
	pollEvery    = 100 * time.Millisecond
	collectEvery = 500 * time.Millisecond
)

// Limits are all the limits that a TooLargeError, or the SDK's
// ResponseTooLargeError, names on this server.
var Limits = []int64{SmallBytes, ModestBytes, MaxBytes, MailBytes}

// ErrBusy is returned when there was no room for a large response in time. The
// caller of a write must not read it as "nothing happened".
var ErrBusy = errors.New("the request was carried out, but the server is too busy with other large results to read its large answer")

// TooLargeError is returned for a response larger than the limit it was read
// with.
type TooLargeError struct{ Limit int64 }

func (e TooLargeError) Error() string {
	return fmt.Sprintf("the response is larger than the limit of %d MiB", e.Limit>>20)
}

// ReadAll reads r whole. It fails with a TooLargeError when r holds more than
// MaxBytes, and returns the first MaxBytes.
func ReadAll(r io.Reader) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, MaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxBytes {
		return raw[:MaxBytes], TooLargeError{Limit: MaxBytes}
	}
	return raw, nil
}

// ErrorText is the body of an API's error as it is quoted to the caller: at most
// 64 KiB of it.
func ErrorText(raw []byte) string {
	if len(raw) > maxErrorText {
		return string(bytes.TrimSpace(raw[:maxErrorText])) + "…"
	}
	return string(bytes.TrimSpace(raw))
}

// ReadUpTo reads r up to one byte past limit, so that the caller can tell a body
// of limit bytes from a larger one. When limit is above sharedBytes, one body at a
// time is read past MaxBytes, and until release is called. The others wait with
// that much of theirs: with more, what 20 of them hold would keep them all out.
func ReadUpTo(ctx context.Context, r io.Reader, limit int) (raw []byte, release func(), err error) {
	release = func() {}
	first := limit
	if limit > sharedBytes {
		first = MaxBytes
	}
	buf := bytes.Buffer{}
	if _, err := io.Copy(&buf, io.LimitReader(r, int64(first)+1)); err != nil {
		return nil, release, err
	}
	if buf.Len() <= first || first == limit {
		return buf.Bytes(), release, nil
	}
	if release, err = oversize.enter(ctx, uint64(limit)*copyFactor); err != nil {
		return nil, func() {}, err
	}
	if _, err := io.Copy(&buf, io.LimitReader(r, int64(limit)+1-int64(buf.Len()))); err != nil {
		release()
		return nil, func() {}, err
	}
	return buf.Bytes(), release, nil
}

// Unmarshal is json.Unmarshal of a response, once there is room for it. It fails
// with ErrBusy, and not with an error about the JSON, when there is none in time
// or ctx ends first.
func Unmarshal(ctx context.Context, raw []byte, out any) error {
	done, err := BeforeDecode(ctx, len(raw))
	if err != nil {
		return err
	}
	defer done()
	return json.Unmarshal(raw, out)
}

// BeforeDecode waits until a response of responseBytes can be decoded. The
// caller calls done once it is decoded. A small response never waits. It fails
// with ErrBusy when there is no room in time or ctx ends first. It has the form
// of the SDK's ClientOptions.BeforeDecode.
func BeforeDecode(ctx context.Context, responseBytes int) (done func(), err error) {
	return reserve(ctx, responseBytes, decodeFactor)
}

// BeforeEncode is BeforeDecode for content that is copied into an answer as it
// is, such as a file in base64.
func BeforeEncode(ctx context.Context, contentBytes int) (done func(), err error) {
	return reserve(ctx, contentBytes, copyFactor)
}

func reserve(ctx context.Context, n int, factor uint64) (func(), error) {
	if n < fromBytes {
		return func() {}, nil
	}
	return decoding.enter(ctx, uint64(n)*factor)
}

// gate lets one caller in at a time, once the heap has room for it. One that
// waits for room does not keep out others that need less.
type gate struct {
	slot    chan struct{}
	budget  uint64
	maxWait time.Duration
	heap    func() uint64
	collect func()
	// nextCollect is when the heap may be collected again. The holder of the
	// slot uses it.
	nextCollect time.Time
}

// Whoever enters both enters oversize first.
var (
	// decoding is held while a large response is decoded.
	decoding = newGate()
	// oversize is held while a body that ReadUpTo reads alone is in memory.
	oversize = newGate()
)

func newGate() *gate {
	return &gate{
		slot:    make(chan struct{}, 1),
		budget:  budget,
		maxWait: maxWait,
		heap:    heapBytes,
		collect: runtime.GC,
	}
}

// WaitLongerForTest raises how long calls wait for their turn and for room, for
// tests of the memory that calls take, which a slow machine must not fail. Call it
// from TestMain. It panics outside a test binary.
func WaitLongerForTest(d time.Duration) {
	if !testing.Testing() {
		panic("WaitLongerForTest called outside a test")
	}
	decoding.maxWait, oversize.maxWait = d, d
}

// NoRoomForTest leaves no room for large responses, and gives the calls that need
// some ErrBusy at once, until restore is called. It panics outside a test binary.
func NoRoomForTest() (restore func()) {
	if !testing.Testing() {
		panic("NoRoomForTest called outside a test")
	}
	previous := *decoding
	decoding.maxWait = time.Millisecond
	decoding.heap = func() uint64 { return previous.budget }
	return func() { *decoding = previous }
}

func (g *gate) enter(ctx context.Context, need uint64) (func(), error) {
	// Half the budget is enough for anyone, so that what is already held by
	// the calls that wait can never keep everyone out.
	need = min(need, g.budget/2)

	ctx, cancel := context.WithTimeoutCause(ctx, g.maxWait, ErrBusy)
	defer cancel()
	for {
		select {
		case g.slot <- struct{}{}:
		case <-ctx.Done():
			return nil, busy(ctx)
		}
		leave := sync.OnceFunc(func() { <-g.slot })
		if g.hasRoom(need) {
			return leave, nil
		}
		leave()
		select {
		case <-time.After(pollEvery):
		case <-ctx.Done():
			return nil, busy(ctx)
		}
	}
}

// busy is ErrBusy, with why ctx ended when it was not for the wait.
func busy(ctx context.Context) error {
	if cause := context.Cause(ctx); !errors.Is(cause, ErrBusy) {
		return fmt.Errorf("%w: %w", ErrBusy, cause)
	}
	return ErrBusy
}

// hasRoom is called by the holder of the slot.
func (g *gate) hasRoom(need uint64) bool {
	if g.heap()+need <= g.budget {
		return true
	}
	// What earlier callers decoded stays on the heap until their answers are
	// sent, and after that until it is collected. Collecting a large heap keeps
	// the only CPU busy, so it gets at most a fifth of the time.
	start := time.Now()
	if start.Before(g.nextCollect) {
		return false
	}
	g.collect()
	g.nextCollect = time.Now().Add(max(collectEvery, 4*time.Since(start)))
	return g.heap()+need <= g.budget
}

// heapBytes is the memory objects take on the heap, including those not yet
// collected.
func heapBytes() uint64 {
	sample := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
	metrics.Read(sample)
	return sample[0].Value.Uint64()
}
