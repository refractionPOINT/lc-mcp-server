package largebody

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testGate(heap func() uint64, collect func()) *gate {
	return &gate{slot: make(chan struct{}, 1), budget: 1000, maxWait: 5 * time.Second, heap: heap, collect: collect}
}

func TestGateLetsOneInAtATime(t *testing.T) {
	g := testGate(func() uint64 { return 0 }, func() {})
	leave, err := g.enter(context.Background(), 10)
	require.NoError(t, err)

	entered := make(chan func(), 1)
	go func() {
		l, err := g.enter(context.Background(), 10)
		if err == nil {
			entered <- l
		}
	}()
	select {
	case <-entered:
		t.Fatal("two callers are in")
	case <-time.After(50 * time.Millisecond):
	}
	leave()
	leave() // a second call does not let anyone else in
	var second func()
	select {
	case second = <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the next caller was not let in")
	}
	g.maxWait = time.Millisecond
	_, err = g.enter(context.Background(), 10)
	require.ErrorIs(t, err, ErrBusy)
	second()
}

func TestGateWaitsForRoom(t *testing.T) {
	t.Run("garbage is collected first", func(t *testing.T) {
		heap, collected := uint64(900), 0
		g := testGate(func() uint64 { return heap }, func() { collected++; heap = 100 })
		leave, err := g.enter(context.Background(), 200)
		require.NoError(t, err)
		leave()
		require.Equal(t, 1, collected)
		leave, err = g.enter(context.Background(), 200)
		require.NoError(t, err)
		leave()
		require.Equal(t, 1, collected, "with room, nothing is collected")
	})
	t.Run("then it waits for what other calls hold", func(t *testing.T) {
		heap := atomic.Uint64{}
		heap.Store(900)
		g := testGate(heap.Load, func() {})
		time.AfterFunc(150*time.Millisecond, func() { heap.Store(0) })
		start := time.Now()
		leave, err := g.enter(context.Background(), 200)
		require.NoError(t, err)
		leave()
		require.GreaterOrEqual(t, time.Since(start), 150*time.Millisecond)
	})
	t.Run("no room in time is an error, and leaves the gate open", func(t *testing.T) {
		heap := uint64(900)
		g := testGate(func() uint64 { return heap }, func() {})
		g.maxWait = 20 * time.Millisecond
		_, err := g.enter(context.Background(), 200)
		require.ErrorIs(t, err, ErrBusy)
		heap = 0
		leave, err := g.enter(context.Background(), 200)
		require.NoError(t, err)
		leave()
	})
	t.Run("a caller that goes away stops waiting", func(t *testing.T) {
		g := testGate(func() uint64 { return 900 }, func() {})
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(20*time.Millisecond, cancel)
		_, err := g.enter(ctx, 200)
		require.ErrorIs(t, err, context.Canceled)
		require.ErrorIs(t, err, ErrBusy, "the request was still carried out")
	})
	t.Run("what needs less gets in meanwhile", func(t *testing.T) {
		g := testGate(func() uint64 { return 700 }, func() {})
		ctx, cancel := context.WithCancel(context.Background())
		large := make(chan error, 1)
		go func() {
			_, err := g.enter(ctx, 500)
			large <- err
		}()
		for range 5 {
			time.Sleep(pollEvery / 5)
			small, stop := context.WithTimeout(context.Background(), time.Second)
			leave, err := g.enter(small, 100)
			stop()
			require.NoError(t, err)
			leave()
		}
		cancel()
		require.ErrorIs(t, <-large, context.Canceled)
	})
	t.Run("a heap that stays full is not collected over and over", func(t *testing.T) {
		collected := atomic.Int32{}
		g := testGate(func() uint64 { return 900 }, func() { collected.Add(1) })
		g.maxWait = collectEvery * 3 / 2
		wg := sync.WaitGroup{}
		for range 20 {
			wg.Go(func() {
				_, err := g.enter(context.Background(), 200)
				assert.ErrorIs(t, err, ErrBusy)
			})
		}
		wg.Wait()
		require.LessOrEqual(t, collected.Load(), int32(2))
		require.Positive(t, collected.Load())
	})
	t.Run("what needs more than there can ever be still gets in", func(t *testing.T) {
		g := testGate(func() uint64 { return 400 }, func() {})
		leave, err := g.enter(context.Background(), 1<<40)
		require.NoError(t, err)
		leave()
	})
}

func TestReadUpTo(t *testing.T) {
	read := func(size, limit int) (int, func(), error) {
		raw, release, err := ReadUpTo(context.Background(), bytes.NewReader(make([]byte, size)), limit)
		return len(raw), release, err
	}
	for _, c := range []struct{ size, limit, want int }{
		{0, 10, 0}, {10, 10, 10}, {11, 10, 11}, {1000, 10, 11},
		{MaxBytes, MaxBytes, MaxBytes}, {MaxBytes + 5, MaxBytes, MaxBytes + 1},
		{sharedBytes + 5, sharedBytes, sharedBytes + 1},
		{sharedBytes + 5, sharedBytes * 2, sharedBytes + 5}, {sharedBytes * 3, sharedBytes * 2, sharedBytes*2 + 1},
	} {
		n, release, err := read(c.size, c.limit)
		require.NoError(t, err)
		release()
		require.Equal(t, c.want, n, "%+v", c)
	}

	t.Run("with a limit above sharedBytes, one larger than MaxBytes at a time", func(t *testing.T) {
		previous := oversize
		oversize = newGate()
		oversize.maxWait = 20 * time.Millisecond
		defer func() { oversize = previous }()

		_, release, err := read(sharedBytes+5, sharedBytes*2)
		require.NoError(t, err)
		_, _, err = read(sharedBytes+5, sharedBytes*2)
		require.ErrorIs(t, err, ErrBusy)
		_, _, err = read(MaxBytes, sharedBytes*2)
		require.NoError(t, err, "one that is not does not wait")
		release()
		_, release, err = read(sharedBytes+5, sharedBytes*2)
		require.NoError(t, err)
		release()
	})

	t.Run("the ones that wait leave room for the one that reads", func(t *testing.T) {
		previous := oversize
		oversize = newGate() // with the wait of production
		defer func() { oversize = previous }()
		oversize.slot <- struct{}{} // until all of them wait
		wg, waiting := sync.WaitGroup{}, sync.WaitGroup{}
		for range 20 {
			waiting.Add(1)
			wg.Go(func() {
				body := &zeroReader{n: 40 << 20, passed: sync.OnceFunc(waiting.Done)}
				raw, release, err := ReadUpTo(context.Background(), body, 160<<20)
				if assert.NoError(t, err) {
					assert.Len(t, raw, 40<<20)
				}
				release()
			})
		}
		waiting.Wait()
		time.Sleep(200 * time.Millisecond) // what they read before they wait, they have read
		<-oversize.slot
		wg.Wait()
	})

	t.Run("a failed read lets the next one in", func(t *testing.T) {
		broken := iotest.ErrReader(errors.New("cut"))
		_, _, err := ReadUpTo(context.Background(), broken, 10)
		require.ErrorContains(t, err, "cut")
		_, _, err = ReadUpTo(context.Background(), &cutReader{n: sharedBytes + 100}, sharedBytes*2)
		require.ErrorContains(t, err, "cut")
		require.Empty(t, oversize.slot)
	})
}

// zeroReader reads as 40 MiB of zero bytes, n of them left. It calls passed when
// more than MaxBytes are read.
type zeroReader struct {
	n      int
	passed func()
}

func (r *zeroReader) Read(p []byte) (int, error) {
	if r.n == 0 {
		return 0, io.EOF
	}
	n := min(len(p), r.n)
	r.n -= n
	if 40<<20-r.n > MaxBytes {
		r.passed()
	}
	return n, nil
}

// cutReader fails after n bytes.
type cutReader struct{ n int }

func (r *cutReader) Read(p []byte) (int, error) {
	if r.n == 0 {
		return 0, errors.New("cut")
	}
	n := min(len(p), r.n)
	r.n -= n
	return n, nil
}

func TestReadAll(t *testing.T) {
	raw, err := ReadAll(strings.NewReader(strings.Repeat("x", MaxBytes)))
	require.NoError(t, err)
	require.Len(t, raw, MaxBytes)
	raw, err = ReadAll(strings.NewReader(strings.Repeat("x", MaxBytes+1)))
	require.ErrorAs(t, err, &TooLargeError{})
	require.Len(t, raw, MaxBytes, "an error page is still quoted")
}

func TestUnmarshal(t *testing.T) {
	previous := decoding
	decoding = newGate()
	decoding.maxWait = 20 * time.Millisecond
	defer func() { decoding = previous }()
	decoding.slot <- struct{}{} // someone else is decoding

	small, large := []byte(`{"a":1}`), []byte(`{"a":"`+strings.Repeat("x", fromBytes)+`"}`)
	out := map[string]any{}
	require.NoError(t, Unmarshal(context.Background(), small, &out), "a small response never waits")
	require.ErrorIs(t, Unmarshal(context.Background(), large, &out), ErrBusy)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := Unmarshal(ctx, large, &out)
	require.ErrorIs(t, err, ErrBusy, "the request was still carried out")
	require.ErrorIs(t, err, context.Canceled)
	<-decoding.slot
	require.NoError(t, Unmarshal(context.Background(), large, &out))
	require.Error(t, Unmarshal(context.Background(), large[1:], &out))
	require.Empty(t, decoding.slot)
}
