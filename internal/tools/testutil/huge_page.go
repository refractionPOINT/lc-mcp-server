package testutil

import (
	"fmt"
	"io"
	"runtime"
	"runtime/metrics"
	"strings"
	"time"
)

// WriteHugeSearchPage streams one completed Search API page whose rows are row
// repeated until the page is size bytes. It holds about 1 MiB of it at a time,
// so memory measured around a call is the memory of the code that reads it.
func WriteHugeSearchPage(w io.Writer, row string, size int) {
	if _, err := fmt.Fprintf(w, `{"queryId":"q-1","completed":true,"nextPollInMs":0,"results":[{"type":"events","facets":null,"timeseries":null,"rows":[%s`, row); err != nil {
		return
	}
	chunk := strings.Repeat(","+row, max(1, (1<<20)/(len(row)+1)))
	for n := 0; n < size; n += len(chunk) {
		if _, err := io.WriteString(w, chunk); err != nil {
			return // the reader stopped
		}
	}
	_, _ = io.WriteString(w, `],"stats":{}}]}`)
}

// PeakHeapGrowth runs f and returns how far the heap, garbage included, rose
// above where it started.
func PeakHeapGrowth(f func()) uint64 {
	runtime.GC()
	sample := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
	metrics.Read(sample)
	start := sample[0].Value.Uint64()
	peak := start
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			metrics.Read(sample)
			peak = max(peak, sample[0].Value.Uint64())
			select {
			case <-stop:
				return
			case <-time.After(time.Millisecond):
			}
		}
	}()
	f()
	close(stop)
	<-done
	return peak - start
}
