package testutil

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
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
	writeHuge(w, `{"queryId":"q-1","completed":true,"nextPollInMs":0,"results":[{"type":"events","facets":null,"timeseries":null,"rows":[`, row, size, `],"stats":{}}]}`)
}

// WriteHugeRecordPage is WriteHugeSearchPage for an API that answers with an
// object whose records are the array field, such as historic events.
func WriteHugeRecordPage(w io.Writer, field, record string, size int) {
	writeHuge(w, `{"`+field+`":[`, record, size, `],"next_cursor":""}`)
}

// WriteHugeCompressedPage is WriteHugeRecordPage for an API asked for a
// compressed page: the array is a string, the base64 of its gzip.
func WriteHugeCompressedPage(w io.Writer, field, record string, size int) {
	if _, err := io.WriteString(w, `{"`+field+`":"`); err != nil {
		return
	}
	b64 := base64.NewEncoder(base64.StdEncoding, w)
	z, _ := gzip.NewWriterLevel(b64, gzip.BestSpeed) // fails only for an unknown level
	writeHuge(z, "[", record, size, "]")
	_ = z.Close() // the reader may have stopped
	_ = b64.Close()
	_, _ = io.WriteString(w, `","next_cursor":""}`)
}

// Compressed is v the way the API compresses a list: the base64 of the gzip of
// its JSON.
func Compressed(v any) string {
	b := bytes.Buffer{}
	b64 := base64.NewEncoder(base64.StdEncoding, &b)
	z := gzip.NewWriter(b64)
	if err := json.NewEncoder(z).Encode(v); err != nil {
		panic(err)
	}
	_ = z.Close() // writes to memory do not fail
	_ = b64.Close()
	return b.String()
}

func writeHuge(w io.Writer, head, row string, size int, tail string) {
	if _, err := io.WriteString(w, head+row); err != nil {
		return
	}
	chunk := strings.Repeat(","+row, max(1, (1<<20)/(len(row)+1)))
	for n := 0; n < size; n += len(chunk) {
		if _, err := io.WriteString(w, chunk); err != nil {
			return // the reader stopped
		}
	}
	_, _ = io.WriteString(w, tail)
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
