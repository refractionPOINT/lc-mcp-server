package tools

import (
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"

	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakePages serves canned pages and records how many were fetched.
type fakePages struct {
	pages   []*lc.QueryResponse
	errAt   int // 1-based page whose fetch fails; 0 for none
	fetched int
	// restUnread is what every page reports as RestUnread.
	restUnread bool
}

func (f *fakePages) HasMore() bool { return f.fetched < len(f.pages) }

// NextLimited keeps the rows of the next page that fit limits, as the SDK does.
func (f *fakePages) NextLimited(limits lc.PageLimits) (*lc.LimitedPage, error) {
	f.fetched++
	if f.fetched == f.errAt {
		return nil, errors.New("page failed")
	}
	page := f.pages[f.fetched-1]
	out := &lc.LimitedPage{Partial: page.Partial, RestUnread: f.restUnread}
	size := 0
	for _, row := range page.Results {
		raw, err := json.Marshal(row)
		if err != nil {
			return nil, err
		}
		if size += len(raw); len(out.Rows) >= limits.MaxRows || size > limits.MaxBytes {
			out.RowsOmitted = true
			break
		}
		out.Rows = append(out.Rows, raw)
	}
	return out, nil
}

func rowsPage(n int, partial *lc.SearchPartialInfo) *lc.QueryResponse {
	r := &lc.QueryResponse{Partial: partial}
	for i := 0; i < n; i++ {
		r.Results = append(r.Results, lc.Dict{"i": i})
	}
	return r
}

func TestCollectLCQLRows(t *testing.T) {
	t.Run("limit inside a page truncates it and reports more", func(t *testing.T) {
		it := &fakePages{pages: []*lc.QueryResponse{rowsPage(3, nil), rowsPage(3, nil)}}
		got, err := CollectLCQLRows(t.Context(), it, LCQLLimit{Rows: 2}, MaxResultBytes)
		require.NoError(t, err)
		assert.Len(t, got.Rows, 2)
		assert.True(t, got.HasMore)
		assert.Equal(t, 1, it.fetched)
	})

	t.Run("limit at the end of the last page is not more", func(t *testing.T) {
		it := &fakePages{pages: []*lc.QueryResponse{rowsPage(2, nil), rowsPage(2, nil)}}
		got, err := CollectLCQLRows(t.Context(), it, LCQLLimit{Rows: 4}, MaxResultBytes)
		require.NoError(t, err)
		assert.Len(t, got.Rows, 4)
		assert.False(t, got.HasMore)
	})

	t.Run("limit at a page boundary with pages left is more, without fetching them", func(t *testing.T) {
		it := &fakePages{pages: []*lc.QueryResponse{rowsPage(2, nil), rowsPage(2, nil)}}
		got, err := CollectLCQLRows(t.Context(), it, LCQLLimit{Rows: 2}, MaxResultBytes)
		require.NoError(t, err)
		assert.True(t, got.HasMore)
		assert.Equal(t, 1, it.fetched)
	})

	t.Run("empty pages are read through", func(t *testing.T) {
		it := &fakePages{pages: []*lc.QueryResponse{rowsPage(0, nil), rowsPage(0, nil), rowsPage(1, nil)}}
		got, err := CollectLCQLRows(t.Context(), it, LCQLLimit{Rows: math.MaxInt}, MaxResultBytes)
		require.NoError(t, err)
		assert.Len(t, got.Rows, 1)
		assert.False(t, got.HasMore)
		assert.Equal(t, 3, it.fetched)
	})

	t.Run("a page error is returned", func(t *testing.T) {
		it := &fakePages{pages: []*lc.QueryResponse{rowsPage(1, nil), rowsPage(1, nil)}, errAt: 2}
		_, err := CollectLCQLRows(t.Context(), it, LCQLLimit{Rows: math.MaxInt}, MaxResultBytes)
		require.Error(t, err)
	})

	t.Run("partial is the union of reasons and the sum of counts, pages untouched", func(t *testing.T) {
		p1 := &lc.SearchPartialInfo{Reasons: []string{"batch_fetch_error"}, BatchFetchErrors: 2}
		p3 := &lc.SearchPartialInfo{Reasons: []string{"event_too_large", "batch_fetch_error"}, BatchFetchErrors: 1, EventsSkippedTooLarge: 5, BatchesAbandonedTooSlow: 7}
		it := &fakePages{pages: []*lc.QueryResponse{rowsPage(1, p1), rowsPage(1, nil), rowsPage(1, p3)}}
		got, err := CollectLCQLRows(t.Context(), it, LCQLLimit{Rows: math.MaxInt}, MaxResultBytes)
		require.NoError(t, err)
		require.NotNil(t, got.Partial)
		assert.Equal(t, []string{"batch_fetch_error", "event_too_large"}, got.Partial.Reasons)
		assert.Equal(t, uint64(3), got.Partial.BatchFetchErrors)
		assert.Equal(t, uint64(5), got.Partial.EventsSkippedTooLarge)
		assert.Equal(t, uint64(7), got.Partial.BatchesAbandonedTooSlow)
		assert.Equal(t, []string{"batch_fetch_error"}, p1.Reasons, "the first page's partial is copied, not aliased")
		assert.Equal(t, uint64(2), p1.BatchFetchErrors)
	})

	t.Run("no partial page leaves Partial nil", func(t *testing.T) {
		it := &fakePages{pages: []*lc.QueryResponse{rowsPage(1, nil)}}
		got, err := CollectLCQLRows(t.Context(), it, LCQLLimit{Rows: math.MaxInt}, MaxResultBytes)
		require.NoError(t, err)
		assert.Nil(t, got.Partial)
	})
}

func TestLCQLRowsResult(t *testing.T) {
	t.Run("partial only when set", func(t *testing.T) {
		assert.NotContains(t, LCQLRowsResult(LCQLRows{}, nil), "partial")
		p := &lc.SearchPartialInfo{Reasons: []string{"x"}}
		assert.Equal(t, p, LCQLRowsResult(LCQLRows{Partial: p}, nil)["partial"])
	})
	t.Run("extra fields are added", func(t *testing.T) {
		out := LCQLRowsResult(LCQLRows{HasMore: true}, map[string]interface{}{"count": 0})
		assert.Equal(t, 0, out["count"])
		assert.Equal(t, true, out["has_more"])
	})
}

// paddedPage is a page of n rows, each about size bytes once encoded.
func paddedPage(n, size int) *lc.QueryResponse {
	r := &lc.QueryResponse{}
	for i := 0; i < n; i++ {
		r.Results = append(r.Results, lc.Dict{"i": i, "pad": strings.Repeat("x", size)})
	}
	return r
}

func manyPages(pages, rowsPerPage int) *fakePages {
	it := &fakePages{}
	for i := 0; i < pages; i++ {
		it.pages = append(it.pages, rowsPage(rowsPerPage, nil))
	}
	return it
}

func TestCollectLCQLRowsBounds(t *testing.T) {
	defaultLimit := LCQLLimit{Rows: LCQLDefaultRowLimit, Default: true}

	t.Run("no limit stops at the default row limit without reading the remaining pages", func(t *testing.T) {
		it := manyPages(50, 300) // 15000 rows on offer
		got, err := CollectLCQLRows(t.Context(), it, defaultLimit, MaxResultBytes)
		require.NoError(t, err)
		assert.Len(t, got.Rows, LCQLDefaultRowLimit)
		assert.True(t, got.HasMore)
		assert.Equal(t, TruncatedDefaultRowLimit, got.Truncated)
		assert.Equal(t, 4, it.fetched, "pages past the one that reached the limit are not read")
	})

	t.Run("no limit on a result that ends at the default limit is not cut", func(t *testing.T) {
		it := manyPages(4, LCQLDefaultRowLimit/4)
		got, err := CollectLCQLRows(t.Context(), it, defaultLimit, MaxResultBytes)
		require.NoError(t, err)
		assert.Len(t, got.Rows, LCQLDefaultRowLimit)
		assert.False(t, got.HasMore)
		assert.Empty(t, got.Truncated)
	})

	t.Run("no limit with the default reached at a page boundary and pages left is cut", func(t *testing.T) {
		it := manyPages(5, LCQLDefaultRowLimit/4)
		got, err := CollectLCQLRows(t.Context(), it, defaultLimit, MaxResultBytes)
		require.NoError(t, err)
		assert.True(t, got.HasMore)
		assert.Equal(t, TruncatedDefaultRowLimit, got.Truncated)
		assert.Equal(t, 4, it.fetched)
	})

	t.Run("an explicit limit reached is not a truncation", func(t *testing.T) {
		it := manyPages(3, 5)
		got, err := CollectLCQLRows(t.Context(), it, LCQLLimit{Rows: 7}, MaxResultBytes)
		require.NoError(t, err)
		assert.Len(t, got.Rows, 7)
		assert.True(t, got.HasMore)
		assert.Empty(t, got.Truncated)
	})

	t.Run("the byte ceiling stops even a huge explicit limit, and pages past it are not read", func(t *testing.T) {
		it := &fakePages{}
		for i := 0; i < 20; i++ {
			it.pages = append(it.pages, paddedPage(10, 1000))
		}
		got, err := CollectLCQLRows(t.Context(), it, LCQLLimit{Rows: math.MaxInt}, 25_000)
		require.NoError(t, err)
		assert.LessOrEqual(t, got.Bytes, 25_000)
		assert.Greater(t, got.Bytes, 25_000-1100, "it stops at the row that would cross the ceiling, not before")
		assert.Len(t, got.Rows, got.Bytes/len(got.Rows[0]))
		assert.True(t, got.HasMore)
		assert.Equal(t, TruncatedMaxResultBytes, got.Truncated)
		assert.Equal(t, 3, it.fetched)
		total := 0
		for _, r := range got.Rows {
			total += len(r)
		}
		assert.Equal(t, total, got.Bytes)
	})

	t.Run("the byte ceiling also applies with no limit", func(t *testing.T) {
		it := &fakePages{pages: []*lc.QueryResponse{paddedPage(10, 1000), paddedPage(10, 1000)}}
		got, err := CollectLCQLRows(t.Context(), it, defaultLimit, 5_000)
		require.NoError(t, err)
		assert.Len(t, got.Rows, 4)
		assert.Equal(t, TruncatedMaxResultBytes, got.Truncated)
	})

	t.Run("rows that end exactly at the ceiling with nothing left are not cut", func(t *testing.T) {
		it := &fakePages{pages: []*lc.QueryResponse{paddedPage(3, 1000)}}
		probe, err := CollectLCQLRows(t.Context(), &fakePages{pages: []*lc.QueryResponse{paddedPage(3, 1000)}}, defaultLimit, MaxResultBytes)
		require.NoError(t, err)
		got, err := CollectLCQLRows(t.Context(), it, defaultLimit, probe.Bytes)
		require.NoError(t, err)
		assert.Len(t, got.Rows, 3)
		assert.False(t, got.HasMore)
		assert.Empty(t, got.Truncated)
	})

	t.Run("a single row larger than the ceiling is returned, not an empty answer", func(t *testing.T) {
		it := &fakePages{pages: []*lc.QueryResponse{paddedPage(2, 5000)}}
		got, err := CollectLCQLRows(t.Context(), it, defaultLimit, 1000)
		require.NoError(t, err)
		assert.Len(t, got.Rows, 1)
		assert.True(t, got.HasMore)
		assert.Equal(t, TruncatedMaxResultBytes, got.Truncated)
	})

	t.Run("rows are kept as their JSON, without HTML escaping", func(t *testing.T) {
		it := &fakePages{pages: []*lc.QueryResponse{{Results: []lc.Dict{{"cmd": "a && b <c>"}}}}}
		got, err := CollectLCQLRows(t.Context(), it, defaultLimit, MaxResultBytes)
		require.NoError(t, err)
		require.Len(t, got.Rows, 1)
		assert.Equal(t, `{"cmd":"a && b <c>"}`, string(got.Rows[0]))
		assert.Equal(t, len(got.Rows[0]), got.Bytes)
		assert.Equal(t, `{"has_more":false,"results":[{"cmd":"a && b <c>"}]}`, ToJSON(LCQLRowsResult(got, nil)))
	})
}

func TestCollectLCQLRowsOnePageBounds(t *testing.T) {
	noLimit := LCQLLimit{Rows: math.MaxInt}

	t.Run("a page larger than one page may be is cut at the result size cap", func(t *testing.T) {
		it := &fakePages{pages: []*lc.QueryResponse{paddedPage(20, 1<<20)}}
		got, err := CollectLCQLRows(t.Context(), it, noLimit, MaxResultBytes)
		require.NoError(t, err)
		assert.Len(t, got.Rows, 3)
		assert.True(t, got.HasMore)
		assert.Equal(t, TruncatedMaxResultBytes, got.Truncated)
	})

	t.Run("escaped rows are measured as they are in the answer", func(t *testing.T) {
		// Each & is six bytes on the wire and one in the answer, so this page is
		// over MaxResultBytes on the wire only.
		r := &lc.QueryResponse{Results: []lc.Dict{{"i": 0, "pad": strings.Repeat("&", 600_000)}, {"i": 1, "pad": strings.Repeat("&", 600_000)}}}
		got, err := CollectLCQLRows(t.Context(), &fakePages{pages: []*lc.QueryResponse{r}}, noLimit, MaxResultBytes)
		require.NoError(t, err)
		assert.Len(t, got.Rows, 2)
		assert.False(t, got.HasMore)
		assert.Empty(t, got.Truncated)
	})

	t.Run("a first row larger than a page may be is left out, and the note says why", func(t *testing.T) {
		it := &fakePages{pages: []*lc.QueryResponse{paddedPage(2, maxPageBytes)}}
		got, err := CollectLCQLRows(t.Context(), it, LCQLLimit{Rows: LCQLDefaultRowLimit, Default: true}, MaxResultBytes)
		require.NoError(t, err)
		assert.Empty(t, got.Rows)
		assert.True(t, got.HasMore)
		out := LCQLRowsResult(got, nil)
		assert.Equal(t, TruncatedMaxResultBytes, out["truncated_reason"])
		assert.Contains(t, out["note"], "the first one alone is larger than 8 MiB")
		assert.Contains(t, out["note"], "select fewer fields")
	})

	t.Run("the limit is met on the last page when its other rows are left out", func(t *testing.T) {
		it := manyPages(2, 5)
		got, err := CollectLCQLRows(t.Context(), it, LCQLLimit{Rows: 7}, MaxResultBytes)
		require.NoError(t, err)
		assert.Len(t, got.Rows, 7)
		assert.True(t, got.HasMore)
		assert.Empty(t, got.Truncated)
	})

	t.Run("a page not read to its end says partial is not known, whatever cut it", func(t *testing.T) {
		for _, limit := range []LCQLLimit{{Rows: 2}, {Rows: 2, Default: true}} {
			it := manyPages(1, 5)
			it.restUnread = true
			got, err := CollectLCQLRows(t.Context(), it, limit, MaxResultBytes)
			require.NoError(t, err)
			assert.True(t, got.PartialUnknown)
			out := LCQLRowsResult(got, nil)
			assert.Contains(t, out["note"], "not known whether it also skipped")
			assert.Equal(t, limit.Default, strings.Contains(out["note"].(string), "no limit was given"))
		}
	})
}

func TestLCQLLimitArg(t *testing.T) {
	got, errRes := LCQLLimitArg(map[string]interface{}{})
	require.Nil(t, errRes)
	assert.Equal(t, LCQLLimit{Rows: LCQLDefaultRowLimit, Default: true}, got)

	got, errRes = LCQLLimitArg(map[string]interface{}{"limit": float64(25)})
	require.Nil(t, errRes)
	assert.Equal(t, LCQLLimit{Rows: 25}, got)

	got, errRes = LCQLLimitArg(map[string]interface{}{"limit": float64(1e30)})
	require.Nil(t, errRes)
	assert.Equal(t, LCQLLimit{Rows: math.MaxInt}, got)

	for _, bad := range []float64{0, -3, 0.5, math.NaN()} {
		_, errRes = LCQLLimitArg(map[string]interface{}{"limit": bad})
		require.NotNil(t, errRes, "limit %v", bad)
		assert.True(t, errRes.IsError)
	}
}

func TestLCQLRowsResultTruncation(t *testing.T) {
	rows := []json.RawMessage{json.RawMessage(`{}`), json.RawMessage(`{}`)}

	t.Run("not cut: no truncated or note field", func(t *testing.T) {
		out := LCQLRowsResult(LCQLRows{Rows: rows, HasMore: true}, nil)
		assert.NotContains(t, out, "truncated_reason")
		assert.NotContains(t, out, "note")
	})

	t.Run("cut at the default row limit says so and how to get more", func(t *testing.T) {
		out := LCQLRowsResult(LCQLRows{Rows: rows, HasMore: true, Truncated: TruncatedDefaultRowLimit}, nil)
		assert.Equal(t, TruncatedDefaultRowLimit, out["truncated_reason"])
		note := out["note"].(string)
		assert.Contains(t, note, "first 2 rows")
		assert.Contains(t, note, "no limit was given")
		assert.Contains(t, note, "larger limit")
	})

	t.Run("cut at the byte ceiling says so and how to get more", func(t *testing.T) {
		out := LCQLRowsResult(LCQLRows{Rows: rows, HasMore: true, Truncated: TruncatedMaxResultBytes}, nil)
		assert.Equal(t, TruncatedMaxResultBytes, out["truncated_reason"])
		note := out["note"].(string)
		assert.Contains(t, note, "first 2 rows")
		assert.Contains(t, note, "4 MiB")
		assert.Contains(t, note, "narrow the time range")
	})
}
