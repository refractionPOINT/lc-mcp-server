package tools

import (
	"errors"
	"math"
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
}

func (f *fakePages) HasMore() bool { return f.fetched < len(f.pages) }

func (f *fakePages) Next() (*lc.QueryResponse, error) {
	f.fetched++
	if f.fetched == f.errAt {
		return nil, errors.New("page failed")
	}
	return f.pages[f.fetched-1], nil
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
		got, err := CollectLCQLRows(it, 2)
		require.NoError(t, err)
		assert.Len(t, got.Rows, 2)
		assert.True(t, got.HasMore)
		assert.Equal(t, 1, it.fetched)
	})

	t.Run("limit at the end of the last page is not more", func(t *testing.T) {
		it := &fakePages{pages: []*lc.QueryResponse{rowsPage(2, nil), rowsPage(2, nil)}}
		got, err := CollectLCQLRows(it, 4)
		require.NoError(t, err)
		assert.Len(t, got.Rows, 4)
		assert.False(t, got.HasMore)
	})

	t.Run("limit at a page boundary with pages left is more, without fetching them", func(t *testing.T) {
		it := &fakePages{pages: []*lc.QueryResponse{rowsPage(2, nil), rowsPage(2, nil)}}
		got, err := CollectLCQLRows(it, 2)
		require.NoError(t, err)
		assert.True(t, got.HasMore)
		assert.Equal(t, 1, it.fetched)
	})

	t.Run("empty pages are read through", func(t *testing.T) {
		it := &fakePages{pages: []*lc.QueryResponse{rowsPage(0, nil), rowsPage(0, nil), rowsPage(1, nil)}}
		got, err := CollectLCQLRows(it, math.MaxInt)
		require.NoError(t, err)
		assert.Len(t, got.Rows, 1)
		assert.False(t, got.HasMore)
		assert.Equal(t, 3, it.fetched)
	})

	t.Run("a page error is returned", func(t *testing.T) {
		it := &fakePages{pages: []*lc.QueryResponse{rowsPage(1, nil), rowsPage(1, nil)}, errAt: 2}
		_, err := CollectLCQLRows(it, math.MaxInt)
		require.Error(t, err)
	})

	t.Run("partial is the union of reasons and the sum of counts, pages untouched", func(t *testing.T) {
		p1 := &lc.SearchPartialInfo{Reasons: []string{"batch_fetch_error"}, BatchFetchErrors: 2}
		p3 := &lc.SearchPartialInfo{Reasons: []string{"event_too_large", "batch_fetch_error"}, BatchFetchErrors: 1, EventsSkippedTooLarge: 5, BatchesAbandonedTooSlow: 7}
		it := &fakePages{pages: []*lc.QueryResponse{rowsPage(1, p1), rowsPage(1, nil), rowsPage(1, p3)}}
		got, err := CollectLCQLRows(it, math.MaxInt)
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
		got, err := CollectLCQLRows(it, math.MaxInt)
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
