package gcs

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/refractionpoint/lc-mcp-go/internal/auth"
	"github.com/refractionpoint/lc-mcp-go/internal/tools/testutil"
)

func TestLoadConfig(t *testing.T) {
	// Save original env vars
	origBucket := os.Getenv("GCS_BUCKET_NAME")
	origThreshold := os.Getenv("GCS_TOKEN_THRESHOLD")
	origExpiry := os.Getenv("GCS_URL_EXPIRY_HOURS")
	origSigner := os.Getenv("GCS_SIGNER_SERVICE_ACCOUNT")

	defer func() {
		os.Setenv("GCS_BUCKET_NAME", origBucket)
		os.Setenv("GCS_TOKEN_THRESHOLD", origThreshold)
		os.Setenv("GCS_URL_EXPIRY_HOURS", origExpiry)
		os.Setenv("GCS_SIGNER_SERVICE_ACCOUNT", origSigner)
	}()

	t.Run("loads default configuration", func(t *testing.T) {
		os.Unsetenv("GCS_BUCKET_NAME")
		os.Unsetenv("GCS_TOKEN_THRESHOLD")
		os.Unsetenv("GCS_URL_EXPIRY_HOURS")
		os.Unsetenv("GCS_SIGNER_SERVICE_ACCOUNT")

		cfg := LoadConfig()

		assert.Empty(t, cfg.BucketName)
		assert.Equal(t, 1000, cfg.TokenThreshold)
		assert.Equal(t, 24, cfg.URLExpiryHours)
		assert.Equal(t, "mcp-server@lc-api.iam.gserviceaccount.com", cfg.SignerServiceAcct)
		assert.False(t, cfg.Enabled, "Should be disabled when no bucket name")
	})

	t.Run("loads custom configuration", func(t *testing.T) {
		os.Setenv("GCS_BUCKET_NAME", "my-test-bucket")
		os.Setenv("GCS_TOKEN_THRESHOLD", "500")
		os.Setenv("GCS_URL_EXPIRY_HOURS", "48")
		os.Setenv("GCS_SIGNER_SERVICE_ACCOUNT", "custom@example.iam.gserviceaccount.com")

		cfg := LoadConfig()

		assert.Equal(t, "my-test-bucket", cfg.BucketName)
		assert.Equal(t, 500, cfg.TokenThreshold)
		assert.Equal(t, 48, cfg.URLExpiryHours)
		assert.Equal(t, "custom@example.iam.gserviceaccount.com", cfg.SignerServiceAcct)
		assert.True(t, cfg.Enabled, "Should be enabled when bucket name is set")
	})

	t.Run("handles invalid threshold gracefully", func(t *testing.T) {
		os.Setenv("GCS_BUCKET_NAME", "test-bucket")
		os.Setenv("GCS_TOKEN_THRESHOLD", "invalid")

		cfg := LoadConfig()

		assert.Equal(t, 1000, cfg.TokenThreshold, "Should use default on invalid value")
	})

	t.Run("handles invalid expiry gracefully", func(t *testing.T) {
		os.Setenv("GCS_BUCKET_NAME", "test-bucket")
		os.Setenv("GCS_URL_EXPIRY_HOURS", "not-a-number")

		cfg := LoadConfig()

		assert.Equal(t, 24, cfg.URLExpiryHours, "Should use default on invalid value")
	})
}

func TestNewManager(t *testing.T) {
	ctx := context.Background()

	t.Run("creates manager when disabled", func(t *testing.T) {
		cfg := &Config{
			Enabled: false,
		}

		mgr, err := NewManager(ctx, cfg)

		require.NoError(t, err)
		assert.NotNil(t, mgr)
		assert.Nil(t, mgr.client, "Client should be nil when disabled")
		assert.Equal(t, cfg, mgr.config)
	})

	t.Run("returns manager without error when disabled", func(t *testing.T) {
		cfg := &Config{
			BucketName:     "",
			TokenThreshold: 1000,
			Enabled:        false,
		}

		mgr, err := NewManager(ctx, cfg)

		require.NoError(t, err)
		assert.NotNil(t, mgr)
	})
}

func TestManager_Close(t *testing.T) {
	ctx := context.Background()

	t.Run("closes disabled manager without error", func(t *testing.T) {
		cfg := &Config{Enabled: false}
		mgr, _ := NewManager(ctx, cfg)

		err := mgr.Close()

		assert.NoError(t, err)
	})
}

func TestEstimateTokenCount(t *testing.T) {
	tests := []struct {
		name        string
		data        interface{}
		expectedMin int
		expectedMax int
		shouldError bool
	}{
		{
			name:        "empty object",
			data:        map[string]interface{}{},
			expectedMin: 0,
			expectedMax: 1,
			shouldError: false,
		},
		{
			name: "small object",
			data: map[string]interface{}{
				"key": "value",
			},
			expectedMin: 3,
			expectedMax: 6,
			shouldError: false,
		},
		{
			name: "larger object",
			data: map[string]interface{}{
				"sensor_id": "abc-123",
				"hostname":  "server1",
				"tags":      []string{"production", "web-server"},
			},
			expectedMin: 15,
			expectedMax: 30,
			shouldError: false,
		},
		{
			name:        "array",
			data:        []int{1, 2, 3, 4, 5},
			expectedMin: 2,
			expectedMax: 5,
			shouldError: false,
		},
		{
			name:        "string",
			data:        "hello world",
			expectedMin: 2,
			expectedMax: 5,
			shouldError: false,
		},
		{
			name:        "number",
			data:        12345,
			expectedMin: 1,
			expectedMax: 3,
			shouldError: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			count, err := EstimateTokenCount(tt.data)

			if tt.shouldError {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
				assert.GreaterOrEqual(t, count, tt.expectedMin, "Token count should be at least minimum")
				assert.LessOrEqual(t, count, tt.expectedMax, "Token count should be at most maximum")
			}
		})
	}

	t.Run("handles unmarshalable data", func(t *testing.T) {
		// Functions can't be marshaled to JSON
		data := map[string]interface{}{
			"func": func() {},
		}

		_, err := EstimateTokenCount(data)

		assert.Error(t, err)
	})
}

func TestManager_ShouldUpload(t *testing.T) {
	ctx := context.Background()
	cfg := &Config{
		TokenThreshold: 100,
		Enabled:        false,
	}
	mgr, _ := NewManager(ctx, cfg)

	t.Run("returns false for small data", func(t *testing.T) {
		data := map[string]interface{}{
			"key": "value",
		}

		shouldUpload, tokenCount, err := mgr.ShouldUpload(data)

		assert.NoError(t, err)
		assert.False(t, shouldUpload)
		assert.Less(t, tokenCount, 100)
	})

	t.Run("returns true for large data", func(t *testing.T) {
		// Create data that will exceed threshold (need ~400+ chars for 100+ tokens)
		largeData := make(map[string]interface{})
		for i := 0; i < 50; i++ {
			largeData[string(rune('a'+i%26))+string(rune(i))] = "this is a long value that will increase the token count significantly"
		}

		shouldUpload, tokenCount, err := mgr.ShouldUpload(largeData)

		assert.NoError(t, err)
		assert.True(t, shouldUpload, "Large data should trigger upload")
		assert.Greater(t, tokenCount, 100, "Token count should exceed threshold")
	})

	t.Run("handles unmarshalable data", func(t *testing.T) {
		data := map[string]interface{}{
			"func": func() {},
		}

		shouldUpload, tokenCount, err := mgr.ShouldUpload(data)

		assert.Error(t, err)
		assert.False(t, shouldUpload)
		assert.Equal(t, 0, tokenCount)
	})
}

func TestManager_UploadToTempFile(t *testing.T) {
	ctx := context.Background()
	cfg := &Config{
		TokenThreshold: 100,
		Enabled:        false,
	}
	mgr, _ := NewManager(ctx, cfg)

	t.Run("creates temp file successfully", func(t *testing.T) {
		data := map[string]interface{}{
			"test":   "data",
			"number": 123,
		}

		result, err := mgr.uploadToTempFile(data, "test_tool")

		require.NoError(t, err)
		assert.NotNil(t, result)
		assert.NotEmpty(t, result.URL, "Should have file path")
		assert.Greater(t, result.FileSize, int64(0), "Should have file size")
		assert.True(t, result.IsTemp, "Should be marked as temp file")

		// Verify file exists and contains valid JSON
		fileContents, err := os.ReadFile(result.URL)
		require.NoError(t, err)

		var parsedData map[string]interface{}
		err = json.Unmarshal(fileContents, &parsedData)
		assert.NoError(t, err)
		assert.Equal(t, "data", parsedData["test"])
		assert.Equal(t, float64(123), parsedData["number"]) // JSON numbers are float64

		// Cleanup
		os.Remove(result.URL)
	})

	t.Run("handles unmarshalable data", func(t *testing.T) {
		data := map[string]interface{}{
			"func": func() {},
		}

		result, err := mgr.uploadToTempFile(data, "test_tool")

		assert.Error(t, err)
		assert.Nil(t, result)
	})
}

func TestManager_WrapResult_Disabled(t *testing.T) {
	ctx := context.Background()

	t.Run("returns small data inline", func(t *testing.T) {
		cfg := &Config{
			TokenThreshold: 1000,
			Enabled:        false,
		}
		mgr, _ := NewManager(ctx, cfg)

		data := map[string]interface{}{
			"sensor_id": "abc-123",
			"status":    "online",
		}

		wrapped, err := mgr.WrapResult(ctx, data, "test_tool")

		assert.NoError(t, err)
		assert.Equal(t, data, wrapped, "Small data should be returned inline")
	})

	t.Run("uploads large data to temp file when disabled, for a local stdio request", func(t *testing.T) {
		cfg := &Config{
			TokenThreshold: 10,    // Low threshold to trigger upload
			Enabled:        false, // GCS disabled, should use temp file
		}
		mgr, _ := NewManager(ctx, cfg)

		// Create large data
		largeData := make(map[string]interface{})
		for i := 0; i < 20; i++ {
			largeData[string(rune('a'+i%26))+string(rune(i))] = "this is a long value"
		}

		// Only the stdio server marks its requests as running on the caller's own
		// machine, where a path on this host is a path the caller can read.
		wrapped, err := mgr.WrapResult(auth.WithLocalFilesystemAccess(ctx), largeData, "test_tool")

		require.NoError(t, err)
		wrappedMap, ok := wrapped.(map[string]interface{})
		require.True(t, ok, "Should return wrapped response")

		assert.Contains(t, wrappedMap, "resource_link")
		assert.Contains(t, wrappedMap, "resource_size")
		assert.Equal(t, true, wrappedMap["success"])
		assert.Equal(t, true, wrappedMap["is_temp_file"])

		// Verify file exists
		filePath, ok := wrappedMap["resource_link"].(string)
		require.True(t, ok)
		assert.FileExists(t, filePath)

		// Cleanup
		os.Remove(filePath)
	})

	t.Run("handles unmarshalable data gracefully", func(t *testing.T) {
		cfg := &Config{
			TokenThreshold: 10,
			Enabled:        false,
		}
		mgr, _ := NewManager(ctx, cfg)

		data := map[string]interface{}{
			"func": func() {},
		}

		wrapped, err := mgr.WrapResult(ctx, data, "test_tool")

		// Should return data as-is when estimation fails
		assert.NoError(t, err)
		assert.Equal(t, data, wrapped)
	})
}

// With GCS disabled the only place to put a large result is this process's temp
// directory. A remote tenant of the shared HTTP server cannot read a path on the
// server, and nothing cleans those files up, so such a request writes nothing
// and gets the result inline (errNoLargeResultStorage makes WrapMCPResult return
// the original).
func TestWrapResult_DisabledNeverWritesServerFilesForRemoteCallers(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	mgr, err := NewManager(context.Background(), &Config{TokenThreshold: 10, Enabled: false})
	require.NoError(t, err)

	for name, ctx := range map[string]context.Context{
		"no identity":    context.Background(),
		"tenant request": ctxFor("oid-a", "key-a"),
	} {
		t.Run(name, func(t *testing.T) {
			res, err := mgr.UploadToGCS(ctx, largeData(), "get_payload")
			assert.ErrorIs(t, err, errNoLargeResultStorage)
			assert.Nil(t, res)

			wrapped, err := mgr.WrapResult(ctx, largeData(), "get_payload")
			assert.ErrorIs(t, err, errNoLargeResultStorage)
			assert.Nil(t, wrapped)
		})
	}

	entries, err := os.ReadDir(tmp)
	require.NoError(t, err)
	assert.Empty(t, entries, "nothing may be written to the server's temp directory")
}

func TestWrapMCPResult_DisabledReturnsRemoteCallersResultInline(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	mgr, err := NewManager(context.Background(), &Config{TokenThreshold: 10, Enabled: false})
	require.NoError(t, err)

	text, _ := json.Marshal(largeData())
	res := mcp.NewToolResultText(string(text))

	t.Run("remote tenant: the original result, nothing written", func(t *testing.T) {
		ctx := WithGCSManager(ctxFor("oid-a", "key-a"), mgr)
		assert.Same(t, res, WrapMCPResult(ctx, res, "get_payload"))
		entries, err := os.ReadDir(tmp)
		require.NoError(t, err)
		assert.Empty(t, entries)
	})

	t.Run("local stdio user: a temp file they can read", func(t *testing.T) {
		ctx := WithGCSManager(auth.WithLocalFilesystemAccess(ctxFor("oid-a", "key-a")), mgr)
		result := WrapMCPResult(ctx, res, "get_payload").(map[string]interface{})
		item := result["content"].([]interface{})[0].(map[string]interface{})
		var body map[string]interface{}
		require.NoError(t, json.Unmarshal([]byte(item["text"].(string)), &body))
		assert.Equal(t, true, body["is_temp_file"])
		link, _ := body["resource_link"].(string)
		assert.FileExists(t, link)
		assert.Equal(t, tmp, filepath.Dir(link))
	})
}

func TestContext_Operations(t *testing.T) {
	ctx := context.Background()

	t.Run("WithGCSManager and GetGCSManager", func(t *testing.T) {
		cfg := &Config{Enabled: false}
		mgr, _ := NewManager(ctx, cfg)

		newCtx := WithGCSManager(ctx, mgr)
		retrieved := GetGCSManager(newCtx)

		assert.Equal(t, mgr, retrieved)
	})

	t.Run("GetGCSManager returns nil when not set", func(t *testing.T) {
		retrieved := GetGCSManager(ctx)

		assert.Nil(t, retrieved)
	})
}

func TestMaybeWrapResult(t *testing.T) {
	ctx := context.Background()

	t.Run("returns data as-is when no GCS manager in context", func(t *testing.T) {
		data := map[string]interface{}{
			"key": "value",
		}

		result, err := MaybeWrapResult(ctx, data, "test_tool")

		assert.NoError(t, err)
		assert.Equal(t, data, result)
	})

	t.Run("uses GCS manager when available in context", func(t *testing.T) {
		cfg := &Config{
			TokenThreshold: 1000,
			Enabled:        false,
		}
		mgr, _ := NewManager(ctx, cfg)
		ctxWithMgr := WithGCSManager(ctx, mgr)

		data := map[string]interface{}{
			"key": "value",
		}

		result, err := MaybeWrapResult(ctxWithMgr, data, "test_tool")

		assert.NoError(t, err)
		// Should return inline since data is small
		assert.Equal(t, data, result)
	})
}

func TestWrapMCPResult(t *testing.T) {
	mgr := newTestManager(t, newFakeStore())
	mgr.config.TokenThreshold = 1000
	ctx := WithGCSManager(ctxFor("oid-a", "k"), mgr)
	long := strings.Repeat("a", 5000)

	errorResult := mcp.NewToolResultError(`{"a":"` + long + `"}`)
	for name, result := range map[string]*mcp.CallToolResult{
		"an error":         errorResult,
		"not JSON":         mcp.NewToolResultText("plain text, " + long),
		"no content":       {},
		"not text":         mcp.NewToolResultImage("", "", ""),
		"small":            mcp.NewToolResultText(`{"id":9007199254740993,"html":"<b>"}`),
		"a nil result":     nil,
		"just under limit": mcp.NewToolResultText(`{"a":"` + long[:3900] + `"}`),
	} {
		t.Run(name+" comes back as it is", func(t *testing.T) {
			assert.Same(t, result, WrapMCPResult(ctx, result, "test_tool"))
		})
	}

	t.Run("a large result without a manager comes back as it is", func(t *testing.T) {
		result := mcp.NewToolResultText(`{"a":"` + long + `"}`)
		assert.Same(t, result, WrapMCPResult(context.Background(), result, "test_tool"))
	})
}

// wrapText wraps a result of text with a store, and returns the answer that
// replaces it and what was stored.
func wrapText(t *testing.T, text string) (map[string]any, string) {
	t.Helper()
	store := newFakeStore()
	ctx := WithGCSManager(ctxFor("oid-a", "k"), newTestManager(t, store))
	wrapped, ok := WrapMCPResult(ctx, mcp.NewToolResultText(text), "tool").(map[string]interface{})
	require.True(t, ok, "the result is replaced")
	item := wrapped["content"].([]interface{})[0].(map[string]interface{})
	assert.Equal(t, "text", item["type"])
	var answer map[string]any
	require.NoError(t, json.Unmarshal([]byte(item["text"].(string)), &answer))

	require.Len(t, store.creates, 1)
	zr, err := gzip.NewReader(bytes.NewReader(store.objects[store.creates[0]].data))
	require.NoError(t, err)
	stored, err := io.ReadAll(zr)
	require.NoError(t, err)
	return answer, string(stored)
}

func TestWrapMCPResultAnswerForAStoredResult(t *testing.T) {
	rows := `"results":[{"id":9007199254740993,"html":"<b>a & b</b>","has_more":"not this one"}]`

	t.Run("a cut result says so, and why, next to the link", func(t *testing.T) {
		text := `{"has_more":true,"note":"Only the first 1 rows are returned.","partial":{"reasons":["x"],"batch_fetch_errors":2},` + rows + `,"truncated_reason":"max_result_bytes"}`
		answer, stored := wrapText(t, text)
		assert.Equal(t, true, answer["has_more"])
		assert.Equal(t, "max_result_bytes", answer["truncated_reason"])
		assert.Equal(t, "Only the first 1 rows are returned.", answer["note"])
		assert.Equal(t, map[string]any{"reasons": []any{"x"}, "batch_fetch_errors": float64(2)}, answer["partial"])
		assert.Contains(t, answer["resource_link"], "generation=")
		assert.NotContains(t, answer, "results")
		assert.Equal(t, text, stored, "the caller downloads the result as the tool gave it")
	})

	t.Run("a partial result says what failed, and a page says where the next one starts", func(t *testing.T) {
		answer, _ := wrapText(t, `{"truncated":true,"error":"page failed",`+rows+`,"next_cursor":"c-2"}`)
		assert.Equal(t, true, answer["truncated"])
		assert.Equal(t, "page failed", answer["error"])
		assert.Equal(t, "c-2", answer["next_cursor"])
	})

	t.Run("a result that says nothing about it gets no such field", func(t *testing.T) {
		answer, _ := wrapText(t, `{"error":"","next_cursor":null,`+rows+`}`)
		for _, name := range []string{"has_more", "truncated", "truncated_reason", "partial", "note", "error", "next_cursor"} {
			assert.NotContains(t, answer, name)
		}
	})

	t.Run("a field too large for a small answer is left in the file", func(t *testing.T) {
		answer, _ := wrapText(t, `{"truncated":true,"note":"`+strings.Repeat("a", 10_000)+`","next_cursor":"`+strings.Repeat("c", 8192)+`"}`)
		assert.Equal(t, true, answer["truncated"])
		assert.NotContains(t, answer, "note")
		assert.Equal(t, []any{"note"}, answer["fields_only_in_stored_result"])
		assert.Len(t, answer["next_cursor"], 8192, "the longest cursor there is")
	})

	t.Run("a list", func(t *testing.T) {
		answer, stored := wrapText(t, `[{`+rows+`}]`)
		assert.Contains(t, answer, "resource_link")
		assert.Equal(t, `[{`+rows+`}]`, stored)
	})
}

// Decoding the text takes up to 60 times its size, so 20 results of the largest
// size a paged tool returns took more memory than an instance has.
func TestWrapMCPResultMemory(t *testing.T) {
	text := `{"has_more":true,"results":[{"a":1}` + strings.Repeat(`,{"a":1}`, (4<<20)/8) + `]}`
	ctx := WithGCSManager(ctxFor("oid-a", "k"), newTestManager(t, newFakeStore()))
	peak := testutil.PeakHeapGrowth(func() {
		var wg sync.WaitGroup
		for range 20 {
			wg.Go(func() {
				_, ok := WrapMCPResult(ctx, mcp.NewToolResultText(text), "tool").(map[string]interface{})
				assert.True(t, ok)
			})
		}
		wg.Wait()
	})
	t.Logf("peak heap growth %d MB", peak>>20)
	assert.Less(t, peak, uint64(512<<20))
}

// Benchmark token estimation
func BenchmarkEstimateTokenCount(b *testing.B) {
	data := map[string]interface{}{
		"sensor_id":     "abc-123-def-456",
		"hostname":      "server1.example.com",
		"ip_address":    "192.168.1.100",
		"status":        "online",
		"tags":          []string{"production", "web-server", "us-east-1"},
		"last_seen":     "2025-11-11T12:00:00Z",
		"agent_version": "1.2.3",
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		EstimateTokenCount(data)
	}
}

// Benchmark temp file creation
func BenchmarkUploadToTempFile(b *testing.B) {
	ctx := context.Background()
	cfg := &Config{Enabled: false}
	mgr, _ := NewManager(ctx, cfg)

	data := map[string]interface{}{
		"key":    "value",
		"number": 123,
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		result, _ := mgr.uploadToTempFile(data, "bench_tool")
		if result != nil {
			os.Remove(result.URL)
		}
	}
}
