package gcs

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strconv"
	"time"

	"cloud.google.com/go/storage"
	"google.golang.org/api/option"

	"github.com/refractionpoint/lc-mcp-go/internal/auth"
)

// Config holds GCS configuration
type Config struct {
	BucketName        string
	TokenThreshold    int
	URLExpiryHours    int
	SignerServiceAcct string
	Enabled           bool
}

// LoadConfig loads GCS configuration from environment variables
func LoadConfig() *Config {
	bucketName := os.Getenv("GCS_BUCKET_NAME")

	// Parse token threshold with default
	tokenThreshold := 1000
	if val := os.Getenv("GCS_TOKEN_THRESHOLD"); val != "" {
		if parsed, err := strconv.Atoi(val); err == nil {
			tokenThreshold = parsed
		}
	}

	// Parse URL expiry with default
	urlExpiryHours := 24
	if val := os.Getenv("GCS_URL_EXPIRY_HOURS"); val != "" {
		if parsed, err := strconv.Atoi(val); err == nil {
			urlExpiryHours = parsed
		}
	}

	signerServiceAcct := os.Getenv("GCS_SIGNER_SERVICE_ACCOUNT")
	if signerServiceAcct == "" {
		signerServiceAcct = "mcp-server@lc-api.iam.gserviceaccount.com"
	}

	return &Config{
		BucketName:        bucketName,
		TokenThreshold:    tokenThreshold,
		URLExpiryHours:    urlExpiryHours,
		SignerServiceAcct: signerServiceAcct,
		Enabled:           bucketName != "",
	}
}

// Manager handles GCS operations for large results
type Manager struct {
	config *Config
	client *storage.Client
	store  objectStore
	// nameKey keys the tenant hashes embedded in object names.
	nameKey []byte
}

// NewManager creates a new GCS manager
func NewManager(ctx context.Context, config *Config) (*Manager, error) {
	if !config.Enabled {
		return &Manager{config: config}, nil
	}

	// Create GCS client with default credentials
	client, err := storage.NewClient(ctx, option.WithScopes(storage.ScopeFullControl))
	if err != nil {
		return nil, fmt.Errorf("failed to create GCS client: %w", err)
	}

	nameKey, err := newNameKey()
	if err != nil {
		client.Close()
		return nil, err
	}

	return &Manager{
		config:  config,
		client:  client,
		store:   newGCSStore(client, config.BucketName, config.SignerServiceAcct),
		nameKey: nameKey,
	}, nil
}

// Close closes the GCS client
func (m *Manager) Close() error {
	if m.client != nil {
		return m.client.Close()
	}
	return nil
}

// encodeJSON returns data as compact JSON. A json.RawMessage is returned as it
// is, not copied: it can be several MiB.
func encodeJSON(data interface{}) ([]byte, error) {
	if raw, ok := data.(json.RawMessage); ok {
		return raw, nil
	}
	jsonBytes, err := json.Marshal(data)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal JSON: %w", err)
	}
	return jsonBytes, nil
}

// EstimateTokenCount estimates token count from JSON data (roughly 4 chars per token)
func EstimateTokenCount(data interface{}) (int, error) {
	jsonBytes, err := encodeJSON(data)
	if err != nil {
		return 0, err
	}
	return len(jsonBytes) / 4, nil
}

// maxCarriedFieldBytes is the largest field carried from a stored result into
// the answer that links to it, so that the answer stays small. Cursors run to
// 8 KiB.
const maxCarriedFieldBytes = 9 << 10

// completenessFields returns the top-level fields by which a tool says that its
// result is cut short or incomplete, why, and where the rest starts. The answer
// that replaces a stored result carries them: without them it reads as a complete
// result, and the caller has to download the result to learn that it is not. A
// field too large to carry is named in "fields_only_in_stored_result".
func completenessFields(data interface{}) map[string]json.RawMessage {
	encoded, err := encodeJSON(data)
	if err != nil {
		return nil
	}
	var fields struct {
		HasMore         json.RawMessage `json:"has_more"`
		Truncated       json.RawMessage `json:"truncated"`
		TruncatedReason json.RawMessage `json:"truncated_reason"`
		Partial         json.RawMessage `json:"partial"`
		Note            json.RawMessage `json:"note"`
		Error           json.RawMessage `json:"error"`
		NextCursor      json.RawMessage `json:"next_cursor"`
	}
	if err := json.Unmarshal(encoded, &fields); err != nil {
		return nil // not an object
	}
	out := map[string]json.RawMessage{}
	left := []string{}
	for name, value := range map[string]json.RawMessage{
		"has_more":         fields.HasMore,
		"truncated":        fields.Truncated,
		"truncated_reason": fields.TruncatedReason,
		"partial":          fields.Partial,
		"note":             fields.Note,
		"error":            fields.Error,
		"next_cursor":      fields.NextCursor,
	} {
		if s := string(value); s == "" || s == "null" || s == `""` {
			continue // says nothing
		}
		if len(value) <= maxCarriedFieldBytes {
			out[name] = value
		} else {
			left = append(left, name)
		}
	}
	if len(left) > 0 {
		slices.Sort(left)
		out["fields_only_in_stored_result"], _ = json.Marshal(left) // strings always encode
	}
	return out
}

// errNoLargeResultStorage is returned when a large result has nowhere to go that
// the caller can read: GCS is not configured and the request does not run on the
// caller's own machine. The caller returns the result inline instead.
var errNoLargeResultStorage = errors.New("no storage is available for large results on this request")

// UploadResult represents the result of an upload operation
type UploadResult struct {
	URL      string
	FileSize int64
	IsTemp   bool // true if saved to temp file instead of GCS
}

// uploadToTempFile saves data to a temporary file and returns the path
func (m *Manager) uploadToTempFile(data interface{}, toolName string) (*UploadResult, error) {
	// Convert data to compact JSON
	jsonBytes, err := encodeJSON(data)
	if err != nil {
		return nil, err
	}

	// os.CreateTemp appends a random suffix and creates the file with O_EXCL and
	// mode 0600, so the name is unique and private to the server process.
	tempFile, err := os.CreateTemp("", fmt.Sprintf("lc-mcp-%s-*.json", sanitizeToolName(toolName)))
	if err != nil {
		return nil, fmt.Errorf("failed to create temp file: %w", err)
	}

	if _, err := tempFile.Write(jsonBytes); err != nil {
		tempFile.Close()
		os.Remove(tempFile.Name())
		return nil, fmt.Errorf("failed to write temp file: %w", err)
	}

	tempFile.Close()

	slog.Info("Saved large result to temp file",
		"path", tempFile.Name(),
		"size", len(jsonBytes))

	return &UploadResult{
		URL:      tempFile.Name(),
		FileSize: int64(len(jsonBytes)),
		IsTemp:   true,
	}, nil
}

// UploadToGCS uploads data to GCS and returns a signed URL. With GCS disabled it
// saves to a temp file and returns its path, but only for a request that runs on
// the caller's own machine (the stdio server, see auth.WithLocalFilesystemAccess):
// that is the one caller who can read a path on this host. A remote tenant of the
// shared HTTP server cannot, so for them it returns errNoLargeResultStorage (and
// writes nothing) and the result goes back inline.
func (m *Manager) UploadToGCS(ctx context.Context, data interface{}, toolName string) (*UploadResult, error) {
	if !m.config.Enabled {
		if !auth.HasLocalFilesystemAccess(ctx) {
			return nil, errNoLargeResultStorage
		}
		return m.uploadToTempFile(data, toolName)
	}

	// Convert data to compact JSON
	jsonBytes, err := encodeJSON(data)
	if err != nil {
		return nil, err
	}
	originalSize := len(jsonBytes)

	// Compress the JSON data with gzip
	var compressedBuf bytes.Buffer
	gzipWriter := gzip.NewWriter(&compressedBuf)
	if _, err := gzipWriter.Write(jsonBytes); err != nil {
		return nil, fmt.Errorf("failed to compress data: %w", err)
	}
	if err := gzipWriter.Close(); err != nil {
		return nil, fmt.Errorf("failed to close gzip writer: %w", err)
	}
	compressedBytes := compressedBuf.Bytes()
	compressedSize := len(compressedBytes)
	compressionRatio := float64(compressedSize) / float64(originalSize) * 100

	if m.store == nil {
		return nil, errors.New("storage is not initialized")
	}

	// Object names are <tenant hash>/<credential hash>/<tool>_<128-bit random id>.
	// The prefix is derived from the authenticated request, and the upload is
	// create-only, so one tenant's upload can never replace the object behind
	// another tenant's still-valid signed URL.
	prefix, err := tenantPrefix(ctx, m.nameKey)
	if err != nil {
		return nil, err
	}

	var (
		filename   string
		generation int64
	)
	for attempt := 1; ; attempt++ {
		filename, err = newObjectName(prefix, toolName)
		if err != nil {
			return nil, err
		}
		generation, err = m.store.Create(ctx, filename, compressedBytes)
		if err == nil {
			break
		}
		if !errors.Is(err, errObjectExists) {
			return nil, fmt.Errorf("failed to write to GCS: %w", err)
		}
		// 128-bit random names make this practically unreachable; if it happens,
		// pick a new name rather than touching the existing object.
		slog.Warn("Object name collision on create-only upload, regenerating",
			"tool", toolName, "attempt", attempt)
		if attempt >= maxCreateAttempts {
			return nil, fmt.Errorf("failed to write to GCS: object name collision persisted after %d attempts", maxCreateAttempts)
		}
	}

	// The signed URL is GET-only, short-lived and pinned to the generation just
	// written.
	expiryTime := time.Now().Add(signedURLExpiry(m.config.URLExpiryHours))
	signedURL, err := m.store.SignGetURL(ctx, filename, generation, expiryTime)
	if err != nil {
		return nil, fmt.Errorf("failed to generate signed URL: %w", err)
	}

	slog.Info("Uploaded large result to GCS",
		"filename", filename,
		"generation", generation,
		"original_size", originalSize,
		"compressed_size", compressedSize,
		"compression_ratio", fmt.Sprintf("%.1f%%", compressionRatio),
		"expires", expiryTime)

	return &UploadResult{
		URL:      signedURL,
		FileSize: int64(compressedSize),
		IsTemp:   false,
	}, nil
}

// ShouldUpload determines if a result should be uploaded based on token count
func (m *Manager) ShouldUpload(data interface{}) (bool, int, error) {
	tokenCount, err := EstimateTokenCount(data)
	if err != nil {
		return false, 0, err
	}

	return tokenCount > m.config.TokenThreshold, tokenCount, nil
}

// WrapResult wraps a tool result, uploading to GCS if it's too large
func (m *Manager) WrapResult(ctx context.Context, data interface{}, toolName string) (interface{}, error) {
	shouldUpload, tokenCount, err := m.ShouldUpload(data)
	if err != nil {
		slog.Warn("Failed to estimate token count, returning result inline",
			"tool", toolName,
			"error", err)
		return data, nil
	}

	if shouldUpload {
		slog.Info("Tool result exceeds threshold, uploading to storage",
			"tool", toolName,
			"tokens", tokenCount,
			"threshold", m.config.TokenThreshold)

		result, err := m.UploadToGCS(ctx, data, toolName)
		if err != nil {
			// Do not fall back to a server-local temp file: the caller is a remote
			// tenant who cannot read it. Report the failure so the caller returns
			// the original result inline.
			if errors.Is(err, errNoLargeResultStorage) {
				slog.Info("No storage for large results on this request, returning result inline",
					"tool", toolName,
					"tokens", tokenCount)
			} else {
				slog.Warn("Failed to upload to GCS, returning result inline",
					"tool", toolName,
					"error", err)
			}
			return nil, fmt.Errorf("failed to upload large result: %w", err)
		}

		// Return alternate response
		link := map[string]interface{}{
			"resource_link": result.URL,
			"resource_size": result.FileSize,
			"success":       true,
			"reason":        "results too large, see resource_link for content",
			"is_temp_file":  result.IsTemp,
		}
		for name, value := range completenessFields(data) {
			link[name] = value
		}
		return link, nil
	}

	slog.Info("Tool result within threshold, returning inline",
		"tool", toolName,
		"tokens", tokenCount,
		"threshold", m.config.TokenThreshold)

	return data, nil
}
