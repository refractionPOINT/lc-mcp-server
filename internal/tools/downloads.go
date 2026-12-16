package tools

import (
	"context"
	"encoding/base64"
	"errors"
	"io"

	"github.com/refractionpoint/lc-mcp-go/internal/largebody"
)

// MaxInlineDownloadBytes bounds how much of a file a tool returns inline, in
// base64. Results above the large-result threshold are moved to storage by the
// shared result wrapper when it is configured; this cap keeps one call from
// materialising an unbounded response regardless.
const MaxInlineDownloadBytes = 25 << 20

// How much of a CSV export a tool returns when the caller does not say, and at most.
const (
	DefaultExportBytes = 1 << 20
	MaxExportBytes     = 8 << 20
)

// ErrDownloadTooLarge is returned for a file larger than MaxInlineDownloadBytes.
var ErrDownloadTooLarge = errors.New("above the 25 MiB limit for inline retrieval")

// InlineDownload reads a file from r and answers with answer(its size, its
// content in base64). It stops reading at MaxInlineDownloadBytes.
func InlineDownload(ctx context.Context, r io.Reader, answer func(size int, content string) map[string]interface{}) (string, error) {
	data, release, err := largebody.ReadUpTo(ctx, r, MaxInlineDownloadBytes)
	defer release()
	if err != nil {
		return "", err
	}
	if len(data) > MaxInlineDownloadBytes {
		logRefused(ctx, limitDownloadBytes, MaxInlineDownloadBytes)
		return "", ErrDownloadTooLarge
	}
	done, err := largebody.BeforeEncode(ctx, len(data))
	if err != nil {
		return "", err
	}
	defer done()
	return ToJSON(answer(len(data), base64.StdEncoding.EncodeToString(data))), nil
}
