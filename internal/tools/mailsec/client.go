package mailsec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/refractionpoint/lc-mcp-go/internal/auth"
	"github.com/refractionpoint/lc-mcp-go/internal/largebody"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
)

var httpClient = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

const maxResponseBytes = largebody.MaxBytes
const maxRequestBytes = 1 << 20
const maxAnalyzeRequestBytes = 16 << 20

// The parser accepts up to 100 MiB raw MIME. Base64 adds a third, so a
// privileged original-byte download needs more room than ordinary JSON reads.
const maxEMLResponseBytes = largebody.MailBytes

// JSON POSTs cannot use GenericPOSTRequest, which encodes form fields. All
// requests share the authenticated organization's API root, context and token.
// We never retry an ambiguous transport failure or a server refusal; a timeout
// does not prove that a provider action or an irreversible purge did not happen.
func request(ctx context.Context, method, suffix string, query url.Values, body map[string]interface{}) (map[string]interface{}, error) {
	var encoded []byte
	var err error
	if method == http.MethodPost {
		encoded, err = json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("cannot encode JSON: %w", err)
		}
		requestLimit := maxRequestBytes
		if suffix == "analyze" {
			requestLimit = maxAnalyzeRequestBytes
		}
		if len(encoded) > requestLimit {
			return nil, fmt.Errorf("JSON body exceeds this tool's %d MiB (%d bytes) request limit", requestLimit>>20, requestLimit)
		}
	}
	org, err := tools.GetOrganization(ctx)
	if err != nil {
		return nil, fmt.Errorf("cannot get organization: %w", err)
	}
	target := strings.TrimRight(auth.APIRoot(), "/") + "/v1/mailsec/" + url.PathEscape(org.GetOID()) + "/" + suffix
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	timeout := 45 * time.Second
	if strings.HasSuffix(suffix, "/actions") || strings.HasSuffix(suffix, "/test") || method == http.MethodDelete {
		timeout = 150 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if org.GetCurrentJWT() == "" {
		org.RefreshJWT(0)
	}
	for attempt := 0; attempt < 2; attempt++ {
		r, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(encoded))
		if err != nil {
			return nil, err
		}
		r.Header.Set("Authorization", "Bearer "+org.GetCurrentJWT())
		r.Header.Set("User-Agent", "lc-mcp-server")
		if method == http.MethodPost {
			r.Header.Set("Content-Type", "application/json")
		}
		response, err := httpClient.Do(r)
		if err != nil {
			return nil, fmt.Errorf("%s request did not return an outcome; inspect the action audit or bulk handle before retrying: %w", method, err)
		}
		responseLimit := maxResponseBytes
		if method == http.MethodGet && strings.HasSuffix(suffix, "/eml") {
			responseLimit = maxEMLResponseBytes
		}
		raw, release, readErr := largebody.ReadUpTo(ctx, response.Body, responseLimit)
		defer release()
		response.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("could not read the outcome; a write may already have completed: %w", readErr)
		}
		// Authentication is checked before any action. Only an explicit 401 can
		// refresh once; 429/5xx/timeouts never cause a second write.
		if response.StatusCode == http.StatusUnauthorized && attempt == 0 && org.RefreshJWT(0) != "" {
			release()
			continue
		}
		if response.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("HTTP %d: %s", response.StatusCode, largebody.ErrorText(raw))
		}
		if len(raw) > responseLimit {
			return nil, largebody.TooLargeError{Limit: int64(responseLimit)}
		}
		var out map[string]interface{}
		if err := largebody.Unmarshal(ctx, raw, &out); errors.Is(err, largebody.ErrBusy) {
			return nil, err
		} else if err != nil || out == nil {
			return nil, fmt.Errorf("server did not return a JSON object")
		}
		return out, nil
	}
	return nil, fmt.Errorf("authentication refresh failed")
}
