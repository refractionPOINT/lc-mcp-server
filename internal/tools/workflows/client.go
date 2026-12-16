package workflows

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/refractionpoint/lc-mcp-go/internal/auth"
	"github.com/refractionpoint/lc-mcp-go/internal/largebody"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
)

// The Workflows runtime is reached through the LimaCharlie gateway's /v1/workflows/{oid}/... routes, with the
// caller's own token: the gateway checks the caller's workflow.* permissions, adds the verified identity and makes
// one RPC to the org's regional workflows service. This client never retries a call that reached the gateway,
// except once after an explicit 401 (authentication is checked before the gateway sends anything on), so a start,
// a decision or a cancel is sent exactly once. A lost answer to a start is recovered by calling it again with the
// SAME idempotency_key, which the caller chose; this client never does that on its own.
//
// Request bodies carry workflow definitions, inputs and mocked outputs, which may hold sensitive values: nothing
// here logs a request or an answer.

// httpClient never follows a redirect: a redirect would carry the caller's token somewhere the gateway did not name.
var httpClient = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

const (
	// maxRequestBytes is the gateway's request body ceiling for the workflows routes.
	maxRequestBytes = 1 << 20
	// maxResponseBytes bounds an answer. A run's history and a simulation are bounded by the service far below it.
	maxResponseBytes = 8 << 20
)

// requestTimeout is longer than the gateway's own budget for one workflows RPC (30 s plus 5 s of grace), so the
// gateway always answers first: a client that gave up earlier could not tell whether a start was taken.
var requestTimeout = 45 * time.Second

// call is one gateway call.
type call struct {
	method string
	// suffix is the route under /v1/workflows/{oid}/, already path-escaped where it carries an id.
	suffix string
	// body is sent as JSON on a POST. A nil body on a POST is sent as {}.
	body map[string]interface{}
}

// gatewayError is a non-2xx answer of the gateway. The workflows routes answer refusals as {"error": <code>}
// with one of bad_request, forbidden, not_found, conflict or unavailable (or a gateway message for a refused
// envelope, a timeout or an unreachable service).
type gatewayError struct {
	Status  int
	Message string
}

func (e *gatewayError) Error() string {
	return fmt.Sprintf("HTTP %d: %s", e.Status, e.Message)
}

// do sends the call as the authenticated caller and decodes the JSON object the gateway answered.
func do(ctx context.Context, c call) (map[string]interface{}, error) {
	var encoded []byte
	if c.method == http.MethodPost {
		body := c.body
		if body == nil {
			body = map[string]interface{}{}
		}
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false) // Keep story expressions like <<value>> within the request budget.
		if err := enc.Encode(body); err != nil {
			return nil, fmt.Errorf("cannot encode the request as JSON")
		}
		encoded = bytes.TrimSuffix(b.Bytes(), []byte{'\n'})
		if len(encoded) > maxRequestBytes {
			return nil, fmt.Errorf("the request is %d bytes, over the %d byte limit of the workflows API", len(encoded), maxRequestBytes)
		}
	}
	org, err := tools.GetOrganization(ctx)
	if err != nil {
		return nil, fmt.Errorf("cannot get organization: %w", err)
	}
	target := strings.TrimRight(auth.APIRoot(), "/") + "/v1/workflows/" + url.PathEscape(org.GetOID()) + "/" + c.suffix
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	if org.GetCurrentJWT() == "" {
		org.RefreshJWT(0)
	}
	for attempt := 0; attempt < 2; attempt++ {
		r, err := http.NewRequestWithContext(ctx, c.method, target, bytes.NewReader(encoded))
		if err != nil {
			return nil, err
		}
		r.Header.Set("Authorization", "Bearer "+org.GetCurrentJWT())
		r.Header.Set("User-Agent", "lc-mcp-server")
		if c.method == http.MethodPost {
			r.Header.Set("Content-Type", "application/json")
		}
		response, err := httpClient.Do(r)
		if err != nil {
			// The request may or may not have reached the workflows service: never re-send it from here.
			return nil, fmt.Errorf("the request to the workflows API failed; its outcome is unknown: %w", err)
		}
		raw, readErr := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
		response.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("could not read the workflows API's answer; its outcome is unknown: %w", readErr)
		}
		if len(raw) > maxResponseBytes {
			return nil, fmt.Errorf("the workflows API's answer exceeded %d bytes", maxResponseBytes)
		}
		// The gateway authenticates before it sends anything to the workflows service, so a 401 is the only
		// answer that is safe to repeat, once, after a token refresh.
		if response.StatusCode == http.StatusUnauthorized && attempt == 0 && org.RefreshJWT(0) != "" {
			continue
		}
		if response.StatusCode < 200 || response.StatusCode > 299 {
			return nil, &gatewayError{Status: response.StatusCode, Message: errorMessage(raw)}
		}
		var out map[string]interface{}
		if err := largebody.Unmarshal(ctx, raw, &out); errors.Is(err, largebody.ErrBusy) {
			return nil, err
		} else if err != nil || out == nil {
			return nil, fmt.Errorf("the workflows API did not answer with a JSON object")
		}
		return out, nil
	}
	return nil, fmt.Errorf("authentication refresh failed")
}

// Proxy responses can repeat inputs or contain untrusted instructions.
// Only relay the gateway's fixed workflow refusal codes to an agent.
func errorMessage(raw []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(raw, &e) == nil {
		switch e.Error {
		case "bad_request", "forbidden", "not_found", "conflict", "unavailable":
			return e.Error
		}
	}
	return "workflow request failed"
}
