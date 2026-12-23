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
	"regexp"
	"strings"
	"time"
	"unicode"

	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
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
// Request bodies carry run inputs and signal values, which may hold sensitive values: nothing
// here logs a request or an answer.

// httpClient never follows a redirect: a redirect would carry the caller's token somewhere the gateway did not name.
var httpClient = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

const (
	// maxRequestBytes is the gateway's request body ceiling for the workflows routes.
	maxRequestBytes = 1 << 20
	// maxResponseBytes bounds an answer. A run's history and a simulation are bounded by the service far below it.
	maxResponseBytes = largebody.ModestBytes
	// workflowRoutes is where the workflows routes are, under /v1/.
	workflowRoutes = "workflows/"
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

// gatewayError is a non-2xx answer of the gateway. The workflows routes answer refusals as the contract's Error
// (error_code, reason_code, field, message, retryable, retry_after_ms), or as {"error": <code>} when the gateway itself refuses.
type gatewayError struct {
	Status  int
	Message string
	// Code is the contract's error_code, empty when the answer is not a contract Error.
	Code string
	// Sentence says why the call was refused, which field or limit it is about and what is allowed. It never holds a
	// value that was sent. Empty when the service gave none.
	Sentence string
	// contract says that the whole answer has the shape of the contract's Error, so that its text can be relayed.
	contract bool
}

// unknownOutcome says whether the service may have taken the call although it was not confirmed.
func (e *gatewayError) unknownOutcome() bool {
	return e.Status >= 500 || e.Status == http.StatusRequestTimeout || e.Code == "outcome_unknown" || e.Code == "incomplete"
}

func (e *gatewayError) Error() string {
	if e.Sentence != "" {
		return fmt.Sprintf("HTTP %d: %s: %s", e.Status, e.Message, e.Sentence)
	}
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
		enc.SetEscapeHTML(false) // Send inputs as written, within the request budget.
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
	status, raw, err := send(ctx, org, c.method, workflowRoutes+url.PathEscape(org.GetOID())+"/"+c.suffix, "application/json", encoded)
	if err != nil {
		return nil, err
	}
	if status < 200 || status > 299 {
		return nil, refusal(status, raw)
	}
	return decodeObject(ctx, raw)
}

func decodeObject(ctx context.Context, raw []byte) (map[string]interface{}, error) {
	if len(raw) > maxResponseBytes {
		return nil, largebody.TooLargeError{Limit: maxResponseBytes}
	}
	var out map[string]interface{}
	if err := largebody.Unmarshal(ctx, raw, &out); errors.Is(err, largebody.ErrBusy) {
		return nil, err
	} else if err != nil || out == nil {
		return nil, fmt.Errorf("the workflows API did not answer with a JSON object")
	}
	return out, nil
}

// send makes one request to a route under /v1/ and returns the answer, which is at most one byte over the limit.
// Only an explicit 401 is sent again, once.
func send(ctx context.Context, org *lc.Organization, method, route, contentType string, encoded []byte) (int, []byte, error) {
	target := strings.TrimRight(auth.APIRoot(), "/") + "/v1/" + route
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	if org.GetCurrentJWT() == "" {
		org.RefreshJWT(0)
	}
	for attempt := 0; attempt < 2; attempt++ {
		r, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(encoded))
		if err != nil {
			return 0, nil, err
		}
		r.Header.Set("Authorization", "Bearer "+org.GetCurrentJWT())
		r.Header.Set("User-Agent", "lc-mcp-server")
		if method == http.MethodPost {
			r.Header.Set("Content-Type", contentType)
		}
		if strings.HasPrefix(route, workflowRoutes) {
			// Without this the service sends only the reasons that older clients know, and no sentence.
			r.Header.Set("Accept", "application/json; errors=detailed")
		}
		response, err := httpClient.Do(r)
		if err != nil {
			// The request may or may not have reached the workflows service: never re-send it from here.
			return 0, nil, fmt.Errorf("the request to the workflows API failed; its outcome is unknown: %w", err)
		}
		raw, readErr := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
		response.Body.Close()
		if readErr != nil {
			return 0, nil, fmt.Errorf("could not read the workflows API's answer; its outcome is unknown: %w", readErr)
		}
		// The gateway authenticates before it sends anything to the workflows service, so a 401 is the only
		// answer that is safe to repeat, once, after a token refresh.
		if response.StatusCode == http.StatusUnauthorized && attempt == 0 && org.RefreshJWT(0) != "" {
			continue
		}
		return response.StatusCode, raw, nil
	}
	return 0, nil, fmt.Errorf("authentication refresh failed")
}

var (
	errorCodes = map[string]bool{
		"invalid": true, "denied": true, "not_found": true, "conflict": true, "budget_exceeded": true, "unavailable": true,
		"incomplete": true, "outcome_unknown": true, "unprocessable": true,
	}
	// gatewayCodes are the refusals the gateway answers itself, before it calls the service.
	gatewayCodes = map[string]bool{"unauthorized": true, "forbidden": true, "not_found": true, "unavailable": true}
	// reasonRe and fieldRe are the shapes of a reason_code and of a field path (queue.ttl_seconds, dr_rules[3]): names,
	// never values or prose.
	reasonRe = regexp.MustCompile(`^[A-Za-z][A-Za-z_]{0,63}$`)
	fieldRe  = regexp.MustCompile(`^[A-Za-z0-9_./\[\]-]{1,256}$`)
	// missingRe is the gateway's answer to a caller without a permission that the route needs.
	missingRe = regexp.MustCompile(`^unauthorized: missing permission ([a-z][a-z0-9_.]{0,63})$`)
)

// maxSentence bounds the text of a refusal, in bytes.
const maxSentence = 1024

// sentence bounds the text of a refusal and keeps it on one line.
func sentence(text string) string {
	text = strings.Join(strings.FieldsFunc(strings.ToValidUTF8(text, ""), func(r rune) bool {
		return unicode.IsControl(r) || unicode.IsSpace(r) || unicode.Is(unicode.Cf, r)
	}), " ")
	if len(text) > maxSentence {
		text = strings.ToValidUTF8(text[:maxSentence], "") + "..."
	}
	return text
}

// contractStatus is the HTTP status of each code. A timeout or a lost answer can also be a 502 or a 504, and a body that
// is too large or of another type a 413 or a 415.
var contractStatus = map[string]int{
	"invalid": 400, "unprocessable": 422, "denied": 403, "not_found": 404, "conflict": 409, "incomplete": 409,
	"outcome_unknown": 409, "budget_exceeded": 429, "unavailable": 503,
}

// isContract reports whether an answer is the contract's Error: only its members, in their shapes, and the status of its code. The answer
// to a refused policy write also repeats the status, and has its text in error.
func isContract(status int, code string, raw []byte) bool {
	var members map[string]interface{}
	if json.Unmarshal(raw, &members) != nil {
		return false
	}
	for name, value := range members {
		switch name {
		case "error_code", "message", "retryable", "retry_after_ms", "error":
		case "reason_code":
			if reason, _ := value.(string); !reasonRe.MatchString(reason) {
				return false
			}
		case "field":
			if field, _ := value.(string); !fieldRe.MatchString(field) {
				return false
			}
		case "http_status":
			if value != float64(status) {
				return false
			}
		default:
			return false
		}
	}
	if _, ok := members["retryable"].(bool); !ok {
		return false
	}
	switch status {
	case contractStatus[code]:
		return true
	case http.StatusBadGateway, http.StatusGatewayTimeout:
		return code == "unavailable" || code == "outcome_unknown"
	case http.StatusRequestEntityTooLarge, http.StatusUnsupportedMediaType:
		return code == "invalid"
	}
	return false
}

// refusal builds the error of a non-2xx answer. A proxy's answer can repeat inputs or hold untrusted instructions, so
// only a contract Error is relayed to an agent: the fixed codes, the reason, the field path, the retry advice and the one
// bounded sentence that the contract promises to hold no value.
func refusal(status int, raw []byte) *gatewayError {
	out := &gatewayError{Status: status, Message: "workflow request failed"}
	var e struct {
		Error        interface{} `json:"error"`
		ErrorCode    string      `json:"error_code"`
		ReasonCode   string      `json:"reason_code"`
		Field        string      `json:"field"`
		Text         interface{} `json:"message"`
		Retryable    bool        `json:"retryable"`
		RetryAfterMS uint64      `json:"retry_after_ms"`
	}
	if json.Unmarshal(raw, &e) != nil {
		return out
	}
	if !errorCodes[e.ErrorCode] {
		if code, _ := e.Error.(string); gatewayCodes[code] {
			out.Message = code
		} else if missing := missingRe.FindStringSubmatch(code); missing != nil && status == http.StatusUnauthorized {
			out.Message = "the caller needs the permission " + missing[1]
		}
		return out
	}
	out.Code, out.Message, out.contract = e.ErrorCode, e.ErrorCode, isContract(status, e.ErrorCode, raw)
	if text, _ := e.Text.(string); out.contract {
		out.Sentence = sentence(text)
	}
	out.Message += details(e.ReasonCode, e.Field, e.Retryable, e.RetryAfterMS)
	return out
}

// details is the reason, the field and the retry advice of a refusal, after its code.
func details(reason, field string, retryable bool, retryAfterMS uint64) string {
	text := ""
	if reasonRe.MatchString(reason) {
		text += " " + reason
	}
	if fieldRe.MatchString(field) {
		text += " (field " + field + ")"
	}
	if retryAfterMS > 0 {
		text += fmt.Sprintf(", try again in %d ms", retryAfterMS)
	} else if retryable {
		text += ", can be tried again later"
	}
	return text
}

// sdkError is an error of the SDK's workflow calls as an agent may see it: a refusal in the form of this client's own, or
// a fixed text. The SDK relays a text of the service only when the contract promises that it holds no value, and its own
// refusals of a policy name fields and never values.
func sdkError(err error) error {
	var e *lc.WorkflowError
	switch {
	case errors.As(err, &e) && e.Status != 0:
		return &gatewayError{Status: e.Status, Code: e.Code, Message: e.Code + details(e.Reason, e.Field, e.Retryable, e.RetryAfterMS), Sentence: sentence(e.Message)}
	case e != nil && e.Code == "authentication_failed":
		return errors.New("authentication failed")
	case errors.Is(err, lc.ErrWorkflowRequest), errors.Is(err, lc.ErrWorkflowIncomplete):
		return errors.New(sentence(err.Error()))
	}
	return errors.New("the request to the workflows API failed or got no answer")
}
