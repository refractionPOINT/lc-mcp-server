package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
	"github.com/refractionpoint/lc-mcp-go/internal/auth"
	"github.com/refractionpoint/lc-mcp-go/internal/largebody"
)

// Extension action tools: one MCP tool per user-facing action of a product extension (ext-deception,
// ext-mitigation, ext-app-control), declared as data. The extension validates every request against its
// published request schema; the tool checks the argument types first so a mistyped filter is refused here
// instead of being silently dropped or sent as the wrong JSON type.
//
// A read action goes through the SDK (org.ExtensionRequest), which may resend a request whose answer was
// lost: harmless for a read. A write action is sent at most once (ExtensionRequestOnce), so a lost answer
// never creates a second drop, a second proposal or a second test run behind the caller's back.

// Extension action parameter kinds.
const (
	ExtParamString  = "string"
	ExtParamBool    = "bool"
	ExtParamInt     = "int"
	ExtParamStrings = "strings"
	ExtParamObject  = "object"
	ExtParamObjects = "objects"
)

// ExtParam is one parameter of an extension action, named as the extension's request schema names it.
type ExtParam struct {
	Name        string
	Kind        string
	Description string
	Required    bool
}

// ExtAction declares one extension action tool.
type ExtAction struct {
	// Name is the MCP tool name.
	Name string
	// Profile is the tool's primary profile (informational; profiles.yaml decides exposure).
	Profile string
	// Extension and Action are the extension request the tool makes.
	Extension string
	Action    string
	// Description is what the tool does, read by the model choosing a tool.
	Description string
	// ReadOnly is true when the action changes nothing; it must agree with the tool's annotation.
	ReadOnly bool
	// Impersonate sends the caller's own token as the impersonator, for actions the extension runs with
	// the caller's permissions.
	Impersonate bool
	Params      []ExtParam
	// AnyOf lists groups of parameters of which at least one must be given.
	AnyOf [][]string
}

var (
	extActionsMu sync.RWMutex
	extActions   = map[string]ExtAction{}
)

// ExtActionFor returns the declaration of an extension action tool.
func ExtActionFor(name string) (ExtAction, bool) {
	extActionsMu.RLock()
	defer extActionsMu.RUnlock()
	a, ok := extActions[name]
	return a, ok
}

// ExtActionToolFor returns the name of the dedicated tool that runs an extension's action with the caller's
// token, or "" when there is none. The tool may be outside the profile the caller uses.
func ExtActionToolFor(extension, action string) string {
	extActionsMu.RLock()
	defer extActionsMu.RUnlock()
	found := ""
	for name, a := range extActions {
		if a.Extension == extension && a.Action == action && a.Impersonate && (found == "" || name < found) {
			found = name
		}
	}
	return found
}

// RegisterExtAction registers an extension action tool.
func RegisterExtAction(a ExtAction) {
	extActionsMu.Lock()
	extActions[a.Name] = a
	extActionsMu.Unlock()
	options := []mcp.ToolOption{mcp.WithDescription(a.Description), mcp.WithReadOnlyHintAnnotation(a.ReadOnly)}
	for _, p := range a.Params {
		property := []mcp.PropertyOption{mcp.Description(p.Description)}
		if p.Required {
			property = append(property, mcp.Required())
		}
		switch p.Kind {
		case ExtParamString:
			options = append(options, mcp.WithString(p.Name, property...))
		case ExtParamBool:
			options = append(options, mcp.WithBoolean(p.Name, property...))
		case ExtParamInt:
			options = append(options, mcp.WithNumber(p.Name, property...))
		case ExtParamStrings:
			options = append(options, mcp.WithArray(p.Name, append(property, mcp.WithStringItems())...))
		case ExtParamObject:
			options = append(options, mcp.WithObject(p.Name, property...))
		case ExtParamObjects:
			options = append(options, mcp.WithArray(p.Name, append(property, mcp.Items(map[string]any{"type": "object"}))...))
		default:
			panic(fmt.Sprintf("%s: unknown extension parameter kind %q", a.Name, p.Kind))
		}
	}
	RegisterTool(&ToolRegistration{
		Name:        a.Name,
		Description: a.Description,
		Profile:     a.Profile,
		RequiresOID: true,
		Schema:      mcp.NewTool(a.Name, options...),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			return invokeExtAction(ctx, a, args)
		},
	})
}

func invokeExtAction(ctx context.Context, a ExtAction, args map[string]interface{}) (*mcp.CallToolResult, error) {
	data, err := CollectExtParams(a, args)
	if err != nil {
		return ErrorResult(err.Error()), nil
	}
	org, err := GetOrganization(ctx)
	if err != nil {
		return ErrorResultf("failed to get organization: %v", err), nil
	}
	var resp lc.Dict
	if a.ReadOnly {
		resp = lc.Dict{}
		err = ExtensionRequest(org, &resp, a.Extension, a.Action, data, a.Impersonate)
	} else {
		resp, err = ExtensionRequestOnce(ctx, org, a.Extension, a.Action, data, a.Impersonate)
	}
	if err != nil {
		return ExtensionErrorResult(a.Extension, err, "%s %s failed: %v", a.Extension, a.Action, err), nil
	}
	return SuccessResult(resp), nil
}

// CollectExtParams builds an extension action's request data from tool arguments. It refuses an argument the
// action does not take (oid aside, which selects the organization), a wrong type and a missing required
// parameter, rather than drop a caller's constraint.
func CollectExtParams(a ExtAction, args map[string]interface{}) (lc.Dict, error) {
	known := make(map[string]ExtParam, len(a.Params))
	for _, p := range a.Params {
		known[p.Name] = p
	}
	var unknown []string
	for name := range args {
		if _, ok := known[name]; !ok && name != "oid" {
			unknown = append(unknown, name)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return nil, fmt.Errorf("%s does not take %s", a.Name, strings.Join(unknown, ", "))
	}
	out := lc.Dict{}
	for _, p := range a.Params {
		value, present := args[p.Name]
		if !present || value == nil {
			if p.Required {
				return nil, fmt.Errorf("%s is required", p.Name)
			}
			continue
		}
		v, err := extParamValue(p, value)
		if err != nil {
			return nil, err
		}
		out[p.Name] = v
	}
	for _, group := range a.AnyOf {
		found := false
		for _, name := range group {
			if _, ok := out[name]; ok {
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("give %s", strings.Join(group, " or "))
		}
	}
	return out, nil
}

func extParamValue(p ExtParam, value interface{}) (interface{}, error) {
	switch p.Kind {
	case ExtParamString:
		s, ok := value.(string)
		if !ok {
			return nil, fmt.Errorf("%s must be a string", p.Name)
		}
		if p.Required && strings.TrimSpace(s) == "" {
			return nil, fmt.Errorf("%s must not be empty", p.Name)
		}
		return s, nil
	case ExtParamBool:
		b, ok := value.(bool)
		if !ok {
			return nil, fmt.Errorf("%s must be a boolean", p.Name)
		}
		return b, nil
	case ExtParamInt:
		var n float64
		switch v := value.(type) {
		case float64:
			n = v
		case int:
			n = float64(v)
		case int64:
			n = float64(v)
		case json.Number:
			f, err := v.Float64()
			if err != nil {
				return nil, fmt.Errorf("%s must be an integer", p.Name)
			}
			n = f
		default:
			return nil, fmt.Errorf("%s must be an integer", p.Name)
		}
		// Integers past 2^53 lose precision in a JSON number; none of the actions take one that large.
		if math.IsNaN(n) || math.IsInf(n, 0) || n != math.Trunc(n) || math.Abs(n) > 1<<53 {
			return nil, fmt.Errorf("%s must be an integer", p.Name)
		}
		return int64(n), nil
	case ExtParamStrings:
		var out []string
		switch v := value.(type) {
		case []string:
			out = append(out, v...)
		case []interface{}:
			for _, item := range v {
				s, ok := item.(string)
				if !ok {
					return nil, fmt.Errorf("%s must contain only strings", p.Name)
				}
				out = append(out, s)
			}
		default:
			return nil, fmt.Errorf("%s must be an array of strings", p.Name)
		}
		if out == nil {
			out = []string{}
		}
		return out, nil
	case ExtParamObject:
		m, ok := value.(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("%s must be an object", p.Name)
		}
		return m, nil
	case ExtParamObjects:
		items, ok := value.([]interface{})
		if !ok {
			return nil, fmt.Errorf("%s must be an array of objects", p.Name)
		}
		for _, item := range items {
			if _, ok := item.(map[string]interface{}); !ok {
				return nil, fmt.Errorf("%s must contain only objects", p.Name)
			}
		}
		return items, nil
	}
	return nil, fmt.Errorf("%s has an unknown kind %q", p.Name, p.Kind)
}

// ExtensionHTTPError is a non-2xx answer of the gateway to an extension request sent by ExtensionRequestOnce.
// Its text has the SDK's "api error: <status>: <body>" shape so ClassifyExtensionError reads both alike.
type ExtensionHTTPError struct {
	Status int
	Body   string
}

func (e *ExtensionHTTPError) Error() string {
	return fmt.Sprintf("api error: %d %s: %s", e.Status, http.StatusText(e.Status), e.Body)
}

// ErrExtensionOutcomeUnknown marks an extension write whose answer was lost: it was not delivered, or it was
// delivered and its outcome is unknown. Nothing re-sends it.
var ErrExtensionOutcomeUnknown = errors.New("the request was sent once and no answer came back: it was not delivered, or it was delivered with an unknown outcome. Read the current state before sending it again")

const (
	// extensionNoRetryHeader asks the gateway, the bridge and the extension manager for at most one delivery
	// on the extension request route.
	extensionNoRetryHeader = "X-LC-No-Retry"
	// extensionDeliveryUncertain is the gateway's and the extension manager's code for a no-retry request whose
	// single attempt brought no answer back.
	extensionDeliveryUncertain = "EXTENSION_DELIVERY_UNCERTAIN"
	// maxExtensionRequestBytes bounds the form a write sends; the gateway's form limit is 10 MB.
	maxExtensionRequestBytes = 8 << 20
	// maxExtensionResponseBytes bounds the answer a write reads.
	maxExtensionResponseBytes = largebody.MaxBytes
	// maxExtensionErrorBytes bounds the refusal text a write reports.
	maxExtensionErrorBytes = 4 << 10
)

// extensionRequestTimeout is longer than the gateway's own 10 minute budget for an extension request, so the
// gateway always answers first.
var extensionRequestTimeout = 11 * time.Minute

// extensionHTTPClient never follows a redirect: it would carry the caller's token where the gateway did not
// send it.
var extensionHTTPClient = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// resendAfter401 reports whether a write's answer allows one resend with a refreshed token: only a 401 from the
// gateway itself, which refuses the credential before forwarding anything. A 401 carrying an lc_error_code comes
// from behind the gateway (the request reached the backend), so it is never resent.
func resendAfter401(status int, body []byte) bool {
	return status == http.StatusUnauthorized && !bytes.Contains(body, []byte("lc_error_code:"))
}

// refreshExtensionJWT mints a new token for the organization's credential; "" when it cannot.
var refreshExtensionJWT = func(org *lc.Organization) string { return org.RefreshJWT(0) }

// SetExtensionJWTRefreshForTest replaces the token refresh ExtensionRequestOnce uses after a gateway 401, and
// returns a function restoring it. It panics outside a test binary.
func SetExtensionJWTRefreshForTest(refresh func(org *lc.Organization) string) (restore func()) {
	if !testing.Testing() {
		panic("tools.SetExtensionJWTRefreshForTest called outside a test binary")
	}
	previous := refreshExtensionJWT
	refreshExtensionJWT = refresh
	return func() { refreshExtensionJWT = previous }
}

// ExtensionRequest is org.ExtensionRequest for a request that may carry the caller's token (impersonate). The
// SDK fills that token in before it mints the first one for an API key, so the first request of an API key
// caller would carry an empty token and be refused: mint it first.
func ExtensionRequest(org *lc.Organization, resp *lc.Dict, extension, action string, data lc.Dict, impersonate bool) error {
	if impersonate && org.GetCurrentJWT() == "" {
		refreshExtensionJWT(org)
	}
	return org.ExtensionRequest(resp, extension, action, data, impersonate)
}

// ExtensionRequestOnce sends an extension request at most once: the X-LC-No-Retry header keeps every hop from
// replaying it, and this client resends only after an explicit 401 (the gateway authenticates before it
// forwards anything). It is for actions with side effects; reads use org.ExtensionRequest.
func ExtensionRequestOnce(ctx context.Context, org *lc.Organization, extension, action string, data lc.Dict, impersonate bool) (lc.Dict, error) {
	if data == nil {
		data = lc.Dict{}
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		return nil, fmt.Errorf("cannot encode the request: %w", err)
	}
	target := strings.TrimRight(auth.APIRoot(), "/") + "/v1/extension/request/" + url.PathEscape(extension)
	ctx, cancel := context.WithTimeout(ctx, extensionRequestTimeout)
	defer cancel()
	jwt := org.GetCurrentJWT()
	if jwt == "" {
		jwt = refreshExtensionJWT(org)
	}
	for attempt := 0; attempt < 2; attempt++ {
		form := url.Values{"oid": {org.GetOID()}, "action": {action}, "data": {string(encoded)}}
		if impersonate {
			form.Set("impersonator_jwt", jwt)
		}
		body := form.Encode()
		if len(body) > maxExtensionRequestBytes {
			return nil, fmt.Errorf("the request is %d bytes, over the %d byte limit", len(body), maxExtensionRequestBytes)
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(body))
		if err != nil {
			return nil, err
		}
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Authorization", "Bearer "+jwt)
		r.Header.Set("User-Agent", "lc-mcp-server")
		r.Header.Set(extensionNoRetryHeader, "true")
		response, err := extensionHTTPClient.Do(r)
		if err != nil {
			return nil, fmt.Errorf("%w (%v)", ErrExtensionOutcomeUnknown, err)
		}
		raw, readErr := io.ReadAll(io.LimitReader(response.Body, maxExtensionResponseBytes+1))
		response.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("%w (reading the answer failed: %v)", ErrExtensionOutcomeUnknown, readErr)
		}
		if attempt == 0 && resendAfter401(response.StatusCode, raw) {
			if fresh := refreshExtensionJWT(org); fresh != "" {
				jwt = fresh
				continue
			}
		}
		if response.StatusCode < 200 || response.StatusCode > 299 {
			text := strings.TrimSpace(string(raw))
			if len(text) > maxExtensionErrorBytes {
				text = text[:maxExtensionErrorBytes] + "…"
			}
			// A server error or a timeout can come after the request was forwarded (a gateway pod dying mid-request,
			// a load balancer timing out first): the write may have happened. Only a 4xx is a refusal.
			if strings.Contains(text, extensionDeliveryUncertain) || response.StatusCode >= 500 || response.StatusCode == http.StatusRequestTimeout {
				return nil, fmt.Errorf("%w (%d: %s)", ErrExtensionOutcomeUnknown, response.StatusCode, text)
			}
			return nil, &ExtensionHTTPError{Status: response.StatusCode, Body: text}
		}
		if len(raw) > maxExtensionResponseBytes {
			return nil, fmt.Errorf("the request was processed: %w", largebody.TooLargeError{Limit: maxExtensionResponseBytes})
		}
		out := lc.Dict{}
		if len(strings.TrimSpace(string(raw))) == 0 {
			return out, nil
		}
		if err := largebody.Unmarshal(ctx, raw, &out); errors.Is(err, largebody.ErrBusy) {
			return nil, err
		} else if err != nil {
			return nil, fmt.Errorf("the extension's answer is not a JSON object; the request was processed")
		}
		return out, nil
	}
	return nil, fmt.Errorf("authentication refresh failed")
}
