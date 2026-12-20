// Package pricing exposes the LimaCharlie pricing API to MCP clients: what each
// product costs for the caller (get_pricing) and what a quantity of products would
// cost per month (estimate_cost).
//
// Both tools work without an organization: with no oid they read the public or
// per-user pricing, with an oid the organization's own pricing. The API owns every
// amount and every rule (plans, free allowances, program tiers, discounts); this
// package only forwards the call with the caller's credential and returns the API's
// JSON unchanged, so a price can never be computed or cached on this side.
package pricing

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
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/refractionpoint/lc-mcp-go/internal/auth"
	"github.com/refractionpoint/lc-mcp-go/internal/largebody"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
)

const (
	// maxResponseBytes bounds what is read back from the API. The full catalog is a
	// few tens of KiB; this is only a guard against a misbehaving gateway.
	maxResponseBytes = largebody.ModestBytes
	requestTimeout   = 30 * time.Second
	// maxQuantity keeps a typo (an extra few zeros) from producing an estimate
	// nobody meant, and keeps every value exactly representable as a JSON number.
	maxQuantity = 1e15
)

var httpClient = &http.Client{
	Timeout:       requestTimeout,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

const contextDescription = "Prices depend on who is asking, and the response says which context applied (context.kind): " +
	"with no oid and no credential they are the public list prices; with a signed-in user's credential and no oid they are the prices a new organization of that user would get " +
	"(for example a negotiated plan for the user's email domain); with an oid they are that organization's own prices, including its plan, program tier and discounts. " +
	"An API key is not a user, so without an oid it gets the public prices. "

func init() {
	registerGetPricing()
	registerEstimateCost()
}

func registerGetPricing() {
	desc := "Get LimaCharlie pricing: the products, what each one costs and how billing works. " +
		contextDescription +
		"Returns products (each with a stable key such as edr or telemetry, a unit such as endpoint/month or GB, the price per unit, the list_price it is compared to, " +
		"the components the price is made of, free allowances and notes), the Builder program tiers (monthly minimum, commitment and per-product price), the discounts applied to the organization, " +
		"and billing_model notes (how usage is metered and invoiced). Amounts are decimal strings in USD, per display unit. " +
		"A product missing from the list could not be priced for this context; do not guess its price. " +
		"Use the product keys from this response as the quantities keys of estimate_cost. " +
		"With oid, requires the org.get and billing.ctrl permissions on that organization."
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "get_pricing",
		Description: desc,
		Profile:     "platform_admin",
		RequiresOID: false, // oid is an optional argument handled below: without it the call needs no organization at all
		Schema: mcp.NewTool("get_pricing",
			mcp.WithDescription(desc),
			mcp.WithString("oid", mcp.Description(oidDescription)),
			mcp.WithString("region", mcp.Description(regionDescription)),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: handleGetPricing,
	})
}

func registerEstimateCost() {
	desc := "Estimate the monthly cost of a set of LimaCharlie products. " +
		contextDescription +
		"Pass quantities as an object mapping a product key (the keys returned by get_pricing, for example edr, telemetry) to a non-negative number of that product's display unit " +
		"(the unit field in get_pricing, for example 500 endpoint/month or 200 GB). " +
		"The response has one line per product (unit_price, amount, whether a free allowance was applied and a note), the subtotal, the discounts, the total and the Builder program monthly minimum if one applies. " +
		"It is an estimate for one month; metered usage is billed per day and taxes are excluded. An unknown product key is refused with the list of valid keys. " +
		"With oid, requires the org.get and billing.ctrl permissions on that organization."
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "estimate_cost",
		Description: desc,
		Profile:     "platform_admin",
		RequiresOID: false,
		Schema: mcp.NewTool("estimate_cost",
			mcp.WithDescription(desc),
			mcp.WithString("oid", mcp.Description(oidDescription)),
			mcp.WithString("region", mcp.Description(regionDescription)),
			mcp.WithObject("quantities", mcp.Required(),
				mcp.Description("Map of product key (from get_pricing) to a non-negative number of that product's unit, e.g. {\"edr\": 500, \"telemetry\": 200}. At least one entry."),
				mcp.AdditionalProperties(map[string]any{"type": "number", "minimum": 0}),
			),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: handleEstimateCost,
	})
}

const (
	oidDescription = "Optional organization ID. When set, returns that organization's own pricing (its plan, program tier and discounts) " +
		"and requires org.get and billing.ctrl on it. When omitted, returns the public or signed-in-user pricing."
	regionDescription = "Optional datacenter region the prices apply to: usa (default), europe, canada, india, uk or australia. " +
		"An unknown region is refused with the list of valid values."
)

func handleGetPricing(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	oid, region, errResult := commonArgs(args)
	if errResult != nil {
		return errResult, nil
	}
	query := url.Values{}
	if region != "" {
		query.Set("region", region)
	}
	return forward(ctx, http.MethodGet, oid, "pricing", query, nil), nil
}

func handleEstimateCost(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	oid, region, errResult := commonArgs(args)
	if errResult != nil {
		return errResult, nil
	}
	quantities, err := parseQuantities(args["quantities"])
	if err != nil {
		return tools.ErrorResult(err.Error()), nil
	}
	body := map[string]interface{}{"quantities": quantities}
	if region != "" {
		body["region"] = region
	}
	return forward(ctx, http.MethodPost, oid, "pricing/estimate", nil, body), nil
}

// commonArgs reads and validates the arguments both tools share. A wrong type is
// refused rather than ignored: a caller that passed oid as a number would otherwise
// silently get the public prices and read them as its own.
func commonArgs(args map[string]interface{}) (oid, region string, errResult *mcp.CallToolResult) {
	var err error
	if oid, err = optionalString(args, "oid"); err != nil {
		return "", "", tools.ErrorResult(err.Error())
	}
	if oid != "" {
		if err := auth.ValidateOID(oid); err != nil {
			return "", "", tools.ErrorResultf("invalid oid: %v", err)
		}
	}
	if region, err = optionalString(args, "region"); err != nil {
		return "", "", tools.ErrorResult(err.Error())
	}
	return oid, strings.ToLower(region), nil
}

func optionalString(args map[string]interface{}, key string) (string, error) {
	raw, present := args[key]
	if !present || raw == nil {
		return "", nil
	}
	s, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("%s must be a string", key)
	}
	return strings.TrimSpace(s), nil
}

// parseQuantities checks the shape of quantities and nothing else. Which product
// keys exist, and what a quantity of them means, is the API's to say: it refuses an
// unknown key with the list of valid ones, which is better guidance than a copy of
// the catalog kept here would be.
func parseQuantities(raw interface{}) (map[string]float64, error) {
	obj, ok := raw.(map[string]interface{})
	if !ok || len(obj) == 0 {
		return nil, errors.New("quantities is required: an object mapping a product key from get_pricing to a number, e.g. {\"edr\": 500}")
	}
	out := make(map[string]float64, len(obj))
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys) // deterministic error for a given input
	for _, key := range keys {
		if strings.TrimSpace(key) == "" {
			return nil, errors.New("quantities has an empty product key")
		}
		n, ok := toFloat(obj[key])
		if !ok || math.IsNaN(n) || math.IsInf(n, 0) {
			return nil, fmt.Errorf("quantity for %q must be a number", key)
		}
		if n < 0 {
			return nil, fmt.Errorf("quantity for %q must not be negative", key)
		}
		if n > maxQuantity {
			return nil, fmt.Errorf("quantity for %q is implausibly large (limit %.0f)", key, maxQuantity)
		}
		out[key] = n
	}
	return out, nil
}

func toFloat(v interface{}) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	}
	return 0, false
}

// forward calls the pricing API as the caller and returns its JSON as the tool
// result. The API's own error text (it names the valid regions and product keys) is
// passed through, since that is what lets an agent correct its next call.
func forward(ctx context.Context, method, oid, suffix string, query url.Values, body map[string]interface{}) *mcp.CallToolResult {
	var encoded []byte
	if body != nil {
		var err error
		if encoded, err = json.Marshal(body); err != nil {
			return tools.ErrorResultf("cannot encode the request: %v", err)
		}
	}

	path := "/v1/" + suffix
	orgScoped := oid != ""
	if orgScoped {
		// An organization the caller names through an argument must consent to AI
		// agents like any other org-scoped call: switch the credential to that org
		// once, then run the same ai_agent.operate check on the switched context
		// (a no-op when enforcement is off).
		orgCtx, err := auth.WithOID(ctx, oid, nil)
		if err != nil {
			return tools.ErrorResultf("cannot read pricing of organization %s with this credential: %v", oid, err)
		}
		if err := tools.CheckAIAgentPermission(orgCtx, oid); err != nil {
			return tools.ErrorResult(err.Error())
		}
		ctx = orgCtx
		path = "/v1/orgs/" + url.PathEscape(oid) + "/" + suffix
	}
	// With no oid the call is made with whatever credential the caller has. Having
	// none is a normal case here (the public price list), but a credential that
	// exists and cannot be turned into a token is an error: answering with public
	// prices to someone who asked as themselves would be a wrong answer.
	org, err := credentialFor(ctx)
	if err != nil {
		return tools.ErrorResultf("cannot use the credential for this call: %v", err)
	}

	target := strings.TrimRight(auth.APIRoot(), "/") + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	callCtx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()

	for attempt := 0; attempt < 2; attempt++ {
		req, err := http.NewRequestWithContext(callCtx, method, target, bytes.NewReader(encoded))
		if err != nil {
			return tools.ErrorResultf("cannot build the request: %v", err)
		}
		req.Header.Set("User-Agent", "lc-mcp-server")
		req.Header.Set("Accept", "application/json")
		if encoded != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if jwt := org.jwt(); jwt != "" {
			req.Header.Set("Authorization", "Bearer "+jwt)
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			return tools.ErrorResultf("pricing request failed: %v", err)
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
		resp.Body.Close()
		if readErr != nil {
			return tools.ErrorResultf("cannot read the pricing response: %v", readErr)
		}
		// A 401 on a request that carried a token may only mean the token expired:
		// refresh once. Without a token the 401 stands. Both calls are reads, so a
		// second attempt cannot change anything.
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 && org.jwt() != "" && org.refresh() != "" {
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return tools.ErrorResult(describeFailure(resp.StatusCode, raw, orgScoped, oid))
		}
		if len(raw) > maxResponseBytes {
			return tools.ErrorResultf("cannot read the pricing response: %v", largebody.TooLargeError{Limit: maxResponseBytes})
		}
		if !json.Valid(raw) {
			return tools.ErrorResultf("the pricing API did not return JSON (HTTP %d)", resp.StatusCode)
		}
		return mcp.NewToolResultText(compact(raw))
	}
	return tools.ErrorResult("authentication refresh failed")
}

func describeFailure(status int, raw []byte, orgScoped bool, oid string) string {
	text := strings.TrimSpace(string(raw))
	if len(text) > 2048 {
		text = text[:2048] + "..."
	}
	switch {
	case status == http.StatusServiceUnavailable:
		return fmt.Sprintf("the pricing catalog is temporarily unavailable (HTTP 503): %s. Retry later; do not estimate prices from memory.", text)
	case (status == http.StatusForbidden || status == http.StatusUnauthorized) && orgScoped:
		return fmt.Sprintf("HTTP %d: not allowed to read the pricing of organization %s: %s. This needs the org.get and billing.ctrl permissions on that organization. Omit oid to read the public or user pricing instead.", status, oid, text)
	case status == http.StatusUnauthorized:
		return fmt.Sprintf("HTTP 401: the credential was rejected: %s", text)
	case status == http.StatusTooManyRequests:
		return fmt.Sprintf("HTTP 429: rate limited: %s", text)
	}
	return fmt.Sprintf("HTTP %d: %s", status, text)
}

// compact strips insignificant whitespace so the response costs the model as few
// tokens as the same data allows. The content is otherwise untouched.
func compact(raw []byte) string {
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		return string(raw)
	}
	return buf.String()
}
