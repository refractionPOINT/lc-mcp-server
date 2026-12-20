package pricing

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/refractionpoint/lc-mcp-go/internal/auth"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// apiRoot follows LC_API_URL exactly as the tools do, so the suite also passes
// when run against a staging setup.
var apiRoot = auth.APIRoot()

const (
	fixtureOID      = "11111111-1111-4111-8111-111111111111"
	otherOID        = "22222222-2222-4222-8222-222222222222"
	samplePricing   = `{"context":{"kind":"public","region":"usa","oid":null,"program":null,"custom_pricing":false},"currency":"USD","products":[{"key":"edr","price":"3.00","list_price":"3.00","unit":"endpoint/month"}],"programs":[],"discounts":[],"billing_model":[]}`
	sampleEstimate  = `{"context":{"kind":"public"},"currency":"USD","lines":[{"product_key":"edr","quantity":"500","unit_price":"3.00","amount":"1500.00"}],"subtotal":"1500.00","discounts":[],"total":"1500.00","monthly_minimum":null}`
	syntheticSecret = ".synthetic"
)

type mockTransport func(*http.Request) (*http.Response, error)

func (f mockTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// recorded is what the mocked API saw.
type recorded struct {
	method, url, authorization, contentType string
	body                                    string
}

// mockAPI replaces the HTTP client with one that records every request and answers
// each with the given status and body.
func mockAPI(t *testing.T, status int, body string) *[]recorded {
	t.Helper()
	var seen []recorded
	original := httpClient
	t.Cleanup(func() { httpClient = original })
	httpClient = &http.Client{
		CheckRedirect: original.CheckRedirect,
		Transport: mockTransport(func(r *http.Request) (*http.Response, error) {
			var raw []byte
			if r.Body != nil {
				raw, _ = io.ReadAll(r.Body)
			}
			seen = append(seen, recorded{
				method: r.Method, url: r.URL.String(), authorization: r.Header.Get("Authorization"),
				contentType: r.Header.Get("Content-Type"), body: string(raw),
			})
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
		}),
	}
	return &seen
}

func syntheticJWT() string {
	payload := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"exp":%d}`, time.Now().Add(time.Hour).Unix())))
	return "eyJhbGciOiJIUzI1NiJ9." + payload + syntheticSecret
}

func withCache(t *testing.T) context.Context {
	t.Helper()
	cache := auth.NewSDKCache(time.Minute, nil)
	t.Cleanup(cache.Close)
	return auth.WithSDKCache(context.Background(), cache)
}

// orgCredential is a single-organization credential (an API key's JWT).
func orgCredential(t *testing.T) context.Context {
	return auth.WithAuthContext(withCache(t), &auth.AuthContext{Mode: auth.AuthModeNormal, OID: fixtureOID, JWTToken: syntheticJWT()})
}

// userCredential is a multi-organization credential not pinned to an organization.
func userCredential(t *testing.T) context.Context {
	return auth.WithAuthContext(withCache(t), &auth.AuthContext{Mode: auth.AuthModeUIDOAuth, UID: "user-uid", JWTToken: syntheticJWT()})
}

func call(t *testing.T, ctx context.Context, name string, args map[string]interface{}) *mcp.CallToolResult {
	t.Helper()
	reg, ok := tools.GetTool(name)
	require.True(t, ok, "tool not registered: %s", name)
	result, err := reg.Invoke(ctx, args)
	require.NoError(t, err)
	require.NotNil(t, result)
	return result
}

func text(t *testing.T, result *mcp.CallToolResult) string {
	t.Helper()
	var b strings.Builder
	for _, c := range result.Content {
		if tc, ok := c.(mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return b.String()
}

func TestRegistration(t *testing.T) {
	for _, name := range []string{"get_pricing", "estimate_cost"} {
		t.Run(name, func(t *testing.T) {
			reg, ok := tools.GetTool(name)
			require.True(t, ok)
			assert.Equal(t, "platform_admin", reg.Profile)
			// Both work without an organization; oid is an optional argument.
			assert.False(t, reg.RequiresOID)
			assert.NotNil(t, reg.Handler)

			props := reg.ToolSchema().InputSchema.Properties
			assert.Contains(t, props, "oid")
			assert.Contains(t, props, "region")
			assert.NotContains(t, reg.ToolSchema().InputSchema.Required, "oid", "oid must stay optional")

			// What an agent needs in order to use the tool correctly.
			for _, want := range []string{"public", "oid", "billing.ctrl", "context.kind"} {
				assert.Contains(t, reg.Description, want)
			}
			ann := reg.ToolSchema().Annotations
			require.NotNil(t, ann.ReadOnlyHint)
			assert.True(t, *ann.ReadOnlyHint)
		})
	}

	est, _ := tools.GetTool("estimate_cost")
	assert.Equal(t, []string{"quantities"}, est.ToolSchema().InputSchema.Required)
	assert.Contains(t, est.Description, "get_pricing")
	get, _ := tools.GetTool("get_pricing")
	assert.Contains(t, get.Description, "estimate_cost")
}

func TestGetPricing(t *testing.T) {
	t.Run("anonymous caller reads the public price list without a token", func(t *testing.T) {
		seen := mockAPI(t, 200, samplePricing)
		result := call(t, context.Background(), "get_pricing", nil)
		require.False(t, result.IsError, text(t, result))
		require.Len(t, *seen, 1)
		got := (*seen)[0]
		assert.Equal(t, http.MethodGet, got.method)
		assert.Equal(t, apiRoot+"/v1/pricing", got.url)
		assert.Empty(t, got.authorization)
		// The API's JSON comes back unchanged.
		assert.JSONEq(t, samplePricing, text(t, result))
	})

	t.Run("region is forwarded, normalised and escaped", func(t *testing.T) {
		seen := mockAPI(t, 200, samplePricing)
		result := call(t, context.Background(), "get_pricing", map[string]interface{}{"region": " Europe "})
		require.False(t, result.IsError, text(t, result))
		assert.Equal(t, apiRoot+"/v1/pricing?region=europe", (*seen)[0].url)
	})

	t.Run("a signed-in user without oid is sent with their token to the user route", func(t *testing.T) {
		seen := mockAPI(t, 200, samplePricing)
		result := call(t, userCredential(t), "get_pricing", nil)
		require.False(t, result.IsError, text(t, result))
		require.Len(t, *seen, 1)
		assert.Equal(t, apiRoot+"/v1/pricing", (*seen)[0].url)
		assert.True(t, strings.HasPrefix((*seen)[0].authorization, "Bearer eyJ"), (*seen)[0].authorization)
	})

	t.Run("an oid reads that organization's own pricing", func(t *testing.T) {
		seen := mockAPI(t, 200, samplePricing)
		result := call(t, orgCredential(t), "get_pricing", map[string]interface{}{"oid": fixtureOID, "region": "usa"})
		require.False(t, result.IsError, text(t, result))
		require.Len(t, *seen, 1)
		assert.Equal(t, apiRoot+"/v1/orgs/"+fixtureOID+"/pricing?region=usa", (*seen)[0].url)
		assert.Equal(t, http.MethodGet, (*seen)[0].method)
		assert.NotEmpty(t, (*seen)[0].authorization)
	})

	t.Run("a multi-org credential can name any organization", func(t *testing.T) {
		seen := mockAPI(t, 200, samplePricing)
		result := call(t, userCredential(t), "get_pricing", map[string]interface{}{"oid": otherOID})
		require.False(t, result.IsError, text(t, result))
		assert.Equal(t, apiRoot+"/v1/orgs/"+otherOID+"/pricing", (*seen)[0].url)
		assert.NotEmpty(t, (*seen)[0].authorization)
	})

	t.Run("a single-org credential cannot read another organization, and nothing is sent", func(t *testing.T) {
		seen := mockAPI(t, 200, samplePricing)
		result := call(t, orgCredential(t), "get_pricing", map[string]interface{}{"oid": otherOID})
		assert.True(t, result.IsError)
		assert.Contains(t, text(t, result), otherOID)
		assert.Empty(t, *seen)
	})

	t.Run("invalid arguments are refused before any request", func(t *testing.T) {
		seen := mockAPI(t, 200, samplePricing)
		for name, args := range map[string]map[string]interface{}{
			"malformed oid":     {"oid": "not-an-oid"},
			"oid of wrong type": {"oid": 42},
			"region wrong type": {"region": []string{"usa"}},
		} {
			result := call(t, userCredential(t), "get_pricing", args)
			assert.True(t, result.IsError, name)
		}
		assert.Empty(t, *seen)
	})
}

func TestGetPricingFailures(t *testing.T) {
	cases := []struct {
		name    string
		status  int
		body    string
		args    map[string]interface{}
		wantAll []string
	}{
		{"unknown region lists the valid ones", 400, `{"error":"unknown region \"mars\"; valid regions: usa, europe, canada, india, uk, australia"}`,
			map[string]interface{}{"region": "mars"}, []string{"HTTP 400", "valid regions: usa, europe"}},
		{"catalog unavailable", 503, `{"error":"pricing catalog unavailable"}`, nil,
			[]string{"503", "pricing catalog unavailable", "do not estimate"}},
		{"org without billing.ctrl", 403, `{"error":"forbidden"}`, map[string]interface{}{"oid": fixtureOID},
			[]string{"HTTP 403", fixtureOID, "billing.ctrl", "Omit oid"}},
		{"rate limited", 429, `{"error":"slow down"}`, nil, []string{"HTTP 429"}},
		{"expired token", 401, `{"error":"expired"}`, nil, []string{"HTTP 401", "rejected"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			seen := mockAPI(t, tc.status, tc.body)
			ctx := context.Background()
			if tc.args["oid"] != nil {
				ctx = orgCredential(t)
			}
			result := call(t, ctx, "get_pricing", tc.args)
			require.True(t, result.IsError)
			for _, want := range tc.wantAll {
				assert.Contains(t, text(t, result), want)
			}
			assert.Len(t, *seen, 1, "a failure must not be retried")
		})
	}

	t.Run("a 200 that is not JSON is an error, not a result", func(t *testing.T) {
		mockAPI(t, 200, "<html>maintenance</html>")
		result := call(t, context.Background(), "get_pricing", nil)
		require.True(t, result.IsError)
		assert.Contains(t, text(t, result), "did not return JSON")
	})

	t.Run("a refusal is told by its status, however long its body", func(t *testing.T) {
		mockAPI(t, 503, strings.Repeat("x", maxResponseBytes+1))
		result := call(t, context.Background(), "get_pricing", nil)
		require.True(t, result.IsError)
		assert.Contains(t, text(t, result), "HTTP 503")
		assert.NotContains(t, text(t, result), "larger than the limit")
	})
}

func TestEstimateCost(t *testing.T) {
	t.Run("public estimate posts the quantities as JSON numbers", func(t *testing.T) {
		seen := mockAPI(t, 200, sampleEstimate)
		result := call(t, context.Background(), "estimate_cost", map[string]interface{}{
			"region":     "usa",
			"quantities": map[string]interface{}{"edr": float64(500), "telemetry": 200.5},
		})
		require.False(t, result.IsError, text(t, result))
		require.Len(t, *seen, 1)
		got := (*seen)[0]
		assert.Equal(t, http.MethodPost, got.method)
		assert.Equal(t, apiRoot+"/v1/pricing/estimate", got.url)
		assert.Equal(t, "application/json", got.contentType)
		assert.Empty(t, got.authorization)
		assert.JSONEq(t, `{"region":"usa","quantities":{"edr":500,"telemetry":200.5}}`, got.body)
		assert.JSONEq(t, sampleEstimate, text(t, result))
	})

	t.Run("region is omitted from the body when not given", func(t *testing.T) {
		seen := mockAPI(t, 200, sampleEstimate)
		call(t, context.Background(), "estimate_cost", map[string]interface{}{"quantities": map[string]interface{}{"edr": 1}})
		assert.JSONEq(t, `{"quantities":{"edr":1}}`, (*seen)[0].body)
	})

	t.Run("an oid uses the organization estimate route with the token", func(t *testing.T) {
		seen := mockAPI(t, 200, sampleEstimate)
		result := call(t, orgCredential(t), "estimate_cost", map[string]interface{}{
			"oid": fixtureOID, "quantities": map[string]interface{}{"edr": 10},
		})
		require.False(t, result.IsError, text(t, result))
		got := (*seen)[0]
		assert.Equal(t, http.MethodPost, got.method)
		assert.Equal(t, apiRoot+"/v1/orgs/"+fixtureOID+"/pricing/estimate", got.url)
		assert.NotEmpty(t, got.authorization)
	})

	t.Run("a user token is sent on the user estimate route", func(t *testing.T) {
		seen := mockAPI(t, 200, sampleEstimate)
		call(t, userCredential(t), "estimate_cost", map[string]interface{}{"quantities": map[string]interface{}{"edr": 10}})
		assert.Equal(t, apiRoot+"/v1/pricing/estimate", (*seen)[0].url)
		assert.NotEmpty(t, (*seen)[0].authorization)
	})

	t.Run("unknown product key: the API's list of valid keys reaches the agent", func(t *testing.T) {
		mockAPI(t, 400, `{"error":"unknown product key \"edrr\"; valid keys: edr, telemetry"}`)
		result := call(t, context.Background(), "estimate_cost", map[string]interface{}{"quantities": map[string]interface{}{"edrr": 1}})
		require.True(t, result.IsError)
		assert.Contains(t, text(t, result), "valid keys: edr, telemetry")
	})

	t.Run("malformed quantities are refused before any request", func(t *testing.T) {
		seen := mockAPI(t, 200, sampleEstimate)
		for name, quantities := range map[string]interface{}{
			"missing":       nil,
			"empty":         map[string]interface{}{},
			"not an object": []interface{}{"edr"},
			"string value":  map[string]interface{}{"edr": "500"},
			"negative":      map[string]interface{}{"edr": -1},
			"huge":          map[string]interface{}{"edr": 1e30},
			"empty key":     map[string]interface{}{" ": 1},
		} {
			args := map[string]interface{}{}
			if quantities != nil {
				args["quantities"] = quantities
			}
			result := call(t, context.Background(), "estimate_cost", args)
			assert.True(t, result.IsError, name)
		}
		assert.Empty(t, *seen)
	})

	t.Run("zero is a valid quantity", func(t *testing.T) {
		seen := mockAPI(t, 200, sampleEstimate)
		result := call(t, context.Background(), "estimate_cost", map[string]interface{}{"quantities": map[string]interface{}{"edr": 0}})
		require.False(t, result.IsError, text(t, result))
		assert.JSONEq(t, `{"quantities":{"edr":0}}`, (*seen)[0].body)
	})
}

// A credential that exists but cannot become a token must fail the call: quietly
// answering with the public prices would present them as the caller's own.
func TestBrokenCredentialDoesNotFallBackToPublicPrices(t *testing.T) {
	seen := mockAPI(t, 200, samplePricing)
	// Auth context present, SDK cache absent: no token can be produced.
	ctx := auth.WithAuthContext(context.Background(), &auth.AuthContext{Mode: auth.AuthModeNormal, OID: fixtureOID, JWTToken: syntheticJWT()})
	result := call(t, ctx, "get_pricing", nil)
	require.True(t, result.IsError)
	assert.Contains(t, text(t, result), "cannot use the credential")
	assert.Empty(t, *seen)
}

func TestResponseIsReturnedUnchangedApartFromWhitespace(t *testing.T) {
	// Decimal strings and key order are the API's; only insignificant whitespace goes.
	pretty := "{\n  \"price\": \"3.00\",\n  \"list_price\": \"3.50\",\n  \"note\": \"a  b\"\n}\n"
	mockAPI(t, 200, pretty)
	result := call(t, context.Background(), "get_pricing", nil)
	require.False(t, result.IsError)
	assert.Equal(t, `{"price":"3.00","list_price":"3.50","note":"a  b"}`, text(t, result))

	var decoded map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(text(t, result)), &decoded))
}

// An API-key credential whose token exchange fails has no token and no way to get
// one. That must be an error, not a request sent without Authorization (which the
// API would answer as the public price list).
func TestAPIKeyThatCannotMintATokenIsAnError(t *testing.T) {
	seen := mockAPI(t, 200, samplePricing)
	// The token exchange goes to a local server that refuses it (LC_JWT_URL is
	// honoured by the SDK), so the test never reaches the real JWT service.
	var exchanges atomic.Int32
	jwtServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		exchanges.Add(1)
		http.Error(w, "revoked", http.StatusUnauthorized)
	}))
	t.Cleanup(jwtServer.Close)
	t.Setenv("LC_JWT_URL", jwtServer.URL)

	ctx := auth.WithAuthContext(withCache(t), &auth.AuthContext{Mode: auth.AuthModeNormal, OID: fixtureOID, APIKey: "11111111-1111-4111-8111-111111111112"})
	result := call(t, ctx, "get_pricing", nil)
	require.True(t, result.IsError, text(t, result))
	assert.Contains(t, text(t, result), "cannot use the credential")
	assert.Empty(t, *seen, "no pricing request may go out without a token")
	assert.Positive(t, exchanges.Load(), "the exchange must have gone to the local server")
}

func TestExpiredTokenIsRefreshedOnce(t *testing.T) {
	setHandle := func(t *testing.T, renewed string) *int {
		t.Helper()
		refreshes := 0
		prev := credentialFor
		t.Cleanup(func() { credentialFor = prev })
		current := "old"
		credentialFor = func(context.Context) (*orgHandle, error) {
			return &orgHandle{
				current: func() string { return current },
				renew:   func() string { refreshes++; current = renewed; return renewed },
			}, nil
		}
		return &refreshes
	}

	t.Run("the retry carries the new token", func(t *testing.T) {
		refreshes := setHandle(t, "new")
		var seen []recorded
		original := httpClient
		t.Cleanup(func() { httpClient = original })
		httpClient = &http.Client{Transport: mockTransport(func(r *http.Request) (*http.Response, error) {
			seen = append(seen, recorded{authorization: r.Header.Get("Authorization")})
			if len(seen) == 1 {
				return &http.Response{StatusCode: 401, Body: io.NopCloser(strings.NewReader(`{"error":"expired"}`)), Header: http.Header{}}, nil
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(samplePricing)), Header: http.Header{}}, nil
		})}
		result := call(t, context.Background(), "get_pricing", nil)
		require.False(t, result.IsError, text(t, result))
		require.Len(t, seen, 2)
		assert.Equal(t, "Bearer old", seen[0].authorization)
		assert.Equal(t, "Bearer new", seen[1].authorization)
		assert.Equal(t, 1, *refreshes)
	})

	t.Run("a second 401 is an error after exactly two requests", func(t *testing.T) {
		refreshes := setHandle(t, "new")
		seen := mockAPI(t, 401, `{"error":"expired"}`)
		result := call(t, context.Background(), "get_pricing", nil)
		require.True(t, result.IsError)
		assert.Contains(t, text(t, result), "HTTP 401")
		assert.Len(t, *seen, 2)
		assert.Equal(t, 1, *refreshes)
	})
}
