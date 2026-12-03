package auth

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestResolveJWTURL(t *testing.T) {
	t.Run("unset is production", func(t *testing.T) {
		for _, v := range []string{"", "   "} {
			got, err := ResolveJWTURL(v)
			require.NoError(t, err)
			assert.Equal(t, "", got)
		}
	})

	t.Run("an http(s) URL is honored", func(t *testing.T) {
		got, err := ResolveJWTURL("http://127.0.0.1:41234")
		require.NoError(t, err)
		assert.Equal(t, "http://127.0.0.1:41234", got)

		got, err = ResolveJWTURL(" https://jwt.example.com/path ")
		require.NoError(t, err)
		assert.Equal(t, "https://jwt.example.com/path", got)
	})

	t.Run("anything else is an error, never a fallback to production", func(t *testing.T) {
		// Falling back would send the API key (or the broker's placeholder) to a host
		// the operator did not choose.
		for _, bad := range []string{
			"127.0.0.1:41234",
			"ftp://example.com",
			"file:///etc/passwd",
			"//example.com",
			"http://",
			"http://[::1",
		} {
			_, err := ResolveJWTURL(bad)
			assert.Error(t, err, bad)
		}
	})
}

// brokerStub plays the credential broker: it records the form it was sent and answers
// like jwt-generation does.
type brokerStub struct {
	mu    sync.Mutex
	forms []url.Values
	srv   *httptest.Server
}

func newBrokerStub(t *testing.T) *brokerStub {
	t.Helper()
	b := &brokerStub{}
	b.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(body))
		b.mu.Lock()
		b.forms = append(b.forms, form)
		b.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jwt":"broker.minted.jwt"}`))
	}))
	t.Cleanup(b.srv.Close)
	return b
}

func (b *brokerStub) requests() []url.Values {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]url.Values(nil), b.forms...)
}

func TestExchangeAPIKeyForJWTHonoursLCJWTURL(t *testing.T) {
	b := newBrokerStub(t)
	t.Setenv("LC_JWT_URL", b.srv.URL)

	jwt, err := ExchangeAPIKeyForJWT("user-uid", "9a1b2c3d-1111-4222-8333-444455556666", "-", nil)
	require.NoError(t, err)
	assert.Equal(t, "broker.minted.jwt", jwt)

	reqs := b.requests()
	require.Len(t, reqs, 1)
	assert.Equal(t, "9a1b2c3d-1111-4222-8333-444455556666", reqs[0].Get("secret"))
	assert.Equal(t, "user-uid", reqs[0].Get("uid"))
	assert.Equal(t, "-", reqs[0].Get("oid"))
}

func TestGetClientOptionsCarriesJWTURL(t *testing.T) {
	a := &AuthContext{Mode: AuthModeNormal, OID: "33333333-3333-3333-3333-333333333333", APIKey: "9a1b2c3d-1111-4222-8333-444455556666"}

	t.Setenv("LC_JWT_URL", "")
	assert.Equal(t, "", a.GetClientOptions().JWTURL, "unset: the SDK keeps its own default")

	t.Setenv("LC_JWT_URL", "http://127.0.0.1:41234")
	assert.Equal(t, "http://127.0.0.1:41234", a.GetClientOptions().JWTURL)
}

// End to end through the real SDK client the stdio server builds: the JWT the SDK
// mints from the (placeholder) API key must be requested from LC_JWT_URL.
func TestSDKCacheMintsThroughLCJWTURL(t *testing.T) {
	b := newBrokerStub(t)
	t.Setenv("LC_JWT_URL", b.srv.URL)

	a := &AuthContext{
		Mode:   AuthModeNormal,
		OID:    "33333333-3333-3333-3333-333333333333",
		APIKey: "9a1b2c3d-1111-4222-8333-444455556666",
	}
	cache := NewSDKCache(time.Minute, nil)
	defer cache.InvalidateAll()

	_, err := cache.GetOrCreate(context.Background(), a)
	require.NoError(t, err)

	cache.mu.RLock()
	cached := cache.cache[a.CacheKey()]
	cache.mu.RUnlock()
	require.NotNil(t, cached)

	jwt, err := cached.Client.RefreshJWT(0)
	require.NoError(t, err)
	assert.Equal(t, "broker.minted.jwt", jwt)

	reqs := b.requests()
	require.Len(t, reqs, 1)
	assert.Equal(t, "9a1b2c3d-1111-4222-8333-444455556666", reqs[0].Get("secret"))
	assert.Equal(t, a.OID, reqs[0].Get("oid"))
}
