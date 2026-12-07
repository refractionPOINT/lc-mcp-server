package auth

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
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

		for _, ok := range []string{"http://localhost:1", "http://127.0.0.2:1", "http://[::1]:1"} {
			_, err = ResolveJWTURL(ok)
			require.NoError(t, err, ok)
		}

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
			"http://jwt.example.com",
			"http://10.0.0.5:8080",
			"http://127.0.0.1:65536",
			"http://127.0.0.1:0",
			"https://jwt.example.com:abc",
		} {
			_, err := ResolveJWTURL(bad)
			assert.Error(t, err, bad)
		}
	})
}

// brokerStub plays the credential broker: it records the form and User-Agent it was
// sent and answers like jwt-generation does.
type brokerStub struct {
	mu         sync.Mutex
	forms      []url.Values
	userAgents []string
	srv        *httptest.Server
}

func newBrokerStub(t *testing.T) *brokerStub {
	t.Helper()
	b := &brokerStub{}
	b.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(body))
		b.mu.Lock()
		b.forms = append(b.forms, form)
		b.userAgents = append(b.userAgents, r.UserAgent())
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

func (b *brokerStub) requestUserAgents() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.userAgents...)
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
	assert.Equal(t, sdkUserAgent, a.GetClientOptions().UserAgent)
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
	t.Cleanup(func() { cache.InvalidateAll(); cache.Close() })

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

	// The SDK client names this server in front of its own versioned User-Agent.
	uas := b.requestUserAgents()
	require.Len(t, uas, 1)
	assert.True(t, strings.HasPrefix(uas[0], sdkUserAgent+" limacharlie-sdk-go/"), "User-Agent %q", uas[0])
}

// The SDK's file loader starts from empty options; the wrapper must keep the overrides.
func TestKeepOverridesLoader(t *testing.T) {
	inner := fileLoaderStub{out: lc.ClientOptions{OID: "o", APIKey: "k"}}
	l := keepOverridesLoader{inner: inner}

	out, err := l.Load(lc.ClientOptions{JWTURL: "http://127.0.0.1:1", URL: "https://gw.example.com"})
	require.NoError(t, err)
	assert.Equal(t, "o", out.OID)
	assert.Equal(t, "http://127.0.0.1:1", out.JWTURL)
	assert.Equal(t, "https://gw.example.com", out.URL)

	out, err = l.Load(lc.ClientOptions{})
	require.NoError(t, err)
	assert.Empty(t, out.JWTURL)
}

type fileLoaderStub struct{ out lc.ClientOptions }

func (f fileLoaderStub) Load(lc.ClientOptions) (lc.ClientOptions, error) { return f.out, nil }

func TestExchangeFirebaseTokenForJWTHonoursLCJWTURL(t *testing.T) {
	b := newBrokerStub(t)
	t.Setenv("LC_JWT_URL", b.srv.URL)

	jwt, err := ExchangeFirebaseTokenForJWT("firebase-id-token", "33333333-3333-3333-3333-333333333333", nil)
	require.NoError(t, err)
	assert.Equal(t, "broker.minted.jwt", jwt)

	reqs := b.requests()
	require.Len(t, reqs, 1)
	assert.Equal(t, "firebase-id-token", reqs[0].Get("fb_auth"))
}
