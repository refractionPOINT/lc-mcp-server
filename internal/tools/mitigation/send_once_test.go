package mitigation

import (
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
	"github.com/refractionpoint/lc-mcp-go/internal/auth"
	"github.com/refractionpoint/lc-mcp-go/internal/exttest"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/refractionpoint/lc-mcp-go/internal/tools/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sendOnce sends one write through tools.ExtensionRequestOnce to a gateway answering with h, and returns the
// result and how many requests reached the gateway's extension route.
func sendOnce(t *testing.T, h http.HandlerFunc) (lc.Dict, error, int64) {
	t.Helper()
	var sent int64
	fakeAPI.Handle(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, testutil.ExtensionRequestPathPrefix) {
			atomic.AddInt64(&sent, 1)
			h(w, r)
			return
		}
		// Anything else (a token refresh) is refused, so a resend can come only from the write path.
		w.WriteHeader(http.StatusForbidden)
	})
	ctx := fakeAPI.Context(t, auth.AuthModeUIDOAuth, exttest.OID)
	org, err := tools.GetOrganization(ctx)
	require.NoError(t, err)
	resp, err := tools.ExtensionRequestOnce(ctx, org, extension, "approve", lc.Dict{"proposal_id": "p1"}, true)
	return resp, err, atomic.LoadInt64(&sent)
}

func TestSendOnceDroppedConnectionIsAnUnknownOutcome(t *testing.T) {
	_, err, sent := sendOnce(t, func(w http.ResponseWriter, r *http.Request) {
		conn, _, herr := w.(http.Hijacker).Hijack()
		if !assert.NoError(t, herr) {
			return
		}
		conn.Close()
	})
	require.Error(t, err)
	assert.True(t, errors.Is(err, tools.ErrExtensionOutcomeUnknown), err.Error())
	assert.EqualValues(t, 1, sent, "a write whose answer was lost is never resent")
}

func TestSendOnceUnauthorizedIsNotResentWithoutANewToken(t *testing.T) {
	_, err, sent := sendOnce(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
	})
	require.Error(t, err)
	var httpErr *tools.ExtensionHTTPError
	require.True(t, errors.As(err, &httpErr), err.Error())
	assert.Equal(t, http.StatusUnauthorized, httpErr.Status)
	assert.EqualValues(t, 1, sent, "without a refreshed token the write is not sent again")
}

func TestSendOnceServerErrorsAreUnknownOutcomes(t *testing.T) {
	for _, status := range []int{http.StatusInternalServerError, http.StatusBadGateway, http.StatusGatewayTimeout, http.StatusRequestTimeout} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			_, err, sent := sendOnce(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(status)
				_, _ = w.Write([]byte(`{"error":"upstream timed out"}`))
			})
			require.Error(t, err)
			assert.True(t, errors.Is(err, tools.ErrExtensionOutcomeUnknown), err.Error())
			assert.Contains(t, err.Error(), "upstream timed out", "the gateway's text is kept")
			assert.EqualValues(t, 1, sent)
		})
	}
}

// sentToken records the bearer token and impersonator token of each request.
type sentToken struct{ bearer, impersonator string }

func recordTokens(r *http.Request, into *[]sentToken) {
	_ = r.ParseForm()
	*into = append(*into, sentToken{bearer: strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), impersonator: r.PostForm.Get("impersonator_jwt")})
}

// A gateway 401 (the credential refused before anything was forwarded) is resent once, with the refreshed token
// as both the bearer and the impersonator; never a third time.
func TestSendOnceGatewayUnauthorizedIsResentOnceWithTheNewToken(t *testing.T) {
	defer tools.SetExtensionJWTRefreshForTest(func(*lc.Organization) string { return "fresh-jwt" })()
	var tokens []sentToken
	resp, err, sent := sendOnce(t, func(w http.ResponseWriter, r *http.Request) {
		recordTokens(r, &tokens)
		if len(tokens) == 1 {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized: token expired"}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":{"ok":true}}`))
	})
	require.NoError(t, err)
	assert.Equal(t, map[string]interface{}{"ok": true}, resp["data"])
	require.EqualValues(t, 2, sent)
	assert.NotEqual(t, "fresh-jwt", tokens[0].bearer)
	assert.Equal(t, sentToken{bearer: "fresh-jwt", impersonator: "fresh-jwt"}, tokens[1])

	tokens = nil
	_, err, sent = sendOnce(t, func(w http.ResponseWriter, r *http.Request) {
		recordTokens(r, &tokens)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
	})
	require.Error(t, err)
	assert.EqualValues(t, 2, sent, "one resend at most")
}

// A 401 from behind the gateway (an lc_error_code) means the request was forwarded: never resent, even when a
// new token is at hand.
func TestSendOnceBackendUnauthorizedIsNotResent(t *testing.T) {
	refreshed := false
	defer tools.SetExtensionJWTRefreshForTest(func(*lc.Organization) string { refreshed = true; return "fresh-jwt" })()
	_, err, sent := sendOnce(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"lc_error_code:UNAUTHORIZED_ACL_TAG - denied"}`))
	})
	require.Error(t, err)
	assert.EqualValues(t, 1, sent)
	assert.False(t, refreshed)
}

func TestSendOnceLargeRefusalIsARefusal(t *testing.T) {
	_, err, sent := sendOnce(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(strings.Repeat("x", 17<<20)))
	})
	require.Error(t, err)
	var httpErr *tools.ExtensionHTTPError
	require.True(t, errors.As(err, &httpErr), err.Error())
	assert.Equal(t, http.StatusBadRequest, httpErr.Status)
	assert.NotContains(t, err.Error(), "processed", "a refusal is never reported as processed")
	assert.Less(t, len(err.Error()), 8<<10, "the refusal text is bounded")
	assert.EqualValues(t, 1, sent)
}

func TestSendOnceProcessedAnswersThatCannotBeRead(t *testing.T) {
	for name, body := range map[string]string{
		"not_json":  "<html>ok</html>",
		"oversized": `{"data":"` + strings.Repeat("x", 17<<20) + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err, sent := sendOnce(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(body))
			})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "the request was processed")
			assert.EqualValues(t, 1, sent)
		})
	}
}

func TestSendOnceAnswer(t *testing.T) {
	resp, err, sent := sendOnce(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "true", r.Header.Get("X-LC-No-Retry"))
		assert.True(t, strings.HasPrefix(r.Header.Get("Authorization"), "Bearer "))
		if !assert.NoError(t, r.ParseForm()) {
			return
		}
		assert.Equal(t, r.PostForm.Get("impersonator_jwt"), strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"approved":true}}`))
	})
	require.NoError(t, err)
	assert.Equal(t, map[string]interface{}{"approved": true}, resp["data"])
	assert.EqualValues(t, 1, sent)
}
