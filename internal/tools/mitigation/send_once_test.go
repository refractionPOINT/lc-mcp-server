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
		require.NoError(t, herr)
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

// A 401 from behind the gateway (an lc_error_code) means the request was forwarded: never resent, whatever
// the token.
func TestSendOnceBackendUnauthorizedIsNotResent(t *testing.T) {
	_, err, sent := sendOnce(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"lc_error_code:UNAUTHORIZED_ACL_TAG - denied"}`))
	})
	require.Error(t, err)
	assert.EqualValues(t, 1, sent)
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
		require.NoError(t, r.ParseForm())
		assert.Equal(t, r.PostForm.Get("impersonator_jwt"), strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"approved":true}}`))
	})
	require.NoError(t, err)
	assert.Equal(t, map[string]interface{}{"approved": true}, resp["data"])
	assert.EqualValues(t, 1, sent)
}
