package testutil

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// ExtensionRequestPathPrefix is the gateway route every extension request goes to,
// followed by the extension's name.
const ExtensionRequestPathPrefix = "/v1/extension/request/"

// ExtensionNotSubscribedBody is the gateway's 400 body for an extension request
// to an extension the organization is not subscribed to: the extension
// manager's refusal, passed through by the gateway as {"data","error","retry"}.
func ExtensionNotSubscribedBody(oid, ext string) string {
	return fmt.Sprintf(`{"data":null,"error":"lc_error_code:EXTENSION_REQUEST_ERROR - failed to generate jwt for extension %s: lc_error_code:RECORD_NOT_FOUND - record name 'extension_subscription:%s:%s'","retry":false}`, ext, oid, ext)
}

// MissingExtRequestBody is the gateway's 401 body when the credentials lack the
// ext.request permission on the organization.
const MissingExtRequestBody = `{"error":"unauthorized: missing permission ext.request"}`

// ExtensionUnrelatedNotFoundBody is a 400 refusal of an extension request that
// also carries RECORD_NOT_FOUND but has nothing to do with the subscription (a
// secret the request references does not exist).
func ExtensionUnrelatedNotFoundBody(ext string) string {
	return fmt.Sprintf(`{"data":null,"error":"lc_error_code:EXTENSION_REQUEST_ERROR - invalid request to %s: lc_error_code:RECORD_NOT_FOUND - record name 'secret:missing-secret'","retry":false}`, ext)
}

// CallerTokenRequiredBody is the gateway's 400 body for an extension action that
// runs with the caller's own permissions, when the request did not carry the
// caller's token.
func CallerTokenRequiredBody(ext string) string {
	return fmt.Sprintf(`{"data":null,"error":"lc_error_code:EXTENSION_REQUEST_ERROR - invalid request to %s: lc_error_code:IMPERSONATOR_JWT_REQUIRED","retry":false}`, ext)
}

// RefuseExtensionRequests makes the fake gateway answer every extension request
// with status and body, and anything else with an empty JSON object.
func (f *FakeAPI) RefuseExtensionRequests(t *testing.T, status int, body string) {
	f.Handle(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasPrefix(r.URL.Path, ExtensionRequestPathPrefix) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	})
}

// ExtensionRequestsTo returns the extension requests the fake gateway received
// for extension ext.
func (f *FakeAPI) ExtensionRequestsTo(ext string) []RecordedRequest {
	var out []RecordedRequest
	for _, r := range f.Requests() {
		if r.Path == ExtensionRequestPathPrefix+ext {
			out = append(out, r)
		}
	}
	return out
}
