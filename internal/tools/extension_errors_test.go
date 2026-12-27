package tools

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const extErrTestOID = "11111111-2222-3333-4444-555555555555"

// extensionRequestError sends a real extension request through the SDK to a
// server that answers status and body, and returns the error the SDK gives
// back, so the classifier is checked against the exact error type and text a
// tool receives.
func extensionRequestError(t *testing.T, ext string, status int, body string) error {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	org, err := lc.NewOrganizationFromClientOptions(lc.ClientOptions{
		OID: extErrTestOID,
		JWT: "synthetic-jwt",
		URL: srv.URL,
	}, nil)
	require.NoError(t, err)
	resp := lc.Dict{}
	err = org.ExtensionRequest(&resp, ext, "an_action", lc.Dict{}, false)
	require.Error(t, err)
	return err
}

func managerRefusal(text string) string {
	return fmt.Sprintf(`{"data":null,"error":%q,"retry":false}`, text)
}

func TestClassifyExtensionError(t *testing.T) {
	const subRecord = "record name 'extension_subscription:" + extErrTestOID + ":ext-vulnerability-reporting'"
	cases := []struct {
		name     string
		ext      string
		status   int
		body     string
		wantKind ExtensionErrorKind
		wantExt  string
	}{
		{
			name:     "not subscribed, as the gateway answers it",
			ext:      "ext-vulnerability-reporting",
			status:   http.StatusBadRequest,
			body:     managerRefusal("lc_error_code:EXTENSION_REQUEST_ERROR - failed to generate jwt for extension ext-vulnerability-reporting: lc_error_code:RECORD_NOT_FOUND - " + subRecord),
			wantKind: ExtensionErrorNotSubscribed,
			wantExt:  "ext-vulnerability-reporting",
		},
		{
			name:     "not subscribed, the name comes from the refusal",
			ext:      "",
			status:   http.StatusBadRequest,
			body:     managerRefusal("lc_error_code:EXTENSION_REQUEST_ERROR - failed to generate jwt for extension ext-other: lc_error_code:RECORD_NOT_FOUND - record name 'extension_subscription:x:ext-other'"),
			wantKind: ExtensionErrorNotSubscribed,
			wantExt:  "ext-other",
		},
		{
			name:     "not subscribed, codes without their lc_error_code prefix",
			ext:      "ext-cases",
			status:   http.StatusBadRequest,
			body:     managerRefusal("EXTENSION_REQUEST_ERROR - failed to generate jwt for extension ext-cases: RECORD_NOT_FOUND"),
			wantKind: ExtensionErrorNotSubscribed,
			wantExt:  "ext-cases",
		},
		{
			name:     "not subscribed, refusal that does not name the extension falls back to the tool's",
			ext:      "ext-feedback",
			status:   http.StatusBadRequest,
			body:     managerRefusal("lc_error_code:GENERIC_ERROR - failed to generate jwt for extension: lc_error_code:RECORD_NOT_FOUND - record name 'extension_subscription:x:ext-feedback'"),
			wantKind: ExtensionErrorNotSubscribed,
			wantExt:  "ext-feedback",
		},
		{
			name:     "missing ext.request",
			ext:      "ext-velociraptor",
			status:   http.StatusUnauthorized,
			body:     `{"error":"unauthorized: missing permission ext.request"}`,
			wantKind: ExtensionErrorMissingExtRequest,
			wantExt:  "ext-velociraptor",
		},
		{
			name:     "a missing record other than the subscription is not a missing subscription",
			ext:      "ext-velociraptor",
			status:   http.StatusBadRequest,
			body:     managerRefusal("lc_error_code:EXTENSION_REQUEST_ERROR - invalid request to ext-velociraptor: lc_error_code:RECORD_NOT_FOUND - record name 'secret:missing'"),
			wantKind: ExtensionErrorOther,
			wantExt:  "ext-velociraptor",
		},
		{
			name:     "a jwt failure with another cause is not a missing subscription",
			ext:      "ext-velociraptor",
			status:   http.StatusBadRequest,
			body:     managerRefusal("lc_error_code:EXTENSION_REQUEST_ERROR - failed to generate jwt for extension ext-velociraptor: api key rejected"),
			wantKind: ExtensionErrorOther,
			wantExt:  "ext-velociraptor",
		},
		{
			name:     "the not-subscribed text on a status other than 400 is not trusted",
			ext:      "ext-velociraptor",
			status:   http.StatusInternalServerError,
			body:     managerRefusal("lc_error_code:EXTENSION_REQUEST_ERROR - failed to generate jwt for extension ext-velociraptor: lc_error_code:RECORD_NOT_FOUND"),
			wantKind: ExtensionErrorOther,
			wantExt:  "ext-velociraptor",
		},
		{
			name:     "another missing permission",
			ext:      "ext-velociraptor",
			status:   http.StatusUnauthorized,
			body:     `{"error":"unauthorized: missing permission sensor.task"}`,
			wantKind: ExtensionErrorOther,
			wantExt:  "ext-velociraptor",
		},
		{
			name:     "no access to the organization at all",
			ext:      "ext-velociraptor",
			status:   http.StatusUnauthorized,
			body:     `{"error":"unauthorized: org ` + extErrTestOID + `"}`,
			wantKind: ExtensionErrorOther,
			wantExt:  "ext-velociraptor",
		},
		{
			name:     "an action that needs the caller's token",
			ext:      "ext-mitigation",
			status:   http.StatusBadRequest,
			body:     managerRefusal("lc_error_code:EXTENSION_REQUEST_ERROR - invalid request to ext-mitigation: lc_error_code:IMPERSONATOR_JWT_REQUIRED"),
			wantKind: ExtensionErrorCallerTokenRequired,
			wantExt:  "ext-mitigation",
		},
		{
			name:     "a caller token that was sent and is not valid is not a missing one",
			ext:      "ext-mitigation",
			status:   http.StatusBadRequest,
			body:     managerRefusal("lc_error_code:EXTENSION_REQUEST_ERROR - invalid request to ext-mitigation: lc_error_code:INVALID_JWT"),
			wantKind: ExtensionErrorOther,
			wantExt:  "ext-mitigation",
		},
		{
			name:     "an extension's own answer that mentions the code is not the manager's refusal",
			ext:      "ext-mitigation",
			status:   http.StatusBadRequest,
			body:     managerRefusal("lc_error_code:EXTENSION_ERROR - a nested call failed: lc_error_code:IMPERSONATOR_JWT_REQUIRED"),
			wantKind: ExtensionErrorOther,
			wantExt:  "ext-mitigation",
		},
		{
			name:     "an extension that ran and quotes the refusal of another extension",
			ext:      "ext-playbook",
			status:   http.StatusBadRequest,
			body:     managerRefusal(`lc_error_code:EXTENSION_REQUEST_ERROR - lc_error_code:EXTENSION_ERROR - api error: 400: {"error":"lc_error_code:EXTENSION_REQUEST_ERROR - invalid request to ext-mitigation: lc_error_code:IMPERSONATOR_JWT_REQUIRED"}`),
			wantKind: ExtensionErrorOther,
			wantExt:  "ext-playbook",
		},
		{
			name:     "an extension that ran and quotes a refusal of itself",
			ext:      "ext-playbook",
			status:   http.StatusBadRequest,
			body:     managerRefusal(`lc_error_code:EXTENSION_REQUEST_ERROR - lc_error_code:EXTENSION_ERROR - api error: 400: {"error":"lc_error_code:EXTENSION_REQUEST_ERROR - invalid request to ext-playbook: lc_error_code:IMPERSONATOR_JWT_REQUIRED"}`),
			wantKind: ExtensionErrorOther,
			wantExt:  "ext-playbook",
		},
		{
			name:     "a refusal that names another extension than the one called",
			ext:      "ext-playbook",
			status:   http.StatusBadRequest,
			body:     managerRefusal("lc_error_code:EXTENSION_REQUEST_ERROR - invalid request to ext-mitigation: lc_error_code:IMPERSONATOR_JWT_REQUIRED"),
			wantKind: ExtensionErrorOther,
			wantExt:  "ext-playbook",
		},
		{
			name:     "an unknown extension",
			ext:      "ext-nope",
			status:   http.StatusBadRequest,
			body:     managerRefusal("lc_error_code:EXTENSION_REQUEST_ERROR - invalid request to ext-nope: lc_error_code:UNKNOWN_EXTENSION"),
			wantKind: ExtensionErrorOther,
			wantExt:  "ext-nope",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := extensionRequestError(t, "ext-under-test", c.status, c.body)
			kind, ext := ClassifyExtensionError(c.ext, err)
			assert.Equal(t, c.wantKind, kind)
			assert.Equal(t, c.wantExt, ext)

			// The SDK's extension clients wrap the error with %w: still recognised.
			kind, _ = ClassifyExtensionError(c.ext, fmt.Errorf("vulnerability query_cve_vuln_hosts: %w", err))
			assert.Equal(t, c.wantKind, kind, "wrapped")
		})
	}
}

// Only an error the gateway answered is classified: the same words in any
// other error are not.
func TestClassifyExtensionErrorNeedsAGatewayAnswer(t *testing.T) {
	kind, _ := ClassifyExtensionError("ext-cases", errors.New("failed to generate jwt for extension ext-cases: lc_error_code:RECORD_NOT_FOUND"))
	assert.Equal(t, ExtensionErrorOther, kind)
	kind, _ = ClassifyExtensionError("ext-cases", fmt.Errorf("flattened: %v", extensionRequestError(t, "ext-cases", http.StatusUnauthorized, `{"error":"unauthorized: missing permission ext.request"}`)))
	assert.Equal(t, ExtensionErrorOther, kind)
	kind, _ = ClassifyExtensionError("ext-cases", nil)
	assert.Equal(t, ExtensionErrorOther, kind)
}

func TestExtensionErrorResult(t *testing.T) {
	text := func(r *mcp.CallToolResult) string {
		require.True(t, r.IsError)
		return r.Content[0].(mcp.TextContent).Text
	}

	notSubscribed := extensionRequestError(t, "ext-vulnerability-reporting", http.StatusBadRequest,
		managerRefusal("lc_error_code:EXTENSION_REQUEST_ERROR - failed to generate jwt for extension ext-vulnerability-reporting: lc_error_code:RECORD_NOT_FOUND"))
	got := text(ExtensionErrorResult("ext-vulnerability-reporting", notSubscribed, "failed to list hosts for CVE '%s': %v", "CVE-2024-0001", notSubscribed))
	assert.Equal(t,
		`The organization is not subscribed to the "ext-vulnerability-reporting" extension, so this tool cannot be used in it yet. `+
			`Call subscribe_to_extension with extension_name "ext-vulnerability-reporting" to add it if that tool is available; `+
			`otherwise ask an organization admin to subscribe the organization to "ext-vulnerability-reporting" in the LimaCharlie web app. `+
			`Subscribing needs the billing.ctrl and user.ctrl permissions on the organization, and some extensions are paid, so check with the user first. Then retry. `+
			`Details: failed to list hosts for CVE 'CVE-2024-0001': `+notSubscribed.Error(),
		got)

	// With no extension name to go on, the next step can't name the tool's
	// argument, so it only gives the route that works from any client.
	nameless := extensionRequestError(t, "ext-vulnerability-reporting", http.StatusBadRequest,
		managerRefusal("lc_error_code:EXTENSION_REQUEST_ERROR - failed to generate jwt for extension: lc_error_code:RECORD_NOT_FOUND"))
	got = text(ExtensionErrorResult("", nameless, "request failed: %v", nameless))
	assert.Equal(t,
		`The organization is not subscribed to the extension, so this tool cannot be used in it yet. `+
			`Ask an organization admin to subscribe the organization to it in the LimaCharlie web app. `+
			`Subscribing needs the billing.ctrl and user.ctrl permissions on the organization, and some extensions are paid, so check with the user first. Then retry. `+
			`Details: request failed: `+nameless.Error(),
		got)

	missing := extensionRequestError(t, "ext-cases", http.StatusUnauthorized, `{"error":"unauthorized: missing permission ext.request"}`)
	got = text(ExtensionErrorResult("ext-cases", missing, "failed to create case: %v", missing))
	assert.Equal(t,
		`The credentials in use lack the ext.request permission on this organization, which every tool backed by an extension (here the "ext-cases" extension) needs. `+
			`Ask an organization admin to grant ext.request, or use credentials that have it, then retry. `+
			`Details: failed to create case: `+missing.Error(),
		got)

	other := extensionRequestError(t, "ext-cases", http.StatusBadRequest, managerRefusal("lc_error_code:EXTENSION_REQUEST_ERROR - invalid request to ext-cases: lc_error_code:UNKNOWN_ACTION"))
	got = text(ExtensionErrorResult("ext-cases", other, "failed to create case: %v", other))
	assert.Equal(t, "failed to create case: "+other.Error(), got, "any other error is left exactly as it was")
	assert.False(t, strings.Contains(got, "Details:"))
}
