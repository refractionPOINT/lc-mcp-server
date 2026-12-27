package tools

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"

	"github.com/mark3labs/mcp-go/mcp"
	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
)

// An extension request (POST /v1/extension/request/<extension>) can be refused
// before it reaches the extension in ways the caller can act on. They come
// back from the SDK as an lc.RESTError whose text is
// "api error: <HTTP status>: <response body>":
//
//   - 400, with the extension manager's refusal in the body's "error" field:
//     "lc_error_code:EXTENSION_REQUEST_ERROR - failed to generate jwt for
//     extension <extension>: lc_error_code:RECORD_NOT_FOUND - record name
//     'extension_subscription:<oid>:<extension>'". The manager mints the
//     extension's credential for the org from the org's subscription record, so
//     a RECORD_NOT_FOUND as the direct cause means the org has no subscription.
//   - 401 {"error":"unauthorized: missing permission ext.request"}: the
//     credentials in use lack ext.request on the org, which every extension
//     request needs.
//   - 400, "lc_error_code:EXTENSION_REQUEST_ERROR - invalid request to
//     <extension>: lc_error_code:IMPERSONATOR_JWT_REQUIRED": the action runs with
//     the caller's own permissions and the request did not carry the caller's
//     token.
//
// Matching is deliberately narrow: RECORD_NOT_FOUND must be what failed the
// credential minting, so a missing hive record anywhere else (a lookup, a
// secret, a rule the extension reads) is not mistaken for a missing
// subscription, and the status code must agree with the shape. A missing caller
// token must be the whole refusal, for the extension that was called: an
// extension that ran and then failed on a request of its own to another
// extension can quote the same words, and it did do something.
var (
	extensionNotSubscribedRe = regexp.MustCompile(`failed to generate jwt for extension(?: ([a-zA-Z0-9][a-zA-Z0-9_.\-]*))?: (?:lc_error_code:)?RECORD_NOT_FOUND\b`)
	missingExtRequestRe      = regexp.MustCompile(`unauthorized: missing permission ext\.request(?:[^a-zA-Z0-9_.+]|$)`)
	callerTokenRequiredRe    = regexp.MustCompile(`"error": ?"(?:lc_error_code:)?EXTENSION_REQUEST_ERROR - invalid request to ([a-zA-Z0-9][a-zA-Z0-9_.\-]*): (?:lc_error_code:)?IMPERSONATOR_JWT_REQUIRED\b`)
)

// ExtensionErrorKind says why an extension request was refused.
type ExtensionErrorKind int

const (
	// ExtensionErrorOther is any failure that is not one of the kinds below.
	ExtensionErrorOther ExtensionErrorKind = iota
	// ExtensionErrorNotSubscribed means the organization is not subscribed to
	// the extension.
	ExtensionErrorNotSubscribed
	// ExtensionErrorMissingExtRequest means the credentials in use lack the
	// ext.request permission on the organization.
	ExtensionErrorMissingExtRequest
	// ExtensionErrorCallerTokenRequired means the action runs with the caller's
	// own permissions and the request did not carry the caller's token. What to
	// do about it depends on the tool, so DescribeExtensionError leaves it to
	// the one tool where the caller chooses (extension_request).
	ExtensionErrorCallerTokenRequired
)

// ClassifyExtensionError says why a request to extension extName failed, and
// which extension the refusal names: the one in the error text when it names
// one, else extName.
func ClassifyExtensionError(extName string, err error) (ExtensionErrorKind, string) {
	if err == nil {
		return ExtensionErrorOther, extName
	}
	var text string
	var status int
	var rest lc.RESTError
	var sent *ExtensionHTTPError
	switch {
	case errors.As(err, &rest):
		text, status = rest.Error(), rest.StatusCode()
	case errors.As(err, &sent):
		text, status = sent.Error(), sent.Status
	default:
		return ExtensionErrorOther, extName
	}
	switch status {
	case http.StatusBadRequest:
		if m := extensionNotSubscribedRe.FindStringSubmatch(text); m != nil {
			if m[1] != "" {
				extName = m[1]
			}
			return ExtensionErrorNotSubscribed, extName
		}
		if m := callerTokenRequiredRe.FindStringSubmatch(text); m != nil && m[1] == extName {
			return ExtensionErrorCallerTokenRequired, extName
		}
	case http.StatusUnauthorized:
		if missingExtRequestRe.MatchString(text) {
			return ExtensionErrorMissingExtRequest, extName
		}
	}
	return ExtensionErrorOther, extName
}

// DescribeExtensionError returns a plain explanation, with the next step, of a
// request to extension extName that was refused because the organization is
// not subscribed to it or the credentials lack ext.request. It returns false
// for any other error.
func DescribeExtensionError(extName string, err error) (string, bool) {
	kind, name := ClassifyExtensionError(extName, err)
	quoted := "the extension"
	if name != "" {
		quoted = fmt.Sprintf("the %q extension", name)
	}
	switch kind {
	case ExtensionErrorNotSubscribed:
		// subscribe_to_extension is only in some tool profiles, so the next
		// step always carries a fallback that works from any client.
		next := "Ask an organization admin to subscribe the organization to it in the LimaCharlie web app"
		if name != "" {
			next = fmt.Sprintf("Call subscribe_to_extension with extension_name %q to add it if that tool is available; "+
				"otherwise ask an organization admin to subscribe the organization to %q in the LimaCharlie web app", name, name)
		}
		return fmt.Sprintf("The organization is not subscribed to %s, so this tool cannot be used in it yet. "+
			"%s. Subscribing needs the billing.ctrl and user.ctrl permissions on the organization, and some extensions are paid, "+
			"so check with the user first. Then retry.", quoted, next), true
	case ExtensionErrorMissingExtRequest:
		return fmt.Sprintf("The credentials in use lack the ext.request permission on this organization, "+
			"which every tool backed by an extension (here %s) needs. "+
			"Ask an organization admin to grant ext.request, or use credentials that have it, then retry.", quoted), true
	}
	return "", false
}

// ExtensionErrorResult is ErrorResultf for a failed request to extension
// extName. When the organization is not subscribed to the extension, or the
// credentials lack ext.request, the result leads with a plain explanation and
// the next step, and keeps the original message after "Details:". Any other
// error gives exactly ErrorResultf(format, args...).
func ExtensionErrorResult(extName string, err error, format string, args ...interface{}) *mcp.CallToolResult {
	details := fmt.Sprintf(format, args...)
	if msg, ok := DescribeExtensionError(extName, err); ok {
		return ErrorResult(msg + " Details: " + details)
	}
	return ErrorResult(details)
}
