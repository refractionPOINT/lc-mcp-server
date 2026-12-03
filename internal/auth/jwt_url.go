package auth

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"

	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
)

// jwtURLEnv names the environment variable that repoints where this process mints
// LimaCharlie JWTs from an API key. It is the same variable python-limacharlie and the
// CLI honour.
//
// It exists so a credential broker can sit between an MCP server and jwt-generation:
// an AI session runs its tools with a per-session placeholder as LC_API_KEY and a
// loopback LC_JWT_URL, and the broker swaps in the real key and the session's signed
// identity before forwarding. An MCP server that ignored the variable would send the
// placeholder straight to production and fail every call.
//
// Like LC_API_URL it is a SERVER-level setting read from the process environment, never
// a per-request or per-tool argument: a tenant-chosen JWT host would receive that
// tenant's API key.
const jwtURLEnv = "LC_JWT_URL"

// ResolveJWTURL validates a raw LC_JWT_URL value. An empty (or all-space) value means
// "use the production endpoint" and resolves to "".
//
// Unlike APIRoot, a malformed value is an ERROR rather than a silent fallback. Falling
// back to production here would send the API key (or the broker's placeholder) to a
// host the operator did not mean, and the operator explicitly asked for something else.
// Failing at startup is the visible direction.
func ResolveJWTURL(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", nil
	}
	u, err := url.Parse(v)
	if err != nil {
		return "", fmt.Errorf("invalid %s: %w", jwtURLEnv, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", fmt.Errorf("invalid %s: must be an http(s) URL with a host", jwtURLEnv)
	}
	if port := u.Port(); port != "" {
		n, perr := strconv.Atoi(port)
		if perr != nil || n < 1 || n > 65535 {
			return "", fmt.Errorf("invalid %s: bad port %q", jwtURLEnv, port)
		}
	}
	// The mint request carries the API key in its body, so plain http is only
	// acceptable to a broker on this machine.
	if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) {
		return "", fmt.Errorf("invalid %s: http is only allowed for a loopback host (use https)", jwtURLEnv)
	}
	return v, nil
}

func isLoopbackHost(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// ValidateJWTURLEnv reports whether LC_JWT_URL, if set, is usable. Config loading calls
// it so a bad value stops the server at startup.
func ValidateJWTURLEnv() error {
	_, err := ResolveJWTURL(os.Getenv(jwtURLEnv))
	return err
}

// JWTURL returns the JWT endpoint override from LC_JWT_URL, or "" for the production
// default. The SDK treats "" as "use your own default", so this server does not
// hardcode a URL the SDK is entitled to change. A malformed value yields "", but
// config loading rejects it first.
func JWTURL() string {
	v, err := ResolveJWTURL(os.Getenv(jwtURLEnv))
	if err != nil {
		return ""
	}
	return v
}

// jwtExchangeEndpoint is where this server's own exchanges (API key and Firebase) go.
func jwtExchangeEndpoint() string {
	if v := JWTURL(); v != "" {
		return v
	}
	return JWTExchangeURL
}

// keepOverridesLoader wraps a config-file option loader. The SDK's file loader starts
// from an empty ClientOptions, so credentials taken from a file would silently drop the
// operator's JWT and API URL overrides and mint against production, sending the key
// (or a broker placeholder) to the wrong host.
type keepOverridesLoader struct {
	inner lc.ClientOptionLoader
}

func (l keepOverridesLoader) Load(in lc.ClientOptions) (lc.ClientOptions, error) {
	out, err := l.inner.Load(in)
	if err != nil {
		return out, err
	}
	if in.JWTURL != "" {
		out.JWTURL = in.JWTURL
	}
	if in.URL != "" {
		out.URL = in.URL
	}
	return out, nil
}
