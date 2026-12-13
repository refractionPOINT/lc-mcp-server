package workflows

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
)

// Policy fields are checked here for shape only, so a malformed grant is refused before anything is written and the
// caller sees why. Hive is the authority: it validates every field again and checks that the writer can read each
// secret a widening write puts to use (identity, webhook_secret, connections), which this client cannot see.

const maxConnections = 16

var (
	secretNameRe = regexp.MustCompile(`^[^/\\\s]+$`)
	hostLabelRe  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
	headerNameRe = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}$")
	// privateHostSuffixes only ever resolve inside a network (legion_config_hive workflowForbiddenHostSuffixes).
	privateHostSuffixes = []string{"localhost", "internal", "local", "arpa", "localdomain"}
	// connectionKinds are the ways a connection's secret is sent.
	connectionKinds = map[string]bool{"bearer": true, "basic": true, "api_key": true, "oauth2": true}
)

func checkSecretRef(field, ref string) error {
	name, ok := strings.CutPrefix(ref, secretRefPrefix)
	if !ok || !secretNameRe.MatchString(name) {
		return fmt.Errorf("%s must be %s<name> (a plain secret name, no slash or whitespace)", field, secretRefPrefix)
	}
	return nil
}

// checkHost accepts a literal lowercase DNS hostname with at least two labels: no scheme, port, IP or wildcard.
func checkHost(field, host string) error {
	labels := strings.Split(host, ".")
	if len(host) > 253 || len(labels) < 2 {
		return fmt.Errorf("%s %q must be a public DNS hostname such as api.example.com", field, host)
	}
	for _, l := range labels {
		if len(l) > 63 || !hostLabelRe.MatchString(l) {
			return fmt.Errorf("%s %q must be a lowercase DNS hostname: no scheme, port, path, IP or wildcard", field, host)
		}
	}
	// Resolvers may read an all-decimal or hexadecimal final label as an IP address.
	last := labels[len(labels)-1]
	if strings.Trim(last, "0123456789") == "" || (strings.HasPrefix(last, "0x") && strings.Trim(last[2:], "0123456789abcdef") == "") {
		return fmt.Errorf("%s %q is an IP address; name a DNS hostname", field, host)
	}
	for _, suffix := range privateHostSuffixes {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return fmt.Errorf("%s %q only resolves inside a private network and cannot be allowed", field, host)
		}
	}
	return nil
}

// parsePolicy builds the policy record from the tool's arguments, exactly as given: a field not given is denied.
func parsePolicy(args map[string]interface{}) (lc.Dict, error) {
	sum, _ := args["sha256"].(string)
	if !sha256Re.MatchString(sum) {
		return nil, errors.New("sha256 is required: the lowercase hex SHA-256 (64 characters) of the exact definition the user approved")
	}
	data := lc.Dict{"sha256": sum}
	for _, field := range []string{"allow_manual", "allow_schedule", "allow_subflow"} {
		if v, present := args[field]; present && v != nil {
			b, ok := v.(bool)
			if !ok {
				return nil, fmt.Errorf("%s must be a boolean", field)
			}
			if b {
				data[field] = true
			}
		}
	}
	hosts := map[string]bool{}
	for _, field := range []string{"dr_rules", "http_hosts", "extensions"} {
		list, present, err := stringList(args, field)
		if err != nil {
			return nil, err
		}
		if present && len(list) > 0 {
			data[field] = list
		}
		if field == "http_hosts" {
			for _, h := range list {
				if err := checkHost("http_hosts entry", h); err != nil {
					return nil, err
				}
				hosts[h] = true
			}
		}
	}
	for _, field := range []string{"identity", "webhook_secret"} {
		v, present := args[field]
		if !present || v == nil {
			continue
		}
		s, ok := v.(string)
		if !ok {
			return nil, fmt.Errorf("%s must be a string: hive://secret/<name>", field)
		}
		if s == "" {
			continue
		}
		if err := checkSecretRef(field, s); err != nil {
			return nil, err
		}
		data[field] = s
	}
	conns, err := parseConnections(args, hosts)
	if err != nil {
		return nil, err
	}
	if len(conns) > 0 {
		data["connections"] = conns
	}
	if err := parseGovernance(args, data, conns); err != nil {
		return nil, err
	}
	return data, nil
}

func parseConnections(args map[string]interface{}, hosts map[string]bool) (map[string]interface{}, error) {
	v, present := args["connections"]
	if !present || v == nil {
		return nil, nil
	}
	raw, ok := v.(map[string]interface{})
	if !ok {
		return nil, errors.New("connections must be an object: <name> -> {host, secret, kind, header?, token_url?}")
	}
	if len(raw) > maxConnections {
		return nil, fmt.Errorf("connections has %d entries, over the %d maximum", len(raw), maxConnections)
	}
	out := make(map[string]interface{}, len(raw))
	for _, name := range sortedKeys(raw) {
		field := "connections." + name
		if !workflowNameRe.MatchString(name) {
			return nil, fmt.Errorf("connections: the name %q must be a lowercase slug", name)
		}
		c, ok := raw[name].(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("%s must be an object {host, secret, kind, header?, token_url?}", field)
		}
		conn, err := parseConnection(field, c, hosts, false)
		if err != nil {
			return nil, err
		}
		out[name] = conn
	}
	return out, nil
}

// parseConnection checks one connection {host, secret, kind, header?, token_url?} (plus test_secret when allowed, for a
// shared workflow_connection record). hosts, when not nil, are the policy's http_hosts, which must hold the host and
// the token_url host; a shared connection is checked against each policy that names it, by Hive.
func parseConnection(field string, c map[string]interface{}, hosts map[string]bool, allowTestSecret bool) (map[string]interface{}, error) {
	conn := map[string]interface{}{}
	for k, val := range c {
		s, ok := val.(string)
		switch {
		case k != "host" && k != "secret" && k != "kind" && k != "header" && k != "token_url" && (k != "test_secret" || !allowTestSecret):
			return nil, fmt.Errorf("%s: unknown field %q", field, k)
		case !ok:
			return nil, fmt.Errorf("%s.%s must be a string", field, k)
		case s != "":
			conn[k] = s
		}
	}
	host, _ := conn["host"].(string)
	secret, _ := conn["secret"].(string)
	kind, _ := conn["kind"].(string)
	header, _ := conn["header"].(string)
	tokenURL, _ := conn["token_url"].(string)
	if err := checkHost(field+".host", host); err != nil {
		return nil, err
	}
	if hosts != nil && !hosts[host] {
		return nil, fmt.Errorf("%s.host %q must also be in http_hosts", field, host)
	}
	if err := checkSecretRef(field+".secret", secret); err != nil {
		return nil, err
	}
	if testSecret, ok := conn["test_secret"].(string); ok {
		if err := checkSecretRef(field+".test_secret", testSecret); err != nil {
			return nil, err
		}
		if testSecret == secret {
			return nil, fmt.Errorf("%s.test_secret must be a separate, non-live credential, not the connection's secret", field)
		}
	}
	switch {
	case !connectionKinds[kind]:
		return nil, fmt.Errorf("%s.kind must be bearer, basic, api_key or oauth2", field)
	case kind == "api_key" && !headerNameRe.MatchString(header):
		return nil, fmt.Errorf("%s.header is required for an api_key connection: the header name the key is sent in", field)
	case kind != "api_key" && header != "":
		return nil, fmt.Errorf("%s.header is only for an api_key connection", field)
	case kind == "oauth2" && tokenURL == "":
		return nil, fmt.Errorf("%s.token_url is required for an oauth2 connection: the absolute https URL the refresh token is exchanged at", field)
	case kind != "oauth2" && tokenURL != "":
		return nil, fmt.Errorf("%s.token_url is only for an oauth2 connection", field)
	}
	if tokenURL != "" {
		u, err := url.Parse(tokenURL)
		if err != nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.Port() != "" || strings.Contains(tokenURL, "#") {
			return nil, fmt.Errorf("%s.token_url must be an absolute https URL with no user, port or fragment", field)
		}
		if err := checkHost(field+".token_url host", u.Host); err != nil {
			return nil, err
		}
		if hosts != nil && !hosts[u.Host] {
			return nil, fmt.Errorf("%s.token_url host %q must also be in http_hosts", field, u.Host)
		}
	}
	return conn, nil
}

func sortedKeys(m map[string]interface{}) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// policyChanges lists, in words, the authority a policy write adds over the stored one (grants) and takes away
// (revokes), so the person approving it sees exactly what changes. old is nil for a new policy.
func policyChanges(old, p map[string]interface{}) (grants, revokes []string) {
	grants, revokes = []string{}, []string{}
	str := func(m map[string]interface{}, k string) string { s, _ := m[k].(string); return s }
	if s, o := str(p, "sha256"), str(old, "sha256"); s != o {
		grants = append(grants, "approves the source with sha256 "+s)
		if o != "" {
			revokes = append(revokes, "no longer approves the source with sha256 "+o)
		}
	}
	for _, f := range []struct{ field, on string }{
		{"allow_manual", "people or API keys with workflow.exec can start it"},
		{"allow_schedule", "its schedule trigger can start it"},
		{"allow_subflow", "other workflows can start it as a subflow"},
	} {
		now, _ := p[f.field].(bool)
		was, _ := old[f.field].(bool)
		switch {
		case now && !was:
			grants = append(grants, f.field+": "+f.on)
		case was && !now:
			revokes = append(revokes, f.field+" turned off")
		}
	}
	for _, f := range []struct{ field, what string }{{"identity", "runs with the API key in"}, {"webhook_secret", "webhook starts signed with"}} {
		now, was := str(p, f.field), str(old, f.field)
		if now != was {
			if now != "" {
				grants = append(grants, f.field+": "+f.what+" "+now)
			}
			if was != "" {
				revokes = append(revokes, f.field+": no longer "+was)
			}
		}
	}
	for _, field := range []string{"dr_rules", "http_hosts", "extensions"} {
		now, was := listSet(p[field]), listSet(old[field])
		for _, v := range sortedSet(now) {
			if !was[v] {
				grants = append(grants, fmt.Sprintf("%s: adds %s", field, v))
			}
		}
		for _, v := range sortedSet(was) {
			if !now[v] {
				revokes = append(revokes, fmt.Sprintf("%s: removes %s", field, v))
			}
		}
	}
	nowC, _ := p["connections"].(map[string]interface{})
	wasC, _ := old["connections"].(map[string]interface{})
	for _, name := range sortedKeys(nowC) {
		c, _ := nowC[name].(map[string]interface{})
		desc := fmt.Sprintf("connection %s: sends %s (%s) to %s", name, str(c, "secret"), str(c, "kind"), str(c, "host"))
		w, existed := wasC[name].(map[string]interface{})
		switch {
		case !existed:
			grants = append(grants, desc)
		case !sameConnection(w, c):
			grants = append(grants, "changes "+desc)
		}
	}
	for _, name := range sortedKeys(wasC) {
		if _, ok := nowC[name]; !ok {
			revokes = append(revokes, "connection "+name+" removed")
		}
	}
	return governanceChanges(old, p, grants, revokes)
}

func sameConnection(a, b map[string]interface{}) bool {
	for _, k := range []string{"host", "secret", "kind", "header", "token_url"} {
		x, _ := a[k].(string)
		y, _ := b[k].(string)
		if x != y {
			return false
		}
	}
	return true
}

func listSet(v interface{}) map[string]bool {
	out := map[string]bool{}
	switch l := v.(type) {
	case []string:
		for _, s := range l {
			out[s] = true
		}
	case []interface{}:
		for _, s := range l {
			if str, ok := s.(string); ok {
				out[str] = true
			}
		}
	}
	return out
}

func sortedSet(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
