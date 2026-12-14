package workflows

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
)

// The optional governance fields of a workflow_policy (legion_config_hive hives/def_workflow_ops.go): inspection,
// shared connections, review and test gates, ownership, start limits, pause, monitoring, shared tables, AI answers and
// private actions. Like every other policy field they are checked here for shape only, so a malformed grant is refused
// before anything is written; Hive validates them again and checks that the writer can read every record a widening
// write names (each shared connection and its secrets, each table, each AI agent). None of them may appear in a source.

const (
	minInspectSeconds   = 60
	maxInspectSeconds   = 604800
	maxInspectFields    = 64
	maxFieldPathParts   = 16
	maxFieldPathPart    = 64
	maxOwnerBytes       = 128
	maxActiveLimit      = 1000
	maxStartsPerHour    = 10000
	maxTableGrants      = 16
	maxAIAgents         = 16
	maxAIBudgetUSD      = 100
	maxAISteps          = 16
	maxPrivateActions   = 16
	minSilenceSeconds   = 300
	maxSilenceSeconds   = 2592000
	maxSlowSeconds      = 86400
	maxVolumePerHour    = 10000
	maxLaunches         = 6
	tableAccessRead     = "read"
	tableAccessWrite    = "write"
	monitorFieldsSyntax = "{failures?, silence_seconds?, slow_seconds?, volume_per_hour?, channel?}"
)

// governanceFields are the policy fields this file parses, in the order grants are described.
var governanceFields = []string{
	"inspect_seconds", "inspect_fields", "shared_connections", "require_review", "require_tests", "owner", "max_active",
	"max_starts_per_hour", "paused", "monitor", "tables", "ai_agents", "ai_max_budget_usd", "ai_max_steps", "private_actions",
}

// fieldIndexRe is a canonical zero-based array index inside a field path.
var fieldIndexRe = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})$`)

// validFieldPath is a dotted output leaf path: a step id or `input` first, then slugs or canonical array indices.
func validFieldPath(path string) bool {
	parts := strings.Split(path, ".")
	if len(parts) < 2 || len(parts) > maxFieldPathParts {
		return false
	}
	for i, p := range parts {
		if len(p) == 0 || len(p) > maxFieldPathPart {
			return false
		}
		if workflowNameRe.MatchString(p) || (i > 0 && fieldIndexRe.MatchString(p)) {
			continue
		}
		return false
	}
	return true
}

// optInt reads an optional whole number in [min, max]. Absent, null and 0 are "not set".
func optInt(args map[string]interface{}, name string, min, max int) (int, bool, error) {
	v, present := args[name]
	if !present || v == nil {
		return 0, false, nil
	}
	f, ok := v.(float64)
	if !ok || f != math.Trunc(f) || math.IsInf(f, 0) {
		return 0, false, fmt.Errorf("%s must be a whole number from %d to %d", name, min, max)
	}
	if f == 0 {
		return 0, false, nil
	}
	if f < float64(min) || f > float64(max) {
		return 0, false, fmt.Errorf("%s must be a whole number from %d to %d", name, min, max)
	}
	return int(f), true, nil
}

func optBool(args map[string]interface{}, name string) (bool, error) {
	v, present := args[name]
	if !present || v == nil {
		return false, nil
	}
	b, ok := v.(bool)
	if !ok {
		return false, fmt.Errorf("%s must be a boolean", name)
	}
	return b, nil
}

// slugList reads an optional list of 1 to max distinct slugs.
func slugList(args map[string]interface{}, name string, max int) ([]string, bool, error) {
	list, present, err := stringList(args, name)
	if err != nil || !present {
		return nil, false, err
	}
	if len(list) == 0 {
		return nil, false, nil
	}
	if len(list) > max {
		return nil, false, fmt.Errorf("%s holds %d entries, over the %d maximum", name, len(list), max)
	}
	seen := map[string]bool{}
	for i, s := range list {
		if !workflowNameRe.MatchString(s) {
			return nil, false, fmt.Errorf("%s[%d] must be a lowercase slug", name, i)
		}
		if seen[s] {
			return nil, false, fmt.Errorf("%s[%d] repeats an earlier entry", name, i)
		}
		seen[s] = true
	}
	return list, true, nil
}

func displayString(field, s string, max int) error {
	if isBlank(s) || len(s) > max || !utf8.ValidString(s) {
		return fmt.Errorf("%s must be a non-blank string of at most %d bytes", field, max)
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return fmt.Errorf("%s must not hold control or format characters", field)
		}
	}
	return nil
}

// parseGovernance adds the optional governance fields given in args to data. conns are the policy's inline connections,
// whose names a shared connection alias may not reuse.
func parseGovernance(args map[string]interface{}, data lc.Dict, conns map[string]interface{}) error {
	seconds, inspecting, err := optInt(args, "inspect_seconds", minInspectSeconds, maxInspectSeconds)
	if err != nil {
		return fmt.Errorf("%w (absent or 0 turns inspection off)", err)
	}
	fields, haveFields, err := stringList(args, "inspect_fields")
	if err != nil {
		return err
	}
	haveFields = haveFields && len(fields) > 0
	switch {
	case inspecting != haveFields:
		return errors.New("inspect_seconds and inspect_fields are set together: both to turn inspection on, neither to leave it off")
	case inspecting:
		if len(fields) > maxInspectFields {
			return fmt.Errorf("inspect_fields holds %d paths, over the %d maximum", len(fields), maxInspectFields)
		}
		seen := map[string]bool{}
		for i, f := range fields {
			if !validFieldPath(f) {
				return fmt.Errorf("inspect_fields[%d] must be a dotted output leaf path: a step id or `input`, then slugs or zero-based indices (at most %d parts of %d bytes)", i, maxFieldPathParts, maxFieldPathPart)
			}
			if seen[f] {
				return fmt.Errorf("inspect_fields[%d] repeats an earlier path", i)
			}
			seen[f] = true
		}
		data["inspect_seconds"] = seconds
		data["inspect_fields"] = fields
	}

	if v, present := args["shared_connections"]; present && v != nil {
		raw, ok := v.(map[string]interface{})
		if !ok {
			return errors.New("shared_connections must be an object: <alias> -> <workflow_connection record name>")
		}
		if len(raw)+len(conns) > maxConnections {
			return fmt.Errorf("connections and shared_connections hold %d entries together, over the %d maximum", len(raw)+len(conns), maxConnections)
		}
		out := map[string]interface{}{}
		for _, alias := range sortedKeys(raw) {
			slug, _ := raw[alias].(string)
			switch {
			case !workflowNameRe.MatchString(alias):
				return fmt.Errorf("shared_connections: the alias %q must be a lowercase slug", alias)
			case !workflowNameRe.MatchString(slug):
				return fmt.Errorf("shared_connections.%s must name a workflow_connection record (a lowercase slug)", alias)
			}
			if _, dup := conns[alias]; dup {
				return fmt.Errorf("shared_connections.%s is also a connections name: an alias names one connection only", alias)
			}
			out[alias] = slug
		}
		if len(out) > 0 {
			data["shared_connections"] = out
		}
	}

	for _, field := range []string{"require_review", "require_tests", "paused"} {
		b, err := optBool(args, field)
		if err != nil {
			return err
		}
		if b {
			data[field] = true
		}
	}
	if v, present := args["owner"]; present && v != nil {
		s, ok := v.(string)
		if !ok {
			return errors.New("owner must be a string")
		}
		if s != "" {
			if err := displayString("owner", s, maxOwnerBytes); err != nil {
				return err
			}
			data["owner"] = s
		}
	}
	for _, f := range []struct {
		name string
		max  int
	}{{"max_active", maxActiveLimit}, {"max_starts_per_hour", maxStartsPerHour}} {
		n, present, err := optInt(args, f.name, 1, f.max)
		if err != nil {
			return fmt.Errorf("%w (absent for no limit)", err)
		}
		if present {
			data[f.name] = n
		}
	}
	if m, err := parseMonitor(args); err != nil {
		return err
	} else if m != nil {
		data["monitor"] = m
	}

	if v, present := args["tables"]; present && v != nil {
		raw, ok := v.(map[string]interface{})
		if !ok {
			return errors.New("tables must be an object: <workflow_table record name> -> \"read\" or \"write\"")
		}
		if len(raw) > maxTableGrants {
			return fmt.Errorf("tables holds %d grants, over the %d maximum", len(raw), maxTableGrants)
		}
		out := map[string]interface{}{}
		for _, name := range sortedKeys(raw) {
			access, _ := raw[name].(string)
			if !workflowNameRe.MatchString(name) {
				return fmt.Errorf("tables: %q must name a workflow_table record (a lowercase slug)", name)
			}
			if access != tableAccessRead && access != tableAccessWrite {
				return fmt.Errorf("tables.%s must be read or write (write includes read)", name)
			}
			out[name] = access
		}
		if len(out) > 0 {
			data["tables"] = out
		}
	}

	agents, haveAgents, err := slugList(args, "ai_agents", maxAIAgents)
	if err != nil {
		return err
	}
	budget, haveBudget := 0.0, false
	if v, present := args["ai_max_budget_usd"]; present && v != nil {
		f, ok := v.(float64)
		if !ok || math.IsNaN(f) || f < 0 || f > maxAIBudgetUSD {
			return fmt.Errorf("ai_max_budget_usd must be a number more than 0 and at most %d", maxAIBudgetUSD)
		}
		budget, haveBudget = f, f > 0
	}
	steps, haveSteps, err := optInt(args, "ai_max_steps", 1, maxAISteps)
	if err != nil {
		return err
	}
	if haveAgents != haveBudget || haveAgents != haveSteps {
		return errors.New("ai_agents, ai_max_budget_usd and ai_max_steps are set together, or none of them")
	}
	if haveAgents {
		data["ai_agents"] = agents
		data["ai_max_budget_usd"] = budget
		data["ai_max_steps"] = steps
	}

	actions, present, err := slugList(args, "private_actions", maxPrivateActions)
	if err != nil {
		return err
	}
	if present {
		data["private_actions"] = actions
	}
	return nil
}

func parseMonitor(args map[string]interface{}) (map[string]interface{}, error) {
	v, present := args["monitor"]
	if !present || v == nil {
		return nil, nil
	}
	raw, ok := v.(map[string]interface{})
	if !ok {
		return nil, errors.New("monitor must be an object " + monitorFieldsSyntax)
	}
	out := map[string]interface{}{}
	for k := range raw {
		switch k {
		case "failures", "silence_seconds", "slow_seconds", "volume_per_hour", "channel":
		default:
			return nil, fmt.Errorf("monitor: unknown field %q (want %s)", k, monitorFieldsSyntax)
		}
	}
	failures, err := optBool(raw, "failures")
	if err != nil {
		return nil, errors.New("monitor.failures must be a boolean")
	}
	if failures {
		out["failures"] = true
	}
	for _, f := range []struct {
		name     string
		min, max int
	}{{"silence_seconds", minSilenceSeconds, maxSilenceSeconds}, {"slow_seconds", 1, maxSlowSeconds}, {"volume_per_hour", 1, maxVolumePerHour}} {
		n, present, err := optInt(raw, f.name, f.min, f.max)
		if err != nil {
			return nil, fmt.Errorf("monitor.%w", err)
		}
		if present {
			out[f.name] = n
		}
	}
	if len(out) == 0 {
		return nil, errors.New("monitor must watch something: failures, silence_seconds, slow_seconds or volume_per_hour")
	}
	if c, present := raw["channel"]; present && c != nil && c != "" {
		s, ok := c.(string)
		if !ok || !workflowNameRe.MatchString(s) {
			return nil, errors.New("monitor.channel must be a notification channel's slug")
		}
		out["channel"] = s
	}
	return out, nil
}

// num reads a stored or parsed number (Hive answers float64, a parsed policy holds int).
func num(v interface{}) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	}
	return 0, false
}

func fmtNum(f float64) string {
	if f == math.Trunc(f) {
		return fmt.Sprintf("%d", int64(f))
	}
	return fmt.Sprintf("%g", f)
}

func strMap(v interface{}) map[string]string {
	out := map[string]string{}
	switch m := v.(type) {
	case map[string]interface{}:
		for k, val := range m {
			if s, ok := val.(string); ok {
				out[k] = s
			}
		}
	case map[string]string:
		for k, val := range m {
			out[k] = val
		}
	}
	return out
}

func sortedStrKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// governanceChanges adds, in words, what the governance fields of p grant over old (more data visible, more reach,
// fewer gates, higher limits) and what they take away. A limit or gate turned on is a revoke; turned off or raised is
// a grant, matching what Hive treats as widening.
func governanceChanges(old, p map[string]interface{}, grants, revokes []string) ([]string, []string) {
	str := func(m map[string]interface{}, k string) string { s, _ := m[k].(string); return s }
	flag := func(m map[string]interface{}, k string) bool { b, _ := m[k].(bool); return b }

	// Inspection: run fields visible to people with inspection access.
	nowSec, nowOn := num(p["inspect_seconds"])
	wasSec, wasOn := num(old["inspect_seconds"])
	nowOn, wasOn = nowOn && nowSec > 0, wasOn && wasSec > 0
	switch {
	case nowOn && !wasOn:
		grants = append(grants, "inspection on: listed run fields are visible for "+fmtNum(nowSec)+" s after each run starts")
	case !nowOn && wasOn:
		revokes = append(revokes, "inspection turned off")
	case nowOn && nowSec > wasSec:
		grants = append(grants, "inspection window lengthened to "+fmtNum(nowSec)+" s")
	case nowOn && nowSec < wasSec:
		revokes = append(revokes, "inspection window shortened to "+fmtNum(nowSec)+" s")
	}
	nowF, wasF := listSet(p["inspect_fields"]), listSet(old["inspect_fields"])
	for _, f := range sortedSet(nowF) {
		if !wasF[f] {
			grants = append(grants, "inspect_fields: exposes "+f)
		}
	}
	for _, f := range sortedSet(wasF) {
		if !nowF[f] {
			revokes = append(revokes, "inspect_fields: hides "+f)
		}
	}

	nowS, wasS := strMap(p["shared_connections"]), strMap(old["shared_connections"])
	for _, alias := range sortedStrKeys(nowS) {
		switch was, ok := wasS[alias]; {
		case !ok:
			grants = append(grants, fmt.Sprintf("shared connection %s: uses the workflow_connection record %s", alias, nowS[alias]))
		case was != nowS[alias]:
			grants = append(grants, fmt.Sprintf("shared connection %s: now uses the workflow_connection record %s instead of %s", alias, nowS[alias], was))
		}
	}
	for _, alias := range sortedStrKeys(wasS) {
		if _, ok := nowS[alias]; !ok {
			revokes = append(revokes, "shared connection "+alias+" removed")
		}
	}

	for _, f := range []struct{ field, gate string }{
		{"require_review", "an independent review approval of the exact revision"},
		{"require_tests", "passing stored tests on the exact revision"},
	} {
		switch now, was := flag(p, f.field), flag(old, f.field); {
		case was && !now:
			grants = append(grants, f.field+" turned off: new starts no longer need "+f.gate)
		case now && !was:
			revokes = append(revokes, f.field+": new starts need "+f.gate)
		}
	}
	switch now, was := flag(p, "paused"), flag(old, "paused"); {
	case was && !now:
		grants = append(grants, "resumed: new starts are admitted again")
	case now && !was:
		revokes = append(revokes, "paused: new starts are refused")
	}
	for _, field := range []string{"max_active", "max_starts_per_hour"} {
		now, hasNow := num(p[field])
		was, hasWas := num(old[field])
		switch {
		case hasWas && !hasNow:
			grants = append(grants, field+" removed: no limit")
		case hasWas && now > was:
			grants = append(grants, field+" raised to "+fmtNum(now))
		case hasNow && (!hasWas || now < was):
			revokes = append(revokes, field+" limited to "+fmtNum(now))
		}
	}
	nowM, _ := p["monitor"].(map[string]interface{})
	wasM, _ := old["monitor"].(map[string]interface{})
	if c, w := str(nowM, "channel"), str(wasM, "channel"); c != w {
		if c != "" {
			grants = append(grants, "monitor: sends alerts to the notification channel "+c)
		}
		if w != "" {
			revokes = append(revokes, "monitor: no longer sends alerts to "+w)
		}
	}

	nowT, wasT := strMap(p["tables"]), strMap(old["tables"])
	for _, name := range sortedStrKeys(nowT) {
		switch was, ok := wasT[name]; {
		case !ok:
			grants = append(grants, fmt.Sprintf("table %s: %s access", name, nowT[name]))
		case was == tableAccessRead && nowT[name] == tableAccessWrite:
			grants = append(grants, "table "+name+": write access (was read)")
		case was == tableAccessWrite && nowT[name] == tableAccessRead:
			revokes = append(revokes, "table "+name+": read access only (was write)")
		}
	}
	for _, name := range sortedStrKeys(wasT) {
		if _, ok := nowT[name]; !ok {
			revokes = append(revokes, "table "+name+" access removed")
		}
	}

	nowA, wasA := listSet(p["ai_agents"]), listSet(old["ai_agents"])
	for _, a := range sortedSet(nowA) {
		if !wasA[a] {
			grants = append(grants, "ai_agents: adds "+a)
		}
	}
	for _, a := range sortedSet(wasA) {
		if !nowA[a] {
			revokes = append(revokes, "ai_agents: removes "+a)
		}
	}
	for _, field := range []string{"ai_max_budget_usd", "ai_max_steps"} {
		now, hasNow := num(p[field])
		was, hasWas := num(old[field])
		switch {
		case hasNow && (!hasWas || now > was):
			grants = append(grants, field+" raised to "+fmtNum(now))
		case hasWas && (!hasNow || now < was):
			if hasNow {
				revokes = append(revokes, field+" lowered to "+fmtNum(now))
			} else {
				revokes = append(revokes, field+" removed")
			}
		}
	}

	nowP, wasP := listSet(p["private_actions"]), listSet(old["private_actions"])
	for _, a := range sortedSet(nowP) {
		if !wasP[a] {
			grants = append(grants, "private_actions: adds "+a)
		}
	}
	for _, a := range sortedSet(wasP) {
		if !nowP[a] {
			revokes = append(revokes, "private_actions: removes "+a)
		}
	}
	return grants, revokes
}

// launchFields are the fields of a selected item a source's launch binding may name, with the input type each needs
// (the contextual launch contract).
var launchFields = map[string]map[string]string{
	"detection": {"detect_id": "string", "cat": "string", "sid": "string", "detection": "object"},
	"sensor":    {"sid": "string", "hostname": "string", "sensor": "object"},
	"sensors":   {"sids": "array"},
	"case":      {"case_number": "number", "case_id": "string", "case": "object"},
	"event":     {"event": "object", "sid": "string", "event_type": "string"},
	"artifact":  {"artifact_id": "string", "sid": "string", "path": "string", "artifact": "object"},
}

// checkLaunch checks the optional root `launch` of a source: 1 to 6 entries {kind, bindings}, one per kind, each binding
// an input the source declares with exactly the type of the item field it names. A launch entry only pre-fills the
// manual start in the console; it never starts a run.
func checkLaunch(top map[string]interface{}) error {
	v, present := top["launch"]
	if !present {
		return nil
	}
	entries, ok := v.([]interface{})
	if !ok || len(entries) == 0 || len(entries) > maxLaunches {
		return fmt.Errorf("source.launch must be an array of 1 to %d entries {kind, bindings}", maxLaunches)
	}
	inputs, _ := top["inputs"].(map[string]interface{})
	kinds := map[string]bool{}
	for i, e := range entries {
		path := fmt.Sprintf("source.launch[%d]", i)
		m, ok := e.(map[string]interface{})
		if !ok {
			return fmt.Errorf("%s must be an object {kind, bindings}", path)
		}
		for k := range m {
			if k != "kind" && k != "bindings" {
				return fmt.Errorf("%s: unknown field %q (want kind, bindings)", path, k)
			}
		}
		kind, _ := m["kind"].(string)
		fields, ok := launchFields[kind]
		if !ok {
			return fmt.Errorf("%s.kind must be detection, sensor, sensors, case, event or artifact", path)
		}
		if kinds[kind] {
			return fmt.Errorf("%s repeats the kind %s of an earlier entry", path, kind)
		}
		kinds[kind] = true
		bindings, ok := m["bindings"].(map[string]interface{})
		if !ok {
			return fmt.Errorf("%s.bindings must be an object: input name -> field of the selected %s", path, kind)
		}
		for _, input := range sortedKeys(bindings) {
			field, _ := bindings[input].(string)
			want, ok := fields[field]
			if !ok {
				return fmt.Errorf("%s.bindings.%s must name a field of a %s: %s", path, input, kind, strings.Join(sortedStrKeys(fields), ", "))
			}
			got, _ := inputs[input].(string)
			if got == "" {
				return fmt.Errorf("%s.bindings.%s must name an input the source declares", path, input)
			}
			if got != want {
				return fmt.Errorf("%s.bindings.%s binds the %s field %s to a %s input: the types must match", path, input, want, field, got)
			}
		}
	}
	return nil
}
