package tools

import "strings"

// Tool titles.
//
// MCP clients show a tool's title in approval prompts and tool pickers, and
// connector directories require one on every tool. Titles are derived from the
// tool name so that a new tool always has one; toolTitles overrides the few
// names that do not read well when expanded.

// toolTitles holds titles that cannot be derived from the name.
var toolTitles = map[string]string{
	"dir_find_hash":                 "Find File by Hash in Directory",
	"dir_list":                      "List Directory on Endpoint",
	"find_strings":                  "Find Strings in Process Memory",
	"get_org_oid_by_name":           "Get Organization ID by Name",
	"is_isolated":                   "Check if Sensor Is Isolated",
	"is_online":                     "Check if Sensor Is Online",
	"get_time_when_sensor_has_data": "Get Times When Sensor Has Data",
	"get_users":                     "List Local Users on Endpoint",
	"isolate_network":               "Isolate Endpoint from Network",
	"lc_call_tool":                  "Call a LimaCharlie Tool",
	"memory_dump_sensor":            "Dump Endpoint Memory",
	"rejoin_network":                "Rejoin Endpoint to Network",
	"list_with_platform":            "List Sensors by Platform",
	"resolve_arl":                   "Resolve Authentication Resource Locator",
	"test_tool":                     "Test Connection",
	"who_am_i":                      "Show Current Identity",
}

// titleWords maps name segments to their written form. Segments that are not
// listed are capitalized.
var titleWords = map[string]string{
	"ai": "AI", "api": "API", "arl": "ARL", "autoruns": "Autoruns",
	"caasm": "CAASM", "csv": "CSV", "cve": "CVE",
	"cves": "CVEs", "dr": "D&R", "eml": "EML", "epss": "EPSS", "fp": "False Positive",
	"iac": "IaC", "iocs": "IOCs", "lcql": "LCQL", "m365": "Microsoft 365",
	"mitre": "MITRE ATT&CK", "org": "Organization",
	"orgs": "Organizations", "os": "OS", "pr": "PR", "sbom": "SBOM", "sku": "SKU",
	"sop": "SOP", "sops": "SOPs", "url": "URL", "urls": "URLs", "usp": "USP",
	"yara": "YARA",
	// joining words stay lower case
	"a": "a", "and": "and", "by": "by", "for": "for", "from": "from",
	"in": "in", "on": "on", "to": "to", "with": "with",
}

// titlePrefixes names the product a group of tools belongs to.
var titlePrefixes = []struct{ name, title string }{
	{"app_control_", "Application Control: "},
	{"cloudsec_code_", "Code Security: "},
	{"cloudsec_", "Cloud Security: "},
	{"deception_", "Deception: "},
	{"mailsec_", "Email Security: "},
	{"mitigation_", "Mitigations: "},
	{"network_control_", "Network Control: "},
	{"vulnerability_", "Vulnerabilities: "},
	{"workflow_", "Workflows: "},
	{"workflows_", "Workflows: "},
}

// TitleFor returns the human-readable title of a tool.
func TitleFor(toolName string) string {
	if title, ok := toolTitles[toolName]; ok {
		return title
	}
	prefix, rest := "", toolName
	for _, p := range titlePrefixes {
		if strings.HasPrefix(toolName, p.name) {
			prefix, rest = p.title, strings.TrimPrefix(toolName, p.name)
			break
		}
	}
	words := strings.FieldsFunc(rest, func(r rune) bool { return r == '_' || r == '-' })
	for i, w := range words {
		written, ok := titleWords[w]
		if !ok || (i == 0 && written == w) {
			written = strings.ToUpper(w[:1]) + w[1:]
		}
		words[i] = written
	}
	return prefix + strings.Join(words, " ")
}
