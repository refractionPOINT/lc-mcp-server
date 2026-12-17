package tools_test

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/refractionpoint/lc-mcp-go/internal/tools"
)

// Connector directories reject a server that lists a tool without a title, and
// clients show the title when they ask a person to approve a call, so two tools
// must not share one.
func TestEveryToolListsAUniqueTitle(t *testing.T) {
	seen := map[string]string{}
	for _, name := range sortedToolNames() {
		reg, _ := tools.GetTool(name)
		raw, err := json.Marshal(reg.ToolSchema())
		require.NoError(t, err, name)
		var wire struct {
			Title       string `json:"title"`
			Annotations struct {
				Title string `json:"title"`
			} `json:"annotations"`
		}
		require.NoError(t, json.Unmarshal(raw, &wire), name)
		assert.NotEmpty(t, wire.Title, name)
		assert.Equal(t, wire.Title, wire.Annotations.Title, name)
		assert.NotContains(t, wire.Title, "_", name)
		assert.LessOrEqual(t, len(wire.Title), 64, "%s: %q", name, wire.Title)
		if other, dup := seen[wire.Title]; dup {
			t.Errorf("%s and %s share the title %q", name, other, wire.Title)
		}
		seen[wire.Title] = name
	}
}

func TestTitleFor(t *testing.T) {
	for name, want := range map[string]string{
		"list_sensors":            "List Sensors",
		"run_lcql_query":          "Run LCQL Query",
		"get_fp_rule":             "Get False Positive Rule",
		"cloudsec_list_findings":  "Cloud Security: List Findings",
		"cloudsec_code_sbom":      "Code Security: SBOM",
		"mailsec_get_message_eml": "Email Security: Get Message EML",
		"lc_call_tool":            "Call a LimaCharlie Tool",
		"by_name":                 "By Name",
	} {
		assert.Equal(t, want, tools.TitleFor(name))
	}
}
