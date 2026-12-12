package cases

import (
	"testing"

	"github.com/refractionpoint/lc-mcp-go/internal/exttest"
)

// create_case goes through ext-cases (through the SDK without a detection,
// directly with one), so both paths must explain an organization that is not
// subscribed to it, or credentials without ext.request.
func TestCreateCaseExplainsExtensionRefusals(t *testing.T) {
	exttest.AssertRefusalsExplained(t, fakeAPI, casesExtension, []exttest.Call{
		{Tool: "create_case", Args: map[string]interface{}{"severity": "low"}},
		{Tool: "create_case", Args: map[string]interface{}{"detection": map[string]interface{}{"cat": "test"}}},
	})
}
