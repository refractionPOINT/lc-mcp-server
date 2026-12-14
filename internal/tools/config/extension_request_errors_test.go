package config

import (
	"testing"

	"github.com/refractionpoint/lc-mcp-go/internal/exttest"
)

// The generic extension_request tool must explain an organization that is not
// subscribed to the extension it calls, or credentials without ext.request.
func TestExtensionRequestExplainsExtensionRefusals(t *testing.T) {
	exttest.AssertRefusalsExplained(t, fakeAPI, "ext-example", []exttest.Call{
		{Tool: "extension_request", Args: map[string]interface{}{
			"extension_name": "ext-example",
			"action":         "do_something",
			"data":           map[string]interface{}{"a": "b"},
		}},
	})
}
