package feedback

import (
	"testing"

	"github.com/refractionpoint/lc-mcp-go/internal/exttest"
)

// The feedback request tools call ext-feedback, so each must explain an
// organization that is not subscribed to it, or credentials without
// ext.request, instead of passing the gateway's raw refusal on.
func TestFeedbackRequestToolsExplainExtensionRefusals(t *testing.T) {
	args := func() map[string]interface{} {
		return map[string]interface{}{
			"channel":              "ops",
			"question":             "Proceed?",
			"feedback_destination": "case",
			"case_id":              "1",
		}
	}
	exttest.AssertRefusalsExplained(t, fakeAPI, feedbackExtensionName, []exttest.Call{
		{Tool: "request_feedback_approval", Args: args()},
		{Tool: "request_feedback_ack", Args: args()},
		{Tool: "request_feedback_question", Args: args()},
	})
}
