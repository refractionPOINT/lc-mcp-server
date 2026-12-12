package tools_test

import (
	"os"
	"testing"

	"github.com/refractionpoint/lc-mcp-go/internal/tools"
)

// The tests of this package check the whole tool catalog (every tool classified, the hardcoded profiles equal to
// profiles.yaml), so they run with the Investigation Engine and Workflows gates on. The gates being off are covered
// by internal/http/investigation_gate_test.go and internal/http/workflows_gate_test.go, which run without them.
func TestMain(m *testing.M) {
	tools.EnableInvestigationEngineForTest()
	tools.EnableWorkflowsForTest()
	os.Exit(m.Run())
}
