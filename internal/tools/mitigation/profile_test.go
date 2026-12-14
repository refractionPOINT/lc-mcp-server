package mitigation

import (
	"testing"

	"github.com/refractionpoint/lc-mcp-go/internal/exttest"
)

func TestMitigationProfiles(t *testing.T) {
	exttest.AssertProfileCoverage(t, profile, "mitigation_readonly")
}
