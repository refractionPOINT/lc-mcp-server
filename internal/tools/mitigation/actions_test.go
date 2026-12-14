package mitigation

import (
	"testing"

	"github.com/refractionpoint/lc-mcp-go/internal/exttest"
)

func TestMitigationActionsAreWellFormed(t *testing.T) {
	exttest.AssertActionsWellFormed(t, fakeAPI, extension)
}
