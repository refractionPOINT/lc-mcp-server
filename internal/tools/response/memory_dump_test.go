package response

import (
	"testing"

	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
)

// memory_dump_sensor calls the ext-dumper extension, not the retired dumper
// service. The extension's request_dump action takes sid and target.
func TestMemoryDumpUsesExtDumper(t *testing.T) {
	assert.Equal(t, "ext-dumper", memoryDumpExtension)
	assert.Equal(t, "request_dump", memoryDumpAction)
	assert.Equal(t,
		lc.Dict{"sid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "target": "memory"},
		memoryDumpData("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"))
}

func TestMemoryDumpToolDescribesExtension(t *testing.T) {
	tool, ok := tools.GetTool("memory_dump_sensor")
	require.True(t, ok)
	assert.Contains(t, tool.Schema.Description, "ext-dumper")
	assert.NotContains(t, tool.Schema.Description, "dumper service")
}
