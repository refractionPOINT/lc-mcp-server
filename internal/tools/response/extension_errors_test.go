package response

import (
	"testing"

	"github.com/refractionpoint/lc-mcp-go/internal/exttest"
)

const testSID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

// The Velociraptor, reliable tasking and memory dump tools call extensions, so
// each must explain an organization that is not subscribed to the extension,
// or credentials without ext.request, instead of passing the gateway's raw
// refusal on.
func TestVelociraptorToolsExplainExtensionRefusals(t *testing.T) {
	exttest.AssertRefusalsExplained(t, fakeAPI, velociraptorExtension, []exttest.Call{
		{Tool: "list_velociraptor_artifacts", Args: map[string]interface{}{}},
		{Tool: "show_velociraptor_artifact", Args: map[string]interface{}{"artifact_name": "Windows.System.Drivers"}},
		{Tool: "collect_velociraptor_artifact", Args: map[string]interface{}{
			"artifact_list": []interface{}{"Windows.System.Drivers"},
			"sid":           testSID,
		}},
	})
}

func TestReliableTaskingToolsExplainExtensionRefusals(t *testing.T) {
	exttest.AssertRefusalsExplained(t, fakeAPI, reliableTaskingExtension, []exttest.Call{
		{Tool: "reliable_tasking", Args: map[string]interface{}{"task": "os_version", "sid": testSID}},
		{Tool: "list_reliable_tasks", Args: map[string]interface{}{}},
		{Tool: "delete_reliable_task", Args: map[string]interface{}{"sid": testSID}},
	})
}

func TestMemoryDumpExplainsExtensionRefusals(t *testing.T) {
	exttest.AssertRefusalsExplained(t, fakeAPI, memoryDumpExtension, []exttest.Call{
		{Tool: "memory_dump_sensor", Args: map[string]interface{}{"sid": testSID}},
	})
}
