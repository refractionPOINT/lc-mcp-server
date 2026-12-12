package tools

import (
	"os"
	"strings"
	"testing"
)

// EnvInvestigationEngine turns the Investigation Engine tools and profiles on. It is read once, when the
// process starts (tools register in package init): unset, or anything but "true" or "1", leaves the
// investigate_* tools unregistered and the investigation_engine profiles undefined, so no profile, endpoint,
// X-MCP-Tools header or lc_call_tool can reach them.
const EnvInvestigationEngine = "INVESTIGATION_ENGINE_ENABLED"

// EnvWorkflows turns the Workflows tools and profiles on, exactly like EnvInvestigationEngine does for the
// Investigation Engine: unset, or anything but "true" or "1", leaves the workflow_* tools unregistered and the
// workflows profiles undefined. It has the same name as the variable that turns the Workflows API on in the
// gateway, the Hive service and the workflows service, so a server is only switched on where the API exists.
const EnvWorkflows = "WORKFLOWS_ENABLED"

// featureGate is one experimental feature that is off unless its environment variable says otherwise: its
// tools are held out of the registry and its profiles are removed while it is off.
type featureGate struct {
	env      string
	profiles []string
	// held are the gate's tools declared while it is off. They are not in the registry, so nothing that
	// resolves a tool by name (tools/list, tools/call, X-MCP-Tools, lc_call_tool) can reach them.
	held []*ToolRegistration
}

func (g *featureGate) enabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(g.env))) {
	case "true", "1":
		return true
	}
	return false
}

// register registers reg when the gate is on, and otherwise only remembers it.
func (g *featureGate) register(reg *ToolRegistration) {
	if !g.enabled() {
		g.held = append(g.held, reg)
		return
	}
	RegisterTool(reg)
}

// enableForTest turns the gate on after init has run. It panics outside a test binary.
func (g *featureGate) enableForTest(caller string) {
	if !testing.Testing() {
		panic("tools." + caller + " called outside a test binary")
	}
	os.Setenv(g.env, "true")
	for _, reg := range g.held {
		RegisterTool(reg)
	}
	g.held = nil
	loadProfileDefinitions()
}

var (
	investigationEngineGate = &featureGate{env: EnvInvestigationEngine, profiles: []string{"investigation_engine", "investigation_engine_readonly"}}
	workflowsGate           = &featureGate{env: EnvWorkflows, profiles: []string{"workflows", "workflows_readonly", "workflows_policy", "workflows_approval"}}
	featureGates            = []*featureGate{investigationEngineGate, workflowsGate}
)

// InvestigationEngineEnabled reports whether the Investigation Engine gate is on.
func InvestigationEngineEnabled() bool { return investigationEngineGate.enabled() }

// WorkflowsEnabled reports whether the Workflows gate is on.
func WorkflowsEnabled() bool { return workflowsGate.enabled() }

// applyFeatureGates removes the profiles of every feature whose gate is off. It runs on whatever the
// profile definitions were loaded from (profiles.yaml, a PROFILES_CONFIG_PATH file or the built-in
// fallback), so the gate cannot be bypassed by the way the profiles were defined. Because "all" is the union
// of the defined profiles, it loses the gated tools with them.
func applyFeatureGates(profiles map[string][]string) {
	for _, g := range featureGates {
		if g.enabled() {
			continue
		}
		for _, name := range g.profiles {
			delete(profiles, name)
		}
	}
}

// RegisterInvestigationEngineTool registers an Investigation Engine tool when INVESTIGATION_ENGINE_ENABLED is
// on, and otherwise only remembers it.
func RegisterInvestigationEngineTool(reg *ToolRegistration) { investigationEngineGate.register(reg) }

// RegisterWorkflowsTool registers a Workflows tool when WORKFLOWS_ENABLED is on, and otherwise only remembers it.
func RegisterWorkflowsTool(reg *ToolRegistration) { workflowsGate.register(reg) }

// HeldToolNames returns the tools declared but kept out of the registry by a gate that is off.
func HeldToolNames() []string {
	var names []string
	for _, g := range featureGates {
		for _, reg := range g.held {
			names = append(names, reg.Name)
		}
	}
	return names
}

// EnableInvestigationEngineForTest turns the Investigation Engine gate on after init has run: it sets the
// environment variable, registers the held tools and restores the gated profiles. For tests that need the
// full tool catalog; the gate is otherwise fixed at process start. It panics outside a test binary, so
// production code cannot use it to bypass the gate.
func EnableInvestigationEngineForTest() {
	investigationEngineGate.enableForTest("EnableInvestigationEngineForTest")
}

// EnableWorkflowsForTest is EnableInvestigationEngineForTest for the Workflows gate.
func EnableWorkflowsForTest() { workflowsGate.enableForTest("EnableWorkflowsForTest") }
