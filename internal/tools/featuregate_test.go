package tools

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestWorkflowsEnabledReadsOnlyTrueAndOne(t *testing.T) {
	for value, want := range map[string]bool{
		"": false, "true": true, "TRUE": true, "True": true, " 1 ": true, "1": true,
		"0": false, "false": false, "yes": false, "on": false, "enabled": false, "tru": false,
	} {
		t.Setenv(EnvWorkflows, value)
		assert.Equal(t, want, WorkflowsEnabled(), "%q", value)
	}
}

// The gate removes only its own profiles: every other profile is untouched, on or off.
func TestApplyFeatureGatesRemovesOnlyTheWorkflowsProfilesWhileOff(t *testing.T) {
	mk := func() map[string][]string {
		return map[string][]string{
			"core":               {"list_sensors"},
			"live_investigation": {"run_lcql_query"},
			"workflows":          {"workflow_start_run"},
			"workflows_readonly": {"workflow_get_run"},
			"workflows_policy":   {"workflow_policy_set"},
			"workflows_approval": {"workflow_decide"},
		}
	}

	t.Setenv(EnvWorkflows, "")
	off := mk()
	applyFeatureGates(off)
	assert.Equal(t, map[string][]string{"core": {"list_sensors"}, "live_investigation": {"run_lcql_query"}}, off,
		"existing profiles, including live_investigation, must be untouched")

	t.Setenv(EnvWorkflows, "true")
	on := mk()
	applyFeatureGates(on)
	assert.Equal(t, mk(), on)
}
