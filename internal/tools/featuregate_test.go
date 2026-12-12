package tools

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestInvestigationEngineEnabledReadsOnlyTrueAndOne(t *testing.T) {
	for value, want := range map[string]bool{
		"": false, "true": true, "TRUE": true, " 1 ": true, "1": true,
		"0": false, "false": false, "yes": false, "on": false, "enabled": false, "tru": false,
	} {
		t.Setenv(EnvInvestigationEngine, value)
		assert.Equal(t, want, InvestigationEngineEnabled(), "%q", value)
	}
}

func TestApplyFeatureGatesRemovesOnlyTheEngineProfilesWhileOff(t *testing.T) {
	mk := func() map[string][]string {
		return map[string][]string{
			"core":                          {"list_sensors"},
			"investigation_engine":          {"investigate_get"},
			"investigation_engine_readonly": {"investigate_get"},
			"live_investigation":            {"run_lcql_query"},
		}
	}

	t.Setenv(EnvInvestigationEngine, "")
	off := mk()
	applyFeatureGates(off)
	assert.Equal(t, map[string][]string{"core": {"list_sensors"}, "live_investigation": {"run_lcql_query"}}, off,
		"existing profiles, including live_investigation, must be untouched")

	t.Setenv(EnvInvestigationEngine, "true")
	on := mk()
	applyFeatureGates(on)
	assert.Equal(t, mk(), on)
}

func TestWorkflowsEnabledReadsOnlyTrueAndOne(t *testing.T) {
	for value, want := range map[string]bool{
		"": false, "true": true, "True": true, " 1 ": true, "0": false, "false": false, "yes": false, "on": false,
	} {
		t.Setenv(EnvWorkflows, value)
		assert.Equal(t, want, WorkflowsEnabled(), "%q", value)
	}
}

// Each gate removes only its own profiles: turning one feature on never exposes the other.
func TestApplyFeatureGatesKeepsEachGateToItsOwnProfiles(t *testing.T) {
	mk := func() map[string][]string {
		return map[string][]string{
			"core":                 {"list_sensors"},
			"investigation_engine": {"investigate_get"},
			"workflows":            {"workflow_start_run"},
			"workflows_readonly":   {"workflow_get_run"},
			"workflows_policy":     {"workflow_policy_set"},
			"workflows_approval":   {"workflow_decide"},
		}
	}
	for _, c := range []struct {
		ie, wf string
		want   []string
	}{
		{"", "", []string{"core"}},
		{"true", "", []string{"core", "investigation_engine"}},
		{"", "true", []string{"core", "workflows", "workflows_policy", "workflows_readonly", "workflows_approval"}},
		{"true", "1", []string{"core", "investigation_engine", "workflows", "workflows_policy", "workflows_readonly", "workflows_approval"}},
	} {
		t.Setenv(EnvInvestigationEngine, c.ie)
		t.Setenv(EnvWorkflows, c.wf)
		p := mk()
		applyFeatureGates(p)
		var got []string
		for name := range p {
			got = append(got, name)
		}
		assert.ElementsMatch(t, c.want, got, "ie=%q workflows=%q", c.ie, c.wf)
	}
}
