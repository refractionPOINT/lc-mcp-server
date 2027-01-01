package appcontrol

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"

	"github.com/mark3labs/mcp-go/mcp"
	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/refractionpoint/lc-mcp-go/internal/tools/hive"
)

// A policy that is deleted, disabled or retargeted stops on the machines that no other policy covers. So the
// policy tools first ask the extension how many machines lose protection, and write nothing without an answer.

// targeting is what decides the machines and areas a policy is for.
type targeting struct {
	Priority    float64     `json:"priority"`
	Platforms   []string    `json:"platforms"`
	Tags        []string    `json:"tags"`
	ExcludeTags []string    `json:"exclude_tags"`
	Programs    interface{} `json:"programs"`
	Network     interface{} `json:"network"`
}

// targetingOf reads the targeting of a policy in a form that compares equal however the policy is written.
func targetingOf(data map[string]interface{}) (targeting, error) {
	var t targeting
	raw, err := json.Marshal(data)
	if err != nil {
		return t, err
	}
	if err := json.Unmarshal(raw, &t); err != nil {
		return t, err
	}
	if len(t.Platforms) == 0 {
		t.Platforms = []string{"windows", "macos", "linux"}
	}
	for _, names := range []*[]string{&t.Platforms, &t.Tags, &t.ExcludeTags} {
		*names = append([]string{}, *names...)
		sort.Strings(*names)
	}
	// Only whether the policy has an area counts, not what it says there.
	t.Programs, t.Network = t.Programs != nil, t.Network != nil
	return t, nil
}

// checkPolicyChange counts the machines that a change to a policy touches.
func checkPolicyChange(org *lc.Organization, c hive.RecordChange) (hive.ChangeCheck, *mcp.CallToolResult) {
	if c.Delete {
		return countMachines(org, lc.Dict{"policy": c.Name, "change": "delete"}, "")
	}
	stored, err := hive.NewClient(org).Get(lc.HiveArgs{HiveName: policyHive, PartitionKey: org.GetOID(), Key: c.Name})
	if hive.IsRecordNotFound(err) {
		return hive.ChangeCheck{}, nil
	}
	if err != nil {
		return hive.ChangeCheck{}, tools.ErrorResultf("nothing was changed: cannot read policy %q to compare it: %v", c.Name, err)
	}
	// What is counted is what gets replaced: a policy that somebody else saves meanwhile is refused.
	unchanged := hive.ChangeCheck{ETag: stored.SysMtd.Etag}
	if !stored.UsrMtd.Enabled {
		return unchanged, nil
	}
	if c.Enabled != nil && !*c.Enabled {
		return countMachines(org, lc.Dict{"policy": c.Name, "change": "disable"}, stored.SysMtd.Etag)
	}
	if c.Data == nil {
		return unchanged, nil
	}
	now, err := targetingOf(stored.Data)
	if err == nil {
		var next targeting
		if next, err = targetingOf(c.Data); err == nil && reflect.DeepEqual(now, next) {
			return unchanged, nil
		}
	}
	// Different, or not readable: the extension judges it.
	return countMachines(org, lc.Dict{"policy": c.Name, "change": "update", "data": c.Data}, stored.SysMtd.Etag)
}

// areaImpact is how many machines a change touches in one area. A count that is missing stays nil.
type areaImpact struct {
	Losing         *uint64 `json:"losing"`
	ChangingPolicy *uint64 `json:"changing_policy"`
	Gaining        *uint64 `json:"gaining"`
}

func (a areaImpact) complete() bool {
	return a.Losing != nil && a.ChangingPolicy != nil && a.Gaining != nil
}

func countMachines(org *lc.Organization, request lc.Dict, etag string) (hive.ChangeCheck, *mcp.CallToolResult) {
	resp := lc.Dict{}
	if err := tools.ExtensionRequest(org, &resp, extension, "impact", request, true); err != nil {
		return hive.ChangeCheck{}, tools.ExtensionErrorResult(extension, err, "nothing was changed: it is not known how many machines would lose protection: %v", err)
	}
	losing, err := machinesLosing(resp["data"])
	if err != nil {
		return hive.ChangeCheck{}, tools.ErrorResultf("nothing was changed: %s did not say how many machines would lose protection (%v)", extension, err)
	}
	return hive.ChangeCheck{ETag: etag, Impact: resp["data"], NeedsConfirm: losing}, nil
}

// machinesLosing says whether any machine loses an area. A count that is missing is an error, never a zero.
func machinesLosing(answer interface{}) (bool, error) {
	var counts struct {
		TotalSensors *uint64    `json:"total_sensors"`
		Programs     areaImpact `json:"programs"`
		Network      areaImpact `json:"network"`
	}
	raw, err := json.Marshal(answer)
	if err != nil {
		return false, err
	}
	if err := json.Unmarshal(raw, &counts); err != nil {
		return false, err
	}
	if counts.TotalSensors == nil || !counts.Programs.complete() || !counts.Network.complete() {
		return false, fmt.Errorf("a count is missing")
	}
	return *counts.Programs.Losing > 0 || *counts.Network.Losing > 0, nil
}
