package mitigation

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/refractionpoint/lc-mcp-go/internal/tools/hive"
)

const (
	// recordHive holds the org's mitigation records, one per mitigation id.
	recordHive = "mitigation"
	// catalogTagPrefix starts the tag of a record installed from the catalog: lc:catalog-sha256:<first 32 hex>.
	catalogTagPrefix = "lc:catalog-sha256:"
)

// registerRecordTools registers the catalog install and the record status change, the two record writes that
// must change exactly one thing and refuse a record that changed since it was read.
func registerRecordTools() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "mitigation_install_catalog_record",
		Description: "Install or update one catalog record",
		Profile:     profile,
		RequiresOID: true,
		Schema: mcp.NewTool("mitigation_install_catalog_record",
			mcp.WithDescription("Install or update one catalog record in the org's mitigation hive, with your own credential, exactly as the catalog gives it plus its catalog tag. Nothing reaches a host until the record is active and a proposal is approved. By catalog state (mitigation_get_catalog_status): new is created as a draft, create-only (a record that appeared meanwhile is left alone: outcome exists); update_available is replaced by the catalog version over the record read, keeping its status (draft or active) and metadata; edited (the org changed the record) is replaced only with replace_edited, which discards those edits; current needs nothing. A record whose catalog state changed between the read and the write is not written (outcome changed). The hive checks the etag only against a stored record: a record deleted between the read and the write is created again (outcome updated). Returns id, state and outcome (installed, updated, current, exists or changed). Needs mitigation.get, and mitigation.draft (a draft) or mitigation.set and sensor.task (an active record) to write."+common),
			mcp.WithString("id", mcp.Required(), mcp.Description("The catalog record id (its record name in the hive).")),
			mcp.WithBoolean("replace_edited", mcp.Description("Replace a record the org edited since it was installed, discarding those edits.")),
			mcp.WithReadOnlyHintAnnotation(false),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			id, ok := args["id"].(string)
			if !ok || id == "" {
				return tools.ErrorResult("id is required"), nil
			}
			if err := tools.ValidateHiveRecordKey(id); err != nil {
				return tools.ErrorResult(err.Error()), nil
			}
			replaceEdited := false
			if v, present := args["replace_edited"]; present && v != nil {
				b, ok := v.(bool)
				if !ok {
					return tools.ErrorResult("replace_edited must be a boolean"), nil
				}
				replaceEdited = b
			}
			org, err := tools.GetOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}
			return installCatalogRecord(org, id, replaceEdited)
		},
	})

	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "mitigation_set_record_status",
		Description: "Activate a draft mitigation record, or put an active one back to draft",
		Profile:     profile,
		RequiresOID: true,
		Schema: mcp.NewTool("mitigation_set_record_status",
			mcp.WithDescription("Activate a draft mitigation record, or put an active one back to draft: reads the record and writes it back with only data.status changed, conditional on the etag read, so a change made meanwhile is refused instead of lost (a record deleted meanwhile would be created again: the hive checks the etag only against a stored record). An active record can be proposed (mitigation_propose); putting it back to draft makes the engine remove it from every host. Activating needs mitigation.activate (draft to active, nothing else changed) or mitigation.set and sensor.task; putting an active record back to draft needs mitigation.set and sensor.task. Returns id, status and outcome (changed or unchanged), and a warning when the record is disabled (the engine treats it as a draft until it is enabled)."+common),
			mcp.WithString("id", mcp.Required(), mcp.Description("The mitigation id (its record name).")),
			mcp.WithString("status", mcp.Required(), mcp.Description("active or draft.")),
			mcp.WithReadOnlyHintAnnotation(false),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			id, ok := args["id"].(string)
			if !ok || id == "" {
				return tools.ErrorResult("id is required"), nil
			}
			if err := tools.ValidateHiveRecordKey(id); err != nil {
				return tools.ErrorResult(err.Error()), nil
			}
			status, _ := args["status"].(string)
			if status != "active" && status != "draft" {
				return tools.ErrorResult("status must be active or draft"), nil
			}
			org, err := tools.GetOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}
			return setRecordStatus(org, id, status)
		},
	})
}

// requestData calls a read action of ext-mitigation and returns the data of its answer.
func requestData(org *lc.Organization, action string) (interface{}, error) {
	resp := lc.Dict{}
	if err := tools.ExtensionRequest(org, &resp, extension, action, lc.Dict{}, true); err != nil {
		return nil, err
	}
	return resp["data"], nil
}

// catalogState is the record's catalog state (new, update_available, current, edited), or "" when the catalog
// does not list it.
func catalogState(org *lc.Organization, id string) (string, error) {
	data, err := requestData(org, "catalog_status")
	if err != nil {
		return "", err
	}
	rows, _ := data.([]interface{})
	for _, row := range rows {
		if m, ok := row.(map[string]interface{}); ok && m["id"] == id {
			state, _ := m["state"].(string)
			return state, nil
		}
	}
	return "", nil
}

func installCatalogRecord(org *lc.Organization, id string, replaceEdited bool) (*mcp.CallToolResult, error) {
	catalog, err := requestData(org, "catalog")
	if err != nil {
		return tools.ExtensionErrorResult(extension, err, "reading the catalog failed: %v", err), nil
	}
	var entry map[string]interface{}
	rows, _ := catalog.([]interface{})
	for _, row := range rows {
		if m, ok := row.(map[string]interface{}); ok && m["id"] == id {
			entry = m
			break
		}
	}
	if entry == nil {
		return tools.ErrorResultf("the catalog has no record %q: see mitigation_get_catalog", id), nil
	}
	state, err := catalogState(org, id)
	if err != nil {
		return tools.ExtensionErrorResult(extension, err, "reading the catalog status failed: %v", err), nil
	}
	result := map[string]interface{}{"id": id, "state": state}
	switch state {
	case "current":
		result["outcome"] = "current"
		return tools.SuccessResult(result), nil
	case "edited":
		if !replaceEdited {
			return tools.ErrorResultf("the org's record %q was edited since it was installed: replacing it discards those edits (give replace_edited to replace it)", id), nil
		}
	case "new", "update_available":
	default:
		return tools.ErrorResultf("catalog record %q is in an unknown state %q", id, state), nil
	}

	data := lc.Dict{}
	if d, ok := entry["data"].(map[string]interface{}); ok {
		for k, v := range d {
			data[k] = v
		}
	}
	tag, _ := entry["tag"].(string)

	if state == "new" {
		// Always a draft, whatever the catalog entry says: activating is a separate step.
		data["status"] = "draft"
		mtd := lc.UsrMtd{Enabled: true, Tags: []string{}}
		if tag != "" {
			mtd.Tags = []string{tag}
		}
		if err := hive.WriteRecordExact(org, recordHive, id, data, &mtd, hive.CreateOnlyEtag); err != nil {
			if hive.IsEtagMismatch(err) && storedDataIs(org, id, data) {
				// The SDK resent a write that had landed: the record holds exactly what was sent.
				result["outcome"] = "installed"
				return tools.SuccessResult(result), nil
			}
			if hive.IsEtagMismatch(err) {
				result["outcome"] = "exists"
				return tools.SuccessResult(result), nil
			}
			return tools.ErrorResultf("installing %q failed: %v", id, err), nil
		}
		result["outcome"] = "installed"
		return tools.SuccessResult(result), nil
	}

	current, err := hive.NewClient(org).Get(lc.HiveArgs{HiveName: recordHive, PartitionKey: org.GetOID(), Key: id})
	if err != nil {
		if hive.IsRecordNotFound(err) {
			result["outcome"] = "changed"
			return tools.SuccessResult(result), nil
		}
		return tools.ErrorResultf("reading record %q failed: %v", id, err), nil
	}
	// Asked again after the read: the write goes ahead only if the record is still in the state decided on, and
	// only over that read.
	again, err := catalogState(org, id)
	if err != nil {
		return tools.ExtensionErrorResult(extension, err, "reading the catalog status failed: %v", err), nil
	}
	if again != state || current.SysMtd.Etag == "" {
		result["outcome"] = "changed"
		return tools.SuccessResult(result), nil
	}
	data["status"] = "draft"
	if s, _ := current.Data["status"].(string); s == "active" {
		data["status"] = "active"
	}
	mtd := current.UsrMtd
	tags := make([]string, 0, len(mtd.Tags)+1)
	for _, t := range mtd.Tags {
		if !strings.HasPrefix(strings.ToLower(t), catalogTagPrefix) {
			tags = append(tags, t)
		}
	}
	if tag != "" {
		tags = append(tags, tag)
	}
	mtd.Tags = tags
	if err := hive.WriteRecordExact(org, recordHive, id, data, &mtd, current.SysMtd.Etag); err != nil {
		if hive.IsEtagMismatch(err) && storedDataIs(org, id, data) {
			result["outcome"] = "updated"
			return tools.SuccessResult(result), nil
		}
		if hive.IsEtagMismatch(err) {
			result["outcome"] = "changed"
			return tools.SuccessResult(result), nil
		}
		return tools.ErrorResultf("updating %q failed: %v", id, err), nil
	}
	result["outcome"] = "updated"
	return tools.SuccessResult(result), nil
}

func setRecordStatus(org *lc.Organization, id, status string) (*mcp.CallToolResult, error) {
	current, err := hive.NewClient(org).Get(lc.HiveArgs{HiveName: recordHive, PartitionKey: org.GetOID(), Key: id})
	if err != nil {
		return tools.ErrorResultf("reading record %q failed: %v", id, err), nil
	}
	if s, _ := current.Data["status"].(string); s == status {
		return tools.SuccessResult(map[string]interface{}{"id": id, "status": status, "outcome": "unchanged"}), nil
	}
	if current.SysMtd.Etag == "" {
		return tools.ErrorResultf("the hive returned no etag for record %q: read it again", id), nil
	}
	data := lc.Dict{}
	for k, v := range current.Data {
		data[k] = v
	}
	data["status"] = status
	// Data only: the hive keeps the stored metadata (enabled, tags, comment, expiry) as it is.
	err = hive.WriteRecordExact(org, recordHive, id, data, nil, current.SysMtd.Etag)
	if err != nil && hive.IsEtagMismatch(err) && storedDataIs(org, id, data) {
		err = nil
	}
	if err != nil {
		if hive.IsEtagMismatch(err) {
			return tools.ErrorResultf("record %q changed since it was read; nothing was written: read it again", id), nil
		}
		return tools.ErrorResultf("writing record %q failed: %v", id, err), nil
	}
	out := map[string]interface{}{"id": id, "status": status, "outcome": "changed"}
	if status == "active" && !current.UsrMtd.Enabled {
		out["warning"] = fmt.Sprintf("record %q is disabled: the engine treats it as a draft until it is enabled (mitigation_set_record with enabled true)", id)
	}
	return tools.SuccessResult(out), nil
}

// storedDataIs reports whether the record now holds exactly data. A conditional write the SDK resent after its
// answer was lost fails ETAG_MISMATCH against its own first attempt; reading the record back tells that apart
// from a write made by someone else.
func storedDataIs(org *lc.Organization, id string, data lc.Dict) bool {
	current, err := hive.NewClient(org).Get(lc.HiveArgs{HiveName: recordHive, PartitionKey: org.GetOID(), Key: id})
	if err != nil {
		return false
	}
	want, err1 := json.Marshal(data)
	got, err2 := json.Marshal(current.Data)
	return err1 == nil && err2 == nil && bytes.Equal(want, got)
}
