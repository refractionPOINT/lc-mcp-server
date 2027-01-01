package hive

import (
	"context"
	"fmt"

	"github.com/mark3labs/mcp-go/mcp"
	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
)

// Product record tools: list, get, set and delete tools bound to one product hive (app_control_policy,
// mitigation...), so a product profile reaches its records without the generic hive tools of platform_admin,
// and the model is never asked to name a hive. The hive validates every write and decides the permissions.

// ProductRecordTools describes the four tools of one product hive.
type ProductRecordTools struct {
	// Profile is the tools' primary profile.
	Profile string
	// Hive is the hive the tools are bound to.
	Hive string
	// Noun and Plural name a record in descriptions ("policy", "policies").
	Noun, Plural string
	// About says what a record is and how to write one; it starts every description.
	About string
	// Permissions says which permissions read and which write.
	Permissions string
	// ListTool, GetTool, SetTool and DeleteTool are the tool names.
	ListTool, GetTool, SetTool, DeleteTool string
	// CheckChange, when set, runs before a record is written or deleted. The set and delete tools then take
	// confirm: a delete always needs it, a write when CheckChange says so. Without it nothing changes and the
	// answer is what CheckChange found.
	CheckChange func(org *lc.Organization, c RecordChange) (ChangeCheck, *mcp.CallToolResult)
	// SetCheck and DeleteCheck say in the descriptions what CheckChange shows and when confirm is needed.
	SetCheck, DeleteCheck string
}

// RecordChange is a change that a tool is about to make to a product record.
type RecordChange struct {
	Name string
	// Delete is true for a delete; the other fields describe a write.
	Delete bool
	// Data is nil when only metadata changes.
	Data map[string]interface{}
	// Enabled is nil when the caller does not change it.
	Enabled *bool
}

// ChangeCheck is what CheckChange found.
type ChangeCheck struct {
	// Impact is what the change does, for the tool's answer; nil when there is nothing to say.
	Impact interface{}
	// NeedsConfirm is true when a write needs confirm.
	NeedsConfirm bool
	// ETag is the etag of the record that was looked at. A write without an etag of its own uses it.
	ETag string
}

// check runs CheckChange. A non-nil result ends the tool call: the change was refused, or waits for confirm.
func (p ProductRecordTools) check(org *lc.Organization, c RecordChange, args map[string]interface{}) (ChangeCheck, *mcp.CallToolResult) {
	if p.CheckChange == nil {
		return ChangeCheck{}, nil
	}
	confirm := false
	if v, present := args["confirm"]; present && v != nil {
		b, ok := v.(bool)
		if !ok {
			return ChangeCheck{}, tools.ErrorResult("confirm must be a boolean")
		}
		confirm = b
	}
	found, errResult := p.CheckChange(org, c)
	if errResult != nil {
		return found, errResult
	}
	if !confirm && (c.Delete || found.NeedsConfirm) {
		return found, tools.SuccessResult(map[string]interface{}{
			"changed": false,
			"name":    c.Name,
			"hive":    p.Hive,
			"impact":  found.Impact,
			"next":    "Nothing was changed. Show the impact to the user. If they agree, call again with the same arguments and confirm: true.",
		})
	}
	return found, nil
}

// withConfirm adds the confirm parameter when the record's changes are checked.
func (p ProductRecordTools) withConfirm(description string) mcp.ToolOption {
	if p.CheckChange == nil {
		return func(*mcp.Tool) {}
	}
	return mcp.WithBoolean("confirm", mcp.Description(description))
}

// RegisterProductRecordTools registers the four record tools of a product hive.
func RegisterProductRecordTools(p ProductRecordTools) {
	tail := fmt.Sprintf(" Hive %q. %s", p.Hive, p.Permissions)

	tools.RegisterTool(&tools.ToolRegistration{
		Name:        p.ListTool,
		Description: fmt.Sprintf("List %s", p.Plural),
		Profile:     p.Profile,
		RequiresOID: true,
		Schema: mcp.NewTool(p.ListTool,
			mcp.WithDescription(fmt.Sprintf("%s List the %s, one page at a time: when has_more is true, pass next_cursor as cursor for the next page.%s", p.About, p.Plural, tail)),
			withMetadataOnlyParam(),
			WithListPagingParams(),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			listReq, err := ParseListArgs(args, false)
			if err != nil {
				return tools.ErrorResult(err.Error()), nil
			}
			org, err := getOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}
			resp, err := ListRecords(NewClient(org), p.Hive, org.GetOID(), "records", listReq, nil)
			if err != nil {
				return tools.ErrorResultf("failed to list %s: %v", p.Plural, err), nil
			}
			return tools.SuccessResult(resp), nil
		},
	})

	tools.RegisterTool(&tools.ToolRegistration{
		Name:        p.GetTool,
		Description: fmt.Sprintf("Get one %s", p.Noun),
		Profile:     p.Profile,
		RequiresOID: true,
		Schema: mcp.NewTool(p.GetTool,
			mcp.WithDescription(fmt.Sprintf("%s Get one %s: its data, metadata (enabled, tags, comment, expiry) and etag (pass the etag to %s to make an edit a compare-and-set).%s", p.About, p.Noun, p.SetTool, tail)),
			mcp.WithString("name", mcp.Required(), mcp.Description(fmt.Sprintf("The %s's record name.", p.Noun))),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			name, errResult := recordNameArg(args)
			if errResult != nil {
				return errResult, nil
			}
			org, err := getOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}
			return getProductRecord(org, p.Hive, name, p.Noun)
		},
	})

	tools.RegisterTool(&tools.ToolRegistration{
		Name:        p.SetTool,
		Description: fmt.Sprintf("Create or replace one %s", p.Noun),
		Profile:     p.Profile,
		RequiresOID: true,
		Schema: mcp.NewTool(p.SetTool,
			mcp.WithDescription(fmt.Sprintf("%s Create one %s or replace its data, or (without data) only enable, disable, tag or comment an existing one. The hive validates the record and refuses it with the problems. Replacing keeps the record's metadata unless enabled, tags or comment are given; a new record is created enabled. Give etag (from %s) to refuse the write if the record changed since it was read. The hive checks the etag only against a stored record: a record deleted since it was read is created again.%s%s", p.About, p.Noun, p.GetTool, p.SetCheck, tail)),
			mcp.WithString("name", mcp.Required(), mcp.Description(fmt.Sprintf("The %s's record name.", p.Noun))),
			mcp.WithObject("data", mcp.Description(fmt.Sprintf("The %s, as the hive stores it. Omit to change only enabled, tags or comment.", p.Noun))),
			mcp.WithString("etag", mcp.Description("Optional: the etag read with the record; the write is refused if the record changed since.")),
			WithMetadataOverrideParams(),
			p.withConfirm("Set to true only after the user saw the impact that a call without it returned."),
			mcp.WithReadOnlyHintAnnotation(false),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			name, errResult := recordNameArg(args)
			if errResult != nil {
				return errResult, nil
			}
			org, err := getOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}
			return setProductRecord(org, p, name, args)
		},
	})

	tools.RegisterTool(&tools.ToolRegistration{
		Name:        p.DeleteTool,
		Description: fmt.Sprintf("Delete one %s", p.Noun),
		Profile:     p.Profile,
		RequiresOID: true,
		Schema: mcp.NewTool(p.DeleteTool,
			mcp.WithDescription(fmt.Sprintf("%s Delete one %s. Not reversible.%s%s", p.About, p.Noun, p.DeleteCheck, tail)),
			mcp.WithString("name", mcp.Required(), mcp.Description(fmt.Sprintf("The %s's record name.", p.Noun))),
			p.withConfirm("Without it nothing is deleted and the answer is the impact. Set to true only after the user saw it."),
			mcp.WithReadOnlyHintAnnotation(false),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			name, errResult := recordNameArg(args)
			if errResult != nil {
				return errResult, nil
			}
			org, err := getOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}
			found, errResult := p.check(org, RecordChange{Name: name, Delete: true}, args)
			if errResult != nil {
				return errResult, nil
			}
			if _, err := NewClient(org).Remove(lc.HiveArgs{HiveName: p.Hive, PartitionKey: org.GetOID(), Key: name}); err != nil {
				return tools.ErrorResultf("failed to delete %s %q: %v", p.Noun, name, err), nil
			}
			result := map[string]interface{}{"deleted": name, "hive": p.Hive}
			if found.Impact != nil {
				result["impact"] = found.Impact
			}
			return tools.SuccessResult(result), nil
		},
	})
}

// ProductConfigTools describes the get and set tools of a product extension's configuration record: the
// record named after the extension in the extension_config hive.
type ProductConfigTools struct {
	Profile   string
	Extension string
	// About says what the configuration holds; it starts both descriptions.
	About            string
	GetTool, SetTool string
}

// extensionConfigHive holds each extension's configuration record, named after the extension.
const extensionConfigHive = "extension_config"

// RegisterProductConfigTools registers the get and set tools of a product extension's configuration record.
func RegisterProductConfigTools(p ProductConfigTools) {
	tail := fmt.Sprintf(" The %q record of the %q hive: reading needs ext.conf.get, writing ext.conf.set.", p.Extension, extensionConfigHive)

	tools.RegisterTool(&tools.ToolRegistration{
		Name:        p.GetTool,
		Description: fmt.Sprintf("Get the %s configuration", p.Extension),
		Profile:     p.Profile,
		RequiresOID: true,
		Schema: mcp.NewTool(p.GetTool,
			mcp.WithDescription(fmt.Sprintf("%s Read the configuration record: data (the configuration), metadata (enabled, tags, comment) and etag (pass it to %s to make an edit a compare-and-set). A disabled record gives the extension an empty configuration.%s", p.About, p.SetTool, tail)),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			org, err := getOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}
			return getProductRecord(org, extensionConfigHive, p.Extension, "configuration")
		},
	})

	tools.RegisterTool(&tools.ToolRegistration{
		Name:        p.SetTool,
		Description: fmt.Sprintf("Write the %s configuration", p.Extension),
		Profile:     p.Profile,
		RequiresOID: true,
		Schema: mcp.NewTool(p.SetTool,
			mcp.WithDescription(fmt.Sprintf("%s Write the configuration record, or (without data) only enable, disable, tag or comment it. The extension validates the whole configuration and refuses it with the problems. An existing record keeps its metadata unless enabled, tags or comment are given; a new record is created enabled. Give etag (from %s) to refuse the write if someone saved the record since it was read.%s", p.About, p.GetTool, tail)),
			mcp.WithObject("data", mcp.Description("The whole configuration, as the record stores it. Omit to change only enabled, tags or comment.")),
			mcp.WithString("etag", mcp.Description("Optional: the etag read with the record; the write is refused if the record changed since.")),
			WithMetadataOverrideParams(),
			mcp.WithReadOnlyHintAnnotation(false),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			org, err := getOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}
			return setProductRecord(org, ProductRecordTools{Hive: extensionConfigHive, Noun: "configuration"}, p.Extension, args)
		},
	})
}

func recordNameArg(args map[string]interface{}) (string, *mcp.CallToolResult) {
	name, ok := args["name"].(string)
	if !ok || name == "" {
		return "", tools.ErrorResult("name is required")
	}
	if err := tools.ValidateHiveRecordKey(name); err != nil {
		return "", tools.ErrorResult(err.Error())
	}
	return name, nil
}

func getProductRecord(org *lc.Organization, hiveName, name, noun string) (*mcp.CallToolResult, error) {
	rec, err := NewClient(org).Get(lc.HiveArgs{HiveName: hiveName, PartitionKey: org.GetOID(), Key: name})
	if err != nil {
		return tools.ErrorResultf("failed to get %s %q: %v", noun, name, err), nil
	}
	return tools.SuccessResult(map[string]interface{}{
		"name":    name,
		"data":    rec.Data,
		"enabled": rec.UsrMtd.Enabled,
		"tags":    rec.UsrMtd.Tags,
		"comment": rec.UsrMtd.Comment,
		"expiry":  rec.UsrMtd.Expiry,
		"etag":    rec.SysMtd.Etag,
		"metadata": map[string]interface{}{
			"created_at":  rec.SysMtd.CreatedAt,
			"created_by":  rec.SysMtd.CreatedBy,
			"last_mod":    rec.SysMtd.LastMod,
			"last_author": rec.SysMtd.LastAuthor,
			"last_error":  rec.SysMtd.LastError,
		},
	}), nil
}

func setProductRecord(org *lc.Organization, p ProductRecordTools, name string, args map[string]interface{}) (*mcp.CallToolResult, error) {
	hiveName, noun := p.Hive, p.Noun
	var data map[string]interface{}
	if v, present := args["data"]; present && v != nil {
		d, ok := v.(map[string]interface{})
		if !ok {
			return tools.ErrorResult("data must be an object"), nil
		}
		data = d
	}
	etag := ""
	if v, present := args["etag"]; present && v != nil {
		s, ok := v.(string)
		if !ok {
			return tools.ErrorResult("etag must be a string"), nil
		}
		etag = s
	}
	overrides, err := ParseMetadataOverrides(args)
	if err != nil {
		return tools.ErrorResult(err.Error()), nil
	}
	if data == nil && overrides.IsEmpty() {
		return tools.ErrorResult("give data, or at least one of enabled, tags or comment"), nil
	}
	found, errResult := p.check(org, RecordChange{Name: name, Data: data, Enabled: overrides.Enabled}, args)
	if errResult != nil {
		return errResult, nil
	}
	if etag == "" {
		etag = found.ETag
	}
	if data == nil {
		// Metadata only: enable, disable, tag or comment the record without rewriting its data.
		err := SetRecordMetadataIf(org, hiveName, org.GetOID(), name, etag, func(existing lc.UsrMtd) lc.UsrMtd {
			return MergeUsrMtd(existing, overrides)
		})
		if err != nil {
			return tools.ErrorResultf("failed to update the metadata of %s %q: %v", noun, name, err), nil
		}
		result := map[string]interface{}{"written": name, "hive": hiveName, "metadata_only": true}
		if found.Impact != nil {
			result["impact"] = found.Impact
		}
		return tools.SuccessResult(result), nil
	}
	warning, err := SetRecord(org, RecordWrite{HiveName: hiveName, Key: name, Data: lc.Dict(data), Overrides: overrides, ETag: etag})
	if err != nil {
		return tools.ErrorResultf("failed to write %s %q: %v", noun, name, err), nil
	}
	result := map[string]interface{}{"written": name, "hive": hiveName}
	if found.Impact != nil {
		result["impact"] = found.Impact
	}
	if warning != "" {
		result["warning"] = warning
	}
	return tools.SuccessResult(result), nil
}
