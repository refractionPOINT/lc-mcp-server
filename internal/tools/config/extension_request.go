package config

import (
	"context"
	"fmt"

	"github.com/mark3labs/mcp-go/mcp"
	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
)

func init() {
	RegisterExtensionRequest()
}

// callerTokenRequiredMessage says how to repeat a request that was refused
// because the action runs with the caller's own permissions. The token is only
// ever sent when the caller asks for it, so the tool does not retry by itself.
func callerTokenRequiredMessage(extName, action string) string {
	msg := fmt.Sprintf("The action %q of the %q extension runs with your own permissions, and this request did not carry them, so nothing was done. "+
		"Call extension_request again with the same arguments and impersonate set to true. "+
		"That sends your own LimaCharlie token to the extension, which then acts as you; it gives no permission you do not already have.", action, extName)
	if tool := tools.ExtActionToolFor(extName, action); tool != "" {
		msg += fmt.Sprintf(" Or call %s, if that tool is available: it runs the same action and sends your token itself.", tool)
	}
	return msg
}

// RegisterExtensionRequest registers the extension_request tool
func RegisterExtensionRequest() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "extension_request",
		Description: "Generic extension action escape-hatch",
		Profile:     "platform_admin",
		RequiresOID: true,
		Schema: mcp.NewTool("extension_request",
			mcp.WithDescription("Generic extension action escape-hatch"),
			mcp.WithString("extension_name",
				mcp.Required(),
				mcp.Description("Name of the extension to call")),
			mcp.WithString("action",
				mcp.Required(),
				mcp.Description("The extension action to invoke")),
			mcp.WithObject("data",
				mcp.Required(),
				mcp.Description("Action request data")),
			mcp.WithBoolean("impersonate",
				mcp.Description("Whether to impersonate the calling user")),
			mcp.WithDestructiveHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			name, ok := args["extension_name"].(string)
			if !ok || name == "" {
				return tools.ErrorResult("extension_name parameter is required"), nil
			}
			action, ok := args["action"].(string)
			if !ok || action == "" {
				return tools.ErrorResult("action parameter is required"), nil
			}
			data, ok := args["data"].(map[string]interface{})
			if !ok {
				return tools.ErrorResult("data parameter is required and must be an object"), nil
			}
			impersonate := false
			if v, ok := args["impersonate"].(bool); ok {
				impersonate = v
			}

			org, err := getOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			resp := lc.Dict{}
			if err := tools.ExtensionRequest(org, &resp, name, action, lc.Dict(data), impersonate); err != nil {
				if kind, _ := tools.ClassifyExtensionError(name, err); kind == tools.ExtensionErrorCallerTokenRequired && !impersonate {
					return tools.ErrorResultf("%s Details: failed to call extension '%s' action '%s': %v", callerTokenRequiredMessage(name, action), name, action, err), nil
				}
				return tools.ExtensionErrorResult(name, err, "failed to call extension '%s' action '%s': %v", name, action, err), nil
			}

			return tools.SuccessResult(map[string]interface{}{
				"response": resp,
			}), nil
		},
	})
}
