package investigation

import (
	"context"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
)

func init() {
	// Register live investigation tools
	RegisterGetProcesses()
	RegisterGetNetworkConnections()
	RegisterGetOSVersion()
}

// RegisterGetProcesses registers the get_processes tool
func RegisterGetProcesses() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "get_processes",
		Description: "Get the process list for a given sensor",
		Profile:     "live_investigation",
		RequiresOID: true,
		Schema: mcp.NewTool("get_processes",
			mcp.WithDescription("Get the process list for a given sensor"),
			mcp.WithString("sid",
				mcp.Required(),
				mcp.Description("Sensor ID (UUID)")),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			// Extract and validate SID
			sid, err := tools.ExtractAndValidateSID(args)
			if err != nil {
				return tools.ErrorResult(err.Error()), nil
			}

			result, err := tools.RunSensorCommand(ctx, sid, "os_processes", tools.SensorQuickWait())
			if err != nil {
				return tools.ErrorResultf("failed to get processes: %v", err), nil
			}

			return tools.SuccessResult(result), nil
		},
	})
}

// RegisterGetNetworkConnections registers the get_network_connections tool
func RegisterGetNetworkConnections() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "get_network_connections",
		Description: "Get network connections for a given sensor",
		Profile:     "live_investigation",
		RequiresOID: true,
		Schema: mcp.NewTool("get_network_connections",
			mcp.WithDescription("Get network connections for a given sensor"),
			mcp.WithString("sid",
				mcp.Required(),
				mcp.Description("Sensor ID (UUID)")),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			// Extract and validate SID
			sid, err := tools.ExtractAndValidateSID(args)
			if err != nil {
				return tools.ErrorResult(err.Error()), nil
			}

			// Python uses "netstat" command instead of "os_network_connections"
			result, err := tools.RunSensorCommand(ctx, sid, "netstat", tools.SensorQuickWait())
			if err != nil {
				return tools.ErrorResultf("failed to get network connections: %v", err), nil
			}

			return tools.SuccessResult(result), nil
		},
	})
}

// RegisterGetOSVersion registers the get_os_version tool
func RegisterGetOSVersion() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "get_os_version",
		Description: "Get OS version information for a given sensor",
		Profile:     "live_investigation",
		RequiresOID: true,
		Schema: mcp.NewTool("get_os_version",
			mcp.WithDescription("Get OS version information for a given sensor"),
			mcp.WithString("sid",
				mcp.Required(),
				mcp.Description("Sensor ID (UUID)")),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			// Extract and validate SID
			sid, err := tools.ExtractAndValidateSID(args)
			if err != nil {
				return tools.ErrorResult(err.Error()), nil
			}

			result, err := tools.RunSensorCommand(ctx, sid, "os_version", tools.SensorQuickWait())
			if err != nil {
				return tools.ErrorResultf("failed to get OS version: %v", err), nil
			}

			return tools.SuccessResult(result), nil
		},
	})
}
