package forensics

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
	"github.com/refractionpoint/lc-mcp-go/internal/auth"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
)

func init() {
	// Register forensics tools
	RegisterGetProcessModules()
	RegisterGetProcessStrings()
	RegisterFindStrings()
	RegisterGetPackages()
	RegisterGetServices()
	RegisterGetAutoruns()
	RegisterGetDrivers()
	RegisterGetUsers()
	RegisterDirList()
	RegisterDirFindHash()
	RegisterGetRegistryKeys()
	RegisterGetHistoricEvents()
}

// Note: getOrganization and getSensor are defined in common.go

// sendSensorCommand sends a command to a sensor and returns the response
func sendSensorCommand(ctx context.Context, sid string, command string, params map[string]interface{}) (interface{}, error) {
	return sendSensorCommandWithPositional(ctx, sid, command, nil, params)
}

// sendSensorCommandWithPositional sends a command with positional arguments to a sensor
func sendSensorCommandWithPositional(ctx context.Context, sid string, command string, positionalArgs []string, flagParams map[string]interface{}) (interface{}, error) {
	// Log the command being sent. The lines below are kept at INFO in prod, so
	// they carry the command name and flag names only, never the values (a
	// mem_find_string search string, a path, a pid...).
	logger := slog.Default()
	requestID := auth.GetRequestID(ctx)
	logAttrs := func(extra ...any) []any {
		attrs := append([]any{"request_id", requestID, "sensor_id", sid}, sensorCommandLogAttrs(command, positionalArgs, flagParams)...)
		return append(attrs, extra...)
	}
	logger.Info("Sending sensor command", logAttrs()...)

	sensor, cleanup, err := getSensor(ctx, sid)
	if err != nil {
		return nil, fmt.Errorf("failed to get sensor: %w", err)
	}
	defer cleanup() // Ensure Spout is shut down when request completes

	cmdStr := buildCommandString(command, positionalArgs, flagParams)
	startTime := time.Now()

	// Log that we're about to enter SimpleRequest (which may block for a long time)
	// With SDK logging enabled, we'll see internal logs from MakeInteractive, Spout, etc.
	logger.Debug("Entering SimpleRequest", "request_id", requestID, "timeout", "10m")

	// Use SimpleRequest with a 10-minute timeout to support long-running sensor commands
	result, err := sensor.SimpleRequest(cmdStr, lc.SimpleRequestOptions{
		Timeout: 10 * time.Minute,
	})

	duration := time.Since(startTime)
	logger.Debug("Exited SimpleRequest", "request_id", requestID, "duration_ms", duration.Milliseconds(), "success", err == nil)

	if err != nil {
		logger.Info("Sensor command failed", logAttrs("duration_ms", duration.Milliseconds(), "error", err.Error())...)
		return nil, fmt.Errorf("sensor command failed: %w", err)
	}

	logger.Info("Sensor command completed successfully", logAttrs("duration_ms", duration.Milliseconds())...)
	return result, nil
}

// RegisterGetProcessModules registers the get_process_modules tool
func RegisterGetProcessModules() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "get_process_modules",
		Description: "Get modules loaded by a specific process",
		Profile:     "live_investigation",
		RequiresOID: true,
		Schema: mcp.NewTool("get_process_modules",
			mcp.WithDescription("Get modules loaded by a specific process"),
			mcp.WithString("sid",
				mcp.Required(),
				mcp.Description("Sensor ID (UUID)")),
			mcp.WithNumber("pid",
				mcp.Required(),
				mcp.Description("Process ID")),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			sid, ok := args["sid"].(string)
			if !ok {
				return tools.ErrorResult("sid parameter is required"), nil
			}

			pid, ok := args["pid"].(float64)
			if !ok {
				return tools.ErrorResult("pid parameter is required"), nil
			}

			resp, err := sendSensorCommand(ctx, sid, "os_processes", map[string]interface{}{
				"pid": int(pid),
			})
			if err != nil {
				return tools.ErrorResultf("failed to get process modules: %v", err), nil
			}

			return tools.SuccessResult(resp), nil
		},
	})
}

// RegisterGetProcessStrings registers the get_process_strings tool
func RegisterGetProcessStrings() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "get_process_strings",
		Description: "Get strings from process memory",
		Profile:     "live_investigation",
		RequiresOID: true,
		Schema: mcp.NewTool("get_process_strings",
			mcp.WithDescription("Get strings from process memory"),
			mcp.WithString("sid",
				mcp.Required(),
				mcp.Description("Sensor ID (UUID)")),
			mcp.WithNumber("pid",
				mcp.Required(),
				mcp.Description("Process ID")),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			sid, ok := args["sid"].(string)
			if !ok {
				return tools.ErrorResult("sid parameter is required"), nil
			}

			pid, ok := args["pid"].(float64)
			if !ok {
				return tools.ErrorResult("pid parameter is required"), nil
			}

			resp, err := sendSensorCommand(ctx, sid, "mem_strings", map[string]interface{}{
				"pid": int(pid),
			})
			if err != nil {
				return tools.ErrorResultf("failed to get process strings: %v", err), nil
			}

			return tools.SuccessResult(resp), nil
		},
	})
}

// RegisterFindStrings registers the find_strings tool
func RegisterFindStrings() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "find_strings",
		Description: "Find specific strings in process memory",
		Profile:     "live_investigation",
		RequiresOID: true,
		Schema: mcp.NewTool("find_strings",
			mcp.WithDescription("Find specific strings in process memory"),
			mcp.WithString("sid",
				mcp.Required(),
				mcp.Description("Sensor ID (UUID)")),
			mcp.WithArray("strings",
				mcp.Required(),
				mcp.Description("Strings to look for. Each entry is searched as its own literal string.")),
			mcp.WithNumber("pid",
				mcp.Description("Optional process ID to restrict the search to (default: all processes)")),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			sid, ok := args["sid"].(string)
			if !ok {
				return tools.ErrorResult("sid parameter is required"), nil
			}

			rawStrings, ok := args["strings"].([]interface{})
			if !ok || len(rawStrings) == 0 {
				return tools.ErrorResult("strings parameter is required and must be a non-empty array"), nil
			}

			needles := make([]string, 0, len(rawStrings))
			for i, raw := range rawStrings {
				s, ok := raw.(string)
				if !ok {
					return tools.ErrorResultf("strings[%d] is not a string", i), nil
				}
				if s == "" {
					return tools.ErrorResultf("strings[%d] is empty", i), nil
				}
				needles = append(needles, s)
			}

			// mem_find_string declares Strings as a `separate` flag, so the
			// flag has to be repeated once per value.
			params := map[string]interface{}{
				"string": needles,
			}
			if pid, ok := args["pid"].(float64); ok {
				params["pid"] = int(pid)
			}

			resp, err := sendSensorCommand(ctx, sid, "mem_find_string", params)
			if err != nil {
				return tools.ErrorResultf("failed to find strings: %v", err), nil
			}

			return tools.SuccessResult(resp), nil
		},
	})
}

// RegisterGetPackages registers the get_packages tool
func RegisterGetPackages() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "get_packages",
		Description: "Get installed packages on a sensor",
		Profile:     "live_investigation",
		RequiresOID: true,
		Schema: mcp.NewTool("get_packages",
			mcp.WithDescription("Get installed packages on a sensor"),
			mcp.WithString("sid",
				mcp.Required(),
				mcp.Description("Sensor ID (UUID)")),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			sid, ok := args["sid"].(string)
			if !ok {
				return tools.ErrorResult("sid parameter is required"), nil
			}

			resp, err := sendSensorCommand(ctx, sid, "os_packages", map[string]interface{}{})
			if err != nil {
				return tools.ErrorResultf("failed to get packages: %v", err), nil
			}

			return tools.SuccessResult(resp), nil
		},
	})
}

// RegisterGetServices registers the get_services tool
func RegisterGetServices() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "get_services",
		Description: "Get running services on a sensor",
		Profile:     "live_investigation",
		RequiresOID: true,
		Schema: mcp.NewTool("get_services",
			mcp.WithDescription("Get running services on a sensor"),
			mcp.WithString("sid",
				mcp.Required(),
				mcp.Description("Sensor ID (UUID)")),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			sid, ok := args["sid"].(string)
			if !ok {
				return tools.ErrorResult("sid parameter is required"), nil
			}

			resp, err := sendSensorCommand(ctx, sid, "os_services", map[string]interface{}{})
			if err != nil {
				return tools.ErrorResultf("failed to get services: %v", err), nil
			}

			return tools.SuccessResult(resp), nil
		},
	})
}

// RegisterGetAutoruns registers the get_autoruns tool
func RegisterGetAutoruns() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "get_autoruns",
		Description: "Get autorun entries on a sensor",
		Profile:     "live_investigation",
		RequiresOID: true,
		Schema: mcp.NewTool("get_autoruns",
			mcp.WithDescription("Get autorun entries on a sensor"),
			mcp.WithString("sid",
				mcp.Required(),
				mcp.Description("Sensor ID (UUID)")),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			sid, ok := args["sid"].(string)
			if !ok {
				return tools.ErrorResult("sid parameter is required"), nil
			}

			resp, err := sendSensorCommand(ctx, sid, "os_autoruns", map[string]interface{}{})
			if err != nil {
				return tools.ErrorResultf("failed to get autoruns: %v", err), nil
			}

			return tools.SuccessResult(resp), nil
		},
	})
}

// RegisterGetDrivers registers the get_drivers tool
func RegisterGetDrivers() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "get_drivers",
		Description: "Get installed drivers on a sensor",
		Profile:     "live_investigation",
		RequiresOID: true,
		Schema: mcp.NewTool("get_drivers",
			mcp.WithDescription("Get installed drivers on a sensor"),
			mcp.WithString("sid",
				mcp.Required(),
				mcp.Description("Sensor ID (UUID)")),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			sid, ok := args["sid"].(string)
			if !ok {
				return tools.ErrorResult("sid parameter is required"), nil
			}

			resp, err := sendSensorCommand(ctx, sid, "os_drivers", map[string]interface{}{})
			if err != nil {
				return tools.ErrorResultf("failed to get drivers: %v", err), nil
			}

			return tools.SuccessResult(resp), nil
		},
	})
}

// RegisterGetUsers registers the get_users tool
func RegisterGetUsers() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "get_users",
		Description: "Get system users on a sensor",
		Profile:     "live_investigation",
		RequiresOID: true,
		Schema: mcp.NewTool("get_users",
			mcp.WithDescription("Get system users on a sensor"),
			mcp.WithString("sid",
				mcp.Required(),
				mcp.Description("Sensor ID (UUID)")),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			sid, ok := args["sid"].(string)
			if !ok {
				return tools.ErrorResult("sid parameter is required"), nil
			}

			resp, err := sendSensorCommand(ctx, sid, "os_users", map[string]interface{}{})
			if err != nil {
				return tools.ErrorResultf("failed to get users: %v", err), nil
			}

			return tools.SuccessResult(resp), nil
		},
	})
}

// RegisterDirList registers the dir_list tool
func RegisterDirList() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "dir_list",
		Description: "List directory contents with optional depth (supports wildcards)",
		Profile:     "live_investigation",
		RequiresOID: true,
		Schema: mcp.NewTool("dir_list",
			mcp.WithDescription("List directory contents with optional depth. Supports wildcards (* and ?) in file expressions."),
			mcp.WithString("sid",
				mcp.Required(),
				mcp.Description("Sensor ID (UUID)")),
			mcp.WithString("root_dir",
				mcp.Required(),
				mcp.Description("Root directory path to begin listing from")),
			mcp.WithString("file_expression",
				mcp.Required(),
				mcp.Description("File name expression supporting wildcards (* and ?)")),
			mcp.WithNumber("depth",
				mcp.Description("Maximum depth of listing (default: 1 for single level)")),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			sid, ok := args["sid"].(string)
			if !ok {
				return tools.ErrorResult("sid parameter is required"), nil
			}

			rootDir, ok := args["root_dir"].(string)
			if !ok {
				return tools.ErrorResult("root_dir parameter is required"), nil
			}

			fileExp, ok := args["file_expression"].(string)
			if !ok {
				return tools.ErrorResult("file_expression parameter is required"), nil
			}

			// Optional depth parameter, default to 1
			depth := 1
			if depthParam, ok := args["depth"].(float64); ok {
				depth = int(depthParam)
			}

			// Build positional args: root_dir, file_expression
			positionalArgs := []string{rootDir, fileExp}

			// Build flag params
			flagParams := map[string]interface{}{
				"depth": depth,
			}

			resp, err := sendSensorCommandWithPositional(ctx, sid, "dir_list", positionalArgs, flagParams)
			if err != nil {
				return tools.ErrorResultf("failed to list directory: %v", err), nil
			}

			return tools.SuccessResult(resp), nil
		},
	})
}

// RegisterDirFindHash registers the dir_find_hash tool
func RegisterDirFindHash() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "dir_find_hash",
		Description: "Search for files by SHA256 hash in directory tree",
		Profile:     "live_investigation",
		RequiresOID: true,
		Schema: mcp.NewTool("dir_find_hash",
			mcp.WithDescription("Search for files matching SHA256 hashes in a directory tree. Supports wildcards (* and ?) in file expressions."),
			mcp.WithString("sid",
				mcp.Required(),
				mcp.Description("Sensor ID (UUID)")),
			mcp.WithString("root_dir",
				mcp.Required(),
				mcp.Description("Root directory path to begin search from")),
			mcp.WithString("file_expression",
				mcp.Required(),
				mcp.Description("File name expression supporting wildcards (* and ?)")),
			mcp.WithArray("hashes",
				mcp.Required(),
				mcp.Description("Array of SHA256 hashes to search for (64 hexadecimal characters each)")),
			mcp.WithNumber("depth",
				mcp.Description("Maximum depth of search (default: 1 for single level)")),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			sid, ok := args["sid"].(string)
			if !ok {
				return tools.ErrorResult("sid parameter is required"), nil
			}

			rootDir, ok := args["root_dir"].(string)
			if !ok {
				return tools.ErrorResult("root_dir parameter is required"), nil
			}

			fileExp, ok := args["file_expression"].(string)
			if !ok {
				return tools.ErrorResult("file_expression parameter is required"), nil
			}

			// Extract and validate hashes array
			hashesRaw, ok := args["hashes"].([]interface{})
			if !ok || len(hashesRaw) == 0 {
				return tools.ErrorResult("hashes parameter is required and must be a non-empty array"), nil
			}

			// Convert to string slice and validate
			hashes := make([]string, 0, len(hashesRaw))
			for i, hashRaw := range hashesRaw {
				hashStr, ok := hashRaw.(string)
				if !ok {
					return tools.ErrorResultf("hash at index %d is not a string", i), nil
				}

				// Validate hash is exactly 64 characters (SHA256 hex)
				if len(hashStr) != 64 {
					return tools.ErrorResultf("hash at index %d must be exactly 64 characters (got %d): %s", i, len(hashStr), hashStr), nil
				}

				// Validate hash contains only hexadecimal characters
				for _, c := range hashStr {
					if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
						return tools.ErrorResultf("hash at index %d contains invalid hexadecimal character: %s", i, hashStr), nil
					}
				}

				hashes = append(hashes, hashStr)
			}

			if len(hashes) == 0 {
				return tools.ErrorResult("at least one valid hash is required"), nil
			}

			// Optional depth parameter, default to 1
			depth := 1
			if depthParam, ok := args["depth"].(float64); ok {
				depth = int(depthParam)
			}

			// Build positional args: root_dir, file_expression, hash1, hash2, ...
			positionalArgs := []string{rootDir, fileExp}
			positionalArgs = append(positionalArgs, hashes...)

			// Build flag params
			flagParams := map[string]interface{}{
				"depth": depth,
			}

			resp, err := sendSensorCommandWithPositional(ctx, sid, "dir_find_hash", positionalArgs, flagParams)
			if err != nil {
				return tools.ErrorResultf("failed to search for hashes: %v", err), nil
			}

			return tools.SuccessResult(resp), nil
		},
	})
}

// RegisterGetRegistryKeys registers the get_registry_keys tool
func RegisterGetRegistryKeys() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "get_registry_keys",
		Description: "Get Windows registry keys (Windows only)",
		Profile:     "live_investigation",
		RequiresOID: true,
		Schema: mcp.NewTool("get_registry_keys",
			mcp.WithDescription("Get Windows registry keys (Windows only)"),
			mcp.WithString("sid",
				mcp.Required(),
				mcp.Description("Sensor ID (UUID)")),
			mcp.WithString("path",
				mcp.Required(),
				mcp.Description(`Registry path to query, starting with one of hkcr, hkcc, hkcu, hklm, hku and using single backslashes, e.g. hklm\software\microsoft`)),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			sid, ok := args["sid"].(string)
			if !ok {
				return tools.ErrorResult("sid parameter is required"), nil
			}

			path, ok := args["path"].(string)
			if !ok || path == "" {
				return tools.ErrorResult("path parameter is required"), nil
			}

			// reg_list takes the path as a required positional.
			resp, err := sendSensorCommandWithPositional(ctx, sid, "reg_list", []string{path}, nil)
			if err != nil {
				return tools.ErrorResultf("failed to get registry keys: %v", err), nil
			}

			return tools.SuccessResult(resp), nil
		},
	})
}

// stopHistoricEvents returns a function that stops the SDK's historic events
// pager behind events, once however often it is called. Closing alone is not
// enough when the caller leaves before the pager is done: the pager may be
// between pages, and it reports a failed page with a send that does not watch
// for the close, which would block it forever with nobody reading. So the
// stop also drains events until the pager closes it.
func stopHistoricEvents(closeFunc func(), events <-chan lc.IteratedEvent) func() {
	return sync.OnceFunc(func() {
		closeFunc()
		go func() {
			for range events {
			}
		}()
	})
}

// RegisterGetHistoricEvents registers the get_historic_events tool
func RegisterGetHistoricEvents() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "get_historic_events",
		Description: "Get historical events for a sensor between timestamps",
		Profile:     "historical_data",
		RequiresOID: true,
		Schema: mcp.NewTool("get_historic_events",
			mcp.WithDescription("Get historical events for a sensor between timestamps. Returns {events, count}; if pagination fails partway through it also returns truncated=true and error, and the events are a partial result. Events are also cut at the result size cap whatever the limit: such a result has has_more true, truncated_reason 'max_result_bytes' and a 'note' saying how to get the rest."),
			mcp.WithString("sid",
				mcp.Required(),
				mcp.Description("Sensor ID (UUID)")),
			mcp.WithNumber("start",
				mcp.Required(),
				mcp.Description("Start timestamp in Unix epoch SECONDS (not milliseconds - millisecond values are rejected)")),
			mcp.WithNumber("end",
				mcp.Required(),
				mcp.Description("End timestamp in Unix epoch SECONDS (not milliseconds - millisecond values are rejected)")),
			mcp.WithNumber("limit",
				mcp.Description(fmt.Sprintf("Maximum number of events to return (default: 1000). Results are also cut at %d MiB of event data whatever the limit.", tools.MaxResultBytes>>20))),
			mcp.WithString("event_type",
				mcp.Description("Filter by event type")),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			sid, ok := args["sid"].(string)
			if !ok {
				return tools.ErrorResult("sid parameter is required"), nil
			}

			start, ok := args["start"].(float64)
			if !ok {
				return tools.ErrorResult("start parameter is required"), nil
			}

			end, ok := args["end"].(float64)
			if !ok {
				return tools.ErrorResult("end parameter is required"), nil
			}

			org, err := tools.GetOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			// Get historic events using the SDK method
			limit := 1000
			if limitParam, ok := args["limit"].(float64); ok {
				limit = int(limitParam)
			}
			req := lc.HistoricEventsRequest{
				Start: int64(start),
				End:   int64(end),
				Limit: &limit,
			}

			if eventType, ok := args["event_type"].(string); ok {
				req.EventType = eventType
			}

			eventChan, closeFunc, err := org.GetHistoricEvents(sid, req)
			if err != nil {
				return tools.ErrorResultf("failed to get historic events: %v", err), nil
			}
			stop := stopHistoricEvents(closeFunc, eventChan)
			defer stop()

			// The SDK reports a mid-iteration page failure by pushing an
			// IteratedEvent carrying only an Error and then stopping, so the
			// events collected so far are a partial result, not a complete one.
			// Events stop at the result size cap whatever the limit; the pager
			// is stopped there at once (see stopHistoricEvents).
			events := tools.NewBoundedRows(tools.MaxResultBytes, 64)
			fetchErr := ""
			capped := false
			for event := range eventChan {
				if event.Error != "" {
					fetchErr = event.Error
					break
				}
				kept, err := events.Add(event.Data)
				if err != nil {
					return tools.ErrorResultf("failed to get historic events: %v", err), nil
				}
				if !kept {
					capped = true
					stop()
					break
				}
			}

			result := map[string]interface{}{
				"events": events.Rows,
				"count":  events.Len(),
			}
			if capped {
				// A deliberate cut, not a failure: the events returned are
				// complete up to here, so "truncated" (a failed page) stays
				// unset.
				tools.SetTruncation(result, tools.TruncatedMaxResultBytes, events.Len(), "narrow the time range or filter by event_type")
			}
			if fetchErr != "" {
				// Partial result: the events above are valid, the pagination
				// stopped early. Callers must treat this as incomplete.
				result["truncated"] = true
				result["error"] = fetchErr
			}

			return tools.SuccessResult(result), nil
		},
	})
}
