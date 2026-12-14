package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/refractionpoint/lc-mcp-go/internal/config"
	"github.com/refractionpoint/lc-mcp-go/internal/server"

	// Import tool packages to trigger init() registration
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/admin"
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/ai"         // AI-powered generation tools
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/api"        // Generic API access tools
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/appcontrol" // Application Control and Network Control tools
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/artifacts"  // Artifact tools
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/cases"      // Case management tools
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/cloudsec"   // Cloud Security (CNAPP) tools
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/config"     // Platform configuration tools
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/core"
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/deception" // Deception tools
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/feedback"  // Feedback request tools
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/forensics" // Forensics and YARA tools
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/historical"
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/hive" // Hive storage tools (cloud sensors, playbooks, etc.)
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/investigation"
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/mailsec"    // Email Security tools
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/mitigation" // Mitigations tools
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/payloads"   // Payload management tools
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/pricing"    // Pricing tools
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/replay"     // D&R rule testing and replay tools
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/response"
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/rules"         // Detection engineering tools
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/schemas"       // Event schema tools
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/vulnerability" // Vulnerability management tools
	_ "github.com/refractionpoint/lc-mcp-go/internal/tools/workflows"
)

func main() {
	// Load configuration first to determine log level
	cfg, err := config.Load()
	if err != nil {
		slog.Error("Failed to load configuration", "error", err)
		os.Exit(1)
	}

	// Setup logger with configured level
	// Use JSON handler in Cloud Run for structured logging (log-based metrics)
	level := config.ParseLogLevel(cfg.Server.LogLevel)
	var handler slog.Handler
	if os.Getenv("K_SERVICE") != "" {
		// Cloud Run: use JSON for structured logging
		handler = slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{
			Level: level,
		})
	} else {
		// Local development: use text for readability
		handler = slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
			Level: level,
		})
	}
	logger := slog.New(handler)

	// Validate configuration
	if err := cfg.Validate(); err != nil {
		logger.Error("Invalid configuration", "error", err)
		os.Exit(1)
	}

	logger.Info("Starting LimaCharlie MCP Server",
		"mode", cfg.Server.Mode,
		"profile", cfg.Server.Profile,
		"auth_mode", cfg.Auth.Mode.String())

	// Create server
	srv, err := server.New(cfg, logger)
	if err != nil {
		logger.Error("Failed to create server", "error", err)
		os.Exit(1)
	}

	// Ensure cleanup happens on exit
	defer func() {
		if err := srv.Close(); err != nil {
			logger.Error("Error during server cleanup", "error", err)
		}
	}()

	// Setup signal handling
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	go func() {
		<-sigCh
		logger.Info("Received shutdown signal")
		cancel()
	}()

	// Start server
	logger.Info("Server starting...")
	if err := srv.Serve(ctx); err != nil {
		logger.Error("Server error", "error", err)
		os.Exit(1)
	}

	logger.Info("Server stopped")
}
