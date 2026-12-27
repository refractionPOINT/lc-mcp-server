package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/refractionpoint/lc-mcp-go/internal/auth"
	"github.com/refractionpoint/lc-mcp-go/internal/config"
	mcphttp "github.com/refractionpoint/lc-mcp-go/internal/http"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/stretchr/testify/require"
)

// The tool list is what a client sees first, and some clients compare it with the one
// they were set up with: such a client may refuse a tool, or stop, because a description
// changed. So the list only changes on purpose. testdata/tool_list holds what the last
// accepted version sends, and a change to it is reviewed like any other change:
//
//	tools.jsonl    the definitions /mcp sends, byte for byte, one tool a line
//	endpoints.txt  the tools each endpoint lists
var updateToolList = flag.Bool("update-tool-list", false, "accept the tool list as it is now: write it to testdata/tool_list")

const acceptToolList = `Clients see this list, and a client may refuse a tool, or stop, when even one word of a description changes.
If you did not mean to change it, undo the change. To tell the caller of a tool something new, say it in the
tool's answer or its error where you can: those are not part of the list.
If you did mean it, accept the new list, commit it, and say in the pull request what changed and why:

	go test ./cmd/server -run TestToolListIsUnchanged -update-tool-list`

func TestToolListIsUnchanged(t *testing.T) {
	if on := os.Getenv(tools.EnvWorkflows); on != "" {
		t.Fatalf("%s is set to %q, and it adds tools to the list: run this test without it", tools.EnvWorkflows, on)
	}
	sdkCache := auth.NewSDKCache(time.Minute, nil)
	t.Cleanup(sdkCache.Close)
	// Credentials of a user, as OAuth and API key callers of the hosted server have. They are never sent.
	cfg := &config.Config{Auth: &auth.AuthContext{Mode: auth.AuthModeUIDKey, UID: "uid-test", APIKey: "00000000-0000-0000-0000-000000000000"}}
	srv, err := mcphttp.New(cfg, slog.New(slog.DiscardHandler), sdkCache, nil, nil, "")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, srv.Close()) })

	definitions := listedTools(t, srv.Handler(), "/mcp")
	require.Greater(t, len(definitions), 400, "the whole registry is listed")
	byName := map[string]string{}
	for _, definition := range definitions {
		byName[toolName(t, definition)] = definition
	}

	var profiles, endpoints []string
	for profile := range tools.ProfileDefinitions {
		profiles = append(profiles, profile)
	}
	sort.Strings(profiles)
	for _, profile := range profiles {
		for _, definition := range listedTools(t, srv.Handler(), "/mcp/"+profile) {
			name := toolName(t, definition)
			require.Equal(t, byName[name], definition, "/mcp/%s defines %s as /mcp does", profile, name)
			endpoints = append(endpoints, "/mcp/"+profile+" "+name)
		}
	}

	accepted := acceptedLines(t, "tools.jsonl", definitions)
	if changes := toolChanges(t, accepted, definitions); len(changes) > 0 {
		t.Errorf("the tool list changed:\n\t%s\n\n%s", strings.Join(changes, "\n\t"), acceptToolList)
	}
	if changes := lineChanges(acceptedLines(t, "endpoints.txt", endpoints), endpoints); len(changes) > 0 {
		t.Errorf("the tools of an endpoint changed:\n\t%s\n\n%s", strings.Join(changes, "\n\t"), acceptToolList)
	}
}

// listedTools returns the tool definitions that the endpoint at path lists, each as the
// bytes sent.
func listedTools(t *testing.T, h http.Handler, path string) []string {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var answer struct {
		Result struct {
			Tools []json.RawMessage `json:"tools"`
		} `json:"result"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &answer))
	definitions := make([]string, len(answer.Result.Tools))
	for i, tool := range answer.Result.Tools {
		definitions[i] = string(tool)
	}
	// Nothing else is in the answer, so the definitions are all there is to compare.
	whole := `{"id":1,"jsonrpc":"2.0","result":{"tools":[` + strings.Join(definitions, ",") + `]}}` + "\n"
	require.True(t, whole == w.Body.String(), "the answer to tools/list at %s holds more than the tools, or has another form", path)
	return definitions
}

// acceptedLines returns the lines of a file of testdata/tool_list, after writing lines to
// it when the test runs with -update-tool-list.
func acceptedLines(t *testing.T, file string, lines []string) []string {
	t.Helper()
	path := filepath.Join("testdata", "tool_list", file)
	if *updateToolList {
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644))
	}
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
}

func toolName(t *testing.T, definition string) string {
	t.Helper()
	var tool struct {
		Name string `json:"name"`
	}
	require.NoError(t, json.Unmarshal([]byte(definition), &tool))
	require.NotEmpty(t, tool.Name)
	return tool.Name
}

// toolChanges says how the definitions in now differ from those in accepted.
func toolChanges(t *testing.T, accepted, now []string) []string {
	t.Helper()
	fields := func(definitions []string) (names []string, byName map[string]map[string]json.RawMessage) {
		byName = map[string]map[string]json.RawMessage{}
		for _, definition := range definitions {
			var tool map[string]json.RawMessage
			require.NoError(t, json.Unmarshal([]byte(definition), &tool))
			name := toolName(t, definition)
			names, byName[name] = append(names, name), tool
		}
		return names, byName
	}
	oldNames, before := fields(accepted)
	newNames, after := fields(now)
	changes := lineChanges(oldNames, newNames)
	for _, name := range newNames {
		if before[name] == nil {
			continue
		}
		all := map[string]bool{}
		for field := range before[name] {
			all[field] = true
		}
		for field := range after[name] {
			all[field] = true
		}
		var changed []string
		for field := range all {
			if !bytes.Equal(before[name][field], after[name][field]) {
				changed = append(changed, field)
			}
		}
		if len(changed) > 0 {
			sort.Strings(changed)
			changes = append(changes, fmt.Sprintf("changed: %s (%s)", name, strings.Join(changed, ", ")))
		}
	}
	if len(changes) == 0 && strings.Join(accepted, "\n") != strings.Join(now, "\n") {
		changes = append(changes, "the order of the tools, or of the fields in one")
	}
	return changes
}

// lineChanges says which lines are only in one of accepted and now.
func lineChanges(accepted, now []string) []string {
	count := map[string]int{}
	for _, line := range accepted {
		count[line]--
	}
	for _, line := range now {
		count[line]++
	}
	var changes []string
	for line, n := range count {
		if n > 0 {
			changes = append(changes, "added: "+line)
		} else if n < 0 {
			changes = append(changes, "removed: "+line)
		}
	}
	sort.Strings(changes)
	return changes
}
