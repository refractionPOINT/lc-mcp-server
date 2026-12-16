package gcs

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/mark3labs/mcp-go/mcp"
)

// WrapMCPResult stores a tool result too large to send inline and returns a
// small answer that links to it, as a map. Any other result comes back as it
// is: errors, text that is not JSON, results under the threshold, and large
// ones there is nowhere to store.
//
// The answer's text can be several MiB, and decoding it can take 60 times that,
// so it is only ever handled as text.
func WrapMCPResult(ctx context.Context, result interface{}, toolName string) interface{} {
	res, ok := result.(*mcp.CallToolResult)
	if !ok || res == nil || res.IsError || len(res.Content) == 0 {
		return result
	}
	content, ok := res.Content[0].(mcp.TextContent)
	if !ok || GetGCSManager(ctx) == nil {
		return result
	}
	data := json.RawMessage(content.Text)
	if !json.Valid(data) {
		return result
	}
	wrapped, err := MaybeWrapResult(ctx, data, toolName)
	if err != nil {
		return result
	}
	link, ok := wrapped.(map[string]interface{})
	if !ok {
		return result // under the threshold: data itself
	}

	text, err := json.Marshal(link)
	if err != nil {
		return result
	}
	content.Text = string(text)
	out := *res
	out.Content = slices.Clone(res.Content)
	out.Content[0] = content
	encoded, err := json.Marshal(&out)
	if err != nil {
		return result
	}
	var resultMap map[string]interface{}
	if err := json.Unmarshal(encoded, &resultMap); err != nil {
		return result
	}
	return resultMap
}
