package tools

import (
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/stretchr/testify/assert"
)

// A title declared by the tool is kept, whichever of the two fields it used,
// and both fields end up the same.
func TestWithAnnotationsKeepsADeclaredTitle(t *testing.T) {
	const name = "list_sensors"
	for label, tc := range map[string]struct {
		tool mcp.Tool
		want string
	}{
		"none":             {mcp.Tool{Name: name}, TitleFor(name)},
		"title only":       {mcp.Tool{Name: name, Title: "Declared"}, "Declared"},
		"annotations only": {mcp.Tool{Name: name, Annotations: mcp.ToolAnnotation{Title: "Declared"}}, "Declared"},
		"both, different":  {mcp.Tool{Name: name, Title: "Declared", Annotations: mcp.ToolAnnotation{Title: "Other"}}, "Declared"},
	} {
		got := withAnnotations(tc.tool, name)
		assert.Equal(t, tc.want, got.Title, label)
		assert.Equal(t, tc.want, got.Annotations.Title, label)
	}
}
