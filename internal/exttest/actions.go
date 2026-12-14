package exttest

import (
	"net/http"
	"sort"
	"strings"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/refractionpoint/lc-mcp-go/internal/auth"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/refractionpoint/lc-mcp-go/internal/tools/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ActionTools returns the names of the registered extension action tools of ext, sorted.
func ActionTools(ext string) []string {
	var out []string
	for _, name := range tools.GetAllRegisteredToolNames() {
		if a, ok := tools.ExtActionFor(name); ok && a.Extension == ext {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// SampleArgs gives every parameter of an action a value of its kind, and the request data the extension must
// receive for them (as JSON decodes it).
func SampleArgs(a tools.ExtAction) (args, want map[string]interface{}) {
	args, want = map[string]interface{}{}, map[string]interface{}{}
	for _, p := range a.Params {
		switch p.Kind {
		case tools.ExtParamString:
			args[p.Name], want[p.Name] = "v-"+p.Name, "v-"+p.Name
		case tools.ExtParamBool:
			args[p.Name], want[p.Name] = true, true
		case tools.ExtParamInt:
			args[p.Name], want[p.Name] = float64(7), float64(7)
		case tools.ExtParamStrings:
			args[p.Name], want[p.Name] = []interface{}{"a", "b"}, []interface{}{"a", "b"}
		case tools.ExtParamObject:
			args[p.Name], want[p.Name] = map[string]interface{}{"k": "v"}, map[string]interface{}{"k": "v"}
		case tools.ExtParamObjects:
			args[p.Name] = []interface{}{map[string]interface{}{"k": "v"}}
			want[p.Name] = []interface{}{map[string]interface{}{"k": "v"}}
		}
	}
	return args, want
}

// AssertActionsWellFormed checks every extension action tool of ext against a fake gateway:
//   - the arguments reach the extension as the request data, under the action's name, and nothing else does;
//   - the caller's token rides as the impersonator exactly when the action declares it;
//   - a read may be resent by the SDK, a write asks for at-most-once delivery and is sent exactly once even
//     when the gateway fails; a server error or a lost delivery is reported as an unknown outcome, and a 4xx
//     as the refusal it is;
//   - an unknown argument, a wrong type, a missing required parameter and an unmet "give a or b" are refused
//     before anything is sent.
//
// The tool's read-only annotation must agree with the action's.
func AssertActionsWellFormed(t *testing.T, api *testutil.FakeAPI, ext string) {
	t.Helper()
	names := ActionTools(ext)
	require.NotEmpty(t, names, "no action tools for %s", ext)
	ctx := api.Context(t, auth.AuthModeUIDOAuth, OID)
	call := func(t *testing.T, name string, args map[string]interface{}) *mcp.CallToolResult {
		t.Helper()
		res, err := tools.CallTool(ctx, name, args)
		require.NoError(t, err)
		require.NotNil(t, res)
		return res
	}
	text := func(res *mcp.CallToolResult) string {
		var b strings.Builder
		for _, c := range res.Content {
			if tc, ok := c.(mcp.TextContent); ok {
				b.WriteString(tc.Text)
			}
		}
		return b.String()
	}

	for _, name := range names {
		a, _ := tools.ExtActionFor(name)
		t.Run(name, func(t *testing.T) {
			ann, classified := tools.AnnotationFor(name)
			require.True(t, classified, "%s has no annotation", name)
			assert.Equal(t, a.ReadOnly, ann.ReadOnly, "%s: the annotation and the action disagree on read-only", name)

			args, want := SampleArgs(a)

			t.Run("request", func(t *testing.T) {
				g := testutil.NewProductGateway(t, api, OID)
				g.Reply(a.Action, http.StatusOK, map[string]interface{}{"data": map[string]interface{}{"ok": true}})
				res := call(t, name, args)
				require.False(t, res.IsError, text(res))
				assert.Contains(t, text(res), `"ok":true`)
				calls, writes := g.Snapshot()
				require.Len(t, calls, 1)
				assert.Empty(t, writes)
				assert.Equal(t, ext, calls[0].Extension)
				assert.Equal(t, a.Action, calls[0].Action)
				assert.Equal(t, want, calls[0].Data)
				assert.Equal(t, a.Impersonate, calls[0].Impersonated, "impersonation")
				assert.Equal(t, !a.ReadOnly, calls[0].NoRetry, "at-most-once delivery is for writes only")
			})

			if !a.ReadOnly {
				t.Run("write_sent_once", func(t *testing.T) {
					g := testutil.NewProductGateway(t, api, OID)
					g.Reply(a.Action, http.StatusBadGateway, map[string]interface{}{"error": "upstream failed"})
					res := call(t, name, args)
					require.True(t, res.IsError)
					// A server error can come after the write was forwarded: its outcome is unknown, not a failure.
					assert.Contains(t, text(res), "sent once and no answer came back")
					assert.Contains(t, text(res), "upstream failed")
					calls, _ := g.Snapshot()
					assert.Len(t, calls, 1, "a write is never resent")
				})
				t.Run("write_refusal_is_a_refusal", func(t *testing.T) {
					g := testutil.NewProductGateway(t, api, OID)
					g.Reply(a.Action, http.StatusBadRequest, map[string]interface{}{"error": "bad proposal"})
					res := call(t, name, args)
					require.True(t, res.IsError)
					assert.Contains(t, text(res), "bad proposal")
					assert.NotContains(t, text(res), "sent once and no answer came back")
					calls, _ := g.Snapshot()
					assert.Len(t, calls, 1)
				})
				t.Run("lost_delivery_is_unknown_outcome", func(t *testing.T) {
					g := testutil.NewProductGateway(t, api, OID)
					g.Reply(a.Action, http.StatusInternalServerError, `{"error":"lc_error_code:EXTENSION_DELIVERY_UNCERTAIN - no answer"}`)
					res := call(t, name, args)
					require.True(t, res.IsError)
					assert.Contains(t, text(res), "sent once and no answer came back")
					calls, _ := g.Snapshot()
					assert.Len(t, calls, 1)
				})
			}

			refused := func(t *testing.T, args map[string]interface{}, msg string) {
				t.Helper()
				g := testutil.NewProductGateway(t, api, OID)
				res := call(t, name, args)
				require.True(t, res.IsError, "%s accepted %v", name, args)
				assert.Contains(t, text(res), msg)
				calls, _ := g.Snapshot()
				assert.Empty(t, calls, "a refused call must send nothing")
			}
			t.Run("unknown_argument_refused", func(t *testing.T) {
				bad := copyArgs(args)
				bad["not_a_parameter"] = "x"
				refused(t, bad, "not_a_parameter")
			})
			for _, p := range a.Params {
				p := p
				t.Run("wrong_type_"+p.Name, func(t *testing.T) {
					bad := copyArgs(args)
					if p.Kind == tools.ExtParamString {
						bad[p.Name] = float64(3)
					} else {
						bad[p.Name] = "not-" + p.Kind
					}
					refused(t, bad, p.Name)
				})
				if p.Required {
					t.Run("missing_"+p.Name, func(t *testing.T) {
						bad := copyArgs(args)
						delete(bad, p.Name)
						refused(t, bad, p.Name)
					})
				}
			}
			for _, group := range a.AnyOf {
				group := group
				t.Run("any_of_"+strings.Join(group, "_"), func(t *testing.T) {
					bad := copyArgs(args)
					for _, n := range group {
						delete(bad, n)
					}
					refused(t, bad, "give "+strings.Join(group, " or "))
				})
			}
		})
	}

	var calls []Call
	for _, name := range names {
		a, _ := tools.ExtActionFor(name)
		args, _ := SampleArgs(a)
		calls = append(calls, Call{Tool: name, Args: args})
	}
	AssertRefusalsExplained(t, api, ext, calls)
}

func copyArgs(in map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// AssertProfileCoverage checks a product's profiles: every tool registered under profile is in it, and the
// read-only profile holds read-only tools of profile only, and every one of them except those listed in
// withheld (reads kept out of the read-only profile, such as one returning secrets).
func AssertProfileCoverage(t *testing.T, profile, readonlyProfile string, withheld ...string) {
	t.Helper()
	inProfile := map[string]bool{}
	for _, name := range tools.ProfileDefinitions[profile] {
		inProfile[name] = true
	}
	inReadonly := map[string]bool{}
	for _, name := range tools.ProfileDefinitions[readonlyProfile] {
		inReadonly[name] = true
	}
	skip := map[string]bool{}
	for _, name := range withheld {
		skip[name] = true
	}
	var registered []string
	for _, name := range tools.GetAllRegisteredToolNames() {
		if reg, ok := tools.GetTool(name); ok && reg.Profile == profile {
			registered = append(registered, name)
		}
	}
	require.NotEmpty(t, registered)
	assert.Len(t, inProfile, len(registered), "profile %s holds tools of other packages, or misses some", profile)
	for _, name := range registered {
		ann, classified := tools.AnnotationFor(name)
		require.True(t, classified, "%s has no annotation", name)
		assert.True(t, inProfile[name], "%s is not in profile %s", name, profile)
		if ann.ReadOnly && !skip[name] {
			assert.True(t, inReadonly[name], "read-only %s is not in profile %s", name, readonlyProfile)
		}
	}
	for name := range inReadonly {
		ann, _ := tools.AnnotationFor(name)
		assert.True(t, ann.ReadOnly, "%s in %s is not read-only", name, readonlyProfile)
		assert.True(t, inProfile[name], "%s in %s is not in %s", name, readonlyProfile, profile)
		assert.False(t, skip[name], "%s must stay out of %s", name, readonlyProfile)
	}
}
