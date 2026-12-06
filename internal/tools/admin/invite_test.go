package admin

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/refractionpoint/lc-mcp-go/internal/auth"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const inviteOID = "22222222-3333-4444-5555-666666666666"

// inviteGateway answers the two steps of an add. invite is the body (or, with a
// non-200 status, the error) of POST /invite/user; add is the answer to the add.
func inviteGateway(inviteStatus int, invite string, add string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/invite/user"):
			w.WriteHeader(inviteStatus)
			_, _ = w.Write([]byte(invite))
		default:
			_, _ = w.Write([]byte(add))
		}
	}
}

func decodeResult(t *testing.T, res *mcp.CallToolResult) map[string]any {
	t.Helper()
	require.False(t, res.IsError, toolText(res))
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(toolText(res)), &out))
	return out
}

func bodyForm(t *testing.T, body []byte) url.Values {
	t.Helper()
	form, err := url.ParseQuery(string(body))
	require.NoError(t, err)
	return form
}

type addCase struct {
	name         string
	inviteStatus int
	invite       string
	add          string
	outcome      string
	accountMade  bool
	ssoRequired  bool
	role         string
	noteContains string
	noteIsEmpty  bool
}

// The three add tools run the same two steps: POST /invite/user, then the add with
// invite_missing=true. The cases cover every answer the pair can give.
func TestAddUserToolsCreateTheAccountThenAdd(t *testing.T) {
	const notUser = `{"error":"unauthorized: only users can invite users to limacharlie.io"}`

	org := []addCase{
		{name: "new account created and added", inviteStatus: 200, invite: `{}`, add: `{"success":true,"role":"Operator"}`,
			outcome: "added", accountMade: true, role: "Operator", noteContains: "set-password link"},
		{name: "existing account added", inviteStatus: 200, invite: `{"exists":true}`, add: `{"success":true,"role":"Operator"}`,
			outcome: "added", role: "Operator", noteIsEmpty: true},
		{name: "already a member keeps their role", inviteStatus: 200, invite: `{"exists":true}`, add: `{"success":true}`,
			outcome: "already_member", noteContains: "role was NOT applied"},
		{name: "SSO domain", inviteStatus: 200, invite: `{"sso_required":true}`, add: `{"invite_sent":true}`,
			outcome: "invite_sent", ssoRequired: true, noteContains: "company SSO"},
		{name: "API key cannot create accounts", inviteStatus: 401, invite: notUser, add: `{"invite_sent":true}`,
			outcome: "invite_sent", noteContains: "needs a user identity"},
		{name: "step 1 refused (recent domain), the add still runs", inviteStatus: 403, invite: `{"error":"invitations to email addresses on recently registered domains are not allowed"}`, add: `{"success":true,"role":"Operator"}`,
			outcome: "added", role: "Operator", noteContains: "Creating the account failed"},
	}
	group := []addCase{
		{name: "new account created and added", inviteStatus: 200, invite: `{}`, add: `{"data":{},"success":true}`,
			outcome: "added", accountMade: true, noteContains: "set-password link"},
		{name: "existing account added", inviteStatus: 200, invite: `{"exists":true}`, add: `{"data":{},"success":true}`,
			outcome: "added", noteIsEmpty: true},
		{name: "SSO domain", inviteStatus: 200, invite: `{"sso_required":true}`, add: `{"data":{"invite_sent":true},"success":true}`,
			outcome: "invite_sent", ssoRequired: true, noteContains: "company SSO"},
		{name: "API key cannot create accounts", inviteStatus: 401, invite: notUser, add: `{"data":{"invite_sent":true},"success":true}`,
			outcome: "invite_sent", noteContains: "needs a user identity"},
		{name: "step 1 refused (recent domain), the add still runs", inviteStatus: 403, invite: `{"error":"invitations to email addresses on recently registered domains are not allowed"}`, add: `{"data":{},"success":true}`,
			outcome: "added", noteContains: "Creating the account failed"},
	}

	check := func(t *testing.T, c addCase, out map[string]any, email string) {
		assert.Equal(t, email, out["email"])
		assert.Equal(t, c.outcome, out["outcome"])
		assert.Equal(t, c.accountMade, out["account_created"])
		assert.Equal(t, c.ssoRequired, out["sso_required"])
		if c.noteIsEmpty {
			assert.Nil(t, out["note"])
		} else {
			assert.Contains(t, out["note"], c.noteContains)
		}
		// The two steps, in order, each exactly once.
		invites := requestsTo("/invite/user")
		require.Len(t, invites, 1)
		assert.Equal(t, http.MethodPost, invites[0].Method)
		assert.Equal(t, email, bodyForm(t, invites[0].Body).Get("user_email"))
	}

	t.Run("add_org_user", func(t *testing.T) {
		reg, ok := tools.GetTool("add_org_user")
		require.True(t, ok)
		for _, c := range org {
			t.Run(c.name, func(t *testing.T) {
				fakeAPI.Handle(t, inviteGateway(c.inviteStatus, c.invite, c.add))
				res, err := reg.Invoke(fakeAPI.Context(t, auth.AuthModeUIDOAuth, inviteOID),
					map[string]any{"email": "new.person@example.com", "role": "Operator"})
				require.NoError(t, err)
				out := decodeResult(t, res)
				check(t, c, out, "new.person@example.com")
				assert.Equal(t, c.role, out["role"])

				adds := requestsTo("/orgs/" + inviteOID + "/users")
				require.Len(t, adds, 1)
				form := bodyForm(t, adds[0].Body)
				assert.Equal(t, "new.person@example.com", form.Get("email"))
				assert.Equal(t, "Operator", form.Get("role"))
				assert.Equal(t, "true", form.Get("invite_missing"))
			})
		}
	})

	for _, name := range []string{"add_group_member", "add_group_owner"} {
		kind := map[string]string{"add_group_member": "users", "add_group_owner": "owners"}[name]
		wantRole := map[string]string{"add_group_member": "member", "add_group_owner": "owner"}[name]
		t.Run(name, func(t *testing.T) {
			reg, ok := tools.GetTool(name)
			require.True(t, ok)
			for _, c := range group {
				t.Run(c.name, func(t *testing.T) {
					fakeAPI.Handle(t, inviteGateway(c.inviteStatus, c.invite, c.add))
					res, err := reg.Invoke(fakeAPI.Context(t, auth.AuthModeUIDOAuth, ""),
						map[string]any{"gid": testGroup, "email": "new.person@example.com"})
					require.NoError(t, err)
					out := decodeResult(t, res)
					check(t, c, out, "new.person@example.com")
					assert.Equal(t, testGroup, out["gid"])
					if c.outcome == "added" {
						assert.Equal(t, wantRole, out["role"])
					} else {
						assert.Equal(t, "", out["role"])
					}

					adds := requestsTo("/groups/" + testGroup + "/" + kind)
					require.Len(t, adds, 1)
					form := bodyForm(t, adds[0].Body)
					assert.Equal(t, "new.person@example.com", form.Get("member_email"))
					assert.Equal(t, "true", form.Get("invite_missing"))
				})
			}
		})
	}
}

// invite_missing is no longer a parameter: the tools always run the full process.
func TestAddUserToolsHaveNoInviteMissingParameter(t *testing.T) {
	for _, name := range []string{"add_org_user", "add_group_member", "add_group_owner"} {
		reg, ok := tools.GetTool(name)
		require.True(t, ok, name)
		_, has := reg.Schema.InputSchema.Properties["invite_missing"]
		assert.False(t, has, name)
	}
}
