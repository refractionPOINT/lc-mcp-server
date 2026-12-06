package admin

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
	"github.com/refractionpoint/lc-mcp-go/internal/tools"
)

func init() {
	// Register all user management tools
	RegisterListOrgUsers()
	RegisterAddOrgUser()
	RegisterRemoveOrgUser()
	RegisterGetUsersPermissions()
	RegisterAddUserPermission()
	RegisterRemoveUserPermission()
	RegisterSetUserRole()
}

// Valid user roles in LimaCharlie (imported from SDK)
var validUserRoles = map[string]bool{
	lc.UserRoleOwner:         true,
	lc.UserRoleAdministrator: true,
	lc.UserRoleOperator:      true,
	lc.UserRoleViewer:        true,
	lc.UserRoleBasic:         true,
}

// validateUserRole checks if a role is valid
func validateUserRole(role string) error {
	if !validUserRoles[role] {
		validRoles := []string{
			lc.UserRoleOwner,
			lc.UserRoleAdministrator,
			lc.UserRoleOperator,
			lc.UserRoleViewer,
			lc.UserRoleBasic,
		}
		return fmt.Errorf("invalid role '%s', must be one of: %s", role, strings.Join(validRoles, ", "))
	}
	return nil
}

// RegisterListOrgUsers registers the list_org_users tool
func RegisterListOrgUsers() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "list_org_users",
		Description: "List user emails in organization",
		Profile:     "platform_admin",
		RequiresOID: true,
		Schema: mcp.NewTool("list_org_users",
			mcp.WithDescription("List all user emails with access to the organization"),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			org, err := tools.GetOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			users, err := org.GetUsers()
			if err != nil {
				return tools.ErrorResultf("failed to get users: %v", err), nil
			}

			return tools.SuccessResult(map[string]interface{}{
				"users": users,
				"count": len(users),
			}), nil
		},
	})
}

// RegisterAddOrgUser registers the add_org_user tool
func RegisterAddOrgUser() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "add_org_user",
		Description: "Add user with role, creating their account if needed",
		Profile:     "platform_admin",
		RequiresOID: true,
		Schema: mcp.NewTool("add_org_user",
			mcp.WithDescription("Add a user to the organization with a specified role. Valid roles: Owner, Administrator, Operator, Viewer, Basic. "+
				"If the email has no LimaCharlie account, the account is created and the person is emailed a link to set a password (needs a user identity, not an organization API key), so they can be added right away. "+
				"Returns outcome: 'added' (access granted), 'already_member' (already had access: nothing changed and the role was NOT applied, use set_user_role to change it) "+
				"or 'invite_sent' (nobody added: the email's domain enforces SSO, so the person signs in once with company SSO and is then added again; or no account could be created and a sign-up email was sent instead). "+
				"Also returns account_created, sso_required, the role granted and a note."),
			mcp.WithString("email",
				mcp.Required(),
				mcp.Description("Email address of the user to add")),
			mcp.WithString("role",
				mcp.Required(),
				mcp.Description("Role to assign: Owner, Administrator, Operator, Viewer, or Basic")),
			mcp.WithDestructiveHintAnnotation(false),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			email, ok := args["email"].(string)
			if !ok || email == "" {
				return tools.ErrorResult("email parameter is required"), nil
			}

			role, ok := args["role"].(string)
			if !ok || role == "" {
				return tools.ErrorResult("role parameter is required"), nil
			}

			if err := validateUserRole(role); err != nil {
				return tools.ErrorResult(err.Error()), nil
			}

			org, err := tools.GetOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			// Step 1: create the account if there is none, so the add below
			// finds it. Step 2: the add, with invite_missing, which for an
			// email that still has no account (SSO domain, or step 1
			// refused) only emails a legacy sign-up notice.
			step := createAccount(org.InviteUser, email)

			response, err := org.AddUser(email, true, role)
			if err != nil {
				return tools.ErrorResult(step.addFailure("failed to add user", err, "list_org_users")), nil
			}

			// Only a new grant echoes the role back; an existing member gets
			// {success} alone and keeps their current role.
			switch {
			case !response.Success && !response.InviteSent:
				return tools.ErrorResult(step.addFailure("failed to add user", errors.New("unrecognized answer from the API (neither success nor invite_sent)"), "list_org_users")), nil
			case response.InviteSent:
				return tools.SuccessResult(step.result(email, "", outcomeInviteSent, "")), nil
			case response.Role == "":
				return tools.SuccessResult(step.result(email, "", outcomeAlreadyMember, "")), nil
			default:
				return tools.SuccessResult(step.result(email, "", outcomeAdded, response.Role)), nil
			}
		},
	})
}

// RegisterRemoveOrgUser registers the remove_org_user tool
func RegisterRemoveOrgUser() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "remove_org_user",
		Description: "Remove user from organization",
		Profile:     "platform_admin",
		RequiresOID: true,
		Schema: mcp.NewTool("remove_org_user",
			mcp.WithDescription("Remove a user from the organization"),
			mcp.WithString("email",
				mcp.Required(),
				mcp.Description("Email address of the user to remove")),
			mcp.WithDestructiveHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			email, ok := args["email"].(string)
			if !ok || email == "" {
				return tools.ErrorResult("email parameter is required"), nil
			}

			org, err := tools.GetOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			if err := org.RemoveUser(email); err != nil {
				return tools.ErrorResultf("failed to remove user: %v", err), nil
			}

			return tools.SuccessResult(map[string]interface{}{
				"success": true,
				"message": fmt.Sprintf("Successfully removed user: %s", email),
			}), nil
		},
	})
}

// RegisterGetUsersPermissions registers the get_users_permissions tool
func RegisterGetUsersPermissions() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "get_users_permissions",
		Description: "Get detailed permissions for all users",
		Profile:     "platform_admin",
		RequiresOID: true,
		Schema: mcp.NewTool("get_users_permissions",
			mcp.WithDescription("Get detailed permission information for all users in the organization, including direct users, users from groups, and group info"),
			mcp.WithReadOnlyHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			org, err := tools.GetOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			permissions, err := org.GetUsersPermissions()
			if err != nil {
				return tools.ErrorResultf("failed to get users permissions: %v", err), nil
			}

			return tools.SuccessResult(map[string]interface{}{
				"user_permissions": permissions.UserPermissions,
				"direct_users":     permissions.DirectUsers,
				"from_groups":      permissions.FromGroups,
				"group_info":       permissions.GroupInfo,
			}), nil
		},
	})
}

// RegisterAddUserPermission registers the add_user_permission tool
func RegisterAddUserPermission() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "add_user_permission",
		Description: "Add permission to user",
		Profile:     "platform_admin",
		RequiresOID: true,
		Schema: mcp.NewTool("add_user_permission",
			mcp.WithDescription("Add a specific permission to a user in the organization"),
			mcp.WithString("email",
				mcp.Required(),
				mcp.Description("Email address of the user")),
			mcp.WithString("permission",
				mcp.Required(),
				mcp.Description("Permission to add")),
			mcp.WithDestructiveHintAnnotation(false),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			email, ok := args["email"].(string)
			if !ok || email == "" {
				return tools.ErrorResult("email parameter is required"), nil
			}

			permission, ok := args["permission"].(string)
			if !ok || permission == "" {
				return tools.ErrorResult("permission parameter is required"), nil
			}

			org, err := tools.GetOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			if err := org.AddUserPermission(email, permission); err != nil {
				return tools.ErrorResultf("failed to add permission: %v", err), nil
			}

			return tools.SuccessResult(map[string]interface{}{
				"success":    true,
				"message":    fmt.Sprintf("Successfully added permission '%s' to user %s", permission, email),
				"email":      email,
				"permission": permission,
			}), nil
		},
	})
}

// RegisterRemoveUserPermission registers the remove_user_permission tool
func RegisterRemoveUserPermission() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "remove_user_permission",
		Description: "Remove permission from user",
		Profile:     "platform_admin",
		RequiresOID: true,
		Schema: mcp.NewTool("remove_user_permission",
			mcp.WithDescription("Remove a specific permission from a user in the organization"),
			mcp.WithString("email",
				mcp.Required(),
				mcp.Description("Email address of the user")),
			mcp.WithString("permission",
				mcp.Required(),
				mcp.Description("Permission to remove")),
			mcp.WithDestructiveHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			email, ok := args["email"].(string)
			if !ok || email == "" {
				return tools.ErrorResult("email parameter is required"), nil
			}

			permission, ok := args["permission"].(string)
			if !ok || permission == "" {
				return tools.ErrorResult("permission parameter is required"), nil
			}

			org, err := tools.GetOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			if err := org.RemoveUserPermission(email, permission); err != nil {
				return tools.ErrorResultf("failed to remove permission: %v", err), nil
			}

			return tools.SuccessResult(map[string]interface{}{
				"success":    true,
				"message":    fmt.Sprintf("Successfully removed permission '%s' from user %s", permission, email),
				"email":      email,
				"permission": permission,
			}), nil
		},
	})
}

// RegisterSetUserRole registers the set_user_role tool
func RegisterSetUserRole() {
	tools.RegisterTool(&tools.ToolRegistration{
		Name:        "set_user_role",
		Description: "Set user role (Owner, Administrator, Operator, Viewer, Basic)",
		Profile:     "platform_admin",
		RequiresOID: true,
		Schema: mcp.NewTool("set_user_role",
			mcp.WithDescription("Set the role for a user in the organization. Valid roles: Owner, Administrator, Operator, Viewer, Basic"),
			mcp.WithString("email",
				mcp.Required(),
				mcp.Description("Email address of the user")),
			mcp.WithString("role",
				mcp.Required(),
				mcp.Description("Role to set: Owner, Administrator, Operator, Viewer, or Basic")),
			mcp.WithDestructiveHintAnnotation(true),
		),
		Handler: func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
			email, ok := args["email"].(string)
			if !ok || email == "" {
				return tools.ErrorResult("email parameter is required"), nil
			}

			role, ok := args["role"].(string)
			if !ok || role == "" {
				return tools.ErrorResult("role parameter is required"), nil
			}

			if err := validateUserRole(role); err != nil {
				return tools.ErrorResult(err.Error()), nil
			}

			org, err := tools.GetOrganization(ctx)
			if err != nil {
				return tools.ErrorResultf("failed to get organization: %v", err), nil
			}

			response, err := org.SetUserRole(email, role)
			if err != nil {
				return tools.ErrorResultf("failed to set user role: %v", err), nil
			}

			return tools.SuccessResult(map[string]interface{}{
				"success":     response.Success,
				"email":       email,
				"role":        response.Role,
				"permissions": response.Permissions,
			}), nil
		},
	})
}
