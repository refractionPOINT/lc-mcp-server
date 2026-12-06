package admin

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
)

// Outcomes reported by add_org_user, add_group_member and add_group_owner.
const (
	outcomeAdded         = "added"
	outcomeAlreadyMember = "already_member"
	outcomeInviteSent    = "invite_sent"
)

// inviteResult is what add_org_user, add_group_member and add_group_owner return.
//
//   - Outcome is added (access granted), already_member (the person already
//     had access, nothing changed and the requested role was NOT applied) or
//     invite_sent (no account exists, nobody was added).
//   - AccountCreated: this call created the account and emailed a
//     set-password link.
//   - SSORequired: the email's domain enforces single sign-on, so no account
//     was created.
//   - Role is the role actually granted by this call, empty when none was.
type inviteResult struct {
	Email          string `json:"email"`
	GID            string `json:"gid,omitempty"`
	Outcome        string `json:"outcome"`
	AccountCreated bool   `json:"account_created"`
	SSORequired    bool   `json:"sso_required"`
	Role           string `json:"role"`
	Note           string `json:"note,omitempty"`
}

// accountStep is what step 1 (POST /invite/user) did.
type accountStep struct {
	created     bool
	ssoRequired bool
	// refused: the API refused because the credentials are not a person's
	// (an organization API key), so no account could be created.
	refused bool
	// err is any other failure of the step.
	err error
}

// createAccount is step 1 of giving a person with no LimaCharlie account
// access: create the account and email a set-password link. It never fails the
// call: a failed step 1 is logged and reported in the note, and the caller
// still runs step 2 (the add with invite_missing), which adds an existing
// account or falls back to emailing a legacy sign-up notice.
func createAccount(invite func(email string) (*lc.InviteUserResponse, error), email string) accountStep {
	resp, err := invite(email)
	if err != nil {
		var restErr lc.RESTError
		if errors.As(err, &restErr) && restErr.StatusCode() == http.StatusUnauthorized {
			slog.Info("account creation refused for non-user credentials, continuing with the add", "email_domain", emailDomain(email))
			return accountStep{refused: true}
		}
		slog.Warn("POST /invite/user failed, continuing with the add", "error", err)
		return accountStep{err: err}
	}
	return accountStep{created: resp.AccountCreated(), ssoRequired: resp.SSORequired}
}

func emailDomain(email string) string {
	if i := strings.LastIndex(email, "@"); i >= 0 {
		return email[i+1:]
	}
	return ""
}

// note explains an outcome the caller might not expect, or says nothing.
func (s accountStep) note(outcome string) string {
	var parts []string
	switch {
	case s.created && outcome == outcomeInviteSent:
		// Step 2 did not find the account step 1 just made.
		parts = append(parts, "The account was created and a set-password link emailed, but it could not be resolved for the add yet; add the person again.")
	case s.created:
		parts = append(parts, "The account did not exist: it was created and a set-password link was emailed.")
	}
	if outcome == outcomeInviteSent && !s.created {
		switch {
		case s.ssoRequired:
			parts = append(parts, "The email domain enforces single sign-on, so no account was created and nobody was added. The person signs in once with their company SSO, then add them again.")
		case s.refused:
			parts = append(parts, "Creating accounts needs a user identity and this call used other credentials, so no account was created and nobody was added. The person was emailed a sign-up invitation instead; add them again after they sign up.")
		default:
			parts = append(parts, "No account exists for this email, so nobody was added; the person was emailed a sign-up invitation. Add them again after they sign up.")
		}
	}
	if s.err != nil {
		parts = append(parts, fmt.Sprintf("Creating the account failed (%v); the add was still attempted.", s.err))
	}
	return strings.Join(parts, " ")
}

// result builds the response for an add whose step 2 ended in outcome.
func (s accountStep) result(email, gid, outcome, role string) inviteResult {
	r := inviteResult{
		Email:          email,
		GID:            gid,
		Outcome:        outcome,
		AccountCreated: s.created,
		SSORequired:    s.ssoRequired,
		Role:           role,
		Note:           s.note(outcome),
	}
	if outcome == outcomeAlreadyMember {
		r.Note = strings.TrimSpace("The person already had access: nothing changed and the requested role was NOT applied. " + r.Note)
	}
	return r
}
