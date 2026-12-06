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
	// exists: the account was already there.
	exists bool
	// failed: any other failure of the step; detail is a sanitized
	// description (the HTTP status only: the API's error body can echo the
	// address and must not reach logs or the model).
	failed bool
	detail string
	// ambiguous: err may have happened after the account was created (a
	// transport error or a 5xx, which the SDK does not replay), as opposed to
	// a refusal (4xx), where nothing was created.
	ambiguous bool
}

// createAccount is step 1 of giving a person with no LimaCharlie account
// access: create the account and email a set-password link. It never fails the
// call: a failed step 1 is logged and reported in the note, and the caller
// still runs step 2 (the add with invite_missing), which adds an existing
// account or falls back to emailing a legacy sign-up notice.
func createAccount(invite func(email string) (*lc.InviteUserResponse, error), email string) accountStep {
	resp, err := invite(email)
	if err == nil {
		return accountStep{created: resp.AccountCreated(), ssoRequired: resp.SSORequired, exists: resp.Exists}
	}
	var restErr lc.RESTError
	if !errors.As(err, &restErr) {
		slog.Warn("POST /invite/user failed, continuing with the add", "error_kind", "transport")
		return accountStep{failed: true, ambiguous: true, detail: "no answer from the API"}
	}
	status := restErr.StatusCode()
	if status == http.StatusUnauthorized && strings.Contains(err.Error(), "only users can invite") {
		slog.Info("account creation refused for non-user credentials, continuing with the add")
		return accountStep{refused: true}
	}
	slog.Warn("POST /invite/user failed, continuing with the add", "status", status)
	// 401 and 403 are refusals that create nothing. Any other answer, a 400
	// included (the API answers 400 if it fails after creating the account),
	// may have come after the account was created.
	definitive := status == http.StatusUnauthorized || status == http.StatusForbidden
	return accountStep{failed: true, ambiguous: !definitive, detail: fmt.Sprintf("HTTP %d", status)}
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
		case s.exists:
			parts = append(parts, "The account exists but could not be resolved for the add yet, so nobody was added and a legacy sign-up email was sent. Wait a moment and add the person again.")
		default:
			parts = append(parts, "Nobody was added: the API answered with a legacy sign-up email because it found no account for this email. Add them again once they have an account.")
		}
	}
	if s.failed {
		if s.ambiguous {
			parts = append(parts, fmt.Sprintf("Creating the account may not have completed (%s), so the person may already have received a set-password link; the add was still attempted.", s.detail))
		} else {
			parts = append(parts, fmt.Sprintf("Creating the account was refused (%s); the add was still attempted.", s.detail))
		}
	}
	return strings.Join(parts, " ")
}

// addMayHaveBeenApplied reports whether a failed add (step 2) may have been
// applied before the failure. The SDK stops after an unconfirmed attempt, so a
// transport error, a 5xx or an answer that could not be read reaches the tool
// as is. A 4xx refusal changed nothing, except 400: the gateway also answers
// 400 for a failure after a write or an email (as step 1 does, see
// createAccount), so it stays unconfirmed.
func addMayHaveBeenApplied(err error) bool {
	var restErr lc.RESTError
	if !errors.As(err, &restErr) {
		return true
	}
	status := restErr.StatusCode()
	if status >= 400 && status < 500 && status != http.StatusBadRequest {
		return false
	}
	return true
}

// addFailure is the error text when the add (step 2) fails after step 1 ran:
// step 1 is not undone, so say what it did. check names the tool that lists
// who has access, for an add whose outcome is unknown.
func (s accountStep) addFailure(what string, err error, check string) string {
	msg := fmt.Sprintf("%s: %v", what, err)
	if addMayHaveBeenApplied(err) {
		msg += fmt.Sprintf(" Note: the add was not confirmed (the SDK stops after the unconfirmed attempt), so the person may or may not have been added, and a legacy sign-up email may have been sent. Check with %s before adding again; a person missing from that list was not added, but adding again can send another sign-up email.", check)
		if s.ssoRequired {
			msg += " This email's domain enforces single sign-on: wait until the person has signed in once before adding again."
		}
	}
	switch {
	case s.created:
		msg += " Note: before the add failed, an account was created for this email and a set-password link was emailed; the person now has an account, so retrying will report account_created=false."
	case s.failed && s.ambiguous:
		msg += fmt.Sprintf(" Note: creating the account may have completed before the add failed (%s), so the person may have an account and a set-password link.", s.detail)
	}
	return msg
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
