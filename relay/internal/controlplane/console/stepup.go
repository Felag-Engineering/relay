package console

// stepup.go is the one step-up idiom for every Console write that takes one. consoleauth
// owns the window, throttle, audit and rotation; this file maps their answers onto a page
// (invariant 10). stepUpWindowed serves the privilege-granting Account acts: an empty
// password proceeds while the session's stamp is fresh. stepUpPerAct (the Enrollment Token
// mint, and any mutate apply under ADR-0026 decision 3) always verifies a password. A
// success in either mode stamps the session and rotates its identifier. Two racing submits
// fail closed: the second sees the old id ended and does nothing.

import (
	"errors"
	"net/http"

	"github.com/Felag-Engineering/relay/relay/internal/accounts"
	"github.com/Felag-Engineering/relay/relay/internal/consoleauth"
	"github.com/Felag-Engineering/relay/relay/internal/controlplane"
)

type stepUpMode int

const (
	stepUpWindowed stepUpMode = iota
	stepUpPerAct
)

// stepUpAsk is what one act tells requireStepUp: its mode, its copy, and how
// to draw a refusal on its own result page.
type stepUpAsk struct {
	mode stepUpMode
	// required is the no-password sentence, e.g. "Step-up re-authentication
	// is required to create an Account."
	required string
	// undone says what did not happen, e.g. "Nothing was changed."
	undone string
	// act is a log label, e.g. "an Account creation".
	act string
	// render writes status and the act's result page.
	render func(w http.ResponseWriter, pg Page, status int, heading, href, label string)
}

// refuseMissing renders the 401 for a request that carried no password and
// had no fresh window to stand in for one. Defined once so every early check
// shares its copy.
func (a stepUpAsk) refuseMissing(w http.ResponseWriter, pg Page) {
	a.render(w, pg, http.StatusUnauthorized, a.required+" "+a.undone, "", "")
}

// refuseSessionEnded renders the 401 for a session the store no longer knows,
// with a link back to sign-in.
func (a stepUpAsk) refuseSessionEnded(w http.ResponseWriter, pg Page) {
	a.render(w, pg, http.StatusUnauthorized, "Your session has ended. "+a.undone, LoginPath, "Sign in again.")
}

// requireStepUp reports whether the caller may proceed. It has already written
// the response on every false return, so `if !requireStepUp(...) { return }` is
// the only correct use, and no capability call may come before it. pg is a
// pointer so a success can swap in the rotated session's CSRF token. A
// submitted password is always verified, even inside the window, and a wrong
// one costs a throttle strike. Neither the password nor the new id is logged.
func requireStepUp(d Deps, w http.ResponseWriter, r *http.Request, pg *Page, ask stepUpAsk) bool {
	cs, ok := controlplane.ConsoleSessionFromContext(r.Context())
	if !ok {
		// Fail closed: a gated /console/ route with no resolved browser
		// session has no session to step up.
		d.logger().ErrorContext(r.Context(), "console step-up reached without a resolved browser session",
			"act", ask.act, "path", r.URL.Path)
		http.Error(w, "the Relay could not identify the session to step up", http.StatusInternalServerError)
		return false
	}

	password := r.PostFormValue("password")
	if password == "" {
		return stepUpWithoutPassword(d, w, r, *pg, ask, cs.ID)
	}

	newID, err := d.Auth.StepUp(r.Context(), cs.ID, accounts.NewPassword(password), controlplane.SourceAddress(r))
	switch {
	case err == nil:
		setSessionCookie(w, newID)
		w.Header().Set("Cache-Control", "no-store")
		pg.CSRFToken = d.Auth.CSRFToken(newID).Reveal()
		return true
	case isThrottled(err):
		wait, _ := consoleauth.Throttled(err)
		setRetryAfter(w, wait)
		ask.render(w, *pg, http.StatusTooManyRequests, throttleMessage(wait)+" "+ask.undone, "", "")
	case errors.Is(err, consoleauth.ErrBadCredentials):
		ask.render(w, *pg, http.StatusUnauthorized, "That password did not match. "+ask.undone, "", "")
	case errors.Is(err, consoleauth.ErrNoSession):
		ask.refuseSessionEnded(w, *pg)
	default:
		// Never the password, and never the error text to the page.
		d.logger().ErrorContext(r.Context(), "console step-up returned an error",
			"act", ask.act, "path", r.URL.Path, "error", err)
		ask.render(w, *pg, http.StatusInternalServerError, "The Relay could not verify your password. "+ask.undone, "", "")
	}
	return false
}

// stepUpWithoutPassword is requireStepUp's empty-password branch.
func stepUpWithoutPassword(d Deps, w http.ResponseWriter, r *http.Request, pg Page, ask stepUpAsk, id consoleauth.SessionID) bool {
	if ask.mode == stepUpPerAct {
		// The window is not consulted: a per-act ask always costs a password.
		ask.refuseMissing(w, pg)
		return false
	}
	// Proceeding inside the window neither rotates nor re-stamps: the window
	// is measured from the step-up and never extended by use.
	err := d.Auth.RequireStepUp(id)
	switch {
	case err == nil:
		return true
	case errors.Is(err, consoleauth.ErrStepUpRequired):
		ask.refuseMissing(w, pg)
	case errors.Is(err, consoleauth.ErrNoSession):
		ask.refuseSessionEnded(w, pg)
	default:
		d.logger().ErrorContext(r.Context(), "console step-up window check returned an error",
			"act", ask.act, "path", r.URL.Path, "error", err)
		ask.render(w, pg, http.StatusInternalServerError, "The Relay could not verify your password. "+ask.undone, "", "")
	}
	return false
}

// stepUpFresh reports whether to render a stepUpWindowed form's password field
// as optional. Presentation only: the handler re-decides through
// requireStepUp, so a tampered or stale page can never skip step-up. It must
// never be used for a stepUpPerAct form.
func stepUpFresh(d Deps, r *http.Request) bool {
	cs, ok := controlplane.ConsoleSessionFromContext(r.Context())
	return ok && d.Auth != nil && d.Auth.RequireStepUp(cs.ID) == nil
}
