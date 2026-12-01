package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/Felag-Engineering/relay/relay/internal/authz"
	"github.com/Felag-Engineering/relay/relay/internal/capability"
)

// freezeReleaseRequest is the POST /api/v1/freeze/release request body.
type freezeReleaseRequest struct {
	Reason string `json:"reason"`
}

// freezeResponse is the response body for both freeze routes, reporting the
// resulting engaged state.
type freezeResponse struct {
	Engaged bool `json:"engaged"`
}

// handleFreezeEngage implements POST /api/v1/freeze/engage: engage the
// Relay-wide Freeze (ADR-0013: cheap, no reason, no body) and return 200.
// capability.Control writes the audit record and decides the human `operator`
// floor; this handler renders that refusal as 403 and records nothing itself,
// which would double-audit or become a second control path (invariant 10).
func handleFreezeEngage(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := principal(w, r)
		if !ok {
			return
		}

		if err := d.Freeze.EngageFreeze(r.Context(), p); err != nil {
			writeFreezeError(w, err, "engage freeze failed")
			return
		}

		writeJSON(w, http.StatusOK, freezeResponse{Engaged: true})
	}
}

// handleFreezeRelease implements POST /api/v1/freeze/release: release the
// Relay-wide Freeze. ADR-0013's asymmetric activation requires a non-empty
// reason (400 otherwise); the check here is an early, well-worded 400, and
// capability.ReleaseFreeze enforces the same rule and the `admin` floor for
// every surface and writes the audit record.
func handleFreezeRelease(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := principal(w, r)
		if !ok {
			return
		}

		var req freezeReleaseRequest
		if !readJSONBody(w, r, &req) {
			return
		}
		reason := strings.TrimSpace(req.Reason)
		if reason == "" {
			writeProblem(w, http.StatusBadRequest, "reason required",
				"releasing the Freeze requires a non-empty reason (ADR-0013)")
			return
		}

		if err := d.Freeze.ReleaseFreeze(r.Context(), p, reason); err != nil {
			writeFreezeError(w, err, "release freeze failed")
			return
		}

		writeJSON(w, http.StatusOK, freezeResponse{Engaged: false})
	}
}

// writeFreezeError maps an error from the capability layer's Freeze methods
// onto an HTTP problem response. A role or human-kind refusal renders 403 with
// the gate's reason, which states only the public rule.
// capability.ErrFreezeReasonRequired renders 400, since the rule lives in the
// capability layer. Anything else is a bare 500 with no detail.
func writeFreezeError(w http.ResponseWriter, err error, title string) {
	switch {
	case errors.Is(err, authz.ErrUnauthorized):
		writeProblem(w, http.StatusForbidden, "forbidden", err.Error())
	case errors.Is(err, capability.ErrFreezeReasonRequired):
		writeProblem(w, http.StatusBadRequest, "reason required", err.Error())
	default:
		writeProblem(w, http.StatusInternalServerError, title, "")
	}
}
