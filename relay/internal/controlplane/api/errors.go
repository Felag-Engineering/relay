package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// maxRequestBodyBytes bounds every request body decoded by decodeJSON. The
// Control API's lifecycle payloads (scope lists, a reason string) are small;
// this cap exists to stop an oversized body from being fully buffered.
const maxRequestBodyBytes = 64 * 1024 // 64 KiB

// problem is the RFC 7807 (application/problem+json) error body every
// non-2xx Control API response renders, so every route has one consistent
// error shape.
type problem struct {
	Status int    `json:"status"`
	Title  string `json:"title"`
	Detail string `json:"detail,omitempty"`
}

// writeProblem writes an RFC 7807 problem+json response. detail must never
// contain a secret (an Enrollment Token plaintext, a credential) — callers
// are responsible for only passing safe-to-disclose text.
func writeProblem(w http.ResponseWriter, status int, title, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(problem{Status: status, Title: title, Detail: detail})
}

// writeJSON writes a successful application/json response.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// jsonMediaType is the ONE media type this API accepts on a request body — the
// same one docs/api/openapi.yaml declares for every requestBody it publishes.
const jsonMediaType = "application/json"

// decodeJSON decodes r's body into dst, capped at maxRequestBodyBytes,
// requiring the body to be declared application/json, and rejecting unknown
// fields. Any error is returned as-is; every caller renders it as a 400.
// The media-type check is a CSRF guard: text/plain is a type an HTML form can
// POST cross-origin with no CORS preflight, carrying the browser's ambient
// credential, and a `name=value` form body can still decode into a valid argv
// for POST /api/v1/raw-exec. A request that must declare application/json
// cannot be a form post.
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	if got := mediaType(r.Header.Get("Content-Type")); got != jsonMediaType {
		return fmt.Errorf("Content-Type must be %s, got %q", jsonMediaType, r.Header.Get("Content-Type"))
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

// readJSONBody decodes the request body into dst, writing the 400 problem
// itself when it cannot. ok=false means the response is already written.
func readJSONBody(w http.ResponseWriter, r *http.Request, dst any) (ok bool) {
	if err := decodeJSON(w, r, dst); err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid request body", err.Error())
		return false
	}
	return true
}

// mediaType reduces a Content-Type header to its lower-cased type/subtype,
// dropping any parameters (`; charset=utf-8`).
//
// Hand-rolled rather than mime.ParseMediaType because package api's imports
// are allowlisted (.golangci.yml's api-imports rule) and an equality check on the
// type/subtype needs neither parameter parsing nor its error taxonomy: a
// header this cannot reduce to exactly "application/json" is refused, which is
// the direction a stricter parser would also take.
func mediaType(header string) string {
	if i := strings.IndexByte(header, ';'); i >= 0 {
		header = header[:i]
	}
	return strings.ToLower(strings.TrimSpace(header))
}

// requirePathValue returns the named path parameter, writing a 400 problem
// with the given title and detail when it is empty. ok=false means the
// response is already written.
func requirePathValue(w http.ResponseWriter, r *http.Request, name, title, detail string) (value string, ok bool) {
	value = r.PathValue(name)
	if value == "" {
		writeProblem(w, http.StatusBadRequest, title, detail)
		return "", false
	}
	return value, true
}
