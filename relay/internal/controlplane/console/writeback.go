package console

// writeback.go is what the tag and Policy alias writes share: the way back to
// the view a write was made on, the bounded read of the posted form, and the
// page a refusal renders.

import (
	"errors"
	"net/http"
	"net/url"
)

// wayBack is the link a write's result page returns by. Href is always a
// same-origin path built here, never one a request supplied (no open redirect).
type wayBack struct {
	Href  string
	Label string
}

// nodePath is the path of nodeID's detail page. The ID is escaped: a Node ID is
// whatever enrollment gave the registry.
func nodePath(nodeID string) string {
	return "/console/nodes/" + url.PathEscape(nodeID)
}

func backToNode(nodeID string) wayBack {
	return wayBack{Href: nodePath(nodeID), Label: "Back to the Node"}
}

// backToFleet returns to the Fleet view with the filter, grouping and pin that
// view holds. Every other field of view is ignored; a nil view is the plain Fleet.
func backToFleet(view url.Values) wayBack {
	kept := url.Values{}
	for _, k := range []string{"filter", "group", "pin"} {
		if v := view.Get(k); v != "" {
			kept.Set(k, v)
		}
	}
	back := wayBack{Href: fleetPath, Label: "Back to the fleet"}
	if enc := kept.Encode(); enc != "" {
		back.Href += "?" + enc
	}
	return back
}

// refuseWrite renders a refusal page, which is never cached.
func refuseWrite(w http.ResponseWriter, pg Page, status int, heading string, back wayBack) {
	w.Header().Set("Cache-Control", "no-store")
	renderWriteResult(w, pg, status, heading, back.Href, back.Label)
}

// readWriteForm reads and parses the request body within limit. It reports false
// after answering: a body over the limit is refused as a whole and nothing is
// written. Secure has normally parsed the form already, within the same limit,
// and this is then a no-op.
func readWriteForm(w http.ResponseWriter, r *http.Request, pg Page, limit int64, back wayBack) bool {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	err := r.ParseForm()
	if err == nil {
		return true
	}
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		refuseWrite(w, pg, http.StatusRequestEntityTooLarge, bodyTooLargeHeading, back)
		return false
	}
	refuseUnreadableForm(w)
	return false
}
