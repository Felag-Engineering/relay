package console

// writeback_test.go pins the whole page of every refused tag write (status,
// sentence, way back, caching), the way back of a refused Policy alias write,
// and the order the tag confirmation page's checks answer in.

import (
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/Felag-Engineering/relay/relay/internal/accounts"
	"github.com/Felag-Engineering/relay/relay/internal/authz"
	"github.com/Felag-Engineering/relay/relay/internal/capability"
)

// refusalPage is what a refused write shows.
type refusalPage struct {
	status       int
	heading      string
	href, label  string
	cacheControl string
}

var refusalPageRe = regexp.MustCompile(`(?s)<div class="placeholder">\s*<p>(.*?)</p>\s*<p><a href="([^"]*)">([^<]*)</a></p>`)

func refusalPageOf(t *testing.T, rec *httptest.ResponseRecorder) refusalPage {
	t.Helper()
	m := refusalPageRe.FindStringSubmatch(contentOf(rec.Body.String()))
	if m == nil {
		t.Fatalf("status %d: not a refusal page: %s", rec.Code, rec.Body.String())
	}
	return refusalPage{
		status: rec.Code, heading: html.UnescapeString(m[1]), href: html.UnescapeString(m[2]), label: m[3],
		cacheControl: rec.Header().Get("Cache-Control"),
	}
}

func TestTags_EveryWriteRefusalIsOnePageWithItsOwnWayBack(t *testing.T) {
	const detail = "audit store detail"
	for name, c := range map[string]struct {
		err     error
		status  int
		heading string
	}{
		"role": {errors.Join(fmt.Errorf("%w: needs operator", authz.ErrUnauthorized), errors.New(detail)), 403,
			"The Relay refused this tag change: " + authz.ErrUnauthorized.Error() + ": needs operator. Nothing was changed."},
		"missing": {&capability.TagNodesNotFoundError{NodeIDs: []string{"ghost-1", "ghost-2"}}, 404,
			"Not in the registry: ghost-1, ghost-2. Nothing was changed."},
		"vanished": {&capability.TagNodesNotFoundError{}, 404,
			"A Node in this change is no longer in the registry. Nothing was changed."},
		"changed": {capability.ErrTagChanged, 409,
			"A tag changed while this was being written. Reload and try again. Nothing was changed."},
		"too many tags": {errors.Join(capability.ErrTooManyTags, errors.New(detail)), 409,
			"A Node carries at most 64 tags. Nothing was changed."},
		"namespace": {capability.ErrTagNamespaceRequired, 400,
			"Only a tag: label is written here. node:, relay: and state: labels never are. Nothing was changed."},
		"malformed": {errors.Join(capability.ErrTagMalformed, errors.New(detail)), 400,
			"A tag's key must not be empty, and its key and value may hold only ASCII letters, digits, '.', '_' and '-'. Nothing was changed."},
		"too long": {capability.ErrTagTooLong, 400,
			"A tag's key is at most 63 characters and its value at most 255. Nothing was changed."},
		"add without a value": {capability.ErrTagAddNeedsAValue, 400,
			"Adding a tag names tag:key=value. Nothing was changed."},
		"remove with a value": {capability.ErrTagRemoveNamesAKey, 400,
			"Removing a tag names tag:key, with no value. Nothing was changed."},
		"unknown op": {capability.ErrTagOpUnknown, 400,
			"A tag change is either add or remove. Nothing was changed."},
		"no Nodes": {capability.ErrTagNoNodes, 400,
			"A tag change names at least one Node. Nothing was changed."},
		"bad Node ID": {capability.ErrTagNodeIDInvalid, 400,
			"Every Node ID in a tag change must be present and not over-long. Nothing was changed."},
		"too many Nodes": {capability.ErrTagTooManyNodes, 400,
			"Tag at most 256 Nodes at once; narrow the filter. Nothing was changed."},
		"unconfirmed": {errors.New("disk on fire"), 500,
			"The Relay could not confirm this tag change. Reload and read the tags before trying again."},
	} {
		t.Run(name, func(t *testing.T) {
			h := newTestHandlerSkippingCSRF(tagDeps(&fakeTagWriter{err: c.err}), accounts.RoleOperator)
			for path, back := range map[string][2]string{
				nodeTagsAction("a b?c"): {"/console/nodes/a%20b%3Fc", "Back to the Node"},
				bulkTagsAction:          {fleetPath, "Back to the fleet"},
			} {
				rec := postFormSkippingCSRF(t, h, path, url.Values{"node_id": {"node-web-1"}, "op": {"add"}, "label": {"tag:a=b"}})
				want := refusalPage{c.status, c.heading, back[0], back[1], "no-store"}
				if got := refusalPageOf(t, rec); got != want {
					t.Errorf("%s:\n got %+v\nwant %+v", path, got, want)
				}
			}
		})
	}
}

func TestTags_AnUnwiredCapabilityWriterAnswersUnavailableOnBothRoutes(t *testing.T) {
	h := newTestHandlerSkippingCSRF(tagDeps(&fakeTagWriter{err: capability.ErrTagsUnavailable}), accounts.RoleOperator)
	for _, path := range []string{nodeTagsAction("node-web-1"), bulkTagsAction} {
		rec := postFormSkippingCSRF(t, h, path, url.Values{"node_id": {"node-web-1"}, "op": {"add"}, "label": {"tag:a=b"}})
		if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "was not wired into this Relay") {
			t.Errorf("%s: %d %q, want the unavailable answer", path, rec.Code, rec.Body.String())
		}
	}
}

// Each request carries its own fault and every later one it can, so a check that
// moves changes the answer.
func TestTags_ConfirmChecksAnswerInOrder(t *testing.T) {
	down := tagDeps(&fakeTagWriter{})
	lane := fakeQueriesCopy(down)
	lane.nodesErr = errors.New("registry down")
	down.Queries = lane
	wired := tagDeps(&fakeTagWriter{})
	crowded := withFleet(wired, maxLengthFleet(maxBulkTagNodes+1)...)

	const view = "&group=env&pin=node-web-1"
	back := func(filter string) string {
		return fleetPath + "?" + url.Values{"filter": {filter}, "group": {"env"}, "pin": {"node-web-1"}}.Encode()
	}
	_, badFilter := parseFleetFilter("foo")
	for _, c := range []struct {
		name  string
		d     Deps
		query string
		want  refusalPage
	}{
		{"no filter, bad label, registry down", down, "op=add&label=node%3Aa%3Db" + view, refusalPage{
			400, tagNeedsFilterHeading, fleetPath + "?group=env&pin=node-web-1", "Back to the fleet", "no-store"}},
		{"bad label, refused filter, registry down", down, "filter=foo&op=add&label=node%3Aa%3Db" + view, refusalPage{
			400, "Only a tag: label is written here. node:, relay: and state: labels never are. Nothing was changed.",
			back("foo"), "Back to the fleet", "no-store"}},
		{"refused filter", wired, "filter=foo&op=add&label=tag%3Aa%3Db" + view, refusalPage{
			400, badFilter.Error() + " Nothing was changed.", back("foo"), "Back to the fleet", "no-store"}},
		{"no match", wired, "filter=node%3Arole%3Dnone&op=add&label=tag%3Aa%3Db" + view, refusalPage{
			404, tagNoMatchHeading, back("node:role=none"), "Back to the fleet", "no-store"}},
		{"too many", crowded, "filter=node%3Arole%3Dweb&op=add&label=tag%3Aa%3Db" + view, refusalPage{
			400, tagTooManyNodesText, back("node:role=web"), "Back to the fleet", "no-store"}},
	} {
		rec := get(t, newTestHandler(c.d, accounts.RoleOperator), confirmTagsPath+"?"+c.query)
		if got := refusalPageOf(t, rec); got != c.want {
			t.Errorf("%s:\n got %+v\nwant %+v", c.name, got, c.want)
		}
	}

	// The registry is read before the filter is judged, and a read that fails or
	// cannot be recorded names the registry.
	for name, c := range map[string]struct {
		err  error
		want string
	}{
		"unreadable":   {errors.New("registry down"), "this Relay's Node registry"},
		"unrecordable": {capability.ErrReadUnaudited, "this Relay's Node registry could not be recorded on the audit trail"},
	} {
		lane.nodesErr = c.err
		rec := get(t, newTestHandler(down, accounts.RoleOperator), confirmTagsPath+"?filter=foo&op=add&label=tag%3Aa%3Db")
		if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), c.want) {
			t.Errorf("%s: %d %q, want 500 naming %q", name, rec.Code, rec.Body.String(), c.want)
		}
	}
}

func TestPolicyAliases_ARefusalLeadsBackToWhereTheWriteWasMade(t *testing.T) {
	const noAlias = "An alias change is Save or Clear. Nothing was changed."
	const taken = "A Policy alias already names another Policy fingerprint; one alias names at most one fingerprint. Nothing was changed."
	fleetView := url.Values{"filter": {"node:role=web"}, "group": {"role"}, "pin": {"n1,n2"}}
	with := func(base url.Values, kv ...string) url.Values {
		out := url.Values{"fingerprint": {fpA}, "alias": {"x"}}
		for k, v := range base {
			out[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			out.Set(kv[i], kv[i+1])
		}
		return out
	}
	node := url.Values{"node_id": {"a b"}, "pin": {"n2"}, "filter": {"dropped"}}
	for name, c := range map[string]struct {
		form url.Values
		want refusalPage
	}{
		"Fleet, unknown op": {with(fleetView, "op", "x"), refusalPage{400, noAlias, fleetPath + "?" + fleetView.Encode(), "Back to the fleet", "no-store"}},
		"Fleet, refused":    {with(fleetView, "op", "set"), refusalPage{409, taken, fleetPath + "?" + fleetView.Encode(), "Back to the fleet", "no-store"}},
		"plain Fleet":       {with(nil, "op", "set"), refusalPage{409, taken, fleetPath, "Back to the fleet", "no-store"}},
		"Node, unknown op":  {with(node, "op", "x"), refusalPage{400, noAlias, "/console/nodes/a%20b?pin=n2", "Back to the Node", "no-store"}},
		"Node, refused":     {with(node, "op", "set"), refusalPage{409, taken, "/console/nodes/a%20b?pin=n2", "Back to the Node", "no-store"}},
		"Node, no pin":      {with(url.Values{"node_id": {"n1"}}, "op", "set"), refusalPage{409, taken, "/console/nodes/n1", "Back to the Node", "no-store"}},
		// An unread body names no view to return to.
		"over-size body": {with(node, "op", "set", "pad", strings.Repeat("a", maxFormBodyBytes)), refusalPage{413, bodyTooLargeHeading, fleetPath, "Back to the fleet", "no-store"}},
	} {
		d, _, w := aliasDeps(nil, aliasNode("node-1", fpA, true))
		w.setErr = capability.ErrPolicyAliasTaken
		if got := refusalPageOf(t, aliasPost(t, d, accounts.RoleAdmin, c.form)); got != c.want {
			t.Errorf("%s:\n got %+v\nwant %+v", name, got, c.want)
		}
	}
}
