package console

// fleet.go is the landing screen (spec 01) and, when the registry is empty, day one (spec 10).
//
// A list is a bug: fleets run 100 to 10,000 Nodes, so this screen renders what is interesting,
// the mode as one line and the deviations as rows sorted by rarity. It answers only the four
// questions of 00-foundations.md; there is no host telemetry. The filter box is
// capability.ParseSelector, the parser a dispatch resolves through, so browsing and targeting
// can never disagree.

import (
	"maps"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/accounts"
	"github.com/Felag-Engineering/relay/relay/internal/capability"
	"github.com/Felag-Engineering/relay/relay/internal/nodestate"
	"github.com/Felag-Engineering/relay/relay/internal/registry"
)

// wallBucket is one bucket of the pixel wall: four colours, plus one hollow
// cell for a Node that has not reported.
//
// Four, because preattentive pop-out handles about four categories and a fifth
// destroys the property the wall exists for. "Not reported" is an outline with
// no fill, a separate channel from hue; drawing it filled would be false
// reassurance.
type wallBucket string

const (
	wallNormal    wallBucket = "normal"
	wallDrift     wallBucket = "drift"
	wallAttention wallBucket = "attention"

	// wallUnreported is a Node with no recorded Hello: no daemon version or no
	// Policy fingerprint. A Console presentation bucket only — not a state:
	// value and not a Selector term (owner decision, 2026-10-01).
	wallUnreported wallBucket = "unreported"

	// wallFenced is "a person deliberately took this Node out of the fleet":
	// quarantine and revoke. At wall distance the useful distinction is
	// human act versus machine condition; the deviation table names which
	// rung. Revoked under wallAttention would share a colour with "the daemon
	// is down".
	wallFenced wallBucket = "fenced"
)

// fleetNode is one Node as this screen sees it.
type fleetNode struct {
	ID       string
	Hostname string
	Href     string

	// PinToggle is the row's pin control. Set by the handler after the view is
	// built, like fleetView.Pin, never by newFleetNode (which has no request).
	PinToggle rowPin

	Connected bool
	LastSeen  string

	// States are the derived `state:` labels (nodestate). Rendered as chips,
	// never as an edit affordance — nobody sets these, including admins.
	States []Label

	// Labels are the declared namespaces drawn on this screen: node:, tag:
	// and relay:, kept apart from the observed States.
	// namespace model.
	Labels []Label

	Quarantined bool

	// Revoked is the irreversible rung of the incident ladder. The registry
	// retains the record so the Node stays investigable, so it stays on this
	// screen and never renders as `state:offline`.
	Revoked   bool
	RevokedAt string

	// Unreported is true when the registry holds no recorded Hello for this
	// Node (see unreported). Such a Node is never counted as current or
	// permitted.
	Unreported bool

	PolicyFingerprint   string
	TemplateFingerprint string
	DaemonVersion       string

	// PolicyFP is PolicyFingerprint as the table's Policy cell draws it.
	PolicyFP policyFP

	// policyTerm, templateTerm and versionTerm are the Selector terms the
	// facet rail links to for the three fields above, written only by
	// nodestate.Facts in newFleetNode and never rendered. Empty means
	// nodestate refused the raw value, and buildFacets then draws an
	// unlinkable row rather than a term built by concatenation.
	policyTerm   string
	templateTerm string
	versionTerm  string

	Bucket wallBucket

	// BucketLabel is the legend's wording for Bucket, so the hover title and
	// the key name one colour the same way.
	BucketLabel string

	// rarity is how many Nodes in the group share this Node's deviation
	// signature. Not rendered; it is the sort key that puts the weird Node
	// first.
	rarity    int
	signature string
}

// hasStateCell reports whether the State cell for n renders anything. It must
// change whenever the statecell template does.
func (n fleetNode) hasStateCell() bool {
	return n.Revoked || n.Quarantined || n.Unreported || len(n.States) > 0
}

// facetValue is one row in the facet rail.
type facetValue struct {
	Label string
	Term  string // the Selector term clicking this fills into the filter

	// Href is the full link, precomputed server-side. It carries the current
	// grouping and appends to the current filter rather than replacing it,
	// so a click composes Selector terms as a dispatch would.
	Href string

	Count int

	// FP is set on a Policy fingerprint facet's value that is a reported,
	// well-formed fingerprint: the facet draws it in full with its alias or
	// letter, and AliasEdit is the Edit alias form beside it for a human admin.
	FP        *policyFP
	AliasEdit *policyAliasForm

	// Chip renders this value through the shared label-chip component when
	// the value is a label, so a derived observation and a declared act are
	// told apart by the chip grammar.
	Chip *Label

	// Fenced renders this value as a declared act, the same chip the
	// deviation table uses. Revocation is not a label, and is never drawn as
	// `state:revoked`.
	Fenced string
	// Targetable is false for a value the Selector parser cannot express
	// (for example a self-reported value outside the Label allowlist), which
	// renders as text: a link that produced a parse error teaches nothing.
	Targetable bool

	// key is the map key this value was built from: the full value, never
	// the shortHash Label. It is sortFacet's final tiebreak only, since two
	// values can share a Label and facetFrom ranges a map.
	key string
}

// facet is one distribution in the facet rail. The facets are the summary
// statistics — there is no separate stats panel, because a count of Nodes
// sharing a value is both the statistic and the way to select them.
type facet struct {
	Title  string
	Values []facetValue

	// LabelKey is true when Title is a label key (an identifier) rather than
	// a facet name, and so renders as code, verbatim.
	LabelKey bool

	// Hint is one visible line explaining why this facet's values are not
	// links; a title attribute is unreachable by keyboard or touch.
	Hint string
}

// fleetGroup is one rollup card: every Node sharing one value of the grouping
// key.
type fleetGroup struct {
	Key   string
	Count int

	Offline     int
	Outdated    int
	Quarantined int
	Revoked     int
	Unloadable  int
	OffMode     int
	// Fingerprinted and Fingerprints are the drift chip's display counts: Nodes
	// in the group that reported a Policy fingerprint, and the distinct
	// fingerprints among them. Unreported Nodes stay out of both.
	Fingerprinted int
	Fingerprints  int
	// Unreported counts Nodes with no recorded Hello (see unreported). They
	// are counted here once and never in OffMode.
	Unreported int
	// Expiring counts state:cert-expiring, the identity-alarm marker
	// (ADR-0034), so the card's header surfaces it.
	Expiring int

	Facets     []facet
	Deviations []fleetNode

	// ShowState is false when no row in this group's table draws anything in
	// the State cell (hasStateCell), so an all-empty State column does not
	// take width on every row.
	ShowState bool

	// ModeLine is the calm sentence beneath the deviations: how many Nodes
	// carry nothing at all, drawn only for a group with some deviation. A
	// group with none says so with NoDeviation instead.
	ModeLine string

	// NoDeviation is true when no Node in the group carries a state,
	// quarantine, revocation or not-reported mark and none is off the group's
	// Policy fingerprint. It draws the header's "no deviations" chip whether
	// the card is open or closed: a healthy group says so in one chip, never
	// in a sentence (01-fleet-view.md, D34).
	NoDeviation bool

	// ListsWholeFleet is true when the table is every Node in the group
	// rather than only its deviations, and the card says which.
	ListsWholeFleet bool

	// Elided is how many rows the table dropped at deviationRows.
	Elided int

	// Open is whether the card's <details> renders open. The body is always in
	// the page, so a closed card still expands with scripts off. Only a large,
	// healthy group starts closed: healthy groups should cost one line of
	// screen, not a screenful of green.
	Open bool
}

// rowPin is one Fleet row's pin toggle.
type rowPin struct {
	// Value is the pin set after this row's toggle, comma-joined; "" means no
	// pin parameter.
	Value string
	// Pinned reports that this Node is in the current pin set.
	Pinned bool
	// Disabled reports that the set is full and this Node is not in it.
	Disabled bool
}

// pinRows sets every listed row's toggle. It is computed server-side because a
// template cannot build a set; it reads no registry.
func pinRows(groups []fleetGroup, pins []string) {
	for g := range groups {
		for i := range groups[g].Deviations {
			id := groups[g].Deviations[i].ID
			pinned := slices.Contains(pins, id)
			toggled := without(pins, id)
			if !pinned {
				toggled = append(slices.Clone(pins), id)
			}
			groups[g].Deviations[i].PinToggle = rowPin{
				Value:    strings.Join(toggled, ","),
				Pinned:   pinned,
				Disabled: !pinned && len(pins) >= maxPins,
			}
		}
	}
}

// fleetView is the whole screen.
type fleetView struct {
	Total    int
	Matched  int
	Filter   string
	FilterOK bool
	// FilterError explains a rejected filter in the operator's terms, naming
	// the namespace that is not targetable yet rather than echoing a parser
	// error.
	FilterError string
	// NoMatch is true when a valid filter matched no Node: the empty state.
	NoMatch bool

	GroupBy   string
	GroupKeys []string

	// Note carries a part of the URL this screen could not read: a group=
	// naming no label key any Node carries.
	Note string

	// Now is when this page was rendered, stated relatively through
	// Rendered. With scripts on the stated age advances, so an old tab says
	// so; with scripts off the UTC instant is in the title.
	Now time.Time

	Groups []fleetGroup

	// Wall is the whole matched fleet as one block, above the groups: one
	// image of the system, not one wall per group.
	Wall []wallGroup

	// CellSize buckets the fleet size into a cell scale. It is an attribute,
	// never an inline style: the content security policy discards those.
	CellSize string

	// Legend is the five buckets with their counts — what the colours mean,
	// beside the thing they colour.
	Legend []wallLegend

	WallTotal  int
	WallCap    int
	WallElided int

	// GroupsElided is how many rollup cards were not drawn, said out loud so
	// a truncated page does not look complete.
	GroupsElided int

	// Reachable through PolicyFingerprintUnreported are the System-state
	// headline (spec 01, D27), counted over the whole matched set, never
	// over the capped wall or cards.
	Reachable                   int
	PolicyFingerprintCount      int                   // distinct, exact
	PolicyFingerprints          []headlineFingerprint // drawn, at most headlineFingerprints
	PolicyFingerprintsElided    int
	PolicyFingerprintUnreported int // matched Nodes with no Policy fingerprint
	PolicyFingerprintMalformed  int // distinct reported values not of the SHA-256 hex shape, counted and never drawn

	// CertExpiryKnown reports whether the registry holds certificate
	// validity for every matched Node, and CertExpiryUnknown counts the ones
	// it does not. A Node without it cannot be judged for state:cert-expiring
	// (ADR-0034), so the banner names them rather than letting a clean State
	// column read as "no Node is near losing its identity".
	CertExpiryKnown   bool
	CertExpiryUnknown int

	// Pin is the pinned-Node set this request carried, set by the handler.
	// Every row and facet link appends it so a click does not lose the pins.
	Pin pinState

	// TagSelection is the bulk-tag form, set by the handler only when the
	// Account is offered the write, the filter is valid and non-empty, and it
	// matched at least one Node. Nil draws nothing: absent, not disabled.
	TagSelection *fleetTagSelection
}

// GroupParam is the grouping a form on this screen carries onward: "-" for
// none, the same rule linkContext.href applies, so a row toggle never
// re-defaults the grouping.
func (v fleetView) GroupParam() string { return groupParam(v.GroupBy) }

// groupParam is the grouping query value: "-" when there is none, so a link
// never falls back to the default grouping.
func groupParam(groupBy string) string {
	if groupBy == "" {
		return "-"
	}
	return groupBy
}

// groupCards bounds how many rollup cards the page draws. Forty is well past
// any taxonomy a human reads at a glance and far short of the thousand a
// high-cardinality label key produces.
const groupCards = 40

// headlineFingerprint is one Policy fingerprint in the System-state headline:
// the full hash and how many matched Nodes report it.
type headlineFingerprint struct {
	Hash  string
	Count int
	// FP is Hash with the alias or letter the page names it by, set by
	// nameFleetFingerprints. The headline only draws well-formed values.
	FP policyFP
}

// headlineFingerprints bounds how many fingerprints the headline lists. Policy
// is written locally on each Node (invariant 2), so a fleet can report
// thousands; the count is always exact and the rarest beyond the cap are
// stated as a number.
const headlineFingerprints = 8

// wallGroup is one run of cells in the fleet-wide wall, kept together and
// labelled. The wall keeps the fleet's structure rather than sorting by bucket,
// so a colour in an unusual place is itself information; the legend carries
// the counts.
type wallGroup struct {
	Key   string
	Nodes []fleetNode
}

// wallLegend is one bucket in the wall's key: counts only, no Selector term.
// Filtering is the facet rail's job, and `fenced` spans two rungs no single
// term selects.
type wallLegend struct {
	Bucket wallBucket
	Label  string
	Count  int
}

// wallCap bounds the pixel wall. At 10,000 cells the wall is still cheap to
// render and useful to look at; past that the cells are sub-pixel and the wall
// has stopped being information. The cap is stated on screen when it binds.
const wallCap = 10000

// deviationRows bounds how many deviating Nodes a group lists before the
// "N more deviate the same way" ladder takes over.
const deviationRows = 25

// legibleGroup is the size at or below which a group lists every Node rather
// than only its deviations: "a list is a bug" is about ten thousand Nodes, and
// at small sizes "the deviation table simply is the fleet" (spec 01).
const legibleGroup = 50

func handleFleet(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// The read lane takes a capability.Principal as well as the Page.
		caller, ok := principal(w, r)
		if !ok {
			return
		}
		p, ok := page(d, w, r, "Fleet")
		if !ok {
			return
		}
		p.Banner = banner(d, r)

		if d.Queries == nil {
			unavailable(w, auditedReadLaneName)
			return
		}
		// Every read goes through the latch, so "a page whose read cannot be
		// audited is not served" is one call at the end (screen.go).
		d, lane := latched(d)

		// The fleet enumeration is an audited read (ADR-0025): the capability
		// layer writes the list_nodes record before it touches the registry,
		// and a page whose read cannot be audited refuses to render.
		listing, err := d.Queries.ListNodes(r.Context(), caller, "")
		if err != nil {
			readFailed(w, err, "this Relay's Node registry")
			return
		}
		if refusedUnaudited(w, lane, "this Relay's Node registry") {
			return
		}
		// listing.Nodes may be nil for an empty fleet.
		nodes := listing.Nodes

		// An empty registry is day one (spec 10), a distinct screen watching
		// for the first enrollment, not column headings over nothing.
		if len(nodes) == 0 {
			renderDayOne(w, p, d)
			return
		}

		v := buildFleetView(d, nodes, listing.Eval.CertExpiringWithin, r.URL.Query().Get("filter"), r.URL.Query().Get("group"))
		p.Scripts = []string{freshnessScript}

		// One recorded alias read per render, made only when the page draws a
		// well-formed fingerprint. The headline is built over the same matched
		// set as every card and row, so any such fingerprint is in it.
		aliases, aliasesAvailable, err := readPolicyAliases(r.Context(), d, caller, len(v.PolicyFingerprints) > 0)
		if err != nil {
			readFailed(w, err, policyAliasesReadWhat)
			return
		}

		// The page states its age, so a cached copy would lie about it; a back
		// navigation re-reads, which is an audited read.
		w.Header().Set("Cache-Control", "no-store")

		// The pin is carried through, so an operator can pick a comparison's
		// second and third Node here.
		pins, _ := parsePins(r.URL.Query().Get("pin"))
		// Pins resolve against the page this screen already read and audited:
		// one screen, one disclosure, one record.
		v.Pin = buildPinState(resolveIn(nodes), pins, fleetPath, "pin")
		pinRows(v.Groups, pins)
		var edit *policyAliasForm
		if aliasesAvailable && policyAliasesOffered(d, caller) {
			edit = fleetAliasEdit(v, p.CSRFToken)
		}
		nameFleetFingerprints(&v, newFPNamer(aliases), edit)
		if tagsOffered(d, accounts.Role(caller.Role), confirmTagsPattern) {
			v.TagSelection = fleetTagSelectionFor(v)
		}
		renderScreen(w, p, fleetTmpl, v)
	}
}

// fleetAliasEdit is the Edit alias form every Policy fingerprint facet value
// on the page copies. It carries the view's filter, grouping and pin, so a
// save returns to the same page.
func fleetAliasEdit(v fleetView, csrfToken string) *policyAliasForm {
	return &policyAliasForm{
		Action:    policyAliasesAction,
		CSRFToken: csrfToken,
		Filter:    v.Filter,
		Group:     v.GroupParam(),
		Pin:       v.Pin.Raw,
	}
}

// fleetTagSelectionFor is the bulk-tag form over the page's matched set, or
// nil when there is no selection to tag: no filter, a filter that did not
// parse, or one that matched nothing. It checks no role: the caller offers it
// only behind tagsOffered.
func fleetTagSelectionFor(v fleetView) *fleetTagSelection {
	if !v.FilterOK || strings.TrimSpace(v.Filter) == "" || v.Matched == 0 {
		return nil
	}
	return &fleetTagSelection{
		Action:  confirmTagsPath,
		Filter:  v.Filter,
		Group:   v.GroupParam(),
		Pin:     v.Pin.Raw,
		Matched: v.Matched,
	}
}

// nameFleetFingerprints names every well-formed Policy fingerprint the page
// draws, in draw order so letters follow first appearance: the headline, then
// each card's Policy fingerprint facet and deviation rows. A closed card is
// walked too, because its body is in the page. When edit is non-nil each facet
// value also gets its Edit alias form.
func nameFleetFingerprints(v *fleetView, n *fpNamer, edit *policyAliasForm) {
	for i := range v.PolicyFingerprints {
		v.PolicyFingerprints[i].FP = n.name(v.PolicyFingerprints[i].Hash)
	}
	for gi := range v.Groups {
		g := &v.Groups[gi]
		for fi := range g.Facets {
			if g.Facets[fi].Title != policyFingerprintFacetTitle || g.Facets[fi].LabelKey {
				continue
			}
			for vi := range g.Facets[fi].Values {
				nameFacetValue(&g.Facets[fi].Values[vi], n, edit)
			}
		}
		for di := range g.Deviations {
			g.Deviations[di].PolicyFP = n.name(g.Deviations[di].PolicyFingerprint)
		}
	}
}

// nameFacetValue names one Policy fingerprint facet value, and gives it its
// own copy of edit when edit is non-nil. A sentinel value, or a fingerprint
// that is not well-formed, is left unnamed and takes no form.
func nameFacetValue(val *facetValue, n *fpNamer, edit *policyAliasForm) {
	hash, ok := strings.CutPrefix(val.key, facetValuePrefix)
	if !ok {
		return
	}
	fp := n.name(hash)
	if !fp.Valid {
		return
	}
	val.FP = &fp
	if edit == nil {
		return
	}
	form := *edit
	form.Fingerprint = hash
	form.Alias = fp.Alias
	val.AliasEdit = &form
}

// freshnessScript advances the page's "rendered ... ago" words; see
// assets/freshness.js.
var freshnessScript = assetURL("freshness.js")

// Rendered is how old this page is, at render (00-foundations.md, "How old a
// page is").
func (v fleetView) Rendered() renderedAge { return newRenderedAge(v.Now, v.Now) }

// RefreshControl reloads exactly this view: the filter as typed (a refused one
// included), the grouping spelled out as ClearHref does ("-" for none) so a
// default grouping that shifts between loads cannot change the view, and the
// pin. Nothing else travels.
func (v fleetView) RefreshControl() Refresh {
	q := url.Values{}
	if v.Filter != "" {
		q.Set("filter", v.Filter)
	}
	q.Set("group", v.GroupParam())
	if v.Pin.Raw != "" {
		q.Set("pin", v.Pin.Raw)
	}
	return newRefresh(fleetPath, q)
}

// ClearHref is the fleet with the filter dropped and the grouping and pin
// kept. An explicit "group by nothing" travels as "-", as in linkContext.href,
// so it survives instead of falling back to the default grouping.
func (v fleetView) ClearHref() string {
	q := url.Values{}
	if v.GroupBy == "" {
		q.Set("group", "-")
	} else {
		q.Set("group", v.GroupBy)
	}
	if v.Pin.Raw != "" {
		q.Set("pin", v.Pin.Raw)
	}
	return fleetPath + "?" + q.Encode()
}

// buildFleetView is the whole screen as a pure function of the fleet, the
// filter and the grouping, testable with no HTTP. certExpiringWithin is the
// capability layer's state:cert-expiring window for this read, so the Console
// holds no copy a reload could leave stale.
func buildFleetView(d Deps, nodes []registry.Node, certExpiringWithin time.Duration, filter, groupBy string) fleetView {
	v := fleetView{
		Now:      d.now(),
		Total:    len(nodes),
		Filter:   filter,
		FilterOK: true,
		WallCap:  wallCap,
	}

	matched := nodes
	if strings.TrimSpace(filter) != "" {
		ev := capability.StateEval{Now: d.now(), CertExpiringWithin: certExpiringWithin}
		m, err := matchFleetFilter(nodes, filter, ev)
		if err != nil {
			v.FilterOK = false
			v.FilterError = err.Error()
			// A refused filter leaves the whole fleet on the page, de-emphasised
			// under a note (spec 01, D26): a typo must not feel like an outage.
			matched = nodes
		} else {
			matched = m
		}
	}
	v.Matched = len(matched)
	v.NoMatch = v.FilterOK && strings.TrimSpace(filter) != "" && v.Matched == 0

	v.GroupKeys = groupKeys(nodes)
	v.GroupBy = chooseGroupBy(groupBy, v.GroupKeys)
	if groupBy != "" && groupBy != "-" && v.GroupBy != groupBy {
		v.Note = "no Node carries the label key " + quoted(groupBy) + ", so it was ignored"
	}

	fns := make([]fleetNode, 0, len(matched))
	for _, n := range matched {
		fns = append(fns, newFleetNode(d, n, certExpiringWithin))
	}

	groups := groupNodes(fns, v.GroupBy)
	if v.NoMatch {
		// The empty state stands alone: a group card or all-clear line
		// beneath "No Nodes match" would contradict it.
		groups = nil
	}

	// "A list is a bug" is decided for the page, not per card: a
	// thousand-valued label key would otherwise list every Node.
	listWhole := v.Matched <= legibleGroup
	link := linkContext{Filter: v.Filter, GroupBy: v.GroupBy}

	if len(groups) > groupCards {
		v.GroupsElided = len(groups) - groupCards
		groups = groups[:groupCards]
	}
	for _, g := range groups {
		v.Groups = append(v.Groups, buildGroup(g.key, g.nodes, listWhole, link))
	}
	buildWall(&v, groups)
	buildHeadline(&v, fns)

	// Counted over the matched set: the banner is about this page's Nodes.
	for _, n := range matched {
		if !nodestate.CertExpiryKnown(n) {
			v.CertExpiryUnknown++
		}
	}
	v.CertExpiryKnown = v.CertExpiryUnknown == 0

	return v
}

// matchFleetFilter is the Nodes in nodes that filter selects: the real Selector
// parser followed by the capability layer's own Matches. The fleet view and the
// tag confirmation page both resolve through it, so the set a tag write confirms
// is resolved by the same code as the set the fleet showed.
func matchFleetFilter(nodes []registry.Node, filter string, ev capability.StateEval) ([]registry.Node, error) {
	sel, err := parseFleetFilter(filter)
	if err != nil {
		return nil, err
	}
	matched := make([]registry.Node, 0, len(nodes))
	for _, n := range nodes {
		if sel.Matches(n, ev) {
			matched = append(matched, n)
		}
	}
	return matched, nil
}

// buildWall assembles the fleet-wide block: every matched Node as one cell, in
// group order, with the legend beside it.
func buildWall(v *fleetView, groups []namedGroup) {
	counts := map[wallBucket]int{}
	remaining := wallCap
	for _, g := range groups {
		if remaining <= 0 {
			break
		}
		nodes := g.nodes
		if len(nodes) > remaining {
			nodes = nodes[:remaining]
		}
		remaining -= len(nodes)
		v.Wall = append(v.Wall, wallGroup{Key: g.key, Nodes: nodes})
		v.WallTotal += len(nodes)
	}
	for _, g := range groups {
		for _, n := range g.nodes {
			counts[n.Bucket]++
		}
	}
	if total := len(v.Wall); total > 0 {
		v.WallElided = v.Matched - v.WallTotal
	}
	v.CellSize = cellSize(v.Matched)

	// Ordered by how much they should draw the eye, not by count, so a rare
	// fenced Node never sorts itself to the bottom.
	for _, b := range []struct {
		bucket wallBucket
		label  string
	}{
		{wallFenced, bucketLabel(wallFenced)},
		{wallAttention, bucketLabel(wallAttention)},
		{wallUnreported, bucketLabel(wallUnreported)},
		{wallDrift, bucketLabel(wallDrift)},
		{wallNormal, bucketLabel(wallNormal)},
	} {
		if counts[b.bucket] == 0 {
			continue
		}
		v.Legend = append(v.Legend, wallLegend{Bucket: b.bucket, Label: b.label, Count: counts[b.bucket]})
	}
}

// buildHeadline fills the System-state headline from every matched Node.
// Reachable is Connected, the liveness dot's signal and the inverse of
// state:offline. A Node with no Policy fingerprint is counted apart, never as
// a fingerprint. The order is display order only: no fingerprint is called the
// majority or an outlier (spec 01, D27).
func buildHeadline(v *fleetView, nodes []fleetNode) {
	tally := map[string]int{}
	malformed := 0
	for _, n := range nodes {
		if n.Connected {
			v.Reachable++
		}
		if n.PolicyFingerprint == "" {
			v.PolicyFingerprintUnreported++
			continue
		}
		tally[n.PolicyFingerprint]++
	}
	v.PolicyFingerprintCount = len(tally)
	// A fingerprint is self-reported and untrusted (invariant 7), so only
	// lowercase SHA-256 hex is drawn; any other value counts toward the
	// distinct total but never renders, so it cannot bury or spoof the page.
	fps := make([]headlineFingerprint, 0, len(tally))
	for hash, count := range tally {
		if !capability.ValidPolicyFingerprint(hash) {
			malformed++
			continue
		}
		fps = append(fps, headlineFingerprint{Hash: hash, Count: count})
	}
	v.PolicyFingerprintMalformed = malformed
	sort.Slice(fps, func(i, j int) bool {
		if fps[i].Count != fps[j].Count {
			return fps[i].Count > fps[j].Count
		}
		return fps[i].Hash < fps[j].Hash
	})
	if len(fps) > headlineFingerprints {
		v.PolicyFingerprintsElided = len(fps) - headlineFingerprints
		fps = fps[:headlineFingerprints]
	}
	v.PolicyFingerprints = fps
}

// cellSize picks a cell scale for the fleet size, so three Nodes are not specks
// and ten thousand are not four screens tall. It is a class name because
// `style-src 'self'` discards inline styles.
func cellSize(n int) string {
	switch {
	case n <= 24:
		return "lg"
	case n <= 150:
		return "md"
	case n <= 1500:
		return "sm"
	default:
		return "xs"
	}
}

// unreported reports whether the registry holds no recorded Hello for n: no
// daemon version or no Policy fingerprint, so it cannot be called current or
// permitted. A Console presentation bucket only, never a state: value or a
// Selector term, so the closed state: vocabulary (invariant 7) is untouched.
func unreported(n registry.Node) bool {
	return n.DaemonVersion == "" || n.PolicyFingerprint == ""
}

// newFleetNode projects one registry record into a row.
func newFleetNode(d Deps, n registry.Node, certExpiringWithin time.Duration) fleetNode {
	in := nodestate.Input{Node: n, Now: d.now(), CertExpiringWithin: certExpiringWithin}

	fn := fleetNode{
		ID:       n.NodeID,
		Hostname: primaryHostname(n.Facts.Hostname),
		// Href carries no query string: the template appends the pin, which
		// begins with "?".
		Href:                "/console/nodes/" + n.NodeID,
		Connected:           n.Connected,
		LastSeen:            nodestate.Since(n.LastSeen, d.now()),
		States:              stateChips(nodestate.Markers(in)),
		Labels:              declaredChips(n),
		Quarantined:         nodestate.Quarantined(n),
		Revoked:             !n.RevokedAt.IsZero(),
		PolicyFingerprint:   n.PolicyFingerprint,
		PolicyFP:            policyFP{Hash: n.PolicyFingerprint, Valid: capability.ValidPolicyFingerprint(n.PolicyFingerprint)},
		TemplateFingerprint: n.TemplateSetFingerprint,
		DaemonVersion:       n.DaemonVersion,
		Unreported:          unreported(n),
	}

	if fn.Revoked {
		fn.RevokedAt = utcStamp(n.RevokedAt)
	}

	fn.setFactTerms(nodestate.Facts(in))
	fn.Bucket = wallBucketFor(fn, n, nodestate.Attention(in))
	fn.BucketLabel = bucketLabel(fn.Bucket)
	fn.signature = deviationSignature(fn)
	return fn
}

// setFactTerms records the Selector term of each self-reported fact. The terms
// come from nodestate.Facts, the only place permitted to turn one into Selector
// syntax. A key it refused is absent, leaving the term field empty.
func (n *fleetNode) setFactTerms(facts []nodestate.Label) {
	for _, l := range facts {
		switch l.Key {
		case string(nodestate.FactPolicyFingerprint):
			n.policyTerm = l.String()
		case string(nodestate.FactTemplateFingerprint):
			n.templateTerm = l.String()
		case string(nodestate.FactDaemonVersion):
			n.versionTerm = l.String()
		}
	}
}

// wallBucketFor is the one wall bucket a row lands in, worst first. attention
// is nodestate.Attention for the same record.
func wallBucketFor(fn fleetNode, n registry.Node, attention bool) wallBucket {
	switch {
	// Revoke outranks quarantine: the higher rung, and irreversible.
	case fn.Revoked, fn.Quarantined:
		return wallFenced
	case attention:
		return wallAttention
	// Unreported sits below attention, because offline and cert-expiring do
	// not depend on Hello and the hollow cell must never mask a live alarm,
	// and above drift, because no Hello is the larger unknown.
	case fn.Unreported:
		return wallUnreported
	case n.TemplateSetFingerprint == nodestate.TemplateUnloadable:
		return wallDrift
	default:
		return wallNormal
	}
}

// deviationSignature is what "deviates the same way" means. Fingerprint is not
// part of it: drift is an observation, and folding it in would make every
// rollout look like an incident.
func deviationSignature(fn fleetNode) string {
	var sig []string
	for _, s := range fn.States {
		sig = append(sig, s.Key)
	}
	if fn.Quarantined {
		sig = append(sig, "quarantine")
	}
	if fn.Revoked {
		sig = append(sig, "revoked")
	}
	if fn.Unreported {
		sig = append(sig, "unreported")
	}
	return strings.Join(sig, "+")
}

// bucketLabel is the single source of the operator-facing word for a bucket,
// shared by the legend and by every cell's hover title.
func bucketLabel(b wallBucket) string {
	switch b {
	case wallFenced:
		return "fenced by a person"
	case wallAttention:
		return "needs attention"
	case wallUnreported:
		return "not reported"
	case wallDrift:
		return "drift"
	default:
		return "normal"
	}
}

// stateChips converts derived nodestate labels into rendered chips.
func stateChips(ls []nodestate.Label) []Label {
	out := make([]Label, 0, len(ls))
	for _, l := range ls {
		out = append(out, Label{
			Namespace: NamespaceState,
			Key:       l.Key,
			Value:     l.Value,
			// nodestate already decided which markers demand attention.
			Attention: l.Attention,
		})
	}
	return out
}

// declaredChips returns the labels somebody set that this screen draws: node:,
// tag: and relay:. Tags come from their own map, so a tag can never render as
// a security-lane `relay:` chip (invariant 7).
func declaredChips(n registry.Node) []Label {
	var out []Label
	for _, k := range slices.Sorted(maps.Keys(n.NodeLabels)) {
		out = append(out, Label{Namespace: NamespaceNode, Key: k, Value: n.NodeLabels[k]})
	}
	for _, k := range slices.Sorted(maps.Keys(n.TagLabels)) {
		out = append(out, Label{Namespace: NamespaceTag, Key: k, Value: n.TagLabels[k]})
	}
	for _, k := range slices.Sorted(maps.Keys(n.RelayLabels)) {
		out = append(out, Label{Namespace: NamespaceRelay, Key: k, Value: n.RelayLabels[k]})
	}
	return out
}

// parseFleetFilter runs the filter through the real Selector parser and renders
// a refusal in this screen's register.
//
// Every namespace resolves through capability.ParseSelector and Matches, so
// the filter box and MCP's list_nodes answer a term the same way (ADR-0034).
func parseFleetFilter(s string) (capability.Selector, error) {
	sel, err := capability.ParseSelector(s)
	if err != nil {
		msg := sentenceCase(strings.TrimPrefix(err.Error(), "capability: "))
		return capability.Selector{}, filterErr(msg + filterTermExample)
	}
	return sel, nil
}

// filterTermExample follows any other parse error, so the operator sees the
// shape a term takes.
const filterTermExample = ". A term looks like node:role=web."

// sentenceCase upper-cases a leading ASCII lower-case letter. A message that
// opens with a quoted term is left as it is.
func sentenceCase(s string) string {
	if s == "" || s[0] < 'a' || s[0] > 'z' {
		return s
	}
	return string(s[0]-'a'+'A') + s[1:]
}

type filterErr string

func (e filterErr) Error() string { return string(e) }

// groupKeys returns every label key the fleet can be grouped by, most-used
// first.
//
// Only `node:` keys: the grouping axis is the customer's own taxonomy, stamped
// on the machine by their config management. Relay's own bookkeeping is "group
// by nothing", which is the empty string and always offered.
func groupKeys(nodes []registry.Node) []string {
	counts := map[string]int{}
	for _, n := range nodes {
		for k := range n.NodeLabels {
			counts[k]++
		}
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if counts[keys[i]] != counts[keys[j]] {
			return counts[keys[i]] > counts[keys[j]]
		}
		return keys[i] < keys[j]
	})
	return keys
}

// chooseGroupBy honours an explicit choice, falls back to the conventional
// taxonomy keys, and otherwise groups by nothing.
//
// "env" then "role" is only a default guess at the customer's taxonomy;
// guessing well beats landing on an undifferentiated wall.
func chooseGroupBy(requested string, available []string) string {
	if requested == "-" {
		return ""
	}
	for _, k := range available {
		if k == requested {
			return requested
		}
	}
	for _, preferred := range []string{"env", "environment", "role", "cluster"} {
		for _, k := range available {
			if k == preferred {
				return preferred
			}
		}
	}
	if len(available) > 0 {
		return available[0]
	}
	return ""
}

type namedGroup struct {
	key   string
	nodes []fleetNode
}

// groupNodes partitions rows by the value of key, ordered largest group first.
func groupNodes(nodes []fleetNode, key string) []namedGroup {
	if key == "" {
		return []namedGroup{{key: "all Nodes", nodes: nodes}}
	}
	byValue := map[string][]fleetNode{}
	for _, n := range nodes {
		v := "(unset)"
		for _, l := range n.Labels {
			if l.Namespace == NamespaceNode && l.Key == key {
				v = l.Value
				break
			}
		}
		byValue[v] = append(byValue[v], n)
	}
	out := make([]namedGroup, 0, len(byValue))
	for k, ns := range byValue {
		out = append(out, namedGroup{key: k, nodes: ns})
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i].nodes) != len(out[j].nodes) {
			return len(out[i].nodes) > len(out[j].nodes)
		}
		return out[i].key < out[j].key
	})
	return out
}

// buildGroup computes one rollup card: the counts, the wall, the facets and the
// anomaly-first deviation table.
func buildGroup(key string, nodes []fleetNode, listWhole bool, link linkContext) fleetGroup {
	g := fleetGroup{Key: key, Count: len(nodes)}
	tallyGroup(&g, nodes)
	g.Facets = buildFacets(nodes, link)

	deviating := 0
	for _, n := range nodes {
		if n.signature != "" {
			deviating++
		}
	}
	g.ListsWholeFleet = listWhole
	g.Deviations = deviationTable(nodes, listWhole)
	if len(g.Deviations) > deviationRows {
		g.Elided = len(g.Deviations) - deviationRows
		g.Deviations = g.Deviations[:deviationRows]
	}
	for _, n := range g.Deviations {
		if n.hasStateCell() {
			g.ShowState = true
			break
		}
	}

	g.ModeLine = groupModeLine(deviating, len(nodes)-deviating, g.Unreported)

	// A group opens when it has a deviation, drift, or few enough Nodes that
	// the fleet is worth showing; only a large healthy group compresses.
	g.Open = deviating > 0 || g.OffMode > 0 || g.ListsWholeFleet
	// The state-derived header counts are all in the signature; drift is the
	// one header chip that is not.
	g.NoDeviation = deviating == 0 && g.OffMode == 0
	return g
}

// tallyGroup fills g's header counts from nodes and stamps each Node's rarity
// (how many Nodes in the group share its signature).
func tallyGroup(g *fleetGroup, nodes []fleetNode) {
	modeFingerprint := modalValue(nodes, func(n fleetNode) string { return n.PolicyFingerprint })

	sigCount := map[string]int{}
	distinctFingerprints := map[string]struct{}{}
	for _, n := range nodes {
		sigCount[n.signature]++
	}

	for i := range nodes {
		n := &nodes[i]
		n.rarity = sigCount[n.signature]
		for _, s := range n.States {
			switch s.Key {
			case string(nodestate.MarkerOffline):
				g.Offline++
			case string(nodestate.MarkerOutdated):
				g.Outdated++
			case string(nodestate.MarkerCertExpiring):
				g.Expiring++
			case string(nodestate.MarkerTemplateUnloadable):
				g.Unloadable++
			}
		}
		if n.Quarantined {
			g.Quarantined++
		}
		if n.Revoked {
			g.Revoked++
		}
		if n.Unreported {
			g.Unreported++
		}
		// A Node with no recorded fingerprint is counted once, in g.Unreported.
		if modeFingerprint != "" && n.PolicyFingerprint != "" && n.PolicyFingerprint != modeFingerprint {
			g.OffMode++
		}
		if n.PolicyFingerprint != "" {
			g.Fingerprinted++
			distinctFingerprints[n.PolicyFingerprint] = struct{}{}
		}
	}
	g.Fingerprints = len(distinctFingerprints)
}

// deviationTable returns the Nodes a group's table lists, most anomalous
// first: the deviating Nodes, or every Node when listWhole is set. One sort by
// rarity, never alphabetically, so the odd Node is row one at any size.
func deviationTable(nodes []fleetNode, listWhole bool) []fleetNode {
	var dev []fleetNode
	for _, n := range nodes {
		if listWhole || n.signature != "" {
			dev = append(dev, n)
		}
	}
	sort.SliceStable(dev, func(i, j int) bool {
		// Deviating before normal, always, before rarity: when deviations are
		// the majority, a normal Node's rarity is low and would sort first.
		iDev, jDev := dev[i].signature != "", dev[j].signature != ""
		if iDev != jDev {
			return iDev
		}
		if dev[i].rarity != dev[j].rarity {
			return dev[i].rarity < dev[j].rarity
		}
		return dev[i].ID < dev[j].ID
	})
	return dev
}

// groupModeLine is the sentence under a group's header saying what the
// non-deviating Nodes have in common; empty when nothing deviates.
func groupModeLine(deviating, normal, unreported int) string {
	switch {
	case deviating == 0:
		// Nothing deviates, so there is no mode line to draw.
		return ""
	case normal == 0 && unreported > 0:
		return "no Node in this group can be called reachable, current and permitted: " +
			countOf(unreported, "Node has", "Nodes have") + " not reported a daemon version or Policy fingerprint."
	case normal == 0:
		return "every Node in this group carries at least one state label."
	case unreported > 0:
		not := "so it is not counted as current or permitted."
		if unreported > 1 {
			not = "so they are not counted as current or permitted."
		}
		return countOf(normal, "other Node carries", "other Nodes carry") +
			" no state label at all — reachable, current, permitted. " +
			countOf(unreported, "Node has", "Nodes have") + " not reported, " + not
	default:
		return countOf(normal, "Node carries", "Nodes carry") +
			" no state label at all — reachable, current, permitted."
	}
}

// modalValue returns the most common non-empty value of f across nodes, or ""
// when nothing is reported. It is used only to count how many Nodes differ
// from it, rendered as an observation and never as a state label (nodestate's
// package doc says why).
func modalValue(nodes []fleetNode, f func(fleetNode) string) string {
	counts := map[string]int{}
	for _, n := range nodes {
		if v := f(n); v != "" {
			counts[v]++
		}
	}
	best, bestN := "", 0
	for v, c := range counts {
		if c > bestN || (c == bestN && v < best) {
			best, bestN = v, c
		}
	}
	return best
}

// linkContext is the view state every facet link must preserve.
type linkContext struct {
	Filter  string
	GroupBy string
}

// href builds the link for a facet value: the current grouping kept, the term
// appended to the current filter.
func (c linkContext) href(term string) string {
	q := url.Values{}
	q.Set("filter", appendTerm(c.Filter, term))
	q.Set("group", groupParam(c.GroupBy))
	return "/console/?" + q.Encode()
}

// appendTerm adds term to a Selector-syntax filter, unless it is already
// there, so clicking a facet twice does not repeat a term.
func appendTerm(filter, term string) string {
	term = strings.TrimSpace(term)
	if term == "" {
		return filter
	}
	for _, existing := range strings.Split(filter, ",") {
		if strings.TrimSpace(existing) == term {
			return filter
		}
	}
	if strings.TrimSpace(filter) == "" {
		return term
	}
	return filter + ", " + term
}

// buildFacets renders the distributions, in the specified order: state, daemon
// version, Policy fingerprint, template set, node:role. The daemon-version
// facet offers no push or install shortcut: the Relay never pushes binaries
// (invariant 14).
func buildFacets(nodes []fleetNode, link linkContext) []facet {
	var out []facet
	for _, build := range []func([]fleetNode, linkContext) (facet, bool){
		stateFacet,
		daemonVersionFacet,
		policyFingerprintFacet,
		templateSetFacet,
		nodeRoleFacet,
	} {
		if f, ok := build(nodes, link); ok {
			out = append(out, f)
		}
	}
	return out
}

// stateFacet builds the State facet; false when no Node contributes a value.
//
// It mixes two namespaces on purpose, derived conditions and declared fences
// in one list, so each row renders as its own chip. `revoked` is not a label
// and is not a Selector term.
func stateFacet(nodes []fleetNode, link linkContext) (facet, bool) {
	stateRows := facet{Title: "State"}
	stateCounts := map[string]int{}
	stateChip := map[string]Label{}
	for _, n := range nodes {
		for _, sc := range n.States {
			stateCounts[sc.String()]++
			stateChip[sc.String()] = sc
		}
		if n.Quarantined {
			q := Label{Namespace: NamespaceRelay, Key: registry.QuarantineKey, Value: registry.QuarantineOn}
			stateCounts[q.String()]++
			stateChip[q.String()] = q
		}
		if n.Revoked {
			stateCounts[fencedRevoked]++
		}
	}
	for term, count := range stateCounts {
		if term == fencedRevoked {
			stateRows.Values = append(stateRows.Values,
				facetValue{Label: term, Count: count, Fenced: term})
			continue
		}
		chip := stateChip[term]
		v := facetValue{Label: term, Count: count, Term: term, Chip: &chip}
		if chip.Namespace == NamespaceRelay || chip.Namespace == NamespaceState {
			v.Targetable = true
			v.Href = link.href(term)
		}
		stateRows.Values = append(stateRows.Values, v)
	}
	if len(stateRows.Values) == 0 {
		return facet{}, false
	}
	sortFacet(&stateRows)
	return stateRows, true
}

// daemonVersionFacet builds the Daemon version facet; false when no Node contributes a value.
// The version is self-reported, so its term comes from nodestate.Facts and is
// never concatenated: a value like "1.4.2, tag:x=y" would inject a term.
func daemonVersionFacet(nodes []fleetNode, link linkContext) (facet, bool) {
	return reportedValueFacet("Daemon version", nodes, link,
		func(n fleetNode) (value, term string) { return n.DaemonVersion, n.versionTerm },
		func(full string) string { return full })
}

// policyFingerprintFacetTitle is the facet's title, which nameFleetFingerprints
// finds it by.
const policyFingerprintFacetTitle = "Policy fingerprint"

// policyFingerprintFacet builds the Policy fingerprint facet; false when no Node contributes a value.
// It buckets by the full self-reported value, never the short hash, so a
// hostile value sharing a prefix cannot hijack an honest bucket's link or
// count. Keys go through facetValueKey, so a literal "not reported" never
// joins the sentinel row.
func policyFingerprintFacet(nodes []fleetNode, link linkContext) (facet, bool) {
	return reportedValueFacet(policyFingerprintFacetTitle, nodes, link,
		func(n fleetNode) (value, term string) { return n.PolicyFingerprint, n.policyTerm },
		shortHash)
}

// reportedValueFacet builds a self-reported value facet with one sentinel,
// "not reported", for a Node whose field is empty (Daemon version, Policy
// fingerprint). field picks a Node's full value and the Selector term recorded
// for it; display turns a full value into the row's label.
func reportedValueFacet(title string, nodes []fleetNode, link linkContext, field func(fleetNode) (value, term string), display func(full string) string) (facet, bool) {
	tally := newFactTally()
	for _, n := range nodes {
		value, term := field(n)
		if value == "" {
			// Counted, not skipped, so the facet sums to the group's Node count.
			tally.addSentinel(factSentinelUnreported)
			continue
		}
		tally.addValue(value, term)
	}
	return tally.facet(title, link, func(k string) (string, string, bool) {
		if k == factSentinelUnreported {
			// Absence is not a label — there is nothing to target.
			return "not reported", "", false
		}
		term := tally.terms[k]
		return display(strings.TrimPrefix(k, facetValuePrefix)), term, term != ""
	})
}

// templateSetFacet builds the Template set facet; false when no Node contributes a value.
// It answers "will it take work?" for template vocabulary: which set is
// installed, and so whether a rollout is half-landed. Real values and the two
// sentinels have disjoint key prefixes, so a Node reporting a sentinel's
// literal text cannot inflate its count.
func templateSetFacet(nodes []fleetNode, link linkContext) (facet, bool) {
	tally := newFactTally()
	for _, n := range nodes {
		switch {
		case n.TemplateFingerprint == nodestate.TemplateUnloadable:
			tally.addSentinel(templateSentinelUnloadable)
		case n.TemplateFingerprint != "":
			tally.addValue(n.TemplateFingerprint, n.templateTerm)
		default:
			tally.addSentinel(templateSentinelNoneInstalled)
		}
	}
	return tally.facet("Template set", link, func(k string) (string, string, bool) {
		switch k {
		case templateSentinelUnloadable:
			// "unloadable" maps to the marker term, not a fact: the fingerprint
			// field holds the literal "unloadable" rather than a hash (ADR-0021).
			return "unloadable", "state:template-unloadable", true
		case templateSentinelNoneInstalled:
			// Absence is not a label — there is nothing to target.
			return "no templates installed", "", false
		default:
			full := strings.TrimPrefix(k, facetValuePrefix)
			return shortHash(full), tally.terms[k], tally.terms[k] != ""
		}
	})
}

// nodeRoleFacet builds the node:role facet; false when no Node contributes a value.
// "node:role=" + k is safe because every stored node: label already passed
// registry.WellFormedLabel at ingress; a second, Console-local check would be
// the fork that single gate exists to prevent.
func nodeRoleFacet(nodes []fleetNode, link linkContext) (facet, bool) {
	roles := map[string]int{}
	for _, n := range nodes {
		for _, l := range n.Labels {
			if l.Namespace == NamespaceNode && l.Key == "role" {
				roles[l.Value]++
			}
		}
	}
	f := facetFrom("node:role", roles, link, func(k string) (string, string, bool) {
		return k, "node:role=" + k, true
	})
	f.LabelKey = true
	return f, len(f.Values) > 0
}

// facetRefusalHint is the facet rail's one visible line explaining why some
// of a facet's values render as text instead of a link (facet.Hint). It is set
// only when nodestate refused a self-reported value, never for an unlinkable
// sentinel such as "no templates installed", which nothing is wrong with.
const facetRefusalHint = "One reported value is not a link: a Selector cannot express it."

// facetValuePrefix and the sentinel consts key the counts map of the three
// self-reported value facets. Real values and sentinels are disjoint key spaces:
// facetValueKey is the only place a self-reported value becomes a key, and it
// always prefixes facetValuePrefix, so whatever a Node sends can never reach a
// sentinel. Both sides are prefixed so editing one constant cannot break it.
const (
	facetValuePrefix = "v:"

	sentinelPrefix                = "s:"
	templateSentinelUnloadable    = sentinelPrefix + "unloadable"
	templateSentinelNoneInstalled = sentinelPrefix + "none-installed"
	// factSentinelUnreported is a Node with no recorded daemon version or
	// Policy fingerprint, in the facet for that field.
	factSentinelUnreported = sentinelPrefix + "unreported"
)

// factTally is the counting half of a self-reported value facet (Daemon
// version, Policy fingerprint, Template set): per-bucket counts, the recorded
// Selector term of each real value, and whether any real value was refused.
type factTally struct {
	counts  map[string]int
	terms   map[string]string
	refused bool
}

func newFactTally() *factTally {
	return &factTally{counts: map[string]int{}, terms: map[string]string{}}
}

// addSentinel counts a Node into one of the facet's closed-vocabulary
// sentinel buckets.
func (t *factTally) addSentinel(key string) { t.counts[key]++ }

// addValue counts a self-reported value, keyed through facetValueKey, with the
// term nodestate.Facts recorded for it; an empty term means it was refused.
func (t *factTally) addValue(value, term string) {
	key := facetValueKey(value)
	t.counts[key]++
	// Last-writer-wins is harmless: nodestate.Facts is a pure function of
	// the value.
	t.terms[key] = term
	if term == "" {
		t.refused = true
	}
}

// facet renders the tally; false when no Node contributes a value. The
// refusal hint is set only when a real value was refused, never for a
// sentinel.
func (t *factTally) facet(title string, link linkContext, render func(key string) (label, term string, targetable bool)) (facet, bool) {
	f := facetFrom(title, t.counts, link, render)
	if len(f.Values) == 0 {
		return facet{}, false
	}
	if t.refused {
		f.Hint = facetRefusalHint
	}
	return f, true
}

// facetValueKey is the only way a self-reported value becomes a key in a
// value facet's counts map.
func facetValueKey(value string) string {
	return facetValuePrefix + value
}

// fencedRevoked is how the State facet names revocation. Not a label — a
// revoked Node carries no label at all — so it is spelled once here and
// rendered through the same declared-act chip the deviation table uses.
const fencedRevoked = "revoked"

// sortFacet orders a facet's values, largest bucket first.
//
// key is the last tiebreak, after Count then Label, and is required: two
// distinct keys can share a shortHash Label, and facetFrom ranges a map, so
// without it the order would change between renders.
func sortFacet(f *facet) {
	sort.Slice(f.Values, func(i, j int) bool {
		if f.Values[i].Count != f.Values[j].Count {
			return f.Values[i].Count > f.Values[j].Count
		}
		if f.Values[i].Label != f.Values[j].Label {
			return f.Values[i].Label < f.Values[j].Label
		}
		return f.Values[i].key < f.Values[j].key
	})
}

// facetFrom builds one facet, largest bucket first.
//
// render is keyed by the full-value key, not the display label. It returns the
// label, the recorded Selector term and whether the value is targetable; only
// targetable decides whether an Href is built, so a refused value's term never
// becomes a link.
func facetFrom(title string, counts map[string]int, link linkContext, render func(key string) (label, term string, targetable bool)) facet {
	f := facet{Title: title}
	for k, c := range counts {
		label, term, targetable := render(k)
		v := facetValue{Label: label, key: k, Count: c, Targetable: targetable}
		if targetable {
			v.Term = term
			v.Href = link.href(term)
		}
		f.Values = append(f.Values, v)
	}
	sortFacet(&f)
	return f
}

var fleetTmpl = newScreen("fleet", `
<form class="viewbar" method="get" action="/console/">
  <div class="vfield wide">
    <label class="vlabel" for="filter">Filter</label>
    <input id="filter" name="filter" value="{{.Filter}}" placeholder="e.g. node:role=web, state:offline" spellcheck="false" autocomplete="off"{{if not .FilterOK}} aria-invalid="true" aria-describedby="filter-error"{{end}}>
    {{if not .FilterOK}}<p class="fielderr" id="filter-error">{{.FilterError}}</p>{{end}}
  </div>
  <div class="vfield">
    <label class="vlabel" for="group">Group by</label>
    <select id="group" name="group">
      <option value="-"{{if eq .GroupBy ""}} selected{{end}}>nothing</option>
      {{range .GroupKeys}}<option value="{{.}}"{{if eq $.GroupBy .}} selected{{end}}>node:{{.}}</option>{{end}}
    </select>
  </div>
  {{with .Pin.Raw}}<input type="hidden" name="pin" value="{{.}}">{{end}}
  <button type="submit">Apply</button>
  <span class="vcount{{if not .FilterOK}} refused{{end}}">{{if .FilterOK}}{{.Matched}} of {{.Total}} {{plural .Total "Node" "Nodes"}}{{else}}filter not applied{{end}}</span>
  {{/* Beside the count, inside the view bar, as 01-fleet-view.md draws it. A link in a GET form
  submits nothing, and the wrapper keeps the age and Refresh from joining the count's text. */}}
  <div class="freshline">{{template "rendered-age" .Rendered}}{{template "refresh" .RefreshControl}}</div>
</form>
{{with .TagSelection}}
<form class="ctlform ctlrow tagsel" method="get" action="{{.Action}}">
  <input type="hidden" name="filter" value="{{.Filter}}">
  <input type="hidden" name="group" value="{{.Group}}">
  {{with .Pin}}<input type="hidden" name="pin" value="{{.}}">{{end}}
  <div class="fld">
    <label class="fldlabel" for="tag-op">Tag change</label>
    <select id="tag-op" name="op">
      <option value="add">Add</option>
      <option value="remove">Remove</option>
    </select>
  </div>
  <div class="fld">
    <label class="fldlabel" for="tag-label">Tag</label>
    <input id="tag-label" name="label" placeholder="tag:key=value" spellcheck="false" autocomplete="off" required>
  </div>
  <button class="btn" type="submit">Tag these {{.Matched}}</button>
</form>
{{end}}
{{with .Note}}<p class="gap"><b>Part of this URL could not be read:</b> {{.}}.</p>{{end}}
{{if .Pin.Any}}{{template "pin-bar" .Pin}}{{end}}

{{if .NoMatch}}
<div class="empty">
  <h2>No Nodes match this Selector.</h2>
  <p>No Node in this fleet matches every term of <code>{{.Filter}}</code>.
  <a href="{{.ClearHref}}">Clear the filter</a>.</p>
</div>
{{end}}

{{if not .FilterOK}}<p class="unfilterednote">Filter not applied: every Node is shown below, unfiltered.</p>{{end}}
<div class="fleetresults{{if not .FilterOK}} unfiltered{{end}}">
{{if .Wall}}
<section class="systemstate">
  <div class="sshead">
    <h2>System state</h2>
  </div>
  <div class="sshl">
    <span class="ssfig"><b>{{.Reachable}}</b> of {{.Matched}} reachable</span>
    <span class="ssfig"><b>{{.PolicyFingerprintCount}}</b> Policy {{plural .PolicyFingerprintCount "fingerprint" "fingerprints"}}</span>
  </div>
  {{if or .PolicyFingerprints .PolicyFingerprintMalformed .PolicyFingerprintUnreported}}<ul class="ssfps">
    {{range .PolicyFingerprints}}<li>{{template "policy-fp" .FP}} <b>{{.Count}}</b></li>{{end}}
    {{if .PolicyFingerprintsElided}}<li class="dim">{{.PolicyFingerprintsElided}} more Policy {{plural .PolicyFingerprintsElided "fingerprint" "fingerprints"}} not listed</li>{{end}}
    {{if .PolicyFingerprintMalformed}}<li class="dim">{{.PolicyFingerprintMalformed}} malformed, not listed</li>{{end}}
    {{if .PolicyFingerprintUnreported}}<li>not reported <b>{{.PolicyFingerprintUnreported}}</b></li>{{end}}
  </ul>{{end}}
  <div class="sswallhead">
    <span class="ssline">{{.WallTotal}} {{plural .WallTotal "Node" "Nodes"}}, one cell each{{if .GroupBy}}, grouped by <code>node:{{.GroupBy}}</code>{{end}}</span>
    <div class="sskey">
      {{range .Legend}}<span class="sskeyitem"><i class="cell" data-bucket="{{.Bucket}}" aria-hidden="true"></i><b>{{.Count}}</b> {{.Label}}</span>{{end}}
    </div>
  </div>
  <div class="wall" data-size="{{.CellSize}}" role="img" aria-label="{{.WallTotal}} Nodes: {{range .Legend}}{{.Count}} {{.Label}}. {{end}}Nodes are listed below.">
    {{range .Wall}}<div class="wallgroup">
      {{if $.GroupBy}}<span class="walllabel" aria-hidden="true"><span class="ident">{{.Key}}</span></span>{{end}}
      <div class="wallcells">{{range .Nodes}}<a class="cell" data-bucket="{{.Bucket}}" href="{{.Href}}{{$.Pin.Query}}" tabindex="-1" aria-hidden="true" title="{{with .Hostname}}{{.}} (self-reported) · {{end}}{{.ID}} · {{.BucketLabel}}"></a>{{end}}</div>
    </div>{{end}}
  </div>
  {{if .WallElided}}<p class="mode">{{.WallElided}} more {{plural .WallElided "Node is" "Nodes are"}} not drawn — the wall caps at {{.WallCap}} cells.</p>{{end}}
</section>
{{end}}

{{range .Groups}}
<details class="group"{{if .Open}} open{{end}}>
  <summary class="ghead">
    <h2>{{.Key}}</h2>
    <span class="gcount">{{.Count}} {{plural .Count "Node" "Nodes"}}</span>
    {{if .Offline}}<span class="gdev attn">{{.Offline}} offline</span>{{end}}
    {{if .Outdated}}<span class="gdev attn">{{.Outdated}} outdated</span>{{end}}
    {{if .Expiring}}<span class="gdev attn">{{.Expiring}} certificate expiring</span>{{end}}
    {{if .Unloadable}}<span class="gdev drift">{{.Unloadable}} template-unloadable</span>{{end}}
    {{if .Quarantined}}<span class="gdev quar">{{.Quarantined}} quarantined</span>{{end}}
    {{if .Revoked}}<span class="gdev quar">{{.Revoked}} revoked</span>{{end}}
    {{if .Unreported}}<span class="gdev">{{.Unreported}} not reported</span>{{end}}
    {{if .OffMode}}<span class="gdev drift">{{.Fingerprinted}} {{plural .Fingerprinted "Node" "Nodes"}} on {{.Fingerprints}} Policy {{plural .Fingerprints "fingerprint" "fingerprints"}}</span>{{end}}
    {{if .NoDeviation}}<span class="gdev calm">no deviations</span>{{end}}
  </summary>

  <div class="gbody">
    <div class="facets">
      {{range .Facets}}
      <div class="facet">
        <div class="ftitle">{{if .LabelKey}}<code>{{.Title}}</code>{{else}}{{.Title}}{{end}}</div>
        {{range .Values}}
        <div class="frow">
          {{if .Fenced}}<span class="chip fenced">{{.Fenced}}</span>
          {{else if .FP}}{{if .Targetable}}<a href="{{.Href}}{{$.Pin.Param}}">{{template "policy-fp" .FP}}</a>{{else}}<span>{{template "policy-fp" .FP}}</span>{{end}}
          {{else if .Targetable}}<a href="{{.Href}}{{$.Pin.Param}}">{{if .Chip}}{{template "label-chip" .Chip}}{{else}}{{.Label}}{{end}}</a>
          {{else}}<span>{{if .Chip}}{{template "label-chip" .Chip}}{{else}}{{.Label}}{{end}}</span>{{end}}
          <b>{{.Count}}</b>{{with .AliasEdit}}{{template "alias-edit" .}}{{end}}
        </div>
        {{end}}
        {{with .Hint}}<div class="fhint">{{.}}</div>{{end}}
      </div>
      {{end}}
    </div>

    <div class="devtable">
      {{if .Deviations}}
      <table class="cards">
        <caption class="tcap vh">{{if .ListsWholeFleet}}Every Node in <span class="ident">{{.Key}}</span>, oddest first.{{else}}Deviating Nodes in <span class="ident">{{.Key}}</span>, rarest first.{{end}}</caption>
        <thead><tr>
          <th scope="col"><span class="vh">Reachable</span></th>
          <th scope="col">Node <span class="selfreptag">hostname self-reported</span></th>{{if .ShowState}}<th scope="col">State</th>{{end}}<th scope="col">Labels</th>
          <th scope="col">Policy</th><th scope="col">Last seen</th>
          <th scope="col"><span class="vh">Pin to compare</span></th>
        </tr></thead>
        <tbody>
        {{$showState := .ShowState}}
        {{range .Deviations}}
          <tr>
            <td class="livecell"><span class="dot" data-live="{{if .Connected}}on{{else}}off{{end}}" role="img" aria-label="{{if .Connected}}connected{{else}}not connected{{end}}"></span></td>
            <td data-label="Node{{if .Hostname}} · hostname self-reported{{end}}"><a href="{{.Href}}{{$.Pin.Query}}" class="noderef">{{template "node-name" .}}</a></td>
            {{if $showState}}<td data-label="State"><div class="statecell">{{if .Revoked}}<span class="chip fenced" title="Revoked {{.RevokedAt}}. The record is kept so the Node stays investigable.">revoked</span>{{end}}
              {{if .Quarantined}}<span class="chip fenced" title="Quarantined by an admin. Reversible.">quarantined</span>{{end}}
              {{if .Unreported}}<span class="chip unreported" title="Missing a recorded daemon version or Policy fingerprint; not a state: label, not targetable.">not reported</span>{{end}}
              {{range .States}}{{template "label-chip" .}}{{end}}</div></td>{{end}}
            <td data-label="Labels"><div class="lblcell">{{range .Labels}}{{template "label-chip" .}}{{end}}</div></td>
            <td data-label="Policy">{{if .PolicyFingerprint}}{{template "policy-fp" .PolicyFP}}{{else}}<span class="dim">not reported</span>{{end}}</td>
            <td class="num" data-label="Last seen">{{.LastSeen}}</td>
            <td class="pincell" id="pin-{{.ID}}" data-label="Pin to compare"><form class="pinform" method="get" action="/console/#pin-{{.ID}}">
              {{with $.Filter}}<input type="hidden" name="filter" value="{{.}}">{{end}}
              <input type="hidden" name="group" value="{{$.GroupParam}}">
              {{with .PinToggle.Value}}<input type="hidden" name="pin" value="{{.}}">{{end}}
              <button type="submit" class="pinbtn" aria-pressed="{{if .PinToggle.Pinned}}true{{else}}false{{end}}" aria-label="Pin {{.ID}} to compare"{{if .PinToggle.Disabled}} disabled title="Three Nodes are pinned. Unpin one to pin another."{{end}}>Pin</button>
            </form></td>
          </tr>
        {{end}}
        </tbody>
      </table>
      {{if .Elided}}<p class="mode">{{.Elided}} more {{plural .Elided "Node deviates" "Nodes deviate"}} and are not listed.</p>{{end}}
      {{end}}
      {{with .ModeLine}}<p class="mode">{{.}}</p>{{end}}
    </div>
  </div>
</details>
{{end}}
</div>

{{if .GroupsElided}}<p class="gap"><b>{{.GroupsElided}} {{plural .GroupsElided "group is" "groups are"}} not shown</b>; the page draws the {{len .Groups}} largest; narrow the filter or group by fewer values.</p>{{end}}

{{if not .CertExpiryKnown}}
<p class="gap"><b>{{.CertExpiryUnknown}} {{plural .CertExpiryUnknown "Node has" "Nodes have"}} no recorded validity at all</b>; for {{plural .CertExpiryUnknown "it" "them"}}, a clean State column means unknown, not all-clear.</p>
{{end}}

`)

// resolveIn is the pin resolver over a Node page a screen has already read.
//
// It closes over the slice rather than re-querying, which is the whole point:
// the ids in a pin bar are whatever a link carried, and resolving them must
// not be a fresh, unrecorded look at the registry. The hostname it returns is
// the listing's own, passed through primaryHostname.
func resolveIn(nodes []registry.Node) pinResolver {
	hosts := make(map[string]string, len(nodes))
	for _, n := range nodes {
		hosts[n.NodeID] = primaryHostname(n.Facts.Hostname)
	}
	return func(id string) (string, bool) {
		host, ok := hosts[id]
		return host, ok
	}
}
