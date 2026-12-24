package console

// node.go is everything Relay knows about one machine (spec 02), and the one page in the
// Console where Facts appear. Facts are self-reported, and a compromised Node can report
// whatever it likes, so they are never a targeting axis or a fleet row: targeting is on
// labels, whose namespaces have enforced writers (invariant 7). The effective-Policy panel
// renders what the Node's own engine reported (ADR-0011), stamped with when; the Relay never
// evaluates or writes Policy (invariants 2 and 12), and the panel says so. The page's one
// write is a tag: label through TagWriter (tags.go).

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/accounts"
	"github.com/Felag-Engineering/relay/relay/internal/audit"
	"github.com/Felag-Engineering/relay/relay/internal/capability"
	"github.com/Felag-Engineering/relay/relay/internal/jobs"
	"github.com/Felag-Engineering/relay/relay/internal/nodestate"
	"github.com/Felag-Engineering/relay/relay/internal/policyview"
	"github.com/Felag-Engineering/relay/relay/internal/registry"
	"github.com/Felag-Engineering/relay/relay/internal/visibletext"
)

// nodeTaskRows bounds the recent-Task list. Node detail is a page about one
// machine, not its whole history — the Activity screen is where history is
// read, filtered.
const nodeTaskRows = 40

// nodeViolationRows bounds the protocol-violation list: it is a page about one
// machine, and the full record is on the audit trail.
const nodeViolationRows = 20

// nodeViolation is one protocol_violation record of the Node. The record's
// Reason is key=value text the Relay wrote, and Detail still renders it through
// visibletext.Escape: it names a Task ID and a reported value, and a hidden
// character in either must never reach the page raw (audit-and-read-lane.md).
type nodeViolation struct {
	When    string
	What    string
	Detail  string
	JobID   string
	JobHref string
}

type nodeFact struct{ Key, Value string }

type nodeTask struct {
	When      string
	Operation string
	Args      string
	Outcome   string
	JobID     string
	JobHref   string
	Principal string
	Verified  bool

	// Denied carries the deny block when Policy refused this Task. It is the
	// most informative row on the page and is never styled as a failure.
	Denied *Deny

	// RepeatDeny marks a deny whose rule was already explained further up the
	// list. The row keeps its outcome chip; only the duplicated prose is
	// dropped.
	RepeatDeny bool

	// RawExecTier is set only by trailRowName, from the record's ActionKind or
	// RawExecArgv — never from the Operation's name (D18).
	RawExecTier bool
}

type nodeView struct {
	ID       string
	Hostname string

	Connected   bool
	LastSeen    string
	LastSeenAbs string
	Revoked     bool
	RevokedAt   string

	States []Label
	Labels []Label

	// TagEdit is the tag add and remove controls. Nil for an Account not
	// offered the write route, or when the seam is unwired: absent, not
	// disabled.
	TagEdit *nodeTagEdit

	// PolicyFP is the Node's recorded Policy fingerprint with its alias or
	// letter, and AliasEdit is the Edit alias form beside it. AliasEdit is nil
	// for any Account not offered the write (a human admin only), and when the
	// alias source is unwired: absent, not disabled.
	PolicyFP  policyFP
	AliasEdit *policyAliasForm

	CertFingerprint string
	EnrollingToken  string
	DaemonVersion   string

	// The certificate provenance the Relay issued, rendered only when
	// CertProvenanceKnown, since an unrecorded expiry is the zero time.
	CertNotAfter  string
	CertExpiresIn string
	EnrolledAt    string
	RenewalCount  int
	LastRenewedAt string
	// CertProvenanceKnown gates the certificate rows. False means the Relay has
	// nothing recorded for this Node — not that it is fine — so the panel says
	// which, because a missing "expires" row reads as the reassuring answer.
	CertProvenanceKnown bool

	// FirstConnectedAt is when the Node first connected, "" when it never has.
	// Shown beside the certificate provenance (QRY-44) whether or not that
	// provenance is recorded.
	FirstConnectedAt string
	// ClockSkewMeasured gates ClockSkew and ClockSkewMeasuredAt: false is "not
	// measured", never a clock that agrees with the Relay's (NC-37). The skew is
	// never styled as a warning (QRY-43).
	ClockSkewMeasured   bool
	ClockSkew           string // "+1234 ms", "-2500 ms", "0 ms"
	ClockSkewMeasuredAt string

	PolicyFingerprint   string
	TemplateFingerprint string
	TemplateUnloadable  bool
	// PolicyShared and TemplateShared are how many Nodes in the fleet report the
	// same fingerprint. That comparison is the whole value of a fingerprint:
	// confirming a rollout landed is string equality, not trust.
	PolicyShared   int
	TemplateShared int

	// PolicyFingerprintHref, TemplateFingerprintHref and
	// TemplateUnloadableHref target every Node reporting the same value, as a
	// Selector. Empty when there is nothing targetable — including when the
	// self-reported value failed nodestate's value validation, in which case
	// the fingerprint renders as text with no link rather than as a sanitised
	// one.
	PolicyFingerprintHref   string
	TemplateFingerprintHref string
	TemplateUnloadableHref  string

	Facts []nodeFact

	Policy         *policyview.Snapshot
	PolicyReported bool

	// A Policy snapshot captured on the tunnel renders whatever the registry
	// holds (QRY-7). These say the registry holds no Hello-recorded version
	// or fingerprint, so the Node is not counted as current or permitted;
	// they claim nothing about its effective Policy. PolicyUncorroborated
	// uses the same unreported predicate Fleet does.
	PolicyUncorroborated  bool
	VersionUnrecorded     bool
	FingerprintUnrecorded bool

	// PolicyReportedAt and PolicyReportedAgo are when the Relay received this
	// report, by policyview's clock; empty for a snapshot with no receipt
	// time, which the panel says out loud.
	PolicyReportedAt  string
	PolicyReportedAgo string

	// PolicyStale marks a reported Policy that cannot be re-read: the Node is
	// offline, and the snapshot refreshes on (re)connect and at no other time.
	PolicyStale bool

	// The revocation record, read from the trail. RevocationRecorded tells
	// "the trail has no record" from "the record says nothing", since the
	// registry keeps RevokedAt either way. An empty RevocationReason on a
	// recorded revocation is a third state, which the template names.
	RevokedBy          string
	RevocationReason   string
	RevocationRecorded bool

	// Pin is the pinned set and its bar. PinHref pins this Node and is empty
	// once it is pinned or the set is full.
	Pin     pinState
	Pinned  bool
	PinHref string

	Tasks       []nodeTask
	TasksElided bool
	AuditWired  bool

	Violations       []nodeViolation
	ViolationsElided bool
}

func handleNode(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// The read lane takes a capability.Principal as well as the Page.
		caller, ok := principal(w, r)
		if !ok {
			return
		}
		if d.Queries == nil {
			unavailable(w, auditedReadLaneName)
			return
		}
		d, lane := latched(d)
		ctx := r.Context()
		nodeID := r.PathValue("node_id")

		// This read is audited (ADR-0025): the capability layer writes the
		// describe_node record before it consults the registry, so a probe for
		// an id that does not exist is on the trail too. A page whose read
		// cannot be audited refuses to render.
		detail, err := d.Queries.DescribeNode(ctx, caller, nodeID)
		switch {
		case errors.Is(err, capability.ErrNodeNotFound), errors.Is(err, capability.ErrInvalidFilter):
			// Both render the same page, so a prober learns nothing about
			// which guesses were well-formed.
			nodeMissing(d, w, r, nodeID)
			return
		case err != nil:
			readFailed(w, err, "this Node's registry record")
			return
		}
		n := detail.Node

		// The hostname is self-reported, so it leads only when it is plainly a
		// hostname; otherwise the heading is the full Node ID, never a truncated
		// one that could not tell two Nodes apart.
		host := primaryHostname(n.Facts.Hostname)
		title := host
		if host == "" {
			title = n.NodeID
		}
		p, ok := page(d, w, r, title)
		if !ok {
			return
		}
		p.TitleSelfReported = host != ""
		p.Banner = banner(d, r)
		pins, _ := parsePins(r.URL.Query().Get("pin"))
		resolve, err := pinsResolved(ctx, d, caller, n, pins)
		if err != nil {
			readFailed(w, err, "the pinned Nodes' registry records")
			return
		}
		v := buildNodeView(d, r, detail, pins, resolve)
		v.TagEdit = newNodeTagEdit(d, accounts.Role(caller.Role), n.NodeID, p.CSRFToken)
		// Checked before the alias read, so a page already refused makes no
		// further recorded read.
		if refusedUnaudited(w, lane, "this Node's registry record") {
			return
		}
		if err := v.applyPolicyAlias(ctx, d, caller, p.CSRFToken, r.URL.Query().Get("pin")); err != nil {
			readFailed(w, err, policyAliasesReadWhat)
			return
		}
		renderScreen(w, p, nodeTmpl, v)
	}
}

// nodeMissing is the one 404 for GET /console/nodes/{node_id}.
func nodeMissing(d Deps, w http.ResponseWriter, r *http.Request, nodeID string) {
	p, ok := page(d, w, r, "Node not found")
	if !ok {
		return
	}
	p.Banner = banner(d, r)
	w.WriteHeader(http.StatusNotFound)
	renderScreen(w, p, nodeMissingTmpl, nodeID)
}

// applyPolicyAlias names the Node's Policy fingerprint from the aliases
// readPolicyAliases returns, and offers the Edit alias form where the caller
// may be offered it. pin is the page's raw pin parameter, so a save returns to
// the same page. The page must not render on an error.
func (v *nodeView) applyPolicyAlias(ctx context.Context, d Deps, caller capability.Principal, csrfToken, pin string) error {
	aliases, available, err := readPolicyAliases(ctx, d, caller, capability.ValidPolicyFingerprint(v.PolicyFingerprint))
	if err != nil {
		return err
	}
	v.PolicyFP = newFPNamer(aliases).name(v.PolicyFingerprint)
	if available && v.PolicyFP.Valid && policyAliasesOffered(d, caller) {
		v.AliasEdit = &policyAliasForm{
			Action:      policyAliasesAction,
			CSRFToken:   csrfToken,
			Fingerprint: v.PolicyFingerprint,
			Alias:       v.PolicyFP.Alias,
			NodeID:      v.ID,
			Pin:         pin,
		}
	}
	return nil
}

// pinsResolved resolves the pin bar's ids through the audited lane, one
// describe_node per id, and returns the resolver buildPinState draws with. The
// set is bounded at maxPins and the current Node is never asked twice; whether
// a pinned id exists is a registry disclosure, so it is recorded. An unknown or
// malformed id resolves to a dead chip; any other error, including an
// unauditable one, fails the page closed.
func pinsResolved(ctx context.Context, d Deps, caller capability.Principal, self registry.Node, ids []string) (pinResolver, error) {
	type resolution struct {
		host  string
		known bool
	}
	set := map[string]resolution{self.NodeID: {primaryHostname(self.Facts.Hostname), true}}
	for _, id := range ids {
		if _, seen := set[id]; seen {
			continue
		}
		detail, err := d.Queries.DescribeNode(ctx, caller, id)
		switch {
		case err == nil:
			set[id] = resolution{primaryHostname(detail.Node.Facts.Hostname), true}
		case errors.Is(err, capability.ErrNodeNotFound), errors.Is(err, capability.ErrInvalidFilter):
			set[id] = resolution{}
		default:
			return nil, err
		}
	}
	return func(id string) (string, bool) {
		r := set[id]
		return r.host, r.known
	}, nil
}

func buildNodeView(d Deps, r *http.Request, detail capability.NodeDetail, pins []string, resolve pinResolver) nodeView {
	n := detail.Node
	in := nodestate.Input{Node: n, Now: d.now(), CertExpiringWithin: detail.Eval.CertExpiringWithin}

	v := nodeView{
		ID:                  n.NodeID,
		Hostname:            primaryHostname(n.Facts.Hostname),
		Connected:           n.Connected,
		LastSeen:            nodestate.Since(n.LastSeen, d.now()),
		LastSeenAbs:         utcStamp(n.LastSeen),
		Revoked:             !n.RevokedAt.IsZero(),
		States:              stateChips(nodestate.Markers(in)),
		Labels:              declaredChips(n),
		CertFingerprint:     n.CertFingerprint,
		EnrollingToken:      n.EnrollingTokenID,
		DaemonVersion:       n.DaemonVersion,
		CertProvenanceKnown: nodestate.CertExpiryKnown(n),
		PolicyFingerprint:   n.PolicyFingerprint,
		TemplateFingerprint: n.TemplateSetFingerprint,
		TemplateUnloadable:  n.TemplateSetFingerprint == nodestate.TemplateUnloadable,
		Facts:               factRows(n),
		AuditWired:          d.Audit != nil,
	}
	if v.Revoked {
		v.RevokedAt = utcStamp(n.RevokedAt)
	}
	v.applyCertProvenance(d, n)
	v.applyConnectionObservations(n)
	v.applyFingerprintLinks(in)

	v.applyPins(n.NodeID, pins, resolve)

	// Fingerprint sharing counts come from the same describe_node record, so
	// this screen never enumerates the registry to render two integers.
	v.PolicyShared, v.TemplateShared = detail.PolicyPeers, detail.TemplatePeers

	v.applyReportedPolicy(d, detail)

	if d.Audit != nil {
		if recs, err := d.Audit.ByNode(r.Context(), n.NodeID); err == nil {
			v.applyAuditTrail(recs)
		}
	}
	return v
}

// applyCertProvenance fills the certificate fields, which are shown only for a
// Node whose enrollment recorded when its certificate expires.
func (v *nodeView) applyCertProvenance(d Deps, n registry.Node) {
	if !v.CertProvenanceKnown {
		return
	}
	v.CertNotAfter = utcStamp(n.CertNotAfter)
	v.CertExpiresIn = nodestate.Until(n.CertNotAfter, d.now())
	v.RenewalCount = n.RenewalCount
	if !n.EnrolledAt.IsZero() {
		v.EnrolledAt = utcStamp(n.EnrolledAt)
	}
	if !n.LastRenewedAt.IsZero() {
		v.LastRenewedAt = utcStamp(n.LastRenewedAt)
	}
}

// applyConnectionObservations fills the first-connect time and the clock skew.
// The Relay formats both, yet every string goes through visibletext.Escape, so
// the rule that a value shown from a Node's record is drawn through the helper
// holds without proving the text safe.
func (v *nodeView) applyConnectionObservations(n registry.Node) {
	if !n.FirstConnectedAt.IsZero() {
		v.FirstConnectedAt = visibletext.Escape(utcStamp(n.FirstConnectedAt))
	}
	if n.ClockSkewKnown() {
		v.ClockSkewMeasured = true
		v.ClockSkew = visibletext.Escape(clockSkewText(n.ClockSkew))
		v.ClockSkewMeasuredAt = visibletext.Escape(utcStamp(n.ClockSkewMeasuredAt))
	}
}

// clockSkewText renders d in whole milliseconds with an explicit sign, so a Node
// ahead of the Relay reads "+1234 ms" and one behind "-1234 ms" (NC-37's sign).
func clockSkewText(d time.Duration) string {
	ms := d.Milliseconds()
	s := strconv.FormatInt(ms, 10)
	if ms > 0 {
		s = "+" + s
	}
	return s + " ms"
}

// applyFingerprintLinks sets the fingerprint Selector links from
// nodestate.Facts, never by concatenating the raw value: validFactValue drops
// a value carrying a comma, whitespace or a namespace prefix, which would let
// a Node add a second term to a link the Console offers. A rejected value
// renders as text, never sanitised into a link.
func (v *nodeView) applyFingerprintLinks(in nodestate.Input) {
	link := linkContext{}
	for _, l := range nodestate.Facts(in) {
		switch l.Key {
		case string(nodestate.FactPolicyFingerprint):
			v.PolicyFingerprintHref = link.href(l.String())
		case string(nodestate.FactTemplateFingerprint):
			v.TemplateFingerprintHref = link.href(l.String())
		}
	}
	// The unloadable literal is a marker, not a fact: "templates broken" and
	// "this template set" are different claims.
	for _, l := range nodestate.Markers(in) {
		if l.Key == string(nodestate.MarkerTemplateUnloadable) {
			v.TemplateUnloadableHref = link.href(l.String())
		}
	}
}

// applyPins builds the pin bar and this Node's own pin link.
//
// The pin set travels in the query string, which is what keeps this screen
// free of a mutating route: pinning is a link, not a write.
func (v *nodeView) applyPins(nodeID string, pins []string, resolve pinResolver) {
	v.Pin = buildPinState(resolve, pins, "/console/nodes/"+nodeID, "pin")
	for _, id := range pins {
		if id == nodeID {
			v.Pinned = true
		}
	}
	for i := range v.Pin.Pins {
		if v.Pin.Pins[i].ID == nodeID {
			v.Pin.Pins[i].Current = true
			v.Pin.Pins[i].Href = ""
		}
	}
	if !v.Pinned && !v.Pin.Full {
		v.PinHref = "/console/nodes/" + nodeID + pinQuery(append(append([]string(nil), pins...), nodeID))
	}
}

// applyReportedPolicy fills the reported-Policy panel from the describe_node
// result itself (QRY-28), the same recorded read, never a second door into
// the policyview cache.
func (v *nodeView) applyReportedPolicy(d Deps, detail capability.NodeDetail) {
	if !detail.PolicyReported {
		return
	}
	n := detail.Node
	snap := visiblePolicy(detail.Policy)
	v.Policy = &snap
	v.PolicyReported = true
	if unreported(n) {
		v.PolicyUncorroborated = true
		v.VersionUnrecorded = n.DaemonVersion == ""
		v.FingerprintUnrecorded = n.PolicyFingerprint == ""
	}
	if !snap.ReportedAt.IsZero() {
		v.PolicyReportedAt = utcStamp(snap.ReportedAt)
		v.PolicyReportedAgo = nodestate.Since(snap.ReportedAt, d.now())
	}
	// A snapshot refreshes only on (re)connect, so an offline Node's panel is
	// marked as known to be stale.
	v.PolicyStale = !n.Connected
}

// applyAuditTrail fills the revocation summary, the Recent Tasks list and the
// Protocol violations list from the Node's audit trail, oldest first.
func (v *nodeView) applyAuditTrail(recs []audit.Record) {
	v.applyRevocation(recs)
	v.applyRecentTasks(recs)
	v.applyViolations(recs)
}

// applyRevocation fills the revocation summary. It reads the whole trail, not
// the windowed rows, and takes the first match: revoke is idempotent, so a
// later re-POST with an innocuous reason must not relabel why the Node was
// revoked.
func (v *nodeView) applyRevocation(recs []audit.Record) {
	for i := range recs {
		if recs[i].Kind == audit.KindNodeRevoke {
			v.RevokedBy = principalText(factsOfRecord(recs[i]))
			v.RevocationReason = recs[i].Reason
			v.RevocationRecorded = true
			return
		}
	}
}

// applyRecentTasks fills the Recent Tasks list: Tasks dispatched to this Node,
// not reads about it. Denies stay; refusals never reached the Node.
func (v *nodeView) applyRecentTasks(recs []audit.Record) {
	rows, elided := windowed(recordsOfKind(recs, audit.KindDispatch), nodeTaskRows)
	v.TasksElided = elided
	// The same rule denied repeatedly is one fact: its block renders on the
	// first occurrence, and repeats keep their outcome chip, so nothing is
	// hidden.
	seenRule := map[string]bool{}
	for _, rec := range rows {
		t, ok := nodeTaskFrom(rec)
		if !ok {
			continue
		}
		if t.Denied != nil {
			if seenRule[t.Denied.Rule] {
				t.Denied = nil
				t.RepeatDeny = true
			} else {
				seenRule[t.Denied.Rule] = true
			}
		}
		v.Tasks = append(v.Tasks, t)
	}
}

// applyViolations fills the Protocol violations list.
func (v *nodeView) applyViolations(recs []audit.Record) {
	rows, elided := windowed(recordsOfKind(recs, audit.KindProtocolViolation), nodeViolationRows)
	v.ViolationsElided = elided
	for _, rec := range rows {
		v.Violations = append(v.Violations, nodeViolationFrom(rec))
	}
}

// recordsOfKind returns the records of one kind, in order. Each list on this
// screen filters with it before windowing, so page views cannot push real Tasks
// out, and Tasks and violations never take each other's slots.
func recordsOfKind(recs []audit.Record, kind string) []audit.Record {
	var out []audit.Record
	for _, rec := range recs {
		if rec.Kind == kind {
			out = append(out, rec)
		}
	}
	return out
}

// nodeViolationFrom projects one protocol_violation record into a row.
func nodeViolationFrom(rec audit.Record) nodeViolation {
	nv := nodeViolation{
		When:   utcStamp(rec.Timestamp),
		What:   violationPhrase(rec.Reason),
		Detail: visibletext.Escape(rec.Reason),
	}
	if rec.JobID != "" {
		nv.JobID = rec.JobID
		nv.JobHref = "/console/jobs/" + rec.JobID
	}
	return nv
}

// violationPhrase names the rule in a protocol_violation Reason in words. The
// phrases are a closed set; an unrecognised rule gets the generic one. The
// unsolicited wording is neutral because the record is a count, not an
// accusation: an honest Node can produce one after a race.
func violationPhrase(reason string) string {
	for _, f := range strings.Fields(reason) {
		rule, ok := strings.CutPrefix(f, "rule=")
		if !ok {
			continue
		}
		switch rule {
		case "relay_only_outcome":
			return "reported an outcome only the Relay writes"
		case "unresolved_outcome":
			return "reported a result with no outcome"
		case "unknown_outcome":
			return "reported an outcome outside the contract"
		case "unsolicited_result":
			return "sent results no Task of this Node awaited"
		}
	}
	return "sent a report the wire contract forbids"
}

// factRows renders the self-reported Facts, omitting empty values rather
// than rendering them blank.
func factRows(n registry.Node) []nodeFact {
	var out []nodeFact
	add := func(k, v string) {
		if v != "" {
			out = append(out, nodeFact{Key: k, Value: v})
		}
	}
	add("hostname", n.Facts.Hostname)
	add("os", n.Facts.OS)
	add("kernel", n.Facts.Kernel)
	add("arch", n.Facts.Arch)
	if len(n.Facts.IPAddresses) > 0 {
		add("ip", strings.Join(n.Facts.IPAddresses, ", "))
	}
	return out
}

// nodeTaskFrom projects one audit record into a recent-Task row, or reports
// that it is not one. Only dispatch records describe something that happened
// on this Node (spec 02); reads about it and Relay-side refusals belong on
// Activity. The caller already filters to KindDispatch; this is a second gate.
func nodeTaskFrom(rec audit.Record) (nodeTask, bool) {
	if rec.Kind != audit.KindDispatch {
		return nodeTask{}, false
	}
	f := factsOfRecord(rec)
	t := nodeTask{
		When:      utcStamp(rec.Timestamp),
		Args:      argsText(f),
		Outcome:   jobs.OutcomeName(rec.Outcome),
		JobID:     rec.JobID,
		Principal: principalText(f),
		Verified:  rec.Attribution.Verified.AccountID != "",
	}
	t.Operation, t.RawExecTier = trailRowName(f)
	if rec.JobID != "" {
		t.JobHref = "/console/jobs/" + rec.JobID
	}
	if rec.Outcome == jobs.OutcomeDeniedByPolicy {
		t.Denied = &Deny{
			NodeID:        rec.NodeID,
			OperationName: t.Operation,
			// The daemon's verdict text is what the Relay was told; it is
			// rendered verbatim and never paraphrased. Where the daemon did not
			// supply a rule, the reason field is what there is, and saying so
			// beats inventing a rule that was never quoted.
			Rule:       denyExplanation(rec),
			PolicyHref: "/console/nodes/" + rec.NodeID,
			Boundary:   DenyBoundaryApply,
		}
	}
	return t, true
}

var nodeMissingTmpl = newScreen("nodemissing", `
<div class="placeholder">
  <p>No Node with the id <code>{{.}}</code> is in this Relay's registry.</p>
  <p>A revoked Node stays readable; an id that was never enrolled has no record.</p>
  <p><a href="/console/">Back to the fleet</a>.</p>
</div>
`)

var nodeTmpl = newScreen("node", `
<div class="nodehead">
  {{/* When Connected, .seen below also renders "connected" — the wording is doubled on
       purpose: the dot's own name is what carries "not connected" when offline, since
       .seen says "last seen X ago" there instead, so the dot cannot be decorative in one state
       and named in the other. */}}
  <span class="dot" data-live="{{if .Connected}}on{{else}}off{{end}}" role="img" aria-label="{{if .Connected}}connected{{else}}not connected{{end}}"></span>
  {{if .Hostname}}<span class="dim">node id</span> <code class="nodeid" title="The identity this Node's certificate proves.">{{.ID}}</code>{{end}}
  <span class="seen" title="{{.LastSeenAbs}}">{{if .Connected}}connected{{else}}last seen {{.LastSeen}} ago{{end}}</span>
  {{if .Revoked}}<span class="chip outcome" data-outcome="cancelled">revoked {{.RevokedAt}}</span>{{end}}
  {{if .Pinned}}<span class="act dim">Pinned to compare</span>
  {{else}}{{with .PinHref}}<a class="act" href="{{.}}">Pin to compare</a>{{end}}{{end}}
</div>

{{if .Pin.Any}}{{template "pin-bar" .Pin}}{{end}}

<div class="labelrow">
  {{range .Labels}}{{template "label-chip" .}}{{if and .IsTag $.TagEdit}}<form class="tagrm" method="post" action="{{$.TagEdit.Action}}">
    <input type="hidden" name="csrf_token" value="{{$.TagEdit.CSRFToken}}">
    <input type="hidden" name="op" value="remove">
    <input type="hidden" name="label" value="{{.KeyTerm}}">
    <button class="btn" type="submit" aria-label="Remove {{.KeyTerm}}">Remove</button>
  </form>{{end}}{{end}}
  {{range .States}}{{template "label-chip" .}}{{end}}
</div>
{{with .TagEdit}}
<form class="ctlform ctlrow tagadd" method="post" action="{{.Action}}">
  <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
  <input type="hidden" name="op" value="add">
  <div class="fld">
    <label class="fldlabel" for="tag-add-label">Tag</label>
    <input id="tag-add-label" name="label" placeholder="tag:key=value" spellcheck="false" autocomplete="off" required>
  </div>
  <button class="btn grant" type="submit">Add tag</button>
</form>
{{end}}

<div class="panels">
  <div class="pcol">
    <section class="panel">
      <h3>Identity &amp; enrollment</h3>
      <dl class="kv wrapid">
        <dt>node id</dt><dd><code>{{.ID}}</code></dd>
        <dt>certificate</dt><dd><code title="{{.CertFingerprint}}">{{short .CertFingerprint}}</code></dd>
        <dt>enrolled via</dt><dd>{{if .EnrollingToken}}<code>{{.EnrollingToken}}</code>{{else}}<span class="dim">not recorded</span>{{end}}</dd>
        <dt>daemon</dt><dd>{{if .DaemonVersion}}<code>{{.DaemonVersion}}</code>{{else}}<span class="dim">not reported</span>{{end}}</dd>
      </dl>
      {{if .Revoked}}
      {{if .RevocationRecorded}}{{if .RevocationReason}}
      <p class="gap"><b>Revoked at {{.RevokedAt}}</b> by <b>{{.RevokedBy}}</b>, who gave the reason <q>{{.RevocationReason}}</q>.</p>
      {{else}}
      <p class="gap"><b>Revoked at {{.RevokedAt}}</b> by <b>{{.RevokedBy}}</b>, with no reason: this Node was revoked before the endpoint accepted one.</p>
      {{end}}{{else}}
      <p class="gap"><b>Revoked at {{.RevokedAt}}</b>; the audit trail holds no record of this revocation.</p>
      {{end}}
      <p class="note">Its record is kept for investigation; its certificate is revoked and it cannot reconnect.</p>
      {{end}}
      {{if .CertProvenanceKnown}}
      <dl class="kv">
        <dt>enrolled</dt><dd>{{if .EnrolledAt}}{{.EnrolledAt}}{{else}}<span class="dim">before this was recorded</span>{{end}}</dd>
        <dt>expires</dt><dd>{{.CertNotAfter}} <span class="dim">{{.CertExpiresIn}}</span></dd>
        <dt>renewals</dt><dd>{{.RenewalCount}}{{if .LastRenewedAt}} <span class="dim">last {{.LastRenewedAt}}</span>{{else}} <span class="dim">never renewed</span>{{end}}</dd>
      </dl>
      {{else}}
      <p class="gap"><b>This Node's certificate provenance is not recorded</b>, so its expiry is unknown until its next renewal.</p>
      {{end}}
      <dl class="kv">
        <dt>first connected</dt><dd>{{if .FirstConnectedAt}}{{.FirstConnectedAt}}{{else}}<span class="dim">never connected</span>{{end}}</dd>
      </dl>
    </section>

    <section class="panel">
      <h3>Fingerprints <span class="phint">reported by the daemon</span></h3>
      <dl>
        <dt>Policy</dt>
        <dd>{{if .PolicyFingerprint}}{{with .PolicyFingerprintHref}}<a href="{{.}}">{{end}}{{template "policy-fp" .PolicyFP}}{{if .PolicyFingerprintHref}}</a>{{end}}
          <span class="dim">{{.PolicyShared}} {{plural .PolicyShared "Node reports" "Nodes report"}} this</span>
          {{with .AliasEdit}}{{template "alias-edit" .}}{{end}}
        {{else}}<span class="dim">not reported</span>{{end}}</dd>
        <dt>Template set</dt>
        <dd>{{if .TemplateUnloadable}}{{with .TemplateUnloadableHref}}<a href="{{.}}">{{end}}<span class="chip lbl" data-ns="state"><span class="ns">state:</span>template-unloadable</span>{{if .TemplateUnloadableHref}}</a>{{end}}
          <span class="dim">the Node's local template set failed to load; its template vocabulary is empty and it fails closed</span>
        {{else if .TemplateFingerprint}}{{with .TemplateFingerprintHref}}<a href="{{.}}">{{end}}<code title="{{.TemplateFingerprint}}">{{short .TemplateFingerprint}}</code>{{if .TemplateFingerprintHref}}</a>{{end}}
          <span class="dim">{{.TemplateShared}} {{plural .TemplateShared "Node reports" "Nodes report"}} this</span>
        {{else}}<span class="dim">no templates installed</span>{{end}}</dd>
      </dl>
    </section>

    <section class="panel">
      <h3>Clock <span class="phint">Relay-measured</span></h3>
      <dl class="kv">
        <dt>Node minus Relay</dt><dd>{{if .ClockSkewMeasured}}{{.ClockSkew}} <span class="dim">measured {{.ClockSkewMeasuredAt}}</span>{{else}}<span class="dim">not measured</span>{{end}}</dd>
      </dl>
    </section>

    <section class="panel">
      <h3>Facts <span class="phint">self-reported · this page only · never targeted</span></h3>
      {{if .Facts}}
      <dl>{{range .Facts}}<dt>{{.Key}}</dt><dd>{{.Value}}</dd>{{end}}</dl>
      {{else}}<p class="dim">This Node has not reported any Facts.</p>{{end}}
    </section>
  </div>

  <div class="pcol wide">
    <section class="panel">
      <h3>Effective Policy <span class="phint">from this Node's own engine, never the Relay</span></h3>
      {{if .PolicyReported}}
        {{if .PolicyUncorroborated}}
        <p class="gap"><b>Not corroborated by a recorded Hello:</b> the Relay holds no Hello-recorded {{if .FingerprintUnrecorded}}Policy fingerprint{{if .VersionUnrecorded}} and no daemon version{{end}}{{else}}daemon version{{end}}.</p>
        {{if .Policy.PolicyFingerprint}}<p class="note">This snapshot carries its own Policy fingerprint, <code title="{{.Policy.PolicyFingerprint}}">{{short .Policy.PolicyFingerprint}}</code>.</p>
        {{else}}<p class="note">This snapshot carries no Policy fingerprint of its own.</p>{{end}}
        {{if .FingerprintUnrecorded}}<p class="note">It cannot be cross-checked, and the Console does not count this Node as current or permitted.</p>
        {{else}}<p class="note">The Console does not count this Node as current or permitted.</p>{{end}}
        {{end}}
        {{if .PolicyReportedAt}}<p class="dim">Received <time datetime="{{.PolicyReportedAt}}" title="{{.PolicyReportedAt}}">{{.PolicyReportedAgo}} ago</time></p>
        {{else}}<p class="dim">Received at a time that was not recorded.</p>{{end}}
        <div class="polblock">
          <div class="polrow"><span class="pk">raw exec</span>
            {{if .Policy.RawExecEnabled}}<span class="chip risk" data-risk="mutate">enabled</span>{{else}}<span class="chip risk">disabled</span>{{end}}</div>
          {{if .Policy.RawAllowPatterns}}<div class="polrow"><span class="pk">raw allow</span><pre>{{join "\n" .Policy.RawAllowPatterns}}</pre></div>{{end}}
          {{if .Policy.RawDenyPatterns}}<div class="polrow"><span class="pk">raw deny</span><pre>{{join "\n" .Policy.RawDenyPatterns}}</pre></div>{{end}}
          <div class="polrow"><span class="pk">operations</span>
            <div class="oplist">{{range .Policy.AllowedOperations}}<code>{{.}}</code>{{else}}<span class="dim">none allowed</span>{{end}}</div></div>
          {{range .Policy.OperationRules}}
            <div class="polrow"><span class="pk">allow</span><pre>{{.Name}}{{range .AllowedArgs}} [{{join " | " .}}]{{end}}</pre></div>
          {{end}}
          {{range .Policy.DenyRules}}
            <div class="polrow"><span class="pk">deny</span><pre>{{.Name}}{{range .Args}} [{{join " | " .}}]{{end}}</pre></div>
          {{end}}
        </div>
        {{if .PolicyStale}}
        <p class="gap"><b>This Node is offline, so this panel cannot be refreshed.</b></p>
        {{end}}
      {{else}}
        <p class="dim">This Node has not reported its Policy since the Relay last started.</p>
      {{end}}
    </section>

    <section class="panel">
      <h3>Recent Tasks</h3>
      {{if .Tasks}}
      <div class="tablescroll">
      <table class="rows">
        <thead><tr><th scope="col">When</th><th scope="col">Operation</th><th scope="col">By</th><th scope="col">Outcome</th><th scope="col">Job</th></tr></thead>
        <tbody>
        {{range .Tasks}}
          <tr>
            <td class="num">{{.When}}</td>
            <td>{{if .RawExecTier}}<span class="chip" data-tier="raw_exec">Raw Exec</span>{{end}}<code>{{.Operation}}</code>{{with .Args}}<div class="sub mono">{{.}}</div>{{end}}</td>
            <td>{{template "trust-chip" (trust .Principal .Verified)}}</td>
            <td><span class="chip outcome" data-outcome="{{.Outcome}}">{{.Outcome}}</span></td>
            <td>{{if .JobHref}}<a href="{{.JobHref}}"><code>{{short .JobID}}</code></a>{{end}}</td>
          </tr>
          {{with .Denied}}<tr><td></td><td colspan="4">{{template "deny-block" .}}</td></tr>{{end}}
          {{if .RepeatDeny}}<tr><td></td><td colspan="4" class="repeatdeny">Same rule as above.</td></tr>{{end}}
        {{end}}
        </tbody>
      </table>
      </div>
      {{if .TasksElided}}<p class="gap">Older Tasks are not shown; filtered history is on <a href="/console/activity">Activity</a>.</p>{{end}}
      {{else if .AuditWired}}
      <p class="dim">No Tasks have run on this Node.</p>
      {{else}}
      <p class="dim">The audit trail is not wired into this Console.</p>
      {{end}}
    </section>

    {{if .Violations}}
    <section class="panel">
      <h3>Protocol violations</h3>
      <div class="tablescroll">
      <table class="rows">
        <thead><tr><th scope="col">When</th><th scope="col">What</th><th scope="col">Record</th><th scope="col">Job</th></tr></thead>
        <tbody>
        {{range .Violations}}
          <tr>
            <td class="num">{{.When}}</td>
            <td>{{.What}}</td>
            <td><code>{{.Detail}}</code></td>
            <td>{{if .JobHref}}<a href="{{.JobHref}}"><code>{{short .JobID}}</code></a>{{end}}</td>
          </tr>
        {{end}}
        </tbody>
      </table>
      </div>
      {{if .ViolationsElided}}<p class="dim">Older protocol violations are on the audit trail.</p>{{end}}
    </section>
    {{end}}
  </div>
</div>

`)
