package console

import (
	"testing"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/nodestate"
	"github.com/Felag-Engineering/relay/relay/internal/registry"
)

// TestNewFleetNode_BucketSignatureAndTerms pins the three things a Fleet row
// derives from a registry record: the wall bucket and its precedence, the
// deviation signature and its order, and the Selector term of each
// self-reported fact.
func TestNewFleetNode_BucketSignatureAndTerms(t *testing.T) {
	const (
		version  = "0.6.0"
		policy   = "aaaa111122223333"
		template = "cccc777788889999"
	)
	term := func(key, value string) string {
		return nodestate.Label{Key: key, Value: value}.String()
	}
	versionTerm := term(string(nodestate.FactDaemonVersion), version)
	policyTerm := term(string(nodestate.FactPolicyFingerprint), policy)
	templateTerm := term(string(nodestate.FactTemplateFingerprint), template)
	quarantine := map[string]string{registry.QuarantineKey: registry.QuarantineOn}

	// reported is a connected Node with a recorded Hello: the normal row.
	reported := func(edit func(*registry.Node)) registry.Node {
		n := registry.Node{
			NodeID: "n", Connected: true,
			DaemonVersion: version, PolicyFingerprint: policy, TemplateSetFingerprint: template,
		}
		if edit != nil {
			edit(&n)
		}
		return n
	}

	for _, c := range []struct {
		name      string
		node      registry.Node
		bucket    wallBucket
		signature string
		// The three terms, in the order version, policy, template.
		terms [3]string
	}{
		{
			name: "normal", node: reported(nil),
			bucket: wallNormal, signature: "",
			terms: [3]string{versionTerm, policyTerm, templateTerm},
		},
		{
			name: "offline", node: reported(func(n *registry.Node) { n.Connected = false }),
			bucket: wallAttention, signature: "offline",
			terms: [3]string{versionTerm, policyTerm, templateTerm},
		},
		{
			name: "revoked outranks attention",
			node: reported(func(n *registry.Node) {
				n.Connected = false
				n.RevokedAt = testNow.Add(-time.Hour)
			}),
			bucket: wallFenced, signature: "offline+revoked",
			terms: [3]string{versionTerm, policyTerm, templateTerm},
		},
		{
			name: "quarantined", node: reported(func(n *registry.Node) { n.RelayLabels = quarantine }),
			bucket: wallFenced, signature: "quarantine",
			terms: [3]string{versionTerm, policyTerm, templateTerm},
		},
		{
			name: "every deviation at once",
			node: registry.Node{
				NodeID: "n", RelayLabels: quarantine, RevokedAt: testNow.Add(-time.Hour),
				TemplateSetFingerprint: nodestate.TemplateUnloadable,
			},
			bucket: wallFenced, signature: "offline+template-unloadable+quarantine+revoked+unreported",
		},
		{
			name: "unreported", node: reported(func(n *registry.Node) { n.DaemonVersion = "" }),
			bucket: wallUnreported, signature: "unreported",
			terms: [3]string{"", policyTerm, templateTerm},
		},
		{
			name: "attention outranks unreported",
			node: reported(func(n *registry.Node) {
				n.Connected = false
				n.PolicyFingerprint = ""
			}),
			bucket: wallAttention, signature: "offline+unreported",
			terms: [3]string{versionTerm, "", templateTerm},
		},
		{
			name:   "template unloadable is drift",
			node:   reported(func(n *registry.Node) { n.TemplateSetFingerprint = nodestate.TemplateUnloadable }),
			bucket: wallDrift, signature: "template-unloadable",
			terms: [3]string{versionTerm, policyTerm, ""},
		},
		{
			name: "unreported outranks drift",
			node: reported(func(n *registry.Node) {
				n.DaemonVersion = ""
				n.TemplateSetFingerprint = nodestate.TemplateUnloadable
			}),
			bucket: wallUnreported, signature: "template-unloadable+unreported",
			terms: [3]string{"", policyTerm, ""},
		},
		{
			name:   "a fact nodestate refuses has no term",
			node:   reported(func(n *registry.Node) { n.PolicyFingerprint = "aaaa,state:offline" }),
			bucket: wallNormal, signature: "",
			terms: [3]string{versionTerm, "", templateTerm},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := Deps{Now: func() time.Time { return testNow }}
			fn := newFleetNode(d, c.node, 0)
			if fn.Bucket != c.bucket {
				t.Errorf("Bucket = %q, want %q", fn.Bucket, c.bucket)
			}
			if fn.BucketLabel != bucketLabel(c.bucket) {
				t.Errorf("BucketLabel = %q, want %q", fn.BucketLabel, bucketLabel(c.bucket))
			}
			if fn.signature != c.signature {
				t.Errorf("signature = %q, want %q", fn.signature, c.signature)
			}
			if got := [3]string{fn.versionTerm, fn.policyTerm, fn.templateTerm}; got != c.terms {
				t.Errorf("terms (version, policy, template) = %q, want %q", got, c.terms)
			}
		})
	}
}
