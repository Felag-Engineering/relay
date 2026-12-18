package mcp

import (
	"context"
	"errors"
	"fmt"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Felag-Engineering/relay/relay/internal/capability"
	"github.com/Felag-Engineering/relay/relay/internal/controlplane"
	"github.com/Felag-Engineering/relay/relay/internal/jobs"
	"github.com/Felag-Engineering/relay/relay/internal/nodevocab"
	"github.com/Felag-Engineering/relay/relay/internal/policyview"
	"github.com/Felag-Engineering/relay/relay/internal/registry"
)

// nodeItemFromNode renders n as list_nodes/describe_node's shared base shape.
// ev is the SAME StateEval the caller resolved its Selector against — one
// instant, one cert-expiring window per response — so a Node's rendered
// state_labels can never disagree with whether it matched the request's own
// filter.
func nodeItemFromNode(n registry.Node, ev capability.StateEval) NodeItem {
	item := NodeItem{
		NodeID:                 n.NodeID,
		NodeLabels:             n.NodeLabels,
		RelayLabels:            n.RelayLabels,
		TagLabels:              n.TagLabels,
		Facts:                  FactsOutput(controlplane.RenderFacts(n)),
		PolicyFingerprint:      n.PolicyFingerprint,
		TemplateSetFingerprint: n.TemplateSetFingerprint,
		Revoked:                !n.RevokedAt.IsZero(),
		Outdated:               n.Outdated,
		Connected:              n.Connected,
		StateLabels:            controlplane.StateLabels(n, ev),
	}
	if item.TagLabels == nil {
		item.TagLabels = map[string]string{}
	}
	item.LastSeen = controlplane.RFC3339(n.LastSeen)
	item.RevokedAt = controlplane.RFC3339(n.RevokedAt)
	return item
}

// normalizeArgSets maps a nil positional arg-set list to an empty one, so a
// rule's allowed_args/args always render as a JSON array, never null: a
// policyview rule whose sets arrived as nil (proto empty
// repeated field) means exactly the same zero-argument set an explicit []
// does, and null carried no distinct semantics — it only forced consumers to
// branch on two spellings. Non-nil sets pass through verbatim (display-only,
// ADR-0002).
func normalizeArgSets(sets [][]string) [][]string {
	if sets == nil {
		return [][]string{}
	}
	return sets
}

// operationRuleOutputsFromSnapshot renders the display-only, verbatim
// [[operation]] allow-rule mirror (ADR-0002) for describe_node. It never
// evaluates, dedups, or resolves wildcards — see policyview.OperationRule.
// Always returns a non-nil slice with non-nil AllowedArgs, so
// operation_rules and every allowed_args render as JSON arrays, never null
// (see normalizeArgSets and OperationRuleOutput).
func operationRuleOutputsFromSnapshot(rules []policyview.OperationRule) []OperationRuleOutput {
	out := make([]OperationRuleOutput, 0, len(rules))
	for _, r := range rules {
		out = append(out, OperationRuleOutput{Name: r.Name, AllowedArgs: normalizeArgSets(r.AllowedArgs)})
	}
	return out
}

// denyRuleOutputsFromSnapshot renders the display-only, verbatim [[deny]]
// rule mirror (ADR-0002) for describe_node. See policyview.DenyRule. Always
// returns a non-nil slice with non-nil Args (mirroring
// operationRuleOutputsFromSnapshot).
func denyRuleOutputsFromSnapshot(rules []policyview.DenyRule) []DenyRuleOutput {
	out := make([]DenyRuleOutput, 0, len(rules))
	for _, r := range rules {
		out = append(out, DenyRuleOutput{Name: r.Name, Args: normalizeArgSets(r.Args)})
	}
	return out
}

// templateVocabularyOutput renders a Node's reported Template Operation
// vocabulary for describe_node (nodevocab.Snapshot; ADR-0021). Display-only:
// it never validates a slot or decides anything (invariant 12). Templates and
// every Slots/EnumValues are always arrays, never null —
// `reported` is the sole "no data captured yet" signal.
func templateVocabularyOutput(snap nodevocab.Snapshot, reported bool) TemplateVocabularyOutput {
	templates := make([]TemplateOperationOutput, 0, len(snap.Templates))
	for _, t := range snap.Templates {
		slots := make([]TemplateSlotOutput, 0, len(t.Slots))
		for _, sl := range t.Slots {
			values := sl.EnumValues
			if values == nil {
				values = []string{}
			}
			slots = append(slots, TemplateSlotOutput{Name: sl.Name, Type: sl.Type, EnumValues: values})
		}
		templates = append(templates, TemplateOperationOutput{
			Name:      t.Name,
			RiskClass: jobs.RiskClassName(jobs.RiskClass(t.RiskClass)),
			Slots:     slots,
		})
	}
	return TemplateVocabularyOutput{
		Fingerprint: snap.Fingerprint,
		Reported:    reported,
		Templates:   templates,
	}
}

// listNodesInput is list_nodes' argument: an optional Selector filter,
// parsed via capability.ParseSelector — the single source of truth for the
// "node:key=value"/"relay:key=value"/"tag:key=value"/"state:key[=value]"
// grammar every Selector-consuming surface shares. Fail-closed: a term with no
// node:/relay:/tag:/state: prefix is a parse error, not a guess.
type listNodesInput struct {
	Selector string `json:"selector,omitempty" jsonschema:"Selector filter, e.g. 'node:role=web, relay:quarantine=on, tag:team=payments, state:offline'. Every term must carry a node:, relay:, tag: or state: prefix. state: is a closed, Relay-derived vocabulary (ADR-0034): the boolean markers state:offline, state:outdated, state:template-unloadable, state:cert-expiring, and the facts state:daemon-version=, state:policy-fingerprint=, state:template-fingerprint=. Empty or omitted matches every Node."`
}

// describeNodeInput is describe_node's argument: the exact Node ID.
type describeNodeInput struct {
	NodeID string `json:"node_id" jsonschema:"exact Node ID to describe"`
}

// selectorRefusal rewords the lane's refusal of selector for the caller. The
// lane's own text doubles the internal package prefix, so an invalid Selector
// is re-parsed to recover ParseSelector's own text, worded as run_operation
// and raw_exec word it. Any other error passes through unchanged.
func selectorRefusal(err error, selector string) error {
	if !errors.Is(err, capability.ErrInvalidFilter) {
		return err
	}
	if _, perr := capability.ParseSelector(selector); perr != nil {
		return fmt.Errorf("invalid selector: %w", perr)
	}
	return err
}

// nodeIDRefusal rewords the lane's refusal of nodeID for the caller: an
// unknown Node and a missing or oversized id (QRY-27) both carry an internal
// package prefix that must not reach a model-facing tool. Any other error
// passes through unchanged.
func nodeIDRefusal(err error, nodeID string) error {
	switch {
	case errors.Is(err, capability.ErrNodeNotFound):
		return fmt.Errorf("node %q not found", nodeID)
	case errors.Is(err, capability.ErrInvalidFilter):
		return errors.New("invalid node_id: must be 1-256 bytes")
	}
	return err
}

// listNodesOutput renders listing as list_nodes' result. Nodes is always an
// array, never null: a Selector that matched nothing resolves to a nil slice.
func listNodesOutput(listing NodeListing) ListNodesOutput {
	items := make([]NodeItem, 0, len(listing.Nodes))
	for _, n := range listing.Nodes {
		items = append(items, nodeItemFromNode(n, listing.Eval))
	}
	return ListNodesOutput{Nodes: items}
}

// effectivePolicyOutput renders the Policy desc's Node reported, display-only
// (ADR-0002). With no snapshot captured it still carries the registry's Policy
// fingerprint, the Hello-reported drift signal, and reported=false, so a
// caller never mistakes "nothing captured yet" for "no restrictions".
// OperationRules and DenyRules are always arrays, never null.
func effectivePolicyOutput(desc NodeDescription) EffectivePolicyOutput {
	if !desc.PolicyReported {
		return EffectivePolicyOutput{
			PolicyFingerprint: desc.Node.PolicyFingerprint,
			Reported:          false,
			OperationRules:    []OperationRuleOutput{},
			DenyRules:         []DenyRuleOutput{},
		}
	}
	return EffectivePolicyOutput{
		RawExecEnabled:    desc.Policy.RawExecEnabled,
		RawAllowPatterns:  desc.Policy.RawAllowPatterns,
		RawDenyPatterns:   desc.Policy.RawDenyPatterns,
		AllowedOperations: desc.Policy.AllowedOperations,
		PolicyFingerprint: desc.Policy.PolicyFingerprint,
		Reported:          true,
		OperationRules:    operationRuleOutputsFromSnapshot(desc.Policy.OperationRules),
		DenyRules:         denyRuleOutputsFromSnapshot(desc.Policy.DenyRules),
	}
}

// describeNodeOutput renders desc as describe_node's result.
func describeNodeOutput(desc NodeDescription) DescribeNodeOutput {
	return DescribeNodeOutput{
		NodeItem:           nodeItemFromNode(desc.Node, desc.Eval),
		Certificate:        CertificateOutput(controlplane.RenderCertificate(desc.Node)),
		ClockSkew:          ClockSkewOutput(controlplane.RenderClockSkew(desc.Node)),
		FirstConnect:       FirstConnectOutput(controlplane.RenderFirstConnect(desc.Node)),
		TemplateVocabulary: templateVocabularyOutput(desc.Templates, desc.TemplatesReported),
		EffectivePolicy:    effectivePolicyOutput(desc),
	}
}

// registerNodeTools registers list_nodes and describe_node on srv, both
// backed by lane — the capability read lane (QRY-28): the record and
// the read are the same call, so neither tool can reach the registry without
// it.
func registerNodeTools(srv *sdkmcp.Server, lane ReadLane) {
	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name: "list_nodes",
		Description: "List Nodes in the fleet registry, optionally filtered by a Selector " +
			"(node:/relay:/tag:/state: label predicates). node:, relay: and tag: labels are returned as " +
			"separate maps, never merged; state: labels are Relay-derived and returned as " +
			"state_labels, in Selector syntax with the state: prefix. `outdated` flags Nodes below " +
			"the Relay's configured minimum daemon version (ADR-0014); always false when no " +
			"minimum is set.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in listNodesInput) (*sdkmcp.CallToolResult, ListNodesOutput, error) {
		listing, err := lane.ListNodes(ctx, in.Selector)
		if err != nil {
			return nil, ListNodesOutput{}, selectorRefusal(err, in.Selector)
		}
		return nil, listNodesOutput(listing), nil
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name: "describe_node",
		Description: "Describe one Node in full, including the effective Policy its daemon " +
			"reported at the start of its latest stream. Display-only: the Relay never evaluates Policy itself " +
			"(ADR-0002/0011). `outdated` flags a Node below the Relay's configured minimum " +
			"daemon version (ADR-0014); always false when no minimum is set. In " +
			"effective_policy, operation_rules[].allowed_args and deny_rules[].args are " +
			"always arrays, never null: an empty allowed_args means the Operation is allowed " +
			"with zero arguments only ('*' is the explicit per-position any-value wildcard), " +
			"and an empty deny args denies the Operation regardless of arguments. " +
			"reported=false — never a null — is the only 'no Policy data captured yet' signal. " +
			"template_vocabulary lists the Template Operations THIS Node has loaded from its local " +
			"root-owned template files (ADR-0021) — vocabulary is per-Node: dispatching a template a " +
			"Node has not loaded reports the `unsupported` outcome, which is neither a failure nor a " +
			"Policy denial. state_labels are Relay-derived state: labels (ADR-0034): the boolean " +
			"markers state:offline, state:outdated, state:template-unloadable, state:cert-expiring, " +
			"and the facts state:daemon-version=, state:policy-fingerprint=, state:template-fingerprint= " +
			"— set by nobody, targetable verbatim in a list_nodes/run_operation/raw_exec selector. " +
			"clock_skew is the Relay-computed difference between the Node's clock and the Relay's " +
			"(positive when the Node is ahead) from the Node's heartbeat timestamp, so a compromised " +
			"Node can choose it, or measured=false; it is informational, never a warning. " +
			"first_connect says when the Node first connected, or ever_connected=false. " +
			"A missing or oversized node_id is refused before anything is read or recorded.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in describeNodeInput) (*sdkmcp.CallToolResult, DescribeNodeOutput, error) {
		desc, err := lane.DescribeNode(ctx, in.NodeID)
		if err != nil {
			return nil, DescribeNodeOutput{}, nodeIDRefusal(err, in.NodeID)
		}
		return nil, describeNodeOutput(desc), nil
	})
}
