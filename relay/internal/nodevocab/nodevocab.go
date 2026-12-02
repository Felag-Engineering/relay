// Package nodevocab holds the Relay's in-memory, thread-safe cache of each
// Node's daemon-reported Template Operation vocabulary
// (relayv1.TemplateSnapshot; ADR-0021).
//
// It is read for two things only: display (list_operations, describe_node),
// and, by the capability layer, a Template dispatch's fan-out and risk class
// (ADR-0042): which matched Nodes lack the Template, the most restrictive
// class the rest report, and whether the call's argument names match their
// slots. It never decides whether an Operation may run; only the daemon's
// live engine does (invariant 12). A reported class is Node-reported data a
// compromised Node can lie about; ADR-0042 records that cost. Template bodies
// never cross the wire, so they cannot be cached here.
//
// It carries no proto dependency; the tunnel handler converts the snapshot
// before Set. It is in memory only: a Relay restart empties it until each
// Node reconnects, so a caller sees reported=false rather than a stale
// vocabulary. The durable drift signal is registry.Node.TemplateSetFingerprint.
package nodevocab

import "sync"

// Slot is a proto-free mirror of relayv1.TemplateSlot: one typed parameter
// slot of a Template Operation. Type is the daemon's slot-type name
// ("identifier", "integer", "path", "enum"); EnumValues is populated only for
// "enum". Display-only — the daemon validates, never this package.
type Slot struct {
	Name       string
	Type       string
	EnumValues []string
}

// Template is a proto-free mirror of relayv1.TemplateDescriptor: one Template
// Operation as reported by one Node. RiskClass is the ADR-0012 class the
// template's author declared (mandatory), carried here as the raw wire enum
// value so the renderer can map it with the same helper it uses for Native
// Operations. Slots are in declaration order — which is the positional order
// Policy evaluates the args in.
type Template struct {
	Name      string
	RiskClass int32
	Slots     []Slot
}

// Snapshot is a proto-free mirror of relayv1.TemplateSnapshot: the Template
// Operation vocabulary one Node reported, at the time it reported it.
//
// Fingerprint is the same value that Node's Hello carried (registry.Node
// .TemplateSetFingerprint): empty means "no templates installed", the literal
// "unloadable" means the Node's local template set failed to load and its
// template vocabulary is empty (fail closed, daemon-side).
type Snapshot struct {
	Fingerprint string
	Templates   []Template
}

// clone returns a deep copy so Set/Get never let a caller mutate cached state
// through a shared slice (policyview.Snapshot.clone precedent).
func (s Snapshot) clone() Snapshot {
	out := s
	if s.Templates != nil {
		out.Templates = make([]Template, len(s.Templates))
		for i, t := range s.Templates {
			ct := Template{Name: t.Name, RiskClass: t.RiskClass}
			if t.Slots != nil {
				ct.Slots = make([]Slot, len(t.Slots))
				for j, sl := range t.Slots {
					ct.Slots[j] = Slot{
						Name:       sl.Name,
						Type:       sl.Type,
						EnumValues: append([]string(nil), sl.EnumValues...),
					}
				}
			}
			out.Templates[i] = ct
		}
	}
	return out
}

// Cache is an in-memory, thread-safe store of the most recently reported
// Snapshot per node_id.
type Cache struct {
	mu sync.RWMutex
	m  map[string]Snapshot
}

// New returns an empty Cache.
func New() *Cache {
	return &Cache{m: make(map[string]Snapshot)}
}

// Set records the latest Snapshot reported for nodeID, replacing any previous
// value. s is deep-copied on entry so a later mutation by the caller cannot
// reach the cached value.
func (c *Cache) Set(nodeID string, s Snapshot) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m[nodeID] = s.clone()
}

// Get returns a deep copy of the most recently reported Snapshot for nodeID,
// or (Snapshot{}, false) if none has been captured yet — e.g. the Node has not
// (re)connected since the Relay last started, or it runs a daemon predating
// the template tier. Absence is never "this Node has no templates": that is
// what a reported snapshot with no Templates says.
func (c *Cache) Get(nodeID string) (Snapshot, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	s, ok := c.m[nodeID]
	if !ok {
		return Snapshot{}, false
	}
	return s.clone(), true
}
