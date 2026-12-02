// Package policyview holds the Relay's in-memory, thread-safe, display-only
// cache of each Node's daemon-reported effective Policy.
//
// Policy is locally rooted and remotely immutable (invariant 2) and evaluated
// only by the daemon's live engine (invariant 12). This package records what a
// daemon reports (relayv1.PolicySnapshot) so describe_node can show it; it
// parses no argv, checks no regex and makes no allow/deny decision. It is the
// read-side sibling of registry.Node.PolicyFingerprint.
//
// It carries no proto dependency; the tunnel handler converts the snapshot
// before Set. It is in memory only: a Relay restart empties it until each
// Node reconnects, so describe_node shows reported=false rather than a stale
// Policy.
package policyview

import (
	"sync"
	"time"
)

// OperationRule is a proto-free mirror of relayv1.OperationRule: one
// [[operation]] allow rule from the daemon's loaded Policy file, verbatim.
// AllowedArgs[i] is the permitted-value set at argv position i; an empty
// slice means the Operation is allowed with zero arguments. Display-only —
// see package doc.
type OperationRule struct {
	Name        string
	AllowedArgs [][]string
}

// DenyRule is a proto-free mirror of relayv1.DenyRule: one [[deny]] rule from
// the daemon's loaded Policy file, verbatim. Args[i] is the denied-value set
// at argv position i; an empty slice denies the whole Operation regardless
// of arguments. Display-only — see package doc.
type DenyRule struct {
	Name string
	Args [][]string
}

// Snapshot is a proto-free mirror of relayv1.PolicySnapshot: the
// daemon-reported effective Policy for one Node, at the time it was last
// reported. Display-only (see package doc).
type Snapshot struct {
	RawExecEnabled    bool
	RawAllowPatterns  []string
	RawDenyPatterns   []string
	AllowedOperations []string
	PolicyFingerprint string

	// ReportedAt is when the Relay received this report, on its own clock,
	// stamped inside Set and never taken from the wire, so a compromised Node
	// cannot choose how fresh its Policy looks. A surface renders it as
	// "reported at", never "queried at": the snapshot is captured on
	// (re)connect. Zero for a Snapshot that never went through Set, which a
	// caller renders as not recorded.
	ReportedAt time.Time

	OperationRules []OperationRule
	DenyRules      []DenyRule
}

// cloneArgSets returns a deep copy of a [][]string so no shared backing
// array (outer or inner) escapes the cache.
func cloneArgSets(sets [][]string) [][]string {
	if sets == nil {
		return nil
	}
	out := make([][]string, len(sets))
	for i, s := range sets {
		out[i] = append([]string(nil), s...)
	}
	return out
}

// clone returns a deep copy of s so Set/Get never let a caller mutate cached
// state through a shared slice (registry.copyNode precedent).
func (s Snapshot) clone() Snapshot {
	out := s
	out.RawAllowPatterns = append([]string(nil), s.RawAllowPatterns...)
	out.RawDenyPatterns = append([]string(nil), s.RawDenyPatterns...)
	out.AllowedOperations = append([]string(nil), s.AllowedOperations...)
	if s.OperationRules != nil {
		out.OperationRules = make([]OperationRule, len(s.OperationRules))
		for i, r := range s.OperationRules {
			out.OperationRules[i] = OperationRule{
				Name:        r.Name,
				AllowedArgs: cloneArgSets(r.AllowedArgs),
			}
		}
	}
	if s.DenyRules != nil {
		out.DenyRules = make([]DenyRule, len(s.DenyRules))
		for i, r := range s.DenyRules {
			out.DenyRules[i] = DenyRule{
				Name: r.Name,
				Args: cloneArgSets(r.Args),
			}
		}
	}
	return out
}

// Cache is an in-memory, thread-safe store of the most recently reported
// Snapshot per node_id.
type Cache struct {
	mu  sync.RWMutex
	m   map[string]Snapshot
	now func() time.Time
}

// Option configures a Cache built by New.
type Option func(*Cache)

// WithClock overrides the Cache's clock (production default: time.Now, UTC).
// Mirrors events.WithClock — a test seam for the
// receipt stamp, never a production knob.
func WithClock(now func() time.Time) Option {
	return func(c *Cache) { c.now = now }
}

// New returns an empty Cache.
func New(opts ...Option) *Cache {
	c := &Cache{
		m:   make(map[string]Snapshot),
		now: func() time.Time { return time.Now().UTC() },
	}
	for _, o := range opts {
		o(c)
	}
	return c
}

// Set records the latest Snapshot reported for nodeID, replacing any
// previous value. s is deep-copied on entry so a later mutation by the
// caller cannot reach the cached value.
//
// ReportedAt is stamped here from this Cache's clock, overwriting whatever the
// caller passed (see Snapshot.ReportedAt).
func (c *Cache) Set(nodeID string, s Snapshot) {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := s.clone()
	out.ReportedAt = c.now()
	c.m[nodeID] = out
}

// Get returns a deep copy of the most recently reported Snapshot for
// nodeID, or (Snapshot{}, false) if none has been captured yet — e.g. the
// Node hasn't (re)connected since the Relay last started.
func (c *Cache) Get(nodeID string) (Snapshot, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	s, ok := c.m[nodeID]
	if !ok {
		return Snapshot{}, false
	}
	return s.clone(), true
}
