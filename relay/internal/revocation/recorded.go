package revocation

import "sync"

// recordedSet tracks the Node ids for which this process has written a node_revoke record through
// a RevocationRecorder that returned nil; revokeChunk sets it, RevokeNodeRecorded reads it.
// It is not the denylist: a Node can be denylisted with no record (enroll's self-denylist of a
// just-minted identity, a cascade chunk whose record failed, startup rehydration), and the
// operator's single-Node revoke must then still write one rather than leave a revocation with no
// attribution. It is in-process only and empty after a restart: a race-window dedup, not a
// durable oracle, since this package cannot read the trail. It grows like the Denylist beside it.
type recordedSet struct {
	mu  sync.Mutex
	ids map[string]struct{}
}

// newRecordedSet creates an empty recordedSet.
func newRecordedSet() *recordedSet {
	return &recordedSet{ids: make(map[string]struct{})}
}

// markAll records every id in ids as having a record this process wrote.
// Callers must only call this after a RevocationRecorder call covering ids
// has returned nil.
func (r *recordedSet) markAll(ids []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, id := range ids {
		r.ids[id] = struct{}{}
	}
}

// has reports whether id was previously marked.
//
// Callers hold the Node's nodeLocks entry; the mutex only guards the shared map.
func (r *recordedSet) has(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.ids[id]
	return ok
}
