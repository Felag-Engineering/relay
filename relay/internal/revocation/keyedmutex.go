package revocation

import (
	"context"
	"sort"
	"sync"
)

// keyedLock is one entry in a keyedMutex: ch is the lock itself (capacity 1,
// a send acquires it, a receive releases it), and refs counts everyone who
// currently holds OR is waiting for it.
type keyedLock struct {
	ch   chan struct{}
	refs int
}

// keyedMutex is a set of mutexes keyed by an arbitrary string, created on first use and deleted
// once nobody holds or waits for them: keys come from caller-supplied input, so it must not grow
// without bound. refs counts holders plus waiters, both incremented under k.mu before the
// channel is touched, so refs == 0 under k.mu means the entry is safe to delete; unlock also
// checks pointer identity so a stale unlock never deletes a newer entry. ctx is honoured only
// while waiting: once lock returns nil the holder keeps the lock until it unlocks, because it may
// be partway through irreversible work (a token cascade, a Node's record-then-revoke).
type keyedMutex struct {
	mu   sync.Mutex
	keys map[string]*keyedLock
}

// newKeyedMutex creates an empty keyedMutex.
func newKeyedMutex() *keyedMutex {
	return &keyedMutex{keys: make(map[string]*keyedLock)}
}

// lock acquires the mutex for key, blocking until it is free or ctx is done.
// A nil error means the caller now holds the lock and must call the returned
// unlock exactly once to release it; a non-nil error (ctx.Err()) means the
// caller acquired nothing and nothing it guards has happened yet.
func (k *keyedMutex) lock(ctx context.Context, key string) (unlock func(), err error) {
	// Checked before the select: select picks at random among ready cases, so an already-cancelled
	// caller could otherwise acquire an uncontended lock.
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	k.mu.Lock()
	l, ok := k.keys[key]
	if !ok {
		l = &keyedLock{ch: make(chan struct{}, 1)}
		k.keys[key] = l
	}
	l.refs++
	k.mu.Unlock()

	release := func() {
		k.mu.Lock()
		l.refs--
		if l.refs == 0 && k.keys[key] == l {
			delete(k.keys, key)
		}
		k.mu.Unlock()
	}

	select {
	case l.ch <- struct{}{}:
	case <-ctx.Done():
		release()
		return nil, ctx.Err()
	}

	var once sync.Once
	return func() {
		once.Do(func() {
			<-l.ch
			release()
		})
	}, nil
}

// lockAll acquires every key in keys, deduplicated, in ascending order, without a context: once a
// caller holds any of these locks it must run to completion. Deadlock freedom rests on one global
// order in Service: a token lock, then that token's Node locks through lockAll; a single-Node
// revoke takes one Node lock and nothing else; nothing takes a token lock while holding a Node
// lock or holds two token locks. Every multi-key Node acquisition goes through lockAll.
func (k *keyedMutex) lockAll(keys []string) (unlock func()) {
	sorted := make([]string, len(keys))
	copy(sorted, keys)
	sort.Strings(sorted)

	unique := sorted[:0]
	for _, key := range sorted {
		if len(unique) == 0 || key != unique[len(unique)-1] {
			unique = append(unique, key)
		}
	}

	unlocks := make([]func(), 0, len(unique))
	for _, key := range unique {
		// context.Background(): lockAll never waits on a caller's context, see
		// the doc above.
		u, err := k.lock(context.Background(), key)
		if err != nil {
			// Unreachable: context.Background() never errors.
			panic("revocation: keyedMutex.lock with context.Background() returned an error: " + err.Error())
		}
		unlocks = append(unlocks, u)
	}

	var once sync.Once
	return func() {
		once.Do(func() {
			for i := len(unlocks) - 1; i >= 0; i-- {
				unlocks[i]()
			}
		})
	}
}
