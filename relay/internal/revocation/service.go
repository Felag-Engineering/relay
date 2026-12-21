package revocation

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/logctx"

	"github.com/Felag-Engineering/relay/relay/internal/registry"

	"github.com/Felag-Engineering/relay/relay/internal/enroll"
)

// Registry is the fleet Node registry as the revocation Service needs it: to
// list Nodes (for the token cascade) and to persist a Node's revocation so it
// survives a Relay restart. Both *registry.InMemory and the store-backed
// registry satisfy it.
//
// The cascade lists through ListChecked, never List: List cannot report a
// store read failure, so a cascade over it would revoke nothing on an
// unreadable registry and still report success (see ErrCascadeIncomplete).
type Registry interface {
	ListChecked() ([]registry.Node, error)
	SetRevoked(nodeID string, at time.Time) error

	// SetRevokedAll is the cascade's persistence path (revokeAll): one
	// registry write per chunk instead of one per Node. See
	// registry.Repository.SetRevokedAll for the all-or-nothing contract.
	SetRevokedAll(nodeIDs []string, at time.Time) (missing []string, err error)
}

// TokenRevoker marks an Enrollment Token as revoked in the token store.
// *enroll.Service satisfies this interface.
type TokenRevoker interface {
	Revoke(ctx context.Context, id string) error
}

// RevocationRecorder records the trail's entries for a chunk of Nodes the cascade is about to
// revoke. It is all-or-nothing per call: nil means every ID was recorded, an error means none
// was, and the cascade's unrecorded count (threat-model R12) depends on that. nodeIDs is a
// read-only borrow: never modify or retain it. It takes no context because the capability layer
// binds its own detached one, and it is a callback because the Node set is first knowable only
// inside RevokeToken's re-scan. It runs while Service holds the chunk's node locks and the token
// lock, so it must never call back into Service (self-deadlock) and must return in bounded time.
type RevocationRecorder func(nodeIDs []string) error

// cascadeRecordChunk bounds how many Nodes one RevocationRecorder call covers.
//
// It bounds how long one recorder call holds the store's only connection
// (SetMaxOpenConns(1)), so other requests can run between chunks. It bounds
// how long a Node waits between being found and being revoked. And a chunk
// that commits before the cascade's audit budget runs out stays
// committed. It does not bound N: the pass loop below still walks every
// matching Node in the registry, in chunks, however many there are.
const cascadeRecordChunk = 500

// maxCascadeRescans bounds how many times a token cascade re-reads the registry after its
// initial scan, so a cascade makes at most maxCascadeRescans+1 passes.
const maxCascadeRescans = 2

// ErrRecorderRequired is returned by RevokeToken and RevokeNodeRecorded when called with a nil
// recorder, before the token store, the registry, or the Node's lock is touched: a revoke that
// can run unattributed is the bug, so a nil recorder is refused rather than read as "skip
// recording".
var ErrRecorderRequired = errors.New("revocation: a Node revocation requires a recorder; refusing to run an unattributed revoke")

// CascadeShortfall reports how much of a cascade went unrecorded. It wraps
// ErrCascadeNotRecorded, so errors.Is keeps working for callers that only need to know that the
// trail is incomplete. The counts are typed fields so the audit gap an operator sizes
// (threat-model R12) stays assertable in tests.
type CascadeShortfall struct {
	Unrecorded int
	Total      int
}

func (e *CascadeShortfall) Error() string {
	return fmt.Sprintf("revocation: %d of %d cascaded Node revocations were not recorded",
		e.Unrecorded, e.Total)
}

// Unwrap lets errors.Is(err, ErrCascadeNotRecorded) hold, which is what the
// cmd/relay bridge keys on to tell a completed-but-unrecorded cascade from an
// outright failure.
func (e *CascadeShortfall) Unwrap() error { return ErrCascadeNotRecorded }

// ErrCascadeNotRecorded is returned by RevokeToken when every cascaded Node
// was revoked but one or more of their revocation records could not be
// written. See RevokeToken's cascade loop for why the revoke proceeds anyway.
var ErrCascadeNotRecorded = errors.New("revocation: one or more cascaded Node revocations were not recorded")

// ErrCascadeIncomplete is wrapped by the *IncompleteCascade RevokeToken returns when the token
// was revoked but the registry could not be read completely, so Nodes enrolled under it may still
// be trusted. It does not wrap ErrCascadeNotRecorded, which means "every Node was revoked".
// A retry is safe and fixes a transient store fault; a Node whose row stays unreadable must be
// revoked individually by the ID IncompleteCascade names (the single-Node revoke never reads it).
var ErrCascadeIncomplete = errors.New("revocation: the registry could not be read completely; Nodes enrolled under the token may not all be revoked")

// maxNamedUnreadable bounds how many unreadable Node IDs an IncompleteCascade
// carries, so one bad store cannot turn an error string or a log line into
// an unbounded list; UnreadableCount still gives the full number.
const maxNamedUnreadable = 10

// IncompleteCascade reports a cascade that stopped because the registry could
// not be read completely. It wraps ErrCascadeIncomplete and the registry's
// read error, and never ErrCascadeNotRecorded. The counts are typed fields for
// the reason CascadeShortfall's are: they are what an operator acts on, and
// they must stay assertable when an unreadable registry and a recording
// shortfall coincide.
type IncompleteCascade struct {
	// Pass is the 0-based cascade pass whose registry read failed.
	Pass int
	// Revoked and Unrecorded count what the cascade did before it stopped:
	// Nodes revoked, and how many of those went unrecorded.
	Revoked    int
	Unrecorded int
	// UnreadableNodeIDs names at most maxNamedUnreadable of the Nodes the
	// registry listed but could not read; UnreadableCount is how many there
	// were in all. Both are zero when the ID scan itself failed — then no
	// Node can be named, and every Node the token enrolled may still be
	// trusted.
	UnreadableNodeIDs []string
	UnreadableCount   int
	// Err is the registry's read error.
	Err error
}

func (e *IncompleteCascade) Error() string {
	unseen := "every Node enrolled under the token may still be trusted"
	if e.UnreadableCount > 0 {
		unseen = fmt.Sprintf("%d unreadable Node(s) may still be trusted %v", e.UnreadableCount, e.UnreadableNodeIDs)
		if more := e.UnreadableCount - len(e.UnreadableNodeIDs); more > 0 {
			unseen += fmt.Sprintf(" and %d more", more)
		}
	}
	return fmt.Sprintf("revocation: the registry could not be read completely on pass %d "+
		"(%d Nodes revoked, %d unrecorded); %s: %v", e.Pass, e.Revoked, e.Unrecorded, unseen, e.Err)
}

// Unwrap lets errors.Is(err, ErrCascadeIncomplete) hold, and keeps the
// registry's own error reachable.
func (e *IncompleteCascade) Unwrap() []error { return []error{ErrCascadeIncomplete, e.Err} }

// newIncompleteCascade builds the IncompleteCascade for listErr, naming the
// unreadable Nodes when the registry reported them.
func newIncompleteCascade(pass, revoked, unrecorded int, listErr error) *IncompleteCascade {
	ic := &IncompleteCascade{Pass: pass, Revoked: revoked, Unrecorded: unrecorded, Err: listErr}
	var unreadable *registry.UnreadableNodesError
	if errors.As(listErr, &unreadable) {
		ic.UnreadableCount = len(unreadable.NodeIDs)
		ic.UnreadableNodeIDs = append([]string(nil), unreadable.NodeIDs[:min(len(unreadable.NodeIDs), maxNamedUnreadable)]...)
	}
	return ic
}

// Service coordinates the denylist and live-connection teardown for Node and
// Enrollment Token revocation.
type Service struct {
	denylist *Denylist
	conns    *Connections
	reg      Registry
	tokens   TokenRevoker

	// log is where revocations are reported; nil means slog.Default().
	log *slog.Logger

	// tokenLocks and nodeLocks serialise RevokeToken per token id and the
	// decide-record-revoke critical section per Node id: a cascade
	// holds tokenLocks for the whole of one token's cascade and nodeLocks for
	// each chunk it records and revokes, RevokeNodeRecorded holds nodeLocks
	// for the one Node it records and revokes. Keyed, never global, so
	// different tokens and different Nodes still revoke concurrently — see
	// RevokeToken and RevokeNodeRecorded for the lock order (token, then
	// node) and keyedMutex's doc for why that order is deadlock-free.
	tokenLocks *keyedMutex
	nodeLocks  *keyedMutex

	// recorded is the in-process record of which Nodes this cascade has
	// already recorded a revocation for, consulted by RevokeNodeRecorded to
	// avoid writing a second node_revoke record for a Node whose cascade
	// revocation this process already recorded. See recordedSet's doc
	// for why this is not the denylist.
	recorded *recordedSet
}

// NewService creates a Service.
func NewService(d *Denylist, c *Connections, reg Registry, tokens TokenRevoker, opts ...Option) *Service {
	s := &Service{
		denylist:   d,
		conns:      c,
		reg:        reg,
		tokens:     tokens,
		tokenLocks: newKeyedMutex(),
		nodeLocks:  newKeyedMutex(),
		recorded:   newRecordedSet(),
	}
	for _, o := range opts {
		o(s)
	}
	return s
}

// Option configures a Service at construction.
type Option func(*Service)

// WithLogger sets the logger the Service reports revocations to. Without it
// the Service logs through slog.Default().
func WithLogger(l *slog.Logger) Option {
	return func(s *Service) { s.log = l }
}

func (s *Service) logger() *slog.Logger { return logctx.Or(s.log) }

// RevokeNode adds nodeID to the denylist, persists the revocation to the registry, and tears
// down any live Tunnel stream. The registry is the authority and the denylist a derived cache,
// rehydrated at startup, so a revoked Node stays revoked across a restart (ADR-0006). node_id is
// the verified client-cert CN and safe to log.
// It must stay lock-free: revokeChunk and RevokeNodeRecorded call it holding the Node's nodeLocks
// entry, so taking that lock here would self-deadlock. revokeAll is its chunked twin; a change to
// the denylist, persist, teardown order in one should be checked in the other.
func (s *Service) RevokeNode(nodeID string) {
	// Add to the denylist first so the in-process barrier is instant even if the
	// persist below fails — over-denying beats under-denying on this surface.
	s.denylist.Add(nodeID)

	// Persist to the authority. registry.ErrNotFound is expected when the Node
	// has no registry row (e.g. it never connected): the in-memory denylist still
	// holds for this process, so log and continue rather than fail.
	if err := s.reg.SetRevoked(nodeID, time.Now().UTC()); err != nil {
		if errors.Is(err, registry.ErrNotFound) {
			s.logger().Info("node revocation not persisted: no registry row",
				"node_id", nodeID)
		} else {
			s.logger().Warn("persist node revocation failed",
				"node_id", nodeID, "error", err)
		}
	}

	s.conns.Disconnect(nodeID)
	s.logger().Info("node revoked", "node_id", nodeID)
}

// revokeAll is RevokeNode's chunked twin for the token cascade: it denylists every id, persists
// the chunk in one registry transaction, then tears down every live Tunnel. A persist failure is
// logged and never returned, and teardown runs regardless: over-denying beats under-denying.
// SetRevokedAll is all-or-nothing, so on error it falls back to per-Node SetRevoked; otherwise a
// restart, which rehydrates the denylist from the registry, would let the whole chunk back in.
// Hazard: neither dispatch nor Selector resolution filters on the denylist, so until the chunk's
// transaction returns, its live Tunnels can still receive and run a newly dispatched Task.
// ids is not copied: Registry implementations are bound by SetRevokedAll's read-only borrow.
func (s *Service) revokeAll(ids []string) {
	for _, id := range ids {
		s.denylist.Add(id)
	}

	now := time.Now().UTC()
	missing, err := s.reg.SetRevokedAll(ids, now)
	for _, id := range missing {
		s.logger().Info("node revocation not persisted: no registry row",
			"node_id", id)
	}
	if err != nil {
		// The batch is all-or-nothing, so this chunk's ids are the
		// recoverable set — see the fallback below and the doc above.
		s.logger().Warn("persist node revocations failed; falling back to per-Node writes",
			"chunk_size", len(ids), "error", err)
		for _, id := range ids {
			if ferr := s.reg.SetRevoked(id, now); ferr != nil {
				if errors.Is(ferr, registry.ErrNotFound) {
					s.logger().Info("node revocation not persisted: no registry row",
						"node_id", id)
				} else {
					s.logger().Warn("persist node revocation failed",
						"node_id", id, "error", ferr)
				}
			}
		}
	}

	for _, id := range ids {
		s.conns.Disconnect(id)
		s.logger().Info("node revoked", "node_id", id)
	}
}

// RevokeNodeRecorded is the operator-ordered single-Node revoke: it records nodeID's revocation
// through record and then revokes it, holding the Node's lock across both so a token cascade
// cannot write a second node_revoke record for the same Node. A nil record is refused with
// ErrRecorderRequired, and a record failure revokes nothing (record before act, fail closed).
// RevokeNode's persist is best-effort, so a record can exist beside an unpersisted revocation.
// A second record is withheld only when this process already recorded a cascade revocation for
// nodeID (recordedSet); a Node that is merely denylisted still gets one here.
func (s *Service) RevokeNodeRecorded(ctx context.Context, nodeID string, record RevocationRecorder) error {
	if record == nil {
		return ErrRecorderRequired
	}

	unlock, err := s.nodeLocks.lock(ctx, nodeID)
	if err != nil {
		// Nothing has happened yet: the wait was cancelled before the Node
		// was touched.
		return err
	}
	defer unlock()

	if s.recorded.has(nodeID) {
		s.logger().InfoContext(ctx, "node revocation already recorded by this relay; no second record written",
			"node_id", nodeID)
		// RevokeNode is idempotent and re-applied anyway: over-denying beats under-denying.
		s.RevokeNode(nodeID)
		return nil
	}

	if err := record([]string{nodeID}); err != nil {
		return err
	}
	s.RevokeNode(nodeID)
	return nil
}

// RevokeToken revokes the Enrollment Token and cascade-revokes every Node whose provenance names
// tokenID (EN-19, EN-20). Both steps are needed: re-enrollment mints a fresh random node_id, so
// denylisting existing Nodes alone would not stop a leaked token. token_id is not secret.
// record is required and is called once per chunk of at most cascadeRecordChunk Nodes. The token
// lock is held for the whole cascade and taken before anything is touched, so a cancelled wait
// changes nothing; a concurrent call for the same token then re-runs as a no-op. If any pass
// cannot read the whole registry, the Nodes it read are still revoked and RevokeToken returns
// an *IncompleteCascade instead of success.
func (s *Service) RevokeToken(ctx context.Context, tokenID string, record RevocationRecorder) error {
	// A nil recorder is refused before the token store or the token lock is
	// touched, so a nil recorder revokes nothing — see ErrRecorderRequired.
	if record == nil {
		return ErrRecorderRequired
	}

	unlockToken, err := s.tokenLocks.lock(ctx, tokenID)
	if err != nil {
		// Nothing has happened yet: the wait was cancelled before the token
		// was touched.
		return err
	}
	defer unlockToken()

	if err := s.revokeEnrollmentToken(ctx, tokenID); err != nil {
		return err
	}

	// Scan the registry, revoke every matching Node, then re-scan: Validate→Upsert in the enroll
	// handler is not atomic, so a Node can register after the first snapshot. Passes stop once one
	// adds no new Node, or at the cap.
	var total, unrecorded int
	for pass := 0; pass <= maxCascadeRescans; pass++ {
		newThisPass, unrecordedThisPass, listErr := s.cascadePass(tokenID, record)
		total += newThisPass
		unrecorded += unrecordedThisPass
		if listErr != nil {
			ic := newIncompleteCascade(pass, total, unrecorded, listErr)
			s.logger().ErrorContext(ctx, "token revocation cascade incomplete: registry read failed",
				"token_id", tokenID, "pass", pass, "nodes_revoked", total,
				"nodes_unrecorded", unrecorded, "nodes_unreadable", ic.UnreadableCount,
				"unreadable_node_ids", ic.UnreadableNodeIDs, "error", listErr)
			return ic
		}
		// After the initial scan (pass > 0), stop early if this pass found no new
		// nodes: the registry has settled and no further late Upserts are expected.
		if pass > 0 && newThisPass == 0 {
			break
		}
	}
	s.logger().InfoContext(ctx, "token revoked", "token_id", tokenID, "nodes_revoked", total, "nodes_unrecorded", unrecorded)
	if unrecorded > 0 {
		return &CascadeShortfall{Unrecorded: unrecorded, Total: total}
	}
	return nil
}

// revokeEnrollmentToken revokes tokenID in the token store. It is the barrier the cascade rests
// on: once it returns, Enroll's Validate refuses tokenID, so no new node_id can be minted under
// it. An unknown token is logged and is not an error, because Nodes whose provenance names
// tokenID must still be revoked.
func (s *Service) revokeEnrollmentToken(ctx context.Context, tokenID string) error {
	err := s.tokens.Revoke(ctx, tokenID)
	if errors.Is(err, enroll.ErrNotFound) {
		s.logger().InfoContext(ctx, "token not found during revocation, continuing cascade",
			"token_id", tokenID)
		return nil
	}
	return err
}

// cascadePass reads the registry once and revokes, in chunks of at most cascadeRecordChunk, every
// Node enrolled under tokenID that is not yet revoked. It returns how many Nodes it revoked, how
// many of those went unrecorded, and the registry read's error. A failed or partial read never
// passes for a settled registry: the Nodes that were read are still revoked, since over-denying
// beats under-denying, and listErr tells the caller to stop and fail rather than claim completion.
func (s *Service) cascadePass(tokenID string, record RevocationRecorder) (revoked, unrecorded int, listErr error) {
	chunk := make([]string, 0, cascadeRecordChunk)
	pending := make(map[string]struct{}, cascadeRecordChunk)

	// flush records and revokes the accumulated chunk, then resets both
	// chunk and pending to fresh values (never re-sliced to zero length),
	// so that this pass's next chunk gets its own backing array rather
	// than one that might still be aliased by an earlier flush's local
	// variables.
	flush := func() {
		if len(chunk) == 0 {
			return
		}
		n, u := s.revokeChunk(chunk, record, tokenID)
		revoked += n
		unrecorded += u

		chunk = make([]string, 0, cascadeRecordChunk)
		pending = make(map[string]struct{}, cascadeRecordChunk)
	}

	nodes, listErr := s.reg.ListChecked()
	for _, n := range nodes {
		if n.EnrollingTokenID != tokenID {
			continue
		}
		if s.denylist.IsRevoked(n.NodeID) {
			// Already revoked in a prior pass; it gets no second record, so the existing record stays the
			// causative one, and skipping it avoids a redundant Disconnect.
			continue
		}
		if _, ok := pending[n.NodeID]; ok {
			// Already queued in this pass's unflushed chunk; skipping it keeps it to one record.
			continue
		}
		chunk = append(chunk, n.NodeID)
		pending[n.NodeID] = struct{}{}
		if len(chunk) >= cascadeRecordChunk {
			flush()
		}
	}
	flush()
	return revoked, unrecorded, listErr
}

// revokeChunk locks every id in ids, drops the ids something else already revoked, records the
// survivors through record, marks them recorded, and revokes them regardless of a record failure;
// it returns how many were revoked and how many of those went unrecorded. Holding every id's lock
// is what keeps a concurrent RevokeNodeRecorded from writing a duplicate record.
func (s *Service) revokeChunk(ids []string, record RevocationRecorder, tokenID string) (revoked, unrecorded int) {
	unlockNodes := s.nodeLocks.lockAll(ids)
	defer unlockNodes()

	// Re-check under the locks: a concurrent single-Node revoke may have revoked an id while it sat
	// unflushed, and it must not get a second record. The predicate is IsRevoked, not the recorded
	// set, so a Node self-denylisted by enroll.Service with no record is still skipped.
	live := ids[:0]
	for _, id := range ids {
		if !s.denylist.IsRevoked(id) {
			live = append(live, id)
		}
	}
	ids = live
	if len(ids) == 0 {
		return 0, 0
	}

	// Record the chunk before revoking it, but revoke every Node either way, unlike
	// RevokeNodeRecorded: the token is already revoked, and refusing would leave Nodes holding a live
	// Tunnel and a working renewal to save an audit record (threat-model R12). The shortfall is
	// reported through ErrCascadeNotRecorded. A crash after the record commits can leave up to a
	// chunk of records for unrevoked Nodes: an audit overstatement, never an unattributed revoke.
	// record gets a copy of ids, so a recorder that breaks its borrow contract cannot change which
	// Nodes are revoked.
	recordIDs := append([]string(nil), ids...)
	if err := record(recordIDs); err != nil {
		for _, id := range ids {
			s.logger().Error("cascaded node revocation not recorded",
				"node_id", id, "token_id", tokenID, "error", err)
		}
		unrecorded = len(ids)
	} else {
		// Marked before revoking, and only on success, so a RevokeNodeRecorded blocked on one of these
		// locks sees the mark when it acquires it. An unrecorded chunk stays unmarked so the operator
		// route can still supply attribution.
		s.recorded.markAll(ids)
	}
	s.revokeAll(ids)
	return len(ids), unrecorded
}
