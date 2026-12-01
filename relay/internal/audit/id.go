package audit

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"sync"
	"time"
)

// NewID mints a Record.ID: "audit-", 16 lowercase hex digits of the mint time
// in Unix nanoseconds, and 16 of crypto/rand: 38 characters, one shape with
// every older id. Ids sort lexicographically in mint order until the year
// 2262, where UnixNano overflows and the clamp in monotonicNanos.next takes
// over. They are strictly increasing within one process even if the clock
// stalls or steps back, and make no claim across processes. The time is the
// generator's clock, not the Record's Timestamp: a dispatch fan-out shares one
// Timestamp, and the tie-break would fall back to the random suffix.
func NewID() (string, error) {
	return defaultGen()
}

// defaultGen is NewID's generator: the production clock and crypto/rand.
var defaultGen = NewIDGen("audit-", time.Now, rand.Reader)

// NewIDGen returns a generator with NewID's properties and the clock and
// entropy injectable for tests; each generator keeps its own high water mark.
// 64 bits of entropy suffice: within a process the time prefix is strictly
// increasing, the Relay is its database's single writer, audit_id is no lookup
// key or bearer value, and a collision fails loudly on the PRIMARY KEY. A
// failed entropy read returns an error and an empty id, never a partial one.
func NewIDGen(prefix string, now func() time.Time, entropy io.Reader) func() (string, error) {
	var mono monotonicNanos
	return func() (string, error) {
		suffix := make([]byte, 8)
		if _, err := io.ReadFull(entropy, suffix); err != nil {
			return "", fmt.Errorf("audit: generate record id: %w", err)
		}
		return fmt.Sprintf("%s%016x%s", prefix, mono.next(now()), hex.EncodeToString(suffix)), nil
	}
}

// monotonicNanos turns a clock that may stand still or step backwards into a
// strictly increasing sequence of non-negative Unix-nanosecond values.
type monotonicNanos struct {
	mu   sync.Mutex
	last int64
}

// next returns the strictly-increasing, non-negative nanosecond value for a
// clock reading of now.
func (m *monotonicNanos) next(now time.Time) int64 {
	n := now.UnixNano()

	// The floor: n is never negative past this point. %x on a signed integer
	// prints sign-magnitude ("-000000000000001"), which sorts below every real id
	// and breaks the 32-hex shape; a pre-epoch or post-2262 clock reaches it. The
	// bump below also floors n today, but the floor is the property;
	// TestNewIDGen_ClampsAPreEpochClock asserts it.
	if n < 0 {
		n = 0
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if n <= m.last {
		n = m.last + 1
	}
	m.last = n
	return n
}
