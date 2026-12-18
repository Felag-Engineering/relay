package mcp

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Felag-Engineering/relay/relay/internal/capability"
)

// The read tools' refusal wording never carries the capability layer's package
// prefix for the cases it maps, and an error it does not map passes through
// as the same value.
func TestNodeIDRefusal(t *testing.T) {
	other := errors.New("read lane unavailable")
	tests := []struct {
		name string
		err  error
		want string
	}{
		{"unknown Node", fmt.Errorf("%w: web-1", capability.ErrNodeNotFound), `node "web-1" not found`},
		{"invalid id", fmt.Errorf("%w: node id", capability.ErrInvalidFilter), "invalid node_id: must be 1-256 bytes"},
		{"unmapped", other, other.Error()},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := nodeIDRefusal(tc.err, "web-1")
			if got.Error() != tc.want {
				t.Errorf("nodeIDRefusal = %q, want %q", got, tc.want)
			}
		})
	}
	if got := nodeIDRefusal(other, "web-1"); !errors.Is(got, other) {
		t.Errorf("unmapped error = %v, want the same value passed through", got)
	}
}

func TestSelectorRefusal(t *testing.T) {
	const bad = "role=web" // no namespace prefix: ParseSelector refuses it
	_, perr := capability.ParseSelector(bad)
	if perr == nil {
		t.Fatalf("ParseSelector(%q) succeeded; the fixture must be an invalid Selector", bad)
	}
	invalid := fmt.Errorf("%w: %w", capability.ErrInvalidFilter, perr)

	got := selectorRefusal(invalid, bad)
	if want := "invalid selector: " + perr.Error(); got.Error() != want {
		t.Errorf("selectorRefusal = %q, want %q", got, want)
	}
	if strings.Contains(got.Error(), capability.ErrInvalidFilter.Error()) {
		t.Errorf("selectorRefusal = %q, carries the lane's own prefix", got)
	}

	// An invalid-filter refusal of a Selector that parses is not reworded.
	if got := selectorRefusal(invalid, "node:role=web"); !errors.Is(got, invalid) || got.Error() != invalid.Error() {
		t.Errorf("valid Selector: got %v, want the lane's error passed through", got)
	}
	other := errors.New("read lane unavailable")
	if got := selectorRefusal(other, bad); !errors.Is(got, other) {
		t.Errorf("unmapped error = %v, want the same value passed through", got)
	}
}
