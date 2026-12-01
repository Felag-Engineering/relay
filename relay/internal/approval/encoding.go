package approval

import (
	"fmt"
	"io"
)

// The preimage encoding behind HashPlan. Its output is stored in
// approval_requests.plan_hash, so changing it re-points every stored hash;
// TestEncodingFormatIsPinned guards that. Field names are always literals,
// never caller bytes; every value is length-prefixed (writeField) and every
// repeated block is preceded by its count (writeCount), so a preimage decodes
// one way and distinct tuples never share one. The field sequence is each hash
// function's own; HashPlan must never write the stored kind=5:grant value
// (TestPlanHashNeverWritesTheGrantKind).

// writeField writes one variable-length field as "name=<byte length>:<bytes>\n".
func writeField(h io.Writer, field, value string) {
	fmt.Fprintf(h, "%s=%d:%s\n", field, len(value), value)
}

// writeCount writes one framing count as "name=<n>\n".
func writeCount(h io.Writer, field string, n int) {
	fmt.Fprintf(h, "%s=%d\n", field, n)
}
