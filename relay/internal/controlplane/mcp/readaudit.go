package mcp

import (
	"context"
	"fmt"
)

// Read auditing (ADR-0025). `read` means "cannot change Node state", not "safe
// to see": the read tools disclose the fleet's shape, a Node's Policy, and via
// get_job another caller's captured output. A read record is metadata only
// (who, which tool, aimed at what, when), never what came back. The four read
// tools record through the capability read lane (ReadLane, mcp.go); this
// file's ReadAuditor and auditRead serve only an answered retry's Job-bound
// re-attach (tools_execution.go).

// ReadEvent is one non-dispatching read-tool call.
//
// Every field is either the tool or a pointer to what it was aimed at. There
// is deliberately no result field — see the note above.
type ReadEvent struct {
	// Tool is the MCP tool name, e.g. "run_operation". Set by auditRead.
	Tool string

	// JobID is the Job an answered retry re-attached to.
	JobID string
}

// ReadAuditor records a read-tool call. The composition root supplies an
// adapter that resolves the acting Account from ctx and appends to the audit
// trail. It is write-only: the read surface can append its own records and
// read, amend or delete nothing. It takes no Principal, so this package names
// no capability type on its read path (no_dispatch_test.go).
type ReadAuditor interface {
	RecordRead(ctx context.Context, e ReadEvent) error
}

// auditRead records one read-tool call. A non-nil return fails the tool call:
// an unauditable read must not silently happen (ADR-0025), so a Relay that
// cannot write its audit trail stops answering rather than answering
// invisibly. A nil auditor skips the record and logs at debug only.
func auditRead(ctx context.Context, a ReadAuditor, tool string, e ReadEvent) error {
	logPrincipal(ctx, tool)
	if a == nil {
		return nil
	}
	e.Tool = tool
	if err := a.RecordRead(ctx, e); err != nil {
		return fmt.Errorf("mcp: record read audit for %s: %w", tool, err)
	}
	return nil
}
