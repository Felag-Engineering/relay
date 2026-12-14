package store

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/audit"
	"github.com/Felag-Engineering/relay/relay/internal/jobs"
)

// fullAuditRecord is a Record with every field set to a distinct non-zero
// value, so a column either lane drops or crosses reads back wrong.
func fullAuditRecord(t *testing.T) audit.Record {
	t.Helper()
	rec := audit.Record{
		ID:        "full-1",
		Timestamp: time.Date(2026, 11, 30, 8, 15, 42, 0, time.UTC),
		Kind:      audit.KindDispatch,
		Principal: "ana:operator",
		Attribution: audit.Attribution{
			Verified: audit.Verified{
				AccountID: "acct-1", AccountName: "ana", Role: "operator",
				TokenID: "tok-1", Method: "api_token", Source: "control_api",
			},
			Asserted: audit.Asserted{
				OnBehalfOf: "ticket-7", Traceparent: "00-trace-01",
				SessionRef: "session-9", ChangeRef: "change-3",
			},
		},
		Selector:        "tag:env=prod",
		JobID:           "job-1",
		NodeID:          "node-1",
		ActionKind:      "operation",
		OperationName:   "service.restart",
		Args:            map[string]string{"unit": "nginx.service"},
		RawExecArgv:     []string{"/usr/bin/true", "--flag"},
		Outcome:         jobs.OutcomeDeniedByPolicy,
		Reason:          "denied by Policy",
		Stdout:          []byte("out"),
		Stderr:          []byte("err"),
		Truncated:       true,
		ApprovalID:      "appr-1",
		GrantID:         "grant-1",
		ApprovalAnswer:  audit.ApprovalAnswerApproved,
		DecisionChannel: "out_of_band",
		PlanHash:        "hash-1",
		PolicyRule:      jobs.PolicyRuleRef{Pass: "deny", RuleSection: "operations", RuleIndex: 3, RuleLine: 41},
	}
	requireNoZeroField(t, reflect.ValueOf(rec), "audit.Record")
	return rec
}

// requireNoZeroField fails when any field of v, at any depth, is zero: a field
// added to the Record without a value here would otherwise go unpinned.
func requireNoZeroField(t *testing.T, v reflect.Value, path string) {
	t.Helper()
	if v.Kind() == reflect.Struct && v.Type() != reflect.TypeOf(time.Time{}) {
		for i := range v.NumField() {
			requireNoZeroField(t, v.Field(i), path+"."+v.Type().Field(i).Name)
		}
		return
	}
	if v.IsZero() {
		t.Fatalf("%s is zero: give it a value so its column is pinned", path)
	}
}

// TestAuditScan_EveryColumnReadsBackOnBothLanes pins what the trail read and
// the query lane decode from one stored row: the whole Record on the first,
// and on the second every field audit.Row carries, equal to the Record's.
func TestAuditScan_EveryColumnReadsBackOnBothLanes(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	want := fullAuditRecord(t)
	if err := st.Audit().Append(ctx, want); err != nil {
		t.Fatalf("Append: %v", err)
	}

	recs, err := st.Audit().List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(recs) != 1 || !reflect.DeepEqual(recs[0], want) {
		t.Fatalf("List = %+v\nwant  %+v", recs, want)
	}

	page, err := st.AuditQueries().Query(ctx, audit.Query{}, 0, "")
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(page.Rows) != 1 {
		t.Fatalf("Query returned %d rows, want 1", len(page.Rows))
	}
	row, record := reflect.ValueOf(page.Rows[0]), reflect.ValueOf(want)
	for i := range row.NumField() {
		name := row.Type().Field(i).Name
		if got, want := row.Field(i).Interface(), record.FieldByName(name).Interface(); !reflect.DeepEqual(got, want) {
			t.Errorf("Query row %s = %#v, want the Record's %#v", name, got, want)
		}
	}
}

// TestAuditScan_UndecodableRowIsRefusedOnBothLanes pins the failure path: a
// stored row whose ts, args or raw_exec_argv does not decode fails the read on
// each lane with the record's ID and the cause in the error, never a
// half-decoded row.
func TestAuditScan_UndecodableRowIsRefusedOnBothLanes(t *testing.T) {
	cases := []struct {
		name, column, value, wantErr string
	}{
		{"timestamp", "ts", "not a time", `parse ts for audit record "full-1"`},
		{"args", "args", "not json", "decode string map"},
		{"raw exec argv", "raw_exec_argv", "not json", "decode string slice"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, _ := openTestStore(t)
			ctx := context.Background()
			if err := st.Audit().Append(ctx, fullAuditRecord(t)); err != nil {
				t.Fatalf("Append: %v", err)
			}
			withoutAppendOnlyTriggers(t, st.db, func() {
				execRaw(t, st.db, `UPDATE audit SET `+tc.column+` = ? WHERE audit_id = 'full-1'`, tc.value)
			})

			recs, err := st.Audit().List(ctx)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) || !strings.Contains(err.Error(), `"full-1"`) {
				t.Errorf("List error = %v, want one naming the record and containing %q", err, tc.wantErr)
			}
			if len(recs) != 0 {
				t.Errorf("List returned %d records beside its error, want none", len(recs))
			}

			page, err := st.AuditQueries().Query(ctx, audit.Query{}, 0, "")
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) || !strings.Contains(err.Error(), `"full-1"`) {
				t.Errorf("Query error = %v, want one naming the record and containing %q", err, tc.wantErr)
			}
			if len(page.Rows) != 0 {
				t.Errorf("Query returned %d rows beside its error, want none", len(page.Rows))
			}
		})
	}
}
