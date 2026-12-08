package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Felag-Engineering/relay/relay/internal/accounts"
	"github.com/Felag-Engineering/relay/relay/internal/jobs"
	"github.com/Felag-Engineering/relay/relay/internal/registry"
)

// unreadableTime is a stored timestamp no row decoder can parse.
const unreadableTime = "not-a-time"

// timeColumnCase is one row decoder and the timestamp columns it parses, in
// the order it parses them.
type timeColumnCase struct {
	entity          string
	table, idColumn string
	columns         []string
	// seed stores one row and returns its ID.
	seed func(t *testing.T, st *Store) string
	// read decodes the row through the store's own reader.
	read func(st *Store, id string) error
}

func timeColumnCases() []timeColumnCase {
	ctx := context.Background()
	return []timeColumnCase{
		{
			entity: "node", table: "nodes", idColumn: "node_id",
			columns: []string{"last_seen", "revoked_at", "cert_not_after", "enrolled_at",
				"last_renewed_at", "first_connected_at", "clock_skew_measured_at"},
			seed: func(t *testing.T, st *Store) string {
				if _, err := st.Registry().Upsert(registry.Report{NodeID: "node-a"}); err != nil {
					t.Fatalf("upsert: %v", err)
				}
				return "node-a"
			},
			read: func(st *Store, id string) error {
				var declined [nLabelNamespaces]atomic.Int64
				_, _, err := getNode(ctx, st.db, id, &declined)
				return err
			},
		},
		{
			entity: "token", table: "tokens", idColumn: "token_id",
			columns: []string{"expires_at", "created_at"},
			seed: func(t *testing.T, st *Store) string {
				if err := st.Tokens().Create(ctx, sampleToken("tok-1")); err != nil {
					t.Fatalf("create enrollment token: %v", err)
				}
				return "tok-1"
			},
			read: func(st *Store, id string) error {
				_, err := st.Tokens().ByID(ctx, id)
				return err
			},
		},
		{
			entity: "token", table: "api_tokens", idColumn: "id",
			columns: []string{"created_at", "expires_at", "last_used_at", "revoked_at"},
			seed: func(t *testing.T, st *Store) string {
				acct, err := st.Accounts().Create(ctx, machine("gleipnir", accounts.RoleOperator))
				if err != nil {
					t.Fatalf("create account: %v", err)
				}
				tok := accounts.APIToken{
					ID: "api-1", AccountID: acct.ID, Name: "ci", SecretHash: []byte{1},
					CreatedAt: time.Date(2026, 7, 12, 9, 30, 0, 0, time.UTC),
				}
				if err := st.APITokens().CreateToken(ctx, tok); err != nil {
					t.Fatalf("create api token: %v", err)
				}
				return "api-1"
			},
			read: func(st *Store, id string) error {
				_, err := st.APITokens().TokenByID(ctx, id)
				return err
			},
		},
		{
			entity: "account", table: "accounts", idColumn: "id",
			columns: []string{"created_at", "last_seen_at"},
			seed: func(t *testing.T, st *Store) string {
				acct, err := st.Accounts().Create(ctx, machine("gleipnir", accounts.RoleOperator))
				if err != nil {
					t.Fatalf("create account: %v", err)
				}
				return acct.ID
			},
			read: func(st *Store, id string) error {
				_, err := st.Accounts().Get(ctx, id)
				return err
			},
		},
		{
			entity: "task", table: "tasks", idColumn: "task_id",
			columns: []string{"created_at", "dispatched_at", "resolved_at"},
			seed: func(t *testing.T, st *Store) string {
				seedJobAndStage(t, st, "job-1", "stage-1")
				task := jobs.Task{
					ID: "task-1", JobID: "job-1", StageID: "stage-1", NodeID: "node-1",
					Action: testAction(), CreatedAt: time.Now().UTC(),
				}
				if err := st.Tasks().CreateTask(ctx, task); err != nil {
					t.Fatalf("create task: %v", err)
				}
				return "task-1"
			},
			read: func(st *Store, id string) error {
				_, err := st.Tasks().Get(ctx, id)
				return err
			},
		},
	}
}

// corruptTimeColumns overwrites columns of one stored row with unreadableTime.
func corruptTimeColumns(t *testing.T, st *Store, c timeColumnCase, id string, columns ...string) {
	t.Helper()
	sets := make([]string, len(columns))
	args := make([]any, 0, len(columns)+1)
	for i, col := range columns {
		sets[i] = col + " = ?"
		args = append(args, unreadableTime)
	}
	args = append(args, id)
	// Table and column names are this file's fixed literals.
	stmt := fmt.Sprintf(`UPDATE %s SET %s WHERE %s = ?`, c.table, strings.Join(sets, ", "), c.idColumn)
	res, err := st.db.Exec(stmt, args...)
	if err != nil {
		t.Fatalf("corrupt %v: %v", columns, err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("corrupt %v: %d rows affected, want 1", columns, n)
	}
}

// assertNamesColumn asserts err is the store's report of one unreadable
// timestamp: it names column and the row, and wraps the parse failure.
func assertNamesColumn(t *testing.T, err error, c timeColumnCase, id, column string) {
	t.Helper()
	if err == nil {
		t.Fatalf("read succeeded over an unreadable %s", column)
	}
	var parseErr *time.ParseError
	if !errors.As(err, &parseErr) {
		t.Fatalf("error = %v, want one wrapping *time.ParseError", err)
	}
	want := fmt.Sprintf("parse %s for %s %q: %s", column, c.entity, id, parseErr.Error())
	if err.Error() != want {
		t.Errorf("error = %q\n want %q", err.Error(), want)
	}
}

// TestRowDecoders_UnreadableTimestampNamesItsColumn pins what each row
// decoder reports when a stored timestamp does not parse: the column and the
// row, and never a zero time standing in for the value.
func TestRowDecoders_UnreadableTimestampNamesItsColumn(t *testing.T) {
	for _, c := range timeColumnCases() {
		for _, column := range c.columns {
			t.Run(c.table+"/"+column, func(t *testing.T) {
				st, _ := openTestStore(t)
				id := c.seed(t, st)
				if err := c.read(st, id); err != nil {
					t.Fatalf("read before corruption: %v", err)
				}
				corruptTimeColumns(t, st, c, id, column)
				assertNamesColumn(t, c.read(st, id), c, id, column)
			})
		}
	}
}

// TestRowDecoders_FirstUnreadableTimestampIsTheOneReported pins the order:
// with every timestamp of a row unreadable, the decoder reports the first one
// it parses.
func TestRowDecoders_FirstUnreadableTimestampIsTheOneReported(t *testing.T) {
	for _, c := range timeColumnCases() {
		t.Run(c.table, func(t *testing.T) {
			st, _ := openTestStore(t)
			id := c.seed(t, st)
			corruptTimeColumns(t, st, c, id, c.columns...)
			assertNamesColumn(t, c.read(st, id), c, id, c.columns[0])
		})
	}
}

// TestGetNode_UnreadableTimestampStillCountsDeclinedLabels pins that the Label
// read, and its declined count, happens before any timestamp is parsed.
func TestGetNode_UnreadableTimestampStillCountsDeclinedLabels(t *testing.T) {
	st, _ := openTestStore(t)
	if _, err := st.Registry().Upsert(registry.Report{NodeID: "node-a"}); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	for _, ns := range []labelNamespace{nsNode, nsRelay, nsTag} {
		// A key with a space is one no namespace's read filter serves.
		stmt := fmt.Sprintf(`INSERT INTO %s (node_id, key, value) VALUES ('node-a', 'bad key', 'v')`, ns.table())
		if _, err := st.db.Exec(stmt); err != nil {
			t.Fatalf("insert malformed %s row: %v", ns.table(), err)
		}
	}
	if _, err := st.db.Exec(`UPDATE nodes SET last_seen = ? WHERE node_id = 'node-a'`, unreadableTime); err != nil {
		t.Fatalf("corrupt last_seen: %v", err)
	}

	var declined [nLabelNamespaces]atomic.Int64
	_, _, err := getNode(context.Background(), st.db, "node-a", &declined)
	if err == nil {
		t.Fatal("getNode succeeded over an unreadable last_seen")
	}
	for _, ns := range []labelNamespace{nsNode, nsRelay, nsTag} {
		if got := declined[ns].Load(); got != 1 {
			t.Errorf("declined[%s] = %d, want 1", ns.table(), got)
		}
	}
}

// TestTimeColumns_KeepsTheFirstFailure covers the parser the row decoders
// share: readable values parse, NULL and empty are the zero time, and only the
// first failure is kept.
func TestTimeColumns_KeepsTheFirstFailure(t *testing.T) {
	at := time.Date(2026, 7, 12, 9, 30, 0, 7, time.UTC)
	stored := at.Format(timeLayout)

	times := timeColumns{entity: "node", id: "node-a"}
	if got := times.text("last_seen", stored); !got.Equal(at) {
		t.Errorf("text = %v, want %v", got, at)
	}
	if got := times.nullable("revoked_at", sql.NullString{String: stored, Valid: true}); !got.Equal(at) {
		t.Errorf("nullable = %v, want %v", got, at)
	}
	if got := times.nullable("enrolled_at", sql.NullString{}); !got.IsZero() {
		t.Errorf("nullable(NULL) = %v, want the zero time", got)
	}
	if got := times.text("first_connected_at", ""); !got.IsZero() {
		t.Errorf(`text("") = %v, want the zero time`, got)
	}
	if times.err != nil {
		t.Fatalf("err = %v after readable values, want nil", times.err)
	}

	if got := times.text("cert_not_after", unreadableTime); !got.IsZero() {
		t.Errorf("text(unreadable) = %v, want the zero time", got)
	}
	times.nullable("last_renewed_at", sql.NullString{String: unreadableTime, Valid: true})
	if times.err == nil || !strings.HasPrefix(times.err.Error(), `parse cert_not_after for node "node-a": `) {
		t.Errorf("err = %v, want the first failure, on cert_not_after", times.err)
	}
}
