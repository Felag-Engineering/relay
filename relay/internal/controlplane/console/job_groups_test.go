package console

import (
	"fmt"
	"testing"

	"github.com/Felag-Engineering/relay/relay/internal/capability"
	"github.com/Felag-Engineering/relay/relay/internal/jobs"
)

// groupFacts is what jobGroups decides about one outcome group, without the
// rows: the disclosure ladder's numbers and the shape of the clusters.
type groupFacts struct {
	Outcome     jobs.Outcome
	Count       int
	Listed      int
	Elided      int
	Sampled     bool
	ShowAllHref string
	RowsError   bool
	Open        bool
	Shared      bool
	// Clusters is each cluster's size, with "*" where it collapsed to one row.
	Clusters string
}

func factsOf(groups []outcomeGroup) []groupFacts {
	out := make([]groupFacts, 0, len(groups))
	for _, g := range groups {
		clusters := ""
		for _, c := range g.Clusters {
			clusters += fmt.Sprintf("%d", c.Count)
			if c.Representative {
				clusters += "*"
			}
			clusters += " "
		}
		out = append(out, groupFacts{
			Outcome: g.Outcome, Count: g.Count, Listed: g.Listed, Elided: g.Elided,
			Sampled: g.Sampled, ShowAllHref: g.ShowAllHref, RowsError: g.RowsError,
			Open: g.Open, Shared: g.SharedRule != "", Clusters: clusters,
		})
	}
	return out
}

// nTasks is n Tasks of one outcome, each from build with a distinct Node.
func nTasks(n int, prefix string, build func(node string) capability.TaskRow) []capability.TaskRow {
	out := make([]capability.TaskRow, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, build(fmt.Sprintf("%s%03d", prefix, i)))
	}
	return out
}

func deniedTask(node, rule string) capability.TaskRow {
	t := mutateTask(node, jobs.OutcomeDeniedByPolicy, "")
	t.Stderr = []byte(rule)
	return t
}

func sentTask(node string, outcome jobs.Outcome, out string) capability.TaskRow {
	t := mutateTask(node, outcome, out)
	t.DispatchedAt = testNow
	return t
}

func groupsOf(t *testing.T, q *fakeQueries, tasks []capability.TaskRow, risk jobs.RiskClass, show string) []groupFacts {
	t.Helper()
	q.tasks = tasks
	groups := jobGroups(t.Context(), jobDeps(q), capability.Principal{}, oneJob(tasks, risk), show, "service.restart")
	for _, g := range groups {
		if g.Label != jobs.OutcomeName(g.Outcome) {
			t.Errorf("group %v is labelled %q, want %q", g.Outcome, g.Label, jobs.OutcomeName(g.Outcome))
		}
		if g.ShowAllCount != jobGroupExpanded {
			t.Errorf("group %q states a ceiling of %d, want %d", g.Label, g.ShowAllCount, jobGroupExpanded)
		}
	}
	return factsOf(groups)
}

func wantGroups(t *testing.T, got, want []groupFacts) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d groups, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("group %d:\n got %+v\nwant %+v", i, got[i], want[i])
		}
	}
}

// mixedJob is a Job past legibleJob with four outcomes, each exercising one
// rung: two denies sharing a rule, a failure group longer than one page, a
// cancelled group split by whether the Task left the Relay, and successes.
func mixedJob() []capability.TaskRow {
	var tasks []capability.TaskRow
	tasks = append(tasks, nTasks(150, "ok", func(n string) capability.TaskRow {
		return sentTask(n, jobs.OutcomeSuccess, "ok")
	})...)
	tasks = append(tasks, nTasks(3, "held", func(n string) capability.TaskRow {
		return mutateTask(n, jobs.OutcomeCancelled, "")
	})...)
	tasks = append(tasks, nTasks(4, "stopped", func(n string) capability.TaskRow {
		return sentTask(n, jobs.OutcomeCancelled, "partial")
	})...)
	tasks = append(tasks, nTasks(30, "bad", func(n string) capability.TaskRow {
		return sentTask(n, jobs.OutcomeFailure, "boom")
	})...)
	tasks = append(tasks, nTasks(2, "no", func(n string) capability.TaskRow {
		return deniedTask(n, "deny service.restart")
	})...)
	return tasks
}

// TestJobGroups_DisclosureLadder pins, per outcome, the group jobGroups builds
// for a Job too large to list: order by interest, a bounded page, the elided
// remainder and the link that lists more.
func TestJobGroups_DisclosureLadder(t *testing.T) {
	got := groupsOf(t, &fakeQueries{}, mixedJob(), jobs.RiskClassMutate, "")
	wantGroups(t, got, []groupFacts{
		{Outcome: jobs.OutcomeDeniedByPolicy, Count: 2, Listed: 2, Open: true, Shared: true, Clusters: "2 "},
		{Outcome: jobs.OutcomeFailure, Count: 30, Listed: 25, Elided: 5, Sampled: true, ShowAllHref: "?show=failure", Open: true, Clusters: "25* "},
		{Outcome: jobs.OutcomeCancelled, Count: 7, Listed: 7, Open: true, Clusters: "4* 3* "},
		{Outcome: jobs.OutcomeSuccess, Count: 150, Elided: 150, Sampled: true, ShowAllHref: "?show=success"},
	})
}

// TestJobGroups_ExpandedGroupOffersNoFurtherLink pins ?show=: the named group
// lists up to jobGroupExpanded and opens, and a group still sampled at that
// ceiling offers no link, since following it would list the same rows.
func TestJobGroups_ExpandedGroupOffersNoFurtherLink(t *testing.T) {
	got := groupsOf(t, &fakeQueries{}, mixedJob(), jobs.RiskClassMutate, "success")
	if g := got[3]; g != (groupFacts{
		Outcome: jobs.OutcomeSuccess, Count: 150, Listed: 100, Elided: 50, Sampled: true, Open: true, Clusters: "100* ",
	}) {
		t.Errorf("the expanded success group: %+v", g)
	}
	if g := got[1]; g.Listed != 25 || g.ShowAllHref != "?show=failure" {
		t.Errorf("expanding success changed the failure group: %+v", g)
	}
}

// TestJobGroups_FailedRowFetchKeepsTheCount pins the degraded group: the exact
// count, no rows, and neither an elision nor a link to re-run the failed read.
func TestJobGroups_FailedRowFetchKeepsTheCount(t *testing.T) {
	got := groupsOf(t, &fakeQueries{tasksErr: errNotFound}, mixedJob(), jobs.RiskClassMutate, "")
	wantGroups(t, got, []groupFacts{
		{Outcome: jobs.OutcomeDeniedByPolicy, Count: 2, RowsError: true, Open: true},
		{Outcome: jobs.OutcomeFailure, Count: 30, RowsError: true, Open: true},
		{Outcome: jobs.OutcomeCancelled, Count: 7, RowsError: true, Open: true},
		// The success group fetched nothing, so nothing failed.
		{Outcome: jobs.OutcomeSuccess, Count: 150, Elided: 150, Sampled: true, ShowAllHref: "?show=success"},
	})
}

// TestJobGroups_SharedRuleNeedsEveryDenyListed pins when the denied group shows
// its rule once: one known rule, more than one deny, and none elided.
func TestJobGroups_SharedRuleNeedsEveryDenyListed(t *testing.T) {
	denies := func(n int, rule func(i int) string) []capability.TaskRow {
		i := 0
		return nTasks(n, "no", func(node string) capability.TaskRow {
			i++
			return deniedTask(node, rule(i))
		})
	}
	same := func(int) string { return "deny service.restart" }
	cases := []struct {
		name  string
		tasks []capability.TaskRow
		want  groupFacts
	}{
		{"a single deny", denies(1, same),
			groupFacts{Count: 1, Listed: 1, Clusters: "1 "}},
		{"two rules", denies(4, func(i int) string { return fmt.Sprintf("rule %d", i%2) }),
			groupFacts{Count: 4, Listed: 4, Clusters: "2 2 "}},
		{"a sampled page", denies(30, same),
			groupFacts{Count: 30, Listed: 25, Elided: 5, Sampled: true, ShowAllHref: "?show=denied_by_policy", Clusters: "25* "}},
		{"no verdict sent", denies(4, func(int) string { return "" }),
			groupFacts{Count: 4, Listed: 4, Clusters: "4 "}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.want.Outcome, tc.want.Open = jobs.OutcomeDeniedByPolicy, true
			wantGroups(t, groupsOf(t, &fakeQueries{}, tc.tasks, jobs.RiskClassMutate, ""), []groupFacts{tc.want})
		})
	}
}

// TestJobGroups_ReadClassNeverCollapses pins that a read-class Job lists every
// row of the cancelled and output groups: it retained nothing to agree on.
func TestJobGroups_ReadClassNeverCollapses(t *testing.T) {
	got := groupsOf(t, &fakeQueries{}, mixedJob()[150:187], jobs.RiskClassRead, "")
	wantGroups(t, got, []groupFacts{
		{Outcome: jobs.OutcomeFailure, Count: 30, Listed: 25, Elided: 5, Sampled: true, ShowAllHref: "?show=failure", Open: true, Clusters: "25 "},
		{Outcome: jobs.OutcomeCancelled, Count: 7, Listed: 7, Open: true, Clusters: "4 3 "},
	})
}
