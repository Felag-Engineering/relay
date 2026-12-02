#!/usr/bin/env bash
# Proves scripts/comment-hygiene.sh: each rule fires on a fixture that breaks it and stays
# quiet on one that does not, at the limits exactly. Hermetic: bash, git and awk in a
# throwaway repository under `mktemp -d`.
#
# NOT `set -e`: every case must run and be reported, not stop at the first failure.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)" || exit 1
GATE="$REPO_ROOT/scripts/comment-hygiene.sh"
WORKDIR="$(mktemp -d)" || { echo "FAIL: mktemp -d failed" >&2; exit 1; }
trap 'case "${WORKDIR:-}" in /*) rm -rf "$WORKDIR" ;; esac' EXIT

fail=0
n=0

comments() { local i; for ((i = 0; i < $1; i++)); do printf '%s// line of prose\n' "${2:-}"; done; }

# fixture <path> <content>: one tracked file in a fresh repository.
fixture() {
  rm -rf "$WORKDIR/repo" && mkdir -p "$WORKDIR/repo/$(dirname "$1")" "$WORKDIR/repo/docs"
  printf '%s' "$2" >"$WORKDIR/repo/$1"
  : >"$WORKDIR/repo/docs/real.md"
  git -C "$WORKDIR/repo" init -q && git -C "$WORKDIR/repo" add -A
}

# expect <name> <want-rc> <grep-pattern-in-output>
expect() {
  local name=$1 want=$2 pattern=$3 out rc
  out=$(cd "$WORKDIR/repo" && bash "$GATE" 2>&1); rc=$?
  n=$((n + 1))
  if [ "$rc" -ne "$want" ]; then
    echo "FAIL: $name: rc=$rc want=$want: $out" >&2; fail=$((fail + 1)); return
  fi
  if ! grep -q -- "$pattern" <<<"$out"; then
    echo "FAIL: $name: output lacks '$pattern': $out" >&2; fail=$((fail + 1))
  fi
}

fixture relay/a.go "package a
$(comments 8)
func F() {}
"
expect "8-line block passes" 0 "ok"

fixture relay/a.go "package a
$(comments 9 '	')
func F() {}
"
expect "9-line block fails" 1 "a.go:2: length: 9 comment lines (limit 8)"

fixture relay/a.go "$(comments 20)
package a
"
expect "20-line package doc passes" 0 "ok"

fixture relay/a.go "$(comments 21)
package a
"
expect "21-line package doc fails" 1 "limit 20"

fixture relay/a_test.go "package a
$(comments 30)
"
expect "test files are not checked" 0 "ok"

fixture daemon/src/m.rs "$(for i in $(seq 20); do echo '//! module doc'; done)
fn f() {}
"
expect "20-line Rust module doc passes" 0 "ok"

fixture daemon/src/m.rs "fn f() {}
#[cfg(test)]
mod tests {
$(comments 30 '    ')
}
"
expect "Rust test module is not checked" 0 "ok"

fixture daemon/src/m.rs "#[cfg(test)]
mod proptests;

$(comments 9)
fn f() {}
"
expect "code after an out-of-line test module is checked" 1 "m.rs:4: length"

fixture daemon/src/m.rs "#[cfg(test)]
#[allow(dead_code)]
fn helper() {
$(comments 30 '    ')
}

$(comments 9)
fn f() {}
"
expect "code after a test item block is checked" 1 "m.rs:36: length"

fixture daemon/src/m.rs "#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    reason = \"fixtures\"
)]
mod tests {
$(comments 30 '    ')
}

#[cfg(test)]
async fn helper<R>(
    r: R,
) {
$(comments 30 '    ')
}
fn f() {}
"
expect "multi-line attribute and signature stay skipped" 0 "ok"

fixture daemon/src/m.rs "/// One line of prose.
///
/// \`\`\`compile_fail
$(for i in $(seq 12); do echo '/// let x = 1;'; done)
/// \`\`\`
pub struct S;
"
expect "a fenced doctest does not count" 0 "ok"

fixture daemon/src/m.rs "#![cfg(test)]
$(comments 30)
"
expect "a file under #![cfg(test)] is not checked" 0 "ok"

fixture relay/a.go "package a

// See issue #123.
func F() {}
"
expect "issue number fails" 1 "issue:"

fixture relay/a.go "package a

// Deprecated: replaced, see #123.
func F() {}
"
expect "Deprecated line is exempt" 0 "ok"

fixture relay/a.go "package a

// The check at line 42 covers this.
func F() {}
"
expect "line reference fails" 1 "line-ref:"

fixture relay/a.go "package a

// docs/real.md and a.go hold the reason; /etc/relay/x.md is a runtime path.
func F() {}
"
expect "tracked and absolute paths pass" 0 "ok"

fixture relay/a.go "package a

// See docs/gone.md and store/registry.go.
func F() {}
"
expect "untracked path fails" 1 "docs/gone.md is not a tracked file"

fixture relay/a.go "package a

// https://example.com/spec.md is a URL, not a path.
func F() {}
"
expect "URL is not a path" 0 "ok"

if [ "$fail" -gt 0 ]; then
  echo "comment-hygiene-test: $fail of $n case(s) FAILED" >&2
  exit 1
fi
echo "comment-hygiene-test: all $n cases passed"
