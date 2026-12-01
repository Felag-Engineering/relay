#!/usr/bin/env bash
# Comment hygiene for shipped code. AGENTS.md "Code comments" is the policy; this enforces the
# parts of it a machine can check:
#
#   issue      no issue or PR number (`#123`): the commit and the PR carry history.
#   length     no comment block over 8 lines, or 20 for a package or module doc (a Go
#              block directly above `package`, a Rust `//!` block). Reasoning that needs
#              more belongs in a spec or an ADR, and the comment cites it. A fenced Rust
#              doc example is a doctest and does not count.
#   line-ref   no `line N` reference: line numbers move with every edit.
#   path       every source or Markdown file a comment names (`store/registry.go`,
#              `GLOSSARY.md`) is a tracked file, matched by its trailing path components.
#              An absolute path is a runtime path and is not checked.
#
# Checked: tracked non-test Go under relay/ (generated *.pb.go excluded), and tracked Rust
# under daemon/ outside tests/, benches/ and fuzz/, less any `#[cfg(test)]` item and any
# file under `#![cfg(test)]`. Exempt from `issue`: `Deprecated:` lines. Test files may cite the issue
# they regress. With file arguments, only those files are checked.
#
# Exit 1 with file:line: rule for each finding; exit 0 when clean.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

files() {
  git ls-files -- 'relay/*.go' | grep -v -e '_test\.go$' -e '\.pb\.go$' || true
  git ls-files -- 'daemon/*.rs' | grep -v -e '/tests/' -e '/benches/' -e '^daemon/fuzz/' || true
}

tracked=$(mktemp)
trap 'rm -f "$tracked"' EXIT
git ls-files >"$tracked"

if [ "$#" -gt 0 ]; then
  targets=("$@")
else
  mapfile -t targets < <(files)
fi
[ "${#targets[@]}" -gt 0 ] || { echo "comment-hygiene: ok"; exit 0; }

findings=$(awk -v maxblock=8 -v maxdoc=20 '
  # Every tracked path and each of its trailing component suffixes resolves a reference.
  FNR == NR {
    known[$0] = 1
    p = $0
    while ((i = index(p, "/")) > 0) { p = substr(p, i + 1); known[p] = 1 }
    next
  }

  function report(file, line, rule, text) { printf "%s:%d: %s: %s\n", file, line, rule, text }

  function flush(nextline,   limit) {
    if (blen == 0) return
    limit = maxblock
    if (bdoc || (FILENAME ~ /\.go$/ && nextline ~ /^package /)) limit = maxdoc
    if (blen > limit) report(bfile, bstart, "length", blen " comment lines (limit " limit ")")
    blen = 0; bdoc = 0
  }

  function checkpaths(c,   t, tok) {
    gsub(/[A-Za-z]+:\/\/[^ \t]*/, "", c)
    gsub(/\.go\//, ".go ", c); gsub(/\.rs\//, ".rs ", c)
    gsub(/\.md\//, ".md ", c); gsub(/\.proto\//, ".proto ", c)
    t = c
    while (match(t, /[A-Za-z0-9_.\/-]*[A-Za-z0-9_]\.(go|rs|md|proto)([^A-Za-z0-9_]|$)/)) {
      tok = substr(t, RSTART, RLENGTH)
      t = substr(t, RSTART + RLENGTH)
      sub(/[^A-Za-z0-9_]$/, "", tok)
      sub(/^(\.\/)+/, "", tok)
      if (tok == "" || tok ~ /^[\/_-]/) continue
      if (!(tok in known)) report(FILENAME, FNR, "path", tok " is not a tracked file")
    }
  }

  FNR == 1 { if (prevfile != "") { flush(""); }; prevfile = FILENAME; skip = 0; pend = 0; inattr = 0; blen = 0; bdoc = 0; fence = 0 }
  skip == 2 { next }
  skip == 1 { if (/^}/) skip = 0; next }
  skip == 3 { if (/^}/ || (/^[^ \t]/ && /;[ \t]*$/)) skip = 0; next }

  # Rust test code is skipped item by item: `#![cfg(test)]` skips the file, a top-level
  # `#[cfg(test)]` skips the item under it, its further attributes included (one-line
  # `mod x;`, or up to its closing `}` at column 0), so an early
  # `#[cfg(test)] mod proptests;` hides nothing after it.
  FILENAME ~ /\.rs$/ && /^#!\[cfg\(test\)\]/ { flush(""); skip = 2; next }
  FILENAME ~ /\.rs$/ && /^#\[cfg\(test\)\]/ { flush(""); pend = 1; next }
  inattr { if (/\][ \t]*$/) inattr = 0; next }
  pend {
    if (/^#\[/) { if (!/\][ \t]*$/) inattr = 1; next }
    pend = 0
    if (/;[ \t]*$/) next
    # A braced item (mod, fn, impl, ...) ends at its `}` in column 0; anything else, such
    # as a multi-line `use`, at its `;`.
    skip = (/^(pub(\([a-z]+\))? )?((async|const|unsafe) )*(mod|fn|impl|struct|enum|trait|union|macro_rules!)[ \t<(!]/ || /\{[ \t]*$/) ? 1 : 3
    next
  }

  {
    line = $0
    i = index(line, "//")
    if (i == 0) { flush(line); next }
    c = substr(line, i)
    full = (substr(line, 1, i - 1) ~ /^[ \t]*$/)

    if (c !~ /Deprecated:/ && c ~ /(^|[^A-Za-z0-9])#[0-9]/) report(FILENAME, FNR, "issue", line)
    if (c ~ /(^|[^A-Za-z0-9])[Ll]ines? [0-9]/) report(FILENAME, FNR, "line-ref", line)
    checkpaths(c)

    if (!full) { flush(line); next }
    if (blen == 0) { bfile = FILENAME; bstart = FNR; bdoc = (c ~ /^\/\/!/); fence = 0 }
    # A fenced Rust doc example is a doctest, not prose: its lines do not count.
    if (c ~ /^\/\/[\/!][ \t]*```/) { fence = !fence; next }
    if (!fence) blen++
  }
  END { flush("") }
' "$tracked" "${targets[@]}")

if [ -n "$findings" ]; then
  printf '%s\n' "$findings"
  n=$(printf '%s\n' "$findings" | wc -l | tr -d ' ')
  echo "comment-hygiene: $n finding(s)." >&2
  echo "comment-hygiene: a comment says what the code cannot, briefly; reasoning that needs a page belongs in a spec or an ADR, which the comment cites (AGENTS.md, \"Code comments\")." >&2
  exit 1
fi
echo "comment-hygiene: ok"
