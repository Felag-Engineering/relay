#!/usr/bin/env bash
# Proves scripts/build-packages.sh and scripts/package-guard.sh, the release's package build and
# guards (DI-24, DI-32, RC-23), for the relay-daemon and Relay packages: two builds of the same
# inputs from different paths, umasks and source mtimes are byte-identical; the payload binary
# is the input binary byte for byte; the guards refuse a different binary, a missing or wrong
# SHA256SUMS line, and a package that declares configuration files; the content guard accepts
# the real packages and refuses, each by the check meant to catch it, a changed maintainer
# script, a setuid or non-root entry, an extra payload file, a changed default Policy, LICENSE
# or catalog, an extra relationship and an added trigger or scriptlet; the build refuses a
# missing SOURCE_DATE_EPOCH, a malformed version and an unknown architecture; and the daemon's
# maintainer scripts, run under a fake root, write nothing through a directory any account but
# root can write, and purge keeps the Policy file beside a Policy fragment.
#
# Builds the pinned nfpm with `go tool` and packages a stand-in binary; touches nothing in this
# working tree. The Relay's maintainer scripts are proved separately, by
# scripts/relay-package-scripts-test.sh. Needs dpkg-deb, rpm, rpm2cpio, cpio and dash: a missing
# one is a recorded skip under `make verify` and a failure anywhere else, the convention for a
# missing tool.
set -uo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
build="$root/scripts/build-packages.sh"
guard="$root/scripts/package-guard.sh"

for t in dpkg-deb rpm rpm2cpio cpio dash go; do
  if ! command -v "$t" >/dev/null 2>&1; then
    if [ -n "${RELAY_VERIFY_SKIPS:-}" ]; then
      echo "verify: SKIPPING test-packages - $t not installed (CI runs it)"
      echo "test-packages ($t not installed)" >> "$RELAY_VERIFY_SKIPS"
      exit 0
    fi
    echo "package-guard-test: $t is required" >&2
    exit 1
  fi
done

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export SOURCE_DATE_EPOCH=1700000000
version="1.2.3-0.dev+gdeadbeef"

pass=0 fail=0
ok() { echo "ok   $1"; pass=$((pass + 1)); }
bad() { echo "FAIL $1"; fail=$((fail + 1)); }
# A failed check prints the command's output, so a failure in CI explains itself.
expect_ok() {
  local name="$1"; shift
  if "$@" >"$work/check.log" 2>&1; then ok "$name"; else bad "$name"; sed 's/^/     | /' "$work/check.log"; fi
}
expect_refused() {
  local name="$1" want="$2"; shift 2
  local rc=0
  "$@" >"$work/check.log" 2>&1 || rc=$?
  if [ "$rc" -eq "$want" ]; then ok "$name"; else bad "$name (exit $rc, want $want)"; sed 's/^/     | /' "$work/check.log"; fi
}
# flip_byte FILE: changes byte 100 of FILE. Writing a fixed value would leave a random file
# unchanged whenever that byte already held it.
flip_byte() {
  local b
  b="$(od -An -tu1 -j100 -N1 "$1" | tr -d ' ')"
  printf "\\$(printf '%03o' $((b ^ 1)))" | dd of="$1" bs=1 seek=100 conv=notrunc status=none
}

# A stand-in for the guarded release binary: arbitrary bytes, which the package must carry as is.
mkdir -p "$work/one" "$work/two/a/b/c"
head -c 65536 /dev/urandom > "$work/one/relay-daemon"
head -c 65536 /dev/urandom > "$work/one/relay"
chmod 0755 "$work/one/relay-daemon" "$work/one/relay"
cp "$work/one/relay-daemon" "$work/two/a/b/c/other-name"
cp "$work/one/relay" "$work/two/a/b/c/other-relay"
touch -d '2001-02-03' "$work/two/a/b/c/other-name" "$work/two/a/b/c/other-relay"

if ! bash "$build" "$version" x86_64 "$work/one/relay-daemon" "$work/out1" --relay "$work/one/relay" >"$work/log1" 2>&1; then
  cat "$work/log1"; bad "first build"; echo "package-guard-test: $pass passed, $fail failed"; exit 1
fi
(umask 077; bash "$build" "$version" x86_64 "$work/two/a/b/c/other-name" "$work/out2" --relay "$work/two/a/b/c/other-relay" >"$work/log2" 2>&1) \
  || { cat "$work/log2"; bad "second build"; }

shopt -s nullglob
pkgs=("$work"/out1/*.deb "$work"/out1/*.rpm)
if [ "${#pkgs[@]}" -eq 4 ]; then ok "four packages built"; else bad "four packages built (got ${#pkgs[@]})"; fi
for p in "${pkgs[@]}"; do
  n="$(basename "$p")"
  if cmp -s "$p" "$work/out2/$n"; then ok "reproducible: $n"; else bad "reproducible: $n"; fi
done

deb="$(echo "$work"/out1/relay-daemon_*_amd64.deb)"
rpmf="$(echo "$work"/out1/relay-daemon-*.x86_64.rpm)"
relay_deb="$(echo "$work"/out1/relay_*_amd64.deb)"
relay_rpm="$(echo "$work"/out1/relay-[0-9]*.x86_64.rpm)"

# DI-24: the payload binary is the input binary, byte for byte.
expect_ok "deb payload equals the input binary" bash "$guard" same "$deb" /usr/bin/relay-daemon "$work/one/relay-daemon"
expect_ok "rpm payload equals the input binary" bash "$guard" same "$rpmf" /usr/bin/relay-daemon "$work/one/relay-daemon"
cp "$work/one/relay-daemon" "$work/tampered"
flip_byte "$work/tampered"
expect_refused "deb payload against a one-byte-different binary is refused" 1 bash "$guard" same "$deb" /usr/bin/relay-daemon "$work/tampered"
expect_refused "rpm payload against a one-byte-different binary is refused" 1 bash "$guard" same "$rpmf" /usr/bin/relay-daemon "$work/tampered"
expect_refused "a member the package lacks is refused" 1 bash "$guard" same "$deb" /usr/bin/not-there "$work/one/relay-daemon"
expect_refused "an rpm member the package lacks is refused" 1 bash "$guard" same "$rpmf" /usr/bin/not-there "$work/one/relay-daemon"

# RC-23: the Relay package's payload binary is the input binary, byte for byte.
expect_ok "relay deb payload equals the input binary" bash "$guard" same "$relay_deb" /usr/bin/relay "$work/one/relay"
expect_ok "relay rpm payload equals the input binary" bash "$guard" same "$relay_rpm" /usr/bin/relay "$work/one/relay"
cp "$work/one/relay" "$work/tampered-relay"
flip_byte "$work/tampered-relay"
expect_refused "relay deb payload against a one-byte-different binary is refused" 1 bash "$guard" same "$relay_deb" /usr/bin/relay "$work/tampered-relay"
expect_refused "relay rpm payload against a one-byte-different binary is refused" 1 bash "$guard" same "$relay_rpm" /usr/bin/relay "$work/tampered-relay"
for p in "$relay_deb" "$relay_rpm"; do
  expect_ok "$(basename "$p"): unit equals the standalone unit" \
    bash "$guard" same "$p" /usr/lib/systemd/system/relay.service "$root/relay/packaging/relay.service"
  expect_ok "$(basename "$p"): example configuration equals the standalone example" \
    bash "$guard" same "$p" /usr/share/relay/relay.toml.example "$root/relay/packaging/relay.toml.example"
done

# DI-32: the packaged unit and environment example are the standalone files.
for p in "$deb" "$rpmf"; do
  expect_ok "$(basename "$p"): unit equals the standalone unit" \
    bash "$guard" same "$p" /usr/lib/systemd/system/relay-daemon.service "$root/daemon/packaging/relay-daemon.service"
  expect_ok "$(basename "$p"): env example equals the standalone example" \
    bash "$guard" same "$p" /usr/share/relay-daemon/relay-daemon.env.example "$root/daemon/packaging/relay-daemon.env.example"
done
expect_ok "daemon deb carries the shipped catalog" \
  bash "$guard" same "$deb" /etc/relay-daemon/templates.d/relay-read/catalog.toml "$root/daemon/packaging/templates.d/relay-read/catalog.toml"
expect_ok "daemon rpm carries the shipped catalog" \
  bash "$guard" same "$rpmf" /etc/relay-daemon/templates.d/relay-read/catalog.toml "$root/daemon/packaging/templates.d/relay-read/catalog.toml"

# Every package listed in a sums file, and a missing or wrong line refused.
(cd "$work/out1" && sha256sum -- *.deb *.rpm > "$work/SUMS")
expect_ok "every package is listed" bash "$guard" listed "$work/SUMS" "${pkgs[@]}"
grep -v relay-daemon_ "$work/SUMS" > "$work/SUMS.missing"
expect_refused "a package missing from the sums file is refused" 1 bash "$guard" listed "$work/SUMS.missing" "${pkgs[@]}"
sed "s/^[0-9a-f]\{8\}/00000000/" "$work/SUMS" > "$work/SUMS.wrong"
expect_refused "a wrong digest is refused" 1 bash "$guard" listed "$work/SUMS.wrong" "$deb"

# No package declares configuration the package manager would preserve (ADR-0033, DI-29).
for p in "${pkgs[@]}"; do
  expect_ok "$(basename "$p") declares no configuration files" bash "$guard" no-config "$p"
done
nfpm="$(GOWORK=off go -C "$root/tools/nfpm" tool -n nfpm)"
mkdir -p "$work/conf"
printf 'x\n' > "$work/conf/f"
cat > "$work/conf/nfpm.yaml" <<EOF
name: conf-fixture
arch: all
version: 1.0.0
maintainer: test
mtime: "2023-11-14T22:13:20Z"
contents:
  - src: $work/conf/f
    dst: /etc/conf-fixture/f
    type: config|noreplace
EOF
(cd "$work/conf" && "$nfpm" package -f nfpm.yaml -p deb -t "$work/conf/" >/dev/null 2>&1 \
  && "$nfpm" package -f nfpm.yaml -p rpm -t "$work/conf/" >/dev/null 2>&1) || bad "config fixture builds"
expect_refused "a deb with conffiles is refused" 1 bash "$guard" no-config "$(echo "$work"/conf/*.deb)"
expect_refused "an rpm with %config is refused" 1 bash "$guard" no-config "$(echo "$work"/conf/*.rpm)"

# Fixed modes and owners, whatever the source files' modes.
check() { local name="$1"; shift; if "$@"; then ok "$name"; else bad "$name"; fi; }
lists() { grep -Eq "$1" <<<"$2"; }
lacks() { ! grep -Eq "$1" <<<"$2"; }
listing="$(dpkg-deb -c "$deb")"
check "deb binary root 0755" lists '^-rwxr-xr-x root/root .* \./usr/bin/relay-daemon$' "$listing"
check "deb unit root 0644" lists '^-rw-r--r-- root/root .* \./usr/lib/systemd/system/relay-daemon.service$' "$listing"
# The shipped catalog is the only file the daemon packages own under /etc, so the live Policy
# and the environment file are never package-owned.
deb_etc_files() { awk '$1 ~ /^-/ && $6 ~ /^\.\/etc\// {print $6}' <<<"$1"; }
rpm_etc_files() { awk '$1 ~ /^-/ && $NF ~ /^\/etc\// {print $NF}' <<<"$1"; }
only_etc_file() { [ "$("$1" "$2")" = "$3" ]; }
catalog_deb=./etc/relay-daemon/templates.d/relay-read/catalog.toml
catalog_rpm=/etc/relay-daemon/templates.d/relay-read/catalog.toml
check "daemon deb's only file under /etc is the catalog" only_etc_file deb_etc_files "$listing" "$catalog_deb"
rlisting="$(rpm -qlvp "$rpmf" 2>/dev/null)"
check "rpm binary root 0755" lists '^-rwxr-xr-x +1 root +root .* /usr/bin/relay-daemon$' "$rlisting"
check "daemon rpm's only file under /etc is the catalog" only_etc_file rpm_etc_files "$rlisting" "$catalog_rpm"
relay_listing="$(dpkg-deb -c "$relay_deb")"
check "relay deb binary root 0755" lists '^-rwxr-xr-x root/root .* \./usr/bin/relay$' "$relay_listing"
check "relay deb owns nothing under /etc or /var" lacks '\./(etc|var)/' "$relay_listing"
relay_rlisting="$(rpm -qlvp "$relay_rpm" 2>/dev/null)"
check "relay rpm binary root 0755" lists '^-rwxr-xr-x +1 root +root .* /usr/bin/relay$' "$relay_rlisting"
check "relay rpm owns nothing under /etc or /var" lacks ' /(etc|var)/' "$relay_rlisting"

# The content guard reads every package with dpkg-deb and rpm, never nfpm, against the
# repository's expected identity, listings, scripts and relationships.
for p in "$deb" "$rpmf"; do
  expect_ok "$(basename "$p"): content as expected" bash "$guard" content "$p" relay-daemon "$version" x86_64
done
for p in "$relay_deb" "$relay_rpm"; do
  expect_ok "$(basename "$p"): content as expected" bash "$guard" content "$p" relay "$version" x86_64
  expect_refused "$(basename "$p") checked as relay-daemon is refused" 1 bash "$guard" content "$p" relay-daemon "$version" x86_64
done
expect_refused "relay-read is not a package the guard knows" 2 bash "$guard" content "$deb" relay-read "$version" x86_64
expect_refused "the retired --catalog flag is a usage error" 2 bash "$build" "$version" x86_64 "$work/one/relay-daemon" "$work/out3" --catalog
expect_refused "a daemon deb checked as the Relay is refused" 1 bash "$guard" content "$deb" relay "$version" x86_64
expect_refused "a daemon rpm checked as the Relay is refused" 1 bash "$guard" content "$rpmf" relay "$version" x86_64
expect_refused "a malformed expected version is a usage error" 2 bash "$guard" content "$deb" relay-daemon '1.2.3"x' x86_64

# Tampered packages: each is built from a copy of the packaging inputs with one thing changed,
# and the real guard, which compares against this repository, must refuse it. A file
# capability cannot be expressed in an nfpm manifest, so it has no tampered case here; the
# payload listing would show it as a changed caps= field, refused like any other difference.
fake="$work/fake"
mkdir -p "$fake/docs/operations" "$fake/daemon" "$fake/relay" "$fake/tools"
cp -r "$root/scripts" "$fake/scripts"
cp -r "$root/daemon/packaging" "$fake/daemon/packaging"
cp -r "$root/relay/packaging" "$fake/relay/packaging"
cp "$root/daemon/policy.default.toml" "$fake/daemon/"
cp "$root/docs/operations/daemon-privilege-posture.md" "$fake/docs/operations/"
cp "$root/LICENSE" "$fake/"
cp -r "$root/tools/nfpm" "$fake/tools/nfpm"

# tampered NAME EDIT...: builds packages from the fake tree after running EDIT in it, then
# restores the tree, and prints the output directory. T_VERSION and T_ARCH override the version
# and architecture built (the guard is still told the real ones); T_RELAY=1 builds the Relay's
# packages too.
tampered() {
  local name="$1"; shift
  local out="$work/t-$name" extra=()
  if [ -n "${T_RELAY:-}" ]; then extra+=(--relay "$work/one/relay"); fi
  rm -rf "$fake.bak"; cp -r "$fake" "$fake.bak"
  (cd "$fake" && "$@") || { bad "tamper $name: edit failed"; return 1; }
  bash "$fake/scripts/build-packages.sh" "${T_VERSION:-$version}" "${T_ARCH:-x86_64}" \
    "$work/one/relay-daemon" "$out" ${extra[@]+"${extra[@]}"} >/dev/null 2>&1 || bad "tamper $name: build failed"
  rm -rf "$fake"; mv "$fake.bak" "$fake"
  printf '%s\n' "$out"
}
# refused_for TEST-NAME REASON PACKAGE GUARD-NAME: the content guard refuses PACKAGE (checked as
# GUARD-NAME at this test's version, x86_64) with exit 1, and its refusal names the check
# expected to catch the tampering, so a case cannot pass by being refused for another reason.
refused_for() {
  local name="$1" reason="$2" pkg="$3" as="${4:-relay-daemon}" rc=0 err
  err="$(bash "$guard" content "$pkg" "$as" "$version" x86_64 2>&1 >/dev/null)" || rc=$?
  if [ "$rc" -eq 1 ] && grep -Eq "REFUSED: .*($reason)" <<<"$err"; then ok "$name"
  else bad "$name (exit $rc: $(grep REFUSED <<<"$err" | head -1))"; fi
}
refuses_both() {
  local what="$1" deb_reason="$2" rpm_reason="$3" out="$4"
  refused_for "deb with $what is refused" "$deb_reason" "$(echo "$out"/relay-daemon*.deb)"
  refused_for "rpm with $what is refused" "$rpm_reason" "$(echo "$out"/relay-daemon*.rpm)"
}
manifest=daemon/packaging/nfpm/relay-daemon.yaml
ident="name, epoch, version and architecture differs"
refuses_both "a changed maintainer script" "postinst differs" "scriptlets and triggers differs" \
  "$(tampered script sh -c 'echo "touch /tmp/x" >> daemon/packaging/scripts/postinst.sh')"
refuses_both "a setuid binary" "payload listing differs" "payload listing differs" \
  "$(tampered setuid sed -i 's/file_info: {mode: 0o755, owner: root, group: root}/file_info: {mode: 0o4755, owner: root, group: root}/' "$manifest")"
refuses_both "an extra payload file" "payload listing differs" "payload listing differs" \
  "$(tampered extra sed -i 's|^contents:|contents:\n  - src: "@SRC@/LICENSE"\n    dst: /usr/bin/extra\n    file_info: {mode: 0o755, owner: root, group: root}|' "$manifest")"
refuses_both "a non-root owner" "payload listing differs" "payload listing differs" \
  "$(tampered owner sed -i '0,/owner: root, group: root/s//owner: nobody, group: root/' "$manifest")"
refuses_both "a changed default Policy" "policy.default.toml differs" "policy.default.toml differs" \
  "$(tampered policy sh -c 'echo "# changed" >> daemon/policy.default.toml')"
refuses_both "a changed LICENSE" "LICENSE differs" "LICENSE differs" \
  "$(tampered license sh -c 'echo "changed" >> LICENSE')"
refuses_both "an extra relationship" "control file differs" "relationships differs" \
  "$(tampered relation sed -i 's|^mtime:|depends:\n  - other-daemon\nmtime:|' "$manifest")"
refuses_both "an injected provides" "control file differs" "relationships differs" \
  "$(tampered provides sed -i 's|^mtime:|provides:\n  - other-daemon\nmtime:|' "$manifest")"
refuses_both "an added trigger or scriptlet" "control archive members differs" "scriptlets and triggers differs" \
  "$(tampered trigger sed -i 's|^deb:|deb:\n  triggers:\n    interest:\n      - /usr/lib/x|; s|^rpm:|rpm:\n  scripts:\n    posttrans: "@SRC@/daemon/packaging/scripts/prerm.sh"|' "$manifest")"

# Identity: everything else is the real daemon's, only the name, epoch, version or architecture
# differs.
refused_for "deb renamed to another package is refused" "control file differs" \
  "$(echo "$(tampered rename sed -i 's/^name: relay-daemon$/name: openssh-server/' "$manifest")"/*.deb)"
refused_for "rpm renamed to another package is refused" "$ident" \
  "$(echo "$work"/t-rename/*.rpm)"
refuses_both "an epoch" "control file differs" "$ident" \
  "$(tampered epoch sed -i 's/^release: "1"$/release: "1"\nepoch: "9"/' "$manifest")"
refuses_both "a bumped version" "control file differs" "$ident" \
  "$(T_VERSION=99.0.0 tampered version true)"
refuses_both "the wrong architecture" "control file differs" "$ident" \
  "$(T_ARCH=aarch64 tampered arch true)"

# The real relay-daemon .deb re-wrapped by hand with another name and an epoch: same payload,
# same scripts, same md5sums; only the control file's identity changed.
rewrap="$work/rewrap"
mkdir -p "$rewrap"
dpkg-deb -R "$deb" "$rewrap/tree"
sed -i -e 's/^Package: .*/Package: openssh-server/' -e 's/^Version: .*/Version: 9:99.0/' "$rewrap/tree/DEBIAN/control"
dpkg-deb --root-owner-group -b "$rewrap/tree" "$rewrap/evil.deb" >/dev/null 2>&1 || bad "rewrap builds"
refused_for "a hand re-wrapped deb with another name and epoch is refused" "control file differs" "$rewrap/evil.deb"

# The shipped catalog rides in the daemon packages: a changed Template and an extra Template file.
refuses_both "a changed Template" "catalog.toml differs" "catalog.toml differs" \
  "$(tampered catalog sh -c 'echo "# changed" >> daemon/packaging/templates.d/relay-read/catalog.toml')"
refuses_both "an extra Template file" "payload listing differs" "payload listing differs" \
  "$(tampered catextra sed -i 's|^contents:|contents:\n  - src: "@SRC@/LICENSE"\n    dst: /etc/relay-daemon/templates.d/relay-read/extra.toml\n    file_info: {mode: 0o644, owner: root, group: root}|' "$manifest")"

# The Relay's packages, the same way. T_RELAY=1 builds them from the tampered tree.
relay_manifest=relay/packaging/nfpm/relay.yaml
refuses_both_relay() {
  local what="$1" deb_reason="$2" rpm_reason="$3" out="$4"
  refused_for "relay deb with $what is refused" "$deb_reason" "$(echo "$out"/relay_*_amd64.deb)" relay
  refused_for "relay rpm with $what is refused" "$rpm_reason" "$(echo "$out"/relay-[0-9]*.x86_64.rpm)" relay
}
refuses_both_relay "a changed maintainer script" "postinst differs" "scriptlets and triggers differs" \
  "$(T_RELAY=1 tampered relayscript sh -c 'echo "touch /tmp/x" >> relay/packaging/scripts/postinst.sh')"
refuses_both_relay "a changed configuration template" "relay.toml.in differs" "relay.toml.in differs" \
  "$(T_RELAY=1 tampered relaytemplate sh -c 'echo "# changed" >> relay/packaging/relay.toml.in')"
refuses_both_relay "a changed configuration guide" "configuration-guide.txt differs" "configuration-guide.txt differs" \
  "$(T_RELAY=1 tampered relayguide sh -c 'echo "changed" >> relay/packaging/configuration-guide.txt')"
refuses_both_relay "a changed sysusers entry" "relay.conf differs" "relay.conf differs" \
  "$(T_RELAY=1 tampered relaysysusers sh -c 'echo "g extra - -" >> relay/packaging/relay.sysusers.conf')"
refuses_both_relay "a changed unit" "relay.service differs" "relay.service differs" \
  "$(T_RELAY=1 tampered relayunit sh -c 'echo "# changed" >> relay/packaging/relay.service')"
refuses_both_relay "a changed example configuration" "relay.toml.example differs" "relay.toml.example differs" \
  "$(T_RELAY=1 tampered relayexample sh -c 'echo "# changed" >> relay/packaging/relay.toml.example')"
refuses_both_relay "a payload file under /etc/relay" "payload listing differs" "payload listing differs" \
  "$(T_RELAY=1 tampered relayextra sed -i 's|^contents:|contents:\n  - src: "@SRC@/LICENSE"\n    dst: /etc/relay/relay.toml\n    file_info: {mode: 0o640, owner: root, group: root}|' "$relay_manifest")"
refuses_both_relay "a setuid binary" "payload listing differs" "payload listing differs" \
  "$(T_RELAY=1 tampered relaysetuid sed -i 's/file_info: {mode: 0o755, owner: root, group: root}/file_info: {mode: 0o4755, owner: root, group: root}/' "$relay_manifest")"
refuses_both_relay "a non-root owner" "payload listing differs" "payload listing differs" \
  "$(T_RELAY=1 tampered relayowner sed -i '0,/owner: root, group: root/s//owner: nobody, group: root/' "$relay_manifest")"
refuses_both_relay "an extra dependency" "control file differs" "relationships differs" \
  "$(T_RELAY=1 tampered relayrelation sed -i 's|^mtime:|depends:\n  - other-daemon\nmtime:|' "$relay_manifest")"

# A fake root for the maintainer scripts, first on PATH when they run. `stat -c %u` reports uid
# 0 for every path the runner owns, or the uid $owners assigns to the path's inode. `chown`
# changes nothing: it logs, per file operand, the inode it would act on (the operand itself
# under -h, its target otherwise) with its flag and owner, so a chown aimed at the wrong file
# shows as the wrong inode. `systemctl` changes nothing and logs its arguments.
fakebin="$work/fakebin" owners="$work/owners" chowns="$work/chowns" systemctls="$work/systemctls"
mkdir -p "$fakebin"
real_stat="$(command -v stat)"
cat > "$fakebin/stat" <<EOF
#!/bin/sh
if [ "\$#" -eq 3 ] && [ "\$1" = -c ] && [ "\$2" = %u ]; then
  ino="\$("$real_stat" -c %i -- "\$3")" || exit 1
  uid="\$(awk -v i="\$ino" '\$1 == i { print \$2 }' "$owners")"
  if [ -z "\$uid" ]; then
    uid="\$("$real_stat" -c %u -- "\$3")" || exit 1
    if [ "\$uid" = "$(id -u)" ]; then uid=0; fi
  fi
  echo "\$uid"
  exit 0
fi
exec "$real_stat" "\$@"
EOF
cat > "$fakebin/chown" <<EOF
#!/bin/sh
follow=-L flag=follow spec=
for a; do
  case "\$a" in
    -h) follow= flag=-h ;;
    -*) ;;
    *) if [ -z "\$spec" ]; then spec="\$a"
       else echo "\$("$real_stat" \$follow -c %i -- "\$a") \$flag \$spec" >> "$chowns"; fi ;;
  esac
done
EOF
printf '#!/bin/sh\necho "$*" >> "%s"\n' "$systemctls" > "$fakebin/systemctl"
chmod 0755 "$fakebin/stat" "$fakebin/chown" "$fakebin/systemctl"
: > "$owners"
in_fake_root() { PATH="$fakebin:$PATH" "$@"; }

# postrm's purge and removal listing, run unprivileged on a copy whose fixed paths are moved
# under a temporary root (and whose systemd probe is off). Only the four path constants and the
# probe are rewritten; every line of logic runs as shipped.
relocated_postrm() {
  local t="$1" copy="$1/postrm.sh"
  sed -e "s|^MARKER_DIR=/var/lib/relay-daemon-package\$|MARKER_DIR=$t/var/lib/relay-daemon-package|" \
      -e "s|^ETC=/etc/relay-daemon\$|ETC=$t/etc/relay-daemon|" \
      -e "s|^STATE=/var/lib/relay-daemon\$|STATE=$t/var/lib/relay-daemon|" \
      -e 's|^systemd_running() { \[ -d /run/systemd/system \]; }$|systemd_running() { false; }|' \
      "$root/daemon/packaging/scripts/postrm.sh" > "$copy"
  [ "$(grep -c "$t" "$copy")" -eq 3 ] && grep -q '^systemd_running() { false; }$' "$copy"
}
purge_fixture() {
  local t="$1"
  rm -rf "$t"; mkdir -p "$t/var/lib/relay-daemon-package" "$t/var/lib/relay-daemon" "$t/operator"
  printf 'created etc\ncreated policy\ncreated policy-dir\ncreated env\ncreated state\n' \
    > "$t/var/lib/relay-daemon-package/marker"
  echo id > "$t/var/lib/relay-daemon/node_id"
  relocated_postrm "$t"
}
pt="$work/postrm"
if purge_fixture "$pt"; then
  mkdir -p "$pt/etc/relay-daemon/policy.d"
  echo p > "$pt/etc/relay-daemon/policy.toml"; echo e > "$pt/etc/relay-daemon/relay-daemon.env"
  in_fake_root sh "$pt/postrm.sh" purge >/dev/null 2>&1
  check "purge deletes what the package created, state included" \
    test ! -e "$pt/etc/relay-daemon" -a ! -e "$pt/var/lib/relay-daemon" -a ! -e "$pt/var/lib/relay-daemon-package"
else bad "postrm relocates for the test"; fi

# DI-50: purge removes the Policy file while the Policy directory is empty, and keeps it, with
# the fragment, while the directory holds one; a reinstall after that keeps the shipped denies.
kept_with_fragment() { cmp -s "$1" "$2" && [ "$(cat "$3")" = frag ]; }
if purge_fixture "$pt"; then
  mkdir -p "$pt/etc/relay-daemon/policy.d"
  echo p > "$pt/etc/relay-daemon/policy.toml"
  in_fake_root sh "$pt/postrm.sh" purge >/dev/null 2>&1
  check "purge with an empty policy.d removes the Policy file" \
    test ! -e "$pt/etc/relay-daemon/policy.toml" -a ! -e "$pt/etc/relay-daemon/policy.d"
else bad "postrm relocates for the test"; fi
if purge_fixture "$pt"; then
  mkdir -p "$pt/etc/relay-daemon/policy.d"
  echo p > "$pt/etc/relay-daemon/policy.toml"; echo e > "$pt/etc/relay-daemon/relay-daemon.env"
  echo frag > "$pt/etc/relay-daemon/policy.d/10-play.toml"
  cp "$pt/etc/relay-daemon/policy.toml" "$pt/policy.before"
  out="$(in_fake_root sh "$pt/postrm.sh" purge 2>&1)"
  check "purge beside a fragment keeps the Policy file unchanged and the fragment" \
    kept_with_fragment "$pt/policy.before" "$pt/etc/relay-daemon/policy.toml" \
      "$pt/etc/relay-daemon/policy.d/10-play.toml"
  check "purge beside a fragment names the Policy file it kept" \
    lists "$pt/etc/relay-daemon/policy.toml kept" "$out"
  check "purge beside a fragment still deletes the env file, state and marker" \
    test ! -e "$pt/etc/relay-daemon/relay-daemon.env" -a ! -e "$pt/var/lib/relay-daemon" \
      -a ! -e "$pt/var/lib/relay-daemon-package"
else bad "postrm relocates for the test"; fi
# DI-50: .rpm removal deletes no configuration and warns that the Policy file goes only with
# its directory.
if purge_fixture "$pt"; then
  mkdir -p "$pt/etc/relay-daemon/policy.d"
  echo p > "$pt/etc/relay-daemon/policy.toml"
  out="$(in_fake_root sh "$pt/postrm.sh" 0 2>&1)"
  check "rpm removal with policy.d present warns and deletes no configuration" \
    lists "only together with" "$out"
  check "rpm removal keeps the Policy file and directory" \
    test -f "$pt/etc/relay-daemon/policy.toml" -a -d "$pt/etc/relay-daemon/policy.d"
else bad "postrm relocates for the test"; fi

# A symlinked /etc/relay-daemon: purge deletes nothing through it, and names it.
if purge_fixture "$pt"; then
  echo p > "$pt/operator/policy.toml"; echo e > "$pt/operator/relay-daemon.env"
  ln -s "$pt/operator" "$pt/etc-link"; mkdir -p "$pt/etc"; mv "$pt/etc-link" "$pt/etc/relay-daemon"
  out="$(in_fake_root sh "$pt/postrm.sh" purge 2>&1)"
  check "purge through a symlinked /etc/relay-daemon deletes nothing there" \
    test -f "$pt/operator/policy.toml" -a -f "$pt/operator/relay-daemon.env"
  check "purge names a symlinked /etc/relay-daemon" lists "$pt/etc/relay-daemon is not a plain directory" "$out"
else bad "postrm relocates for the test"; fi

# /etc/relay-daemon as a regular file: purge neither fails nor deletes it, and names it.
if purge_fixture "$pt"; then
  mkdir -p "$pt/etc"; echo x > "$pt/etc/relay-daemon"
  rc=0; out="$(in_fake_root sh "$pt/postrm.sh" purge 2>&1)" || rc=$?
  check "purge over a non-directory /etc/relay-daemon succeeds and keeps it" test "$rc" -eq 0 -a -f "$pt/etc/relay-daemon"
  check "purge names a non-directory /etc/relay-daemon" lists "not a plain directory" "$out"
else bad "postrm relocates for the test"; fi

# .rpm removal prints what remains, the catalog's Template root included, and deletes nothing.
if purge_fixture "$pt"; then
  mkdir -p "$pt/etc/relay-daemon/policy.d" "$pt/etc/relay-daemon/templates.d"
  echo p > "$pt/etc/relay-daemon/policy.toml"
  out="$(in_fake_root sh "$pt/postrm.sh" 0 2>&1)"
  check "rpm removal names the leftover templates.d" lists "$pt/etc/relay-daemon/templates.d\$" "$out"
  check "rpm removal names the state directory" lists "$pt/var/lib/relay-daemon\$" "$out"
  check "rpm removal deletes no configuration or state" \
    test -f "$pt/etc/relay-daemon/policy.toml" -a -f "$pt/var/lib/relay-daemon/node_id"
else bad "postrm relocates for the test"; fi

# A marker directory another account can write: purge believes no marker there, deletes
# nothing, and leaves the directory.
if purge_fixture "$pt"; then
  mkdir -p "$pt/etc/relay-daemon"; echo p > "$pt/etc/relay-daemon/policy.toml"
  chmod 0757 "$pt/var/lib/relay-daemon-package"
  in_fake_root sh "$pt/postrm.sh" purge >/dev/null 2>&1
  check "purge believes no marker in a world-writable marker directory" \
    test -f "$pt/etc/relay-daemon/policy.toml" -a -f "$pt/var/lib/relay-daemon/node_id" \
      -a -f "$pt/var/lib/relay-daemon-package/marker"
else bad "postrm relocates for the test"; fi

# The three copies of the directory check are one function: a weakened copy fails here even
# where no case below exercises it.
helper_body() { sed -n '/^root_only_dir() {$/,/^}$/p' "$root/daemon/packaging/scripts/$1.sh"; }
check "preinst, postinst and postrm carry the same root_only_dir" \
  test -n "$(helper_body postinst)" -a "$(helper_body preinst)" = "$(helper_body postinst)" \
    -a "$(helper_body postrm)" = "$(helper_body postinst)"

# preinst and postinst, relocated the same way and run by dash under the fake root, postinst
# with systemd reported running so that its systemctl calls reach the fake.
relocated_preinst() {
  local t="$1" copy="$1/preinst.sh"
  sed -e "s|^MARKER_DIR=/var/lib/relay-daemon-package\$|MARKER_DIR=$t/var/lib/relay-daemon-package|" \
      "$root/daemon/packaging/scripts/preinst.sh" > "$copy"
  [ "$(grep -c "$t" "$copy")" -eq 1 ]
}
relocated_postinst() {
  local t="$1" copy="$1/postinst.sh"
  sed -e "s|^MARKER_DIR=/var/lib/relay-daemon-package\$|MARKER_DIR=$t/var/lib/relay-daemon-package|" \
      -e "s|^SHARE=/usr/share/relay-daemon\$|SHARE=$t/usr/share/relay-daemon|" \
      -e "s|^ETC=/etc/relay-daemon\$|ETC=$t/etc/relay-daemon|" \
      -e "s|^STATE=/var/lib/relay-daemon\$|STATE=$t/var/lib/relay-daemon|" \
      -e 's|^systemd_running() { \[ -d /run/systemd/system \]; }$|systemd_running() { true; }|' \
      "$root/daemon/packaging/scripts/postinst.sh" > "$copy"
  [ "$(grep -c "$t" "$copy")" -eq 4 ] && grep -q '^systemd_running() { true; }$' "$copy"
}
# install_fixture T: a first install where nothing existed before, per a root-only marker.
install_fixture() {
  local t="$1"
  rm -rf "$t"; mkdir -p "$t/var/lib/relay-daemon-package" "$t/usr/share/relay-daemon" "$t/etc" "$t/operator"
  chmod 0700 "$t/var/lib/relay-daemon-package"
  printf '# marker\n' > "$t/var/lib/relay-daemon-package/marker"
  cp "$root/daemon/policy.default.toml" "$root/daemon/packaging/relay-daemon.env.example" "$t/usr/share/relay-daemon/"
  : > "$owners"; : > "$chowns"; : > "$systemctls"
  relocated_postinst "$t"
}
run_postinst() { in_fake_root dash "$1/postinst.sh" configure; }
ino() { "$real_stat" -c %i -- "$1"; }
mode_of() { "$real_stat" -c %a -- "$1"; }
it="$work/postinst"

# A first install places the Policy and the environment file, and every chown lands, without
# following a link, on exactly the two inodes it placed.
for pre in absent 0755; do
  if install_fixture "$it"; then
    if [ "$pre" = 0755 ]; then mkdir -m 0755 "$it/etc/relay-daemon"; fi
    rc=0; run_postinst "$it" >/dev/null 2>&1 || rc=$?
    e="$it/etc/relay-daemon"
    check "postinst ($pre /etc/relay-daemon) succeeds" test "$rc" -eq 0
    check "postinst ($pre /etc/relay-daemon) places the Policy 0644 and the env file 0600" \
      test -f "$e/policy.toml" -a "$(mode_of "$e/policy.toml")" = 644 \
        -a -f "$e/relay-daemon.env" -a "$(mode_of "$e/relay-daemon.env")" = 600 -a -d "$e/policy.d"
    want="$(printf '%s -h root:root\n' "$(ino "$e/policy.toml")" "$(ino "$e/relay-daemon.env")" | sort)"
    check "postinst ($pre /etc/relay-daemon) chowns exactly the placed inodes, with -h" \
      test "$(sort "$chowns")" = "$want"
    check "postinst ($pre /etc/relay-daemon) leaves no temporary file" \
      test -z "$(find "$e" -name '.relay-daemon-pkg.*')"
    check "postinst ($pre /etc/relay-daemon) enables the unit through presets" \
      grep -qx 'preset relay-daemon.service' "$systemctls"
  else bad "postinst relocates for the test"; fi
done

# unsafe_etc NAME: postinst wrote nothing under, or through, the prepared /etc/relay-daemon,
# chowned nothing, left the unit disabled, said why, and still succeeded.
unsafe_etc() {
  local name="$1" rc=0 err
  err="$(run_postinst "$it" 2>&1 >/dev/null)" || rc=$?
  check "postinst with $name succeeds" test "$rc" -eq 0
  check "postinst writes nothing through $name" \
    test -z "$(ls -A "$it/operator")" -a -z "$(ls -A "$it/etc/relay-daemon/")"
  check "postinst chowns nothing through $name" test ! -s "$chowns"
  check "postinst leaves the unit disabled with $name" \
    test "$(cat "$systemctls")" = daemon-reload
  check "postinst names $name" lists "$it/etc/relay-daemon is a symlink, not a directory, not owned by root, or writable" "$err"
}
for m in 0775 0757 1777; do
  if install_fixture "$it"; then
    mkdir "$it/etc/relay-daemon"; chmod "$m" "$it/etc/relay-daemon"
    unsafe_etc "a mode $m /etc/relay-daemon"
  else bad "postinst relocates for the test"; fi
done
if install_fixture "$it"; then
  mkdir -m 0755 "$it/etc/relay-daemon"
  echo "$(ino "$it/etc/relay-daemon") 1000" > "$owners"
  unsafe_etc "a non-root-owned /etc/relay-daemon"
else bad "postinst relocates for the test"; fi
if install_fixture "$it"; then
  chmod 0755 "$it/operator"; ln -s "$it/operator" "$it/etc/relay-daemon"
  unsafe_etc "a symlinked /etc/relay-daemon"
else bad "postinst relocates for the test"; fi
# A named ACL write grant raises the mask, which stat shows as the group bits. No setfacl is a
# recorded skip under `make verify` and a failure anywhere else, the convention for a missing
# tool.
if ! command -v setfacl >/dev/null 2>&1; then
  if [ -n "${RELAY_VERIFY_SKIPS:-}" ]; then
    echo "verify: SKIPPING test-packages ACL case - setfacl not installed (CI runs it)"
    echo "test-packages ACL case (setfacl not installed)" >> "$RELAY_VERIFY_SKIPS"
  else bad "postinst ACL case needs setfacl"; fi
elif install_fixture "$it" && mkdir -m 0755 "$it/etc/relay-daemon" \
    && setfacl -m u:65534:rwx "$it/etc/relay-daemon"; then
  unsafe_etc "an ACL write grant on /etc/relay-daemon"
else bad "postinst ACL case: setfacl failed (no ACL support on the work directory?)"; fi

# A marker directory another account can write: postinst neither believes nor appends to the
# marker, so no Policy is placed, while the environment file still is.
if install_fixture "$it"; then
  chmod 0757 "$it/var/lib/relay-daemon-package"
  run_postinst "$it" >/dev/null 2>&1
  check "postinst with a world-writable marker directory places no Policy" test ! -e "$it/etc/relay-daemon/policy.toml"
  check "postinst with a world-writable marker directory appends nothing to the marker" \
    test "$(cat "$it/var/lib/relay-daemon-package/marker")" = "# marker"
  check "postinst with a world-writable marker directory still places the env file" test -f "$it/etc/relay-daemon/relay-daemon.env"
else bad "postinst relocates for the test"; fi

# preinst refuses a marker directory another account can write, and writes nothing into it.
for m in 0775 0757 1777 non-root; do
  rm -rf "$it"; mkdir -p "$it/var/lib/relay-daemon-package"; : > "$owners"
  if [ "$m" = non-root ]; then
    chmod 0700 "$it/var/lib/relay-daemon-package"
    echo "$(ino "$it/var/lib/relay-daemon-package") 1000" > "$owners"
  else chmod "$m" "$it/var/lib/relay-daemon-package"; fi
  if relocated_preinst "$it"; then
    rc=0; in_fake_root dash "$it/preinst.sh" install >/dev/null 2>&1 || rc=$?
    check "preinst refuses a $m marker directory and writes nothing into it" \
      test "$rc" -eq 1 -a -z "$(ls -A "$it/var/lib/relay-daemon-package")"
  else bad "preinst relocates for the test"; fi
done
rm -rf "$it"; mkdir -p "$it/var/lib"; : > "$owners"
if relocated_preinst "$it"; then
  rc=0; in_fake_root dash "$it/preinst.sh" install >/dev/null 2>&1 || rc=$?
  check "preinst writes the marker 0600 into a marker directory it creates 0700" \
    test "$rc" -eq 0 -a "$(mode_of "$it/var/lib/relay-daemon-package")" = 700 \
      -a "$(mode_of "$it/var/lib/relay-daemon-package/marker")" = 600
else bad "preinst relocates for the test"; fi

# DI-50: a reinstall after a purge beside a fragment leaves the shipped Policy file and the
# fragment, because the install places no default beside an existing Policy directory.
if purge_fixture "$pt"; then
  e="$pt/etc/relay-daemon"
  mkdir -p "$e/policy.d" "$pt/usr/share/relay-daemon"
  cp "$root/daemon/policy.default.toml" "$e/policy.toml"
  cp "$root/daemon/policy.default.toml" "$root/daemon/packaging/relay-daemon.env.example" \
    "$pt/usr/share/relay-daemon/"
  echo frag > "$e/policy.d/10-play.toml"
  in_fake_root sh "$pt/postrm.sh" purge >/dev/null 2>&1
  : > "$owners"; : > "$chowns"; : > "$systemctls"
  if relocated_preinst "$pt" && relocated_postinst "$pt"; then
    rc=0
    in_fake_root dash "$pt/preinst.sh" install >/dev/null 2>&1 || rc=$?
    run_postinst "$pt" >/dev/null 2>&1 || rc=$?
    check "a reinstall after a purge beside a fragment keeps the shipped Policy and the fragment" \
      test "$rc" -eq 0
    check "the reinstalled Policy file is still the shipped default beside the fragment" \
      kept_with_fragment "$root/daemon/policy.default.toml" "$e/policy.toml" "$e/policy.d/10-play.toml"
  else bad "preinst and postinst relocate for the test"; fi
else bad "postrm relocates for the test"; fi

# The build refuses what it cannot make reproducible or does not recognise.
expect_refused "no SOURCE_DATE_EPOCH is refused" 2 env -u SOURCE_DATE_EPOCH bash "$build" "$version" x86_64 "$work/one/relay-daemon" "$work/x"
expect_refused "a non-integer SOURCE_DATE_EPOCH is refused" 2 env SOURCE_DATE_EPOCH=yesterday bash "$build" "$version" x86_64 "$work/one/relay-daemon" "$work/x"
expect_refused "a malformed version is refused" 2 bash "$build" '1.2.3"; evil: x' x86_64 "$work/one/relay-daemon" "$work/x"
expect_refused "an unknown architecture is refused" 2 bash "$build" "$version" riscv64 "$work/one/relay-daemon" "$work/x"
expect_refused "a missing Relay binary is refused" 2 bash "$build" "$version" x86_64 "$work/one/relay-daemon" "$work/x" --relay "$work/none"
expect_refused "--relay without a binary is refused" 2 bash "$build" "$version" x86_64 "$work/one/relay-daemon" "$work/x" --relay
expect_refused "an unknown flag is refused" 2 bash "$build" "$version" x86_64 "$work/one/relay-daemon" "$work/x" --nope

echo "package-guard-test: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
