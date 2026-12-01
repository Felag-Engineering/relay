// Package version carries the Relay binary's build identity (ADR-0014).
//
// The three variables below are mutable only so the linker can set them:
// `make build` passes `-ldflags -X` values derived by
// scripts/build-version.sh. A build without them (`go build`, `go test`,
// `go run`) keeps the defaults, which are self-describing rather than a
// plausible fake version.
//
// The version scheme is shared with the relay-daemon and documented in
// daemon/src/version.rs and docs/operations/version-stamping.md: a clean,
// exactly-tagged build reports the target version bare ("0.1.0-beta"); every
// other build reports "<core>-0.dev+g<sha>[.dirty]", which sorts below a
// prerelease target.
//
// Only the relay-daemon's version is compared by the minimum-version gate.
// The package depends only on fmt and is injected outward by the composition
// root, never imported by the packages that expose its values.
package version

import "fmt"

// The unstamped defaults. DefaultVersion is valid semver so that it can never
// be mistaken for a real release and never trips a semver parser; it is not,
// and must not be, used as a substitute for the daemon's version.
const (
	DefaultVersion = "0.0.0-unknown"
	DefaultUnknown = "unknown"
)

// Version, Commit, and BuildDate are set at link time by
// `go build -ldflags "-X ..."` (see the Makefile's GO_LDFLAGS). The defaults
// apply to any unstamped build.
var (
	Version   = DefaultVersion
	Commit    = DefaultUnknown
	BuildDate = DefaultUnknown
)

// init restores the defaults if the linker stamped an empty value: `-X
// pkg.Version=` is accepted silently, so a Makefile typo would otherwise ship
// a blank version and drop relay_build_info from /metrics. The relay-daemon's
// `stamp!` macro (daemon/src/version.rs) treats an empty stamp the same way.
func init() {
	Version = orDefault(Version, DefaultVersion)
	Commit = orDefault(Commit, DefaultUnknown)
	BuildDate = orDefault(BuildDate, DefaultUnknown)
}

// orDefault returns fallback when v is empty.
func orDefault(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

// String is the one-line human banner printed by `relay --version` and
// embedded in the startup log line.
func String() string {
	return fmt.Sprintf("relay %s (commit %s, built %s)", Version, Commit, BuildDate)
}
