//! Build identity for the relay-daemon binary (ADR-0014).
//!
//! `Hello.daemon_version` is the sole input to the Relay's minimum-daemon-version
//! gate, the Relay's only lever over upgrades (invariant 14). The Relay orders it
//! with `golang.org/x/mod/semver` (`relay/internal/registry/version.go`), so it must
//! be valid semver and ordered as an operator expects.
//!
//! The semantic version is `Cargo.toml`'s; git supplies identity, never ordering.
//! Only a clean build of the exact `v<version>` tag reports the bare version; every
//! other build reports the numeric core with a `-0.dev` prerelease, which sorts
//! below the release it precedes, prerelease targets included (the fail-closed
//! direction). Any further identifiers must stay after `0.dev`. Dirtiness is never
//! build metadata alone, which semver ignores. The scheme and the alternatives it
//! rules out are in `docs/operations/version-stamping.md`, pinned against the real
//! comparator by `relay/internal/registry/daemon_version_contract_test.go`.
//!
//! `build.rs` forwards the stamp from `scripts/build-version.sh` as a tracked
//! `rustc-env`; nothing here shells out at runtime.

/// Version reported when the build was not stamped — a plain `cargo build`
/// with no `RELAY_BUILD_VERSION` in the environment: the `-0.dev` prerelease of
/// the numeric core, so it orders below its target (`0.1.0-0.dev < 0.1.0-beta`).
/// Built from the MAJOR/MINOR/PATCH pieces so a prerelease suffix is dropped.
const DEV_VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION_MAJOR"),
    ".",
    env!("CARGO_PKG_VERSION_MINOR"),
    ".",
    env!("CARGO_PKG_VERSION_PATCH"),
    "-0.dev"
);

/// Placeholder for the git identity fields of an unstamped build.
const UNKNOWN: &str = "unknown";

/// Reads a build-stamp value injected by `build.rs`, treating an empty value
/// as absent so an accidentally-empty env var can never produce an invalid
/// version string on the wire.
macro_rules! stamp {
    ($name:literal, $fallback:expr) => {
        match option_env!($name) {
            Some(v) if !v.is_empty() => v,
            _ => $fallback,
        }
    };
}

/// The daemon's reported version: the string sent as `Hello.daemon_version`
/// and compared by the Relay's ADR-0014 minimum-version gate.
///
/// Always begins with `Cargo.toml`'s version — see the module docs for the
/// full scheme.
pub fn version() -> &'static str {
    stamp!("RELAY_BUILD_VERSION", DEV_VERSION)
}

/// The git commit this binary was built from, or `"unknown"` when unstamped.
/// Identity only — never compared, never sent as `daemon_version`.
pub fn commit() -> &'static str {
    stamp!("RELAY_BUILD_COMMIT", UNKNOWN)
}

/// The UTC date this binary was built (`YYYY-MM-DD`), or `"unknown"` when
/// unstamped.
pub fn build_date() -> &'static str {
    stamp!("RELAY_BUILD_DATE", UNKNOWN)
}

/// The one-line human banner printed by `relay-daemon --version`.
pub fn banner() -> String {
    format!(
        "relay-daemon {} (commit {}, built {})",
        version(),
        commit(),
        build_date()
    )
}

/// `relay-daemon --version` — a fully offline, synchronous subcommand, the
/// same seam as `policy check` and `dump-operation-schema`: no Config, no
/// identity, no network, and no tracing (it runs before the subscriber is
/// installed, so it prints directly to stdout). Returns the process exit code.
pub fn run() -> i32 {
    println!("{}", banner());
    0
}

#[cfg(test)]
mod tests {
    use super::{banner, build_date, commit, run, version, DEV_VERSION};

    /// The numeric core of the Cargo.toml version: `X.Y.Z` with any
    /// prerelease suffix dropped — what dev builds report ahead of `-0.dev`.
    fn cargo_core() -> String {
        format!(
            "{}.{}.{}",
            env!("CARGO_PKG_VERSION_MAJOR"),
            env!("CARGO_PKG_VERSION_MINOR"),
            env!("CARGO_PKG_VERSION_PATCH")
        )
    }

    /// The dev marker must be `<core>-0.dev`: the numeric core (never the
    /// full, possibly-prerelease target) plus the numeric-first `0.dev`
    /// prerelease. Appending to the full target is exactly the #261 defect —
    /// `0.1.0-beta-dev` sorts ABOVE `0.1.0-beta`.
    #[test]
    fn dev_version_is_the_numeric_dev_prerelease_of_the_cargo_core() {
        assert_eq!(DEV_VERSION, format!("{}-0.dev", cargo_core()));
        let prerelease = DEV_VERSION
            .split_once('-')
            .expect("DEV_VERSION carries a prerelease")
            .1;
        assert!(
            prerelease.starts_with("0."),
            "the dev prerelease {prerelease:?} must LEAD with the numeric identifier `0`, \
             or it stops sorting below alphanumeric prerelease targets (issue #261)"
        );
    }

    /// The load-bearing invariant: whatever the build stamps, the reported
    /// version is either exactly `Cargo.toml`'s version (a release build) or
    /// the `-0.dev` prerelease of its numeric core (any dev build, stamped or
    /// not). This also catches a `Makefile`/`scripts/build-version.sh` stamp
    /// that drifted away from `Cargo.toml` — or away from this scheme.
    #[test]
    fn reported_version_is_the_release_or_its_numeric_dev_prerelease() {
        let base = env!("CARGO_PKG_VERSION");
        let dev = format!("{}-0.dev", cargo_core());
        let v = version();
        assert!(
            v == base || v == dev || v.starts_with(&format!("{dev}+")),
            "reported version {v:?} is neither the Cargo.toml version {base:?} \
             nor the {dev:?} dev prerelease of its numeric core"
        );
    }

    /// Structural semver check on the daemon side. The authoritative check is
    /// the Relay-side `golang.org/x/mod/semver` gate — cross-checked in
    /// `relay/internal/registry/daemon_version_contract_test.go` — but a
    /// malformed stamp should not need a Go test run to surface.
    #[test]
    fn reported_version_is_structurally_semver() {
        // MAJOR.MINOR.PATCH[-prerelease][+build], per semver.org.
        let re = regex::Regex::new(
            r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$",
        )
        .expect("static regex must compile");
        let v = version();
        assert!(re.is_match(v), "reported version {v:?} is not valid semver");
    }

    #[test]
    fn identity_fields_are_never_empty() {
        assert!(!commit().is_empty());
        assert!(!build_date().is_empty());
    }

    #[test]
    fn banner_carries_version_commit_and_date() {
        let b = banner();
        assert!(b.starts_with("relay-daemon "));
        for part in [version(), commit(), build_date()] {
            assert!(b.contains(part), "banner {b:?} is missing {part:?}");
        }
    }

    #[test]
    fn run_exits_zero() {
        assert_eq!(run(), 0);
    }
}
