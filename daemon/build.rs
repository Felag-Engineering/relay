/// Build-stamp variables forwarded from the ambient environment (set by the
/// `Makefile` from `scripts/build-version.sh`) into the crate's compile-time env.
///
/// Forwarding makes them tracked: `option_env!` alone is not, so `src/version.rs`
/// could serve a stale stamp. An unset or empty variable is not forwarded and
/// `src/version.rs` falls back to its `-0.dev` version, so a plain `cargo build`
/// needs no environment.
const BUILD_STAMP_VARS: [&str; 3] = [
    "RELAY_BUILD_VERSION",
    "RELAY_BUILD_COMMIT",
    "RELAY_BUILD_DATE",
];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    for var in BUILD_STAMP_VARS {
        println!("cargo:rerun-if-env-changed={var}");
        match std::env::var(var) {
            Ok(value) if !value.is_empty() => println!("cargo:rustc-env={var}={value}"),
            _ => {}
        }
    }

    Ok(())
}
