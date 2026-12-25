//! What `policy check` prints, whole: the lines, their order and the exit code
//! an IaC pipeline reads. The rules behind each finding are proved where they
//! live; this file proves how the command puts them together.

// Spawning the compiled binary is the point; clippy.toml's spawn ban is for the
// daemon's own code.
#![allow(clippy::disallowed_methods)]

mod common;

use common::TempDir;
use std::process::Command;

/// An exact allow and an exact deny: no lint finding.
const CLEAN: &str = "\
[[operation]]
name = \"service.restart\"
allowed_args = [[\"nginx\"]]

[[deny]]
name = \"service.restart\"
args = [[\"sshd\"]]
";
/// A deny that can never fire: one warning.
const NOOP_DENY: &str = "\
[[deny]]
name = \"service.restart\"
args = [[\"*\"]]
";
/// Allows writing the packaged Policy file: a self-reference finding.
const WRITES_POLICY: &str = "\
[raw_exec]
allow = ['^/usr/bin/tee /etc/relay-daemon/policy\\.toml$']
";
const BROKEN: &str = "[[operation]\n";
const EMPTY_TEMPLATE_FILE: &str = "";
const BAD_TEMPLATE_FILE: &str = "[[templates]]\n";

/// A relative path and its contents. A path ending in `/` is an empty directory.
type File<'a> = (&'a str, &'a str);

/// A config directory holding `files`.
fn tree(files: &[File]) -> TempDir {
    let root = TempDir::new("policy-check-output");
    std::fs::create_dir_all(root.path()).expect("create the scratch directory");
    for (rel, contents) in files {
        let path = root.path().join(rel);
        if rel.ends_with('/') {
            std::fs::create_dir_all(&path).expect("create a directory");
            continue;
        }
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("create the parent");
        std::fs::write(&path, contents).expect("write a file");
    }
    root
}

/// `policy check` with `args`, where `$DIR` stands for `root` in the arguments
/// and in the returned (exit code, stdout, stderr).
fn check(root: &TempDir, args: &[&str]) -> (i32, String, String) {
    let dir = root.path().to_str().expect("a UTF-8 temp path");
    let out = Command::new(env!("CARGO_BIN_EXE_relay-daemon"))
        .env_clear()
        .args(["policy", "check"])
        .args(args.iter().map(|a| a.replace("$DIR", dir)))
        .output()
        .expect("spawn relay-daemon policy check");
    let text = |bytes: Vec<u8>| {
        String::from_utf8(bytes)
            .expect("UTF-8 output")
            .replace(dir, "$DIR")
    };
    (
        out.status.code().expect("an exit code"),
        text(out.stdout),
        text(out.stderr),
    )
}

fn fingerprint_line(policy: &str) -> String {
    let policy = relay_policy::from_toml_str(policy).expect("a valid Policy");
    format!("fingerprint: {}\n", policy.fingerprint())
}

#[test]
fn an_input_that_cannot_be_read_prints_only_its_errors() {
    let root = tree(&[
        ("policy.toml", CLEAN),
        ("empty/", ""),
        ("mixed/10-ok.toml", CLEAN),
        ("mixed/nested/", ""),
    ]);
    std::os::unix::fs::symlink("policy.toml", root.path().join("link.toml")).expect("symlink");

    let cases: &[(&[&str], &str)] = &[
        (
            &["$DIR/absent.toml"],
            "error: failed to read \"$DIR/absent.toml\": No such file or directory (os error 2)\n",
        ),
        (
            &["$DIR/link.toml", "--policy-dir", "$DIR/mixed"],
            "error: \"$DIR/link.toml\": policy file path is a symlink; refusing to follow (fail closed); the daemon runs deny-all on it\n",
        ),
        (
            &["$DIR/absent.toml", "--policy-dir", "$DIR/empty"],
            "error: \"$DIR/absent.toml\" does not exist and \"$DIR/empty\" holds no Policy fragment: the daemon runs deny-all with neither\n",
        ),
        (
            &["$DIR/absent.toml", "--policy-dir", "$DIR/mixed"],
            "error: \"nested\": is not a regular file; the daemon refuses to start on one\n",
        ),
    ];
    for (args, want) in cases {
        assert_eq!(
            check(&root, args),
            (1, String::new(), want.to_string()),
            "{args:?}"
        );
    }
}

/// The warnings about what was not checked come first, then the Policy's
/// findings, the Template files' and the self-reference lint's.
#[test]
fn findings_print_in_a_fixed_order_and_strict_adds_one_line() {
    let policy = format!("{NOOP_DENY}{WRITES_POLICY}");
    let root = tree(&[
        ("policy.toml", &policy),
        ("policy.d/10.toml", CLEAN),
        ("templates.d/empty.toml", EMPTY_TEMPLATE_FILE),
    ]);
    let args = ["$DIR/policy.toml", "--templates", "$DIR/templates.d"];

    let (code, stdout, stderr) = check(&root, &args);
    assert_eq!((code, stdout), (0, fingerprint_line(&policy)), "{stderr}");
    let lines: Vec<&str> = stderr.lines().collect();
    let starts = [
        "warning: \"$DIR/policy.d\" is populated, but --policy-dir was not given: ",
        "warning: [[deny]] #0 (name=\"service.restart\")",
        "warning: empty.toml — declares no [[template]] blocks",
        "warning: [raw_exec].allow — self-reference: ",
    ];
    assert_eq!(lines.len(), starts.len(), "{stderr}");
    for (line, start) in lines.iter().zip(starts) {
        assert!(line.starts_with(start), "want {start:?}, got {line:?}");
    }

    let strict = [&args[..], &["--strict"]].concat();
    assert_eq!(
        check(&root, &strict),
        (
            1,
            String::new(),
            format!("{stderr}error: lint warnings present and --strict was given\n")
        )
    );
}

/// Each kind of warning is enough on its own to fail `--strict`.
#[test]
fn every_warning_source_alone_fails_strict() {
    let cases: &[(&str, &[File], &[&str])] = &[
        ("policy finding", &[("policy.toml", NOOP_DENY)], &[]),
        (
            "template finding",
            &[
                ("policy.toml", CLEAN),
                ("t/empty.toml", EMPTY_TEMPLATE_FILE),
            ],
            &["--templates", "$DIR/t"],
        ),
        ("self-reference", &[("policy.toml", WRITES_POLICY)], &[]),
        (
            "unread policy.d",
            &[("policy.toml", CLEAN), ("policy.d/10.toml", CLEAN)],
            &[],
        ),
        (
            "missing policy file",
            &[("fragments/10.toml", CLEAN)],
            &["--policy-dir", "$DIR/fragments"],
        ),
    ];
    for (label, files, extra) in cases {
        let root = tree(files);
        let args = [&["$DIR/policy.toml"], *extra].concat();

        let (code, _, stderr) = check(&root, &args);
        assert_eq!(code, 0, "{label}: {stderr}");
        assert_eq!(stderr.lines().count(), 1, "{label}: {stderr}");

        let (code, stdout, _) = check(&root, &[&args[..], &["--strict"]].concat());
        assert_eq!((code, stdout.as_str()), (1, ""), "{label}");
    }
}

/// A Policy that does not parse still has its Template files linted, and is
/// never probed for self-reference. An error in either prints no fingerprint.
#[test]
fn an_error_in_the_policy_or_a_template_file_is_invalid() {
    let root = tree(&[
        ("broken.toml", BROKEN),
        ("writes.toml", WRITES_POLICY),
        ("t/bad.toml", BAD_TEMPLATE_FILE),
    ]);

    let (code, stdout, stderr) = check(&root, &["$DIR/broken.toml", "--templates", "$DIR/t"]);
    assert_eq!((code, stdout.as_str()), (1, ""), "{stderr}");
    assert!(stderr.starts_with("error: "), "{stderr}");
    assert!(
        stderr.contains("\nerror: bad.toml — failed to parse: "),
        "{stderr}"
    );
    assert!(!stderr.contains("self-reference"), "{stderr}");

    let (code, stdout, stderr) = check(&root, &["$DIR/writes.toml", "--templates", "$DIR/t"]);
    assert_eq!((code, stdout.as_str()), (1, ""), "{stderr}");
    assert!(
        stderr.starts_with("error: bad.toml — failed to parse: "),
        "{stderr}"
    );
    assert!(
        stderr.contains("\nwarning: [raw_exec].allow — self-reference: "),
        "{stderr}"
    );
}

#[test]
fn would_allow_prints_its_verdict_after_the_fingerprint() {
    let root = tree(&[("policy.toml", CLEAN), ("no-templates/", "")]);
    let cases: &[(&[&str], i32, &str)] = &[
        (
            &["operation", "service.restart", "unit=nginx"],
            0,
            "would-allow: ALLOW\n",
        ),
        (
            &["operation", "service.restart", "unit=sshd"],
            2,
            "would-allow: DENY (deciding rule: ",
        ),
        (
            &["operation", "no.such", "name=x"],
            2,
            "would-allow: UNSUPPORTED (",
        ),
    ];
    for (spec, want_code, want) in cases {
        let args = [
            &[
                "$DIR/policy.toml",
                "--templates",
                "$DIR/no-templates",
                "--would-allow",
            ],
            *spec,
        ]
        .concat();
        let (code, stdout, stderr) = check(&root, &args);
        assert_eq!((code, stderr.as_str()), (*want_code, ""), "{spec:?}");
        let verdict = stdout
            .strip_prefix(&fingerprint_line(CLEAN))
            .unwrap_or_else(|| panic!("{spec:?}: the fingerprint comes first: {stdout}"));
        assert!(verdict.starts_with(want), "{spec:?}: {verdict}");
        assert_eq!(verdict.lines().count(), 1, "{spec:?}: {verdict}");
    }
}
