//! Daemon Policy engine — last line of defense (ADR-0002).
//!
//! The per-Node Policy that decides what may run on this Node: locally-rooted and
//! remotely-immutable (invariant 2: the Relay may query it, never modify it),
//! deny-by-default and deny-beats-allow with argument-level granularity
//! (invariant 3).
//!
//! Raw Exec is regex-gated (ADR-0001, ADR-0019): it runs only when an allow regex
//! matches the whole of `argv.join(" ")`, enforced by the daemon itself, and no
//! deny regex matches the joined command, any raw argv element, or any canonical
//! element (the joined command re-split on whitespace). An argv element holding
//! whitespace, or an empty `argv[0]`, is refused before the allow pass.
//!
//! Every verdict comes from one function, [`Policy::decide`], over a typed
//! [`Request`]; it returns an [`Explained`] naming the pass and rule that
//! decided. Raw Exec runs only with the [`RawExecPermit`] that `decide` mints
//! on Allow.

#![cfg_attr(not(test), forbid(unsafe_code))]

use std::fmt;
use std::fmt::Write as _;
use std::fs;
use std::io::Read;
use std::ops::Range;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use regex::Regex;
use serde::Deserialize;

use crate::hardened_open::{open_hardened, HardenedRejection};
use crate::model::{compile_allow_args, compile_deny_args, CompiledAllow, CompiledDeny, DenyScope};
use crate::natives as operations;

// Crate-private aliases for the module paths the engine uses.
use crate as policy;
pub(crate) use relay_log as log_field;
pub(crate) use relay_proto as gen;
#[cfg(test)]
pub(crate) use relay_test_support as test_support;

pub mod decision_log;
pub mod hardened_open;
mod model;
pub mod natives;

pub use model::{Explained, MatchedOn, Pass, Request, RuleRef, RuleSection};

#[cfg(feature = "ban-probe")]
#[allow(dead_code)]
#[path = "../ban_probe.rs"]
mod ban_probe;

// ---------------------------------------------------------------------------
// On-disk serde model
// ---------------------------------------------------------------------------

/// Top-level Policy file as deserialized from TOML.
///
/// Every on-disk struct rejects an unknown key, so a mistyped `[[denny]]` makes
/// the whole Policy deny-all, never an empty rule that leaves an allow standing.
/// All fields default to empty, so a minimal file (just `[raw_exec]`) is valid.
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    #[serde(default)]
    operation: Vec<toml::Spanned<OperationRuleRaw>>,
    #[serde(default)]
    deny: Vec<toml::Spanned<DenyRuleRaw>>,
    #[serde(default)]
    raw_exec: RawExecRaw,
}

/// One `[[operation]]` allow block from the Policy file.
///
/// `allowed_args[i]` is the set of permitted values at argument position `i`.
/// `"*"` at any inner position matches any value (wildcard). An empty outer
/// list means the operation is allowed with zero arguments.
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct OperationRuleRaw {
    name: String,
    #[serde(default)]
    allowed_args: Vec<Vec<String>>,
}

/// One `[[deny]]` block from the Policy file.
///
/// `args[i]` is the set of values denied at argument position `i`. An empty
/// outer list blocks the entire operation regardless of arguments. Trailing
/// positions beyond what is listed are vacuously satisfied (more-restrictive
/// deny-beats-allow reading; see module doc).
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct DenyRuleRaw {
    name: String,
    #[serde(default)]
    args: Vec<Vec<String>>,
}

/// The `[raw_exec]` section from the Policy file.
///
/// `allow` patterns are tested against the WHOLE joined `argv.join(" ")` —
/// the daemon compiles each pattern to a full match (ADR-0019, amended
/// 2026-09-16), so anchoring is enforced, not merely recommended.
/// `deny` patterns are tested against `argv.join(" ")`, each raw argv element,
/// and each canonical element (the joined command re-split on whitespace —
/// ADR-0019).
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawExecRaw {
    #[serde(default)]
    allow: Vec<toml::Spanned<String>>,
    #[serde(default)]
    deny: Vec<toml::Spanned<String>>,
}

// ---------------------------------------------------------------------------
// Compiled in-memory model
// ---------------------------------------------------------------------------

/// A compiled regex paired with the original pattern string.
///
/// The pattern is kept so the deciding-rule report can surface it in
/// `Decision` without re-extracting it from the `Regex`.
#[derive(Debug, Clone)]
struct CompiledRe {
    pattern: String,
    re: Regex,
    at: RuleRef,
}

/// The compiled, in-memory Policy derived from a `PolicyFile`.
///
/// All regex patterns are compiled once at load time; evaluation is pure.
#[derive(Debug)]
pub struct Policy {
    operations: Vec<CompiledAllow>,
    denies: Vec<CompiledDeny>,
    raw_allow: Vec<CompiledRe>,
    raw_deny: Vec<CompiledRe>,
    fingerprint: String,
    /// Composed from fragments alone, with no Policy file (DI-20).
    without_policy_file: bool,
}

// ---------------------------------------------------------------------------
// Decision types
// ---------------------------------------------------------------------------

/// The deciding rule surfaced alongside a `Decision`.
///
/// Captured on both `Allow` and `Deny` variants so the caller (and later
/// `PolicyQuery`) can attribute the decision to the exact rule that fired.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rule {
    /// An `[[operation]]` allow block matched.
    OperationAllow { operation: String },
    /// A `[[deny]]` block matched and overrode an allow.
    OperationDeny { operation: String },
    /// A `[raw_exec]` allow pattern matched.
    RawExecAllow { pattern: String },
    /// A `[raw_exec]` deny pattern matched (deny wins).
    RawExecDeny { pattern: String },
}

/// One `[[operation]]` allow rule, as a display-only mirror of the Policy file
/// for the `PolicySnapshot` (ADR-0002) — not an evaluated form. `allowed_args[i]`
/// is the permitted-value set at argv position `i`; `"*"` marks a wildcard
/// position; an empty outer list means the operation is allowed with zero
/// arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationAllowRule {
    pub name: String,
    pub allowed_args: Vec<Vec<String>>,
}

/// One `[[deny]]` rule, as a display-only mirror of the Policy file for the
/// `PolicySnapshot` (ADR-0002) — not an evaluated form. `args[i]` is the
/// denied-value set at argv position `i`; an empty outer list denies the
/// whole operation regardless of arguments. Deny rules never carry a `"*"`
/// wildcard (they list explicit values).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationDenyRule {
    pub name: String,
    pub args: Vec<Vec<String>>,
}

/// The outcome of a Policy evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// The operation or command is permitted. The deciding rule is included for
    /// audit and `PolicyQuery` use.
    Allow(Rule),
    /// The operation or command is denied.
    ///
    /// `reason` is a human-readable explanation. `rule` is `Some` when a
    /// specific deny rule fired; `None` when deny-by-default applies.
    Deny { reason: String, rule: Option<Rule> },
}

/// Proof that [`Policy::decide`] allowed one exact Raw Exec argv.
///
/// Only `decide` mints one, on Allow, so the argv that runs is the argv Policy
/// allowed. No constructor, `Clone`, `Default` or deserializer; `Debug` prints the
/// count only. The doctests are the only proof; all name the type by one path:
/// ```
/// let policy = relay_policy::from_toml_str("[raw_exec]\nallow = [\"^/bin/true$\"]\n").unwrap();
/// let argv = vec!["/bin/true".to_string()];
/// let permit: relay_policy::RawExecPermit = policy
///     .decide(&relay_policy::Request::RawExec { argv: &argv })
///     .raw_exec_permit
///     .expect("allowed");
/// assert_eq!(permit.into_argv(), argv);
/// ```
///
/// ```compile_fail
/// let _ = relay_policy::RawExecPermit { argv: vec![String::new()] };
/// ```
///
/// ```compile_fail
/// let _ = <relay_policy::RawExecPermit as Default>::default();
/// ```
#[must_use]
pub struct RawExecPermit {
    argv: Vec<String>,
}

impl RawExecPermit {
    /// The argv Policy allowed, to execute.
    pub fn into_argv(self) -> Vec<String> {
        self.argv
    }
}

impl fmt::Debug for RawExecPermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RawExecPermit {{ argc: {} }}", self.argv.len())
    }
}

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

/// Errors from the Policy loader.
///
/// All variants are fail-closed — the caller must not proceed with execution
/// if any of these is returned.
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    /// The Policy file has group- or world-write permission bits set.
    ///
    /// Anyone who can write the file can escalate privileges, so the daemon
    /// refuses to load it.
    #[error("policy file has insecure permissions (mode {mode:#o}); group/world-writable — refusing to load (fail closed)")]
    InsecurePermissions { mode: u32 },

    /// The Policy file is not owned by root (uid 0) or the daemon's euid.
    #[error("policy file has insecure owner (uid {uid}); must be owned by root or the daemon euid — refusing to load (fail closed)")]
    InsecureOwner { uid: u32 },

    /// The Policy file path is (or ends in) a symlink; refused via O_NOFOLLOW.
    #[error("policy file path is a symlink; refusing to follow (fail closed)")]
    SymlinkPath,

    /// The Policy file is not a regular file (FIFO, device, socket, directory).
    #[error("policy file is not a regular file; refusing to load (fail closed)")]
    NotRegularFile,

    /// Filesystem I/O error reading the Policy file.
    #[error(transparent)]
    Io(#[from] std::io::Error),

    /// TOML parse error.
    #[error(transparent)]
    Parse(#[from] toml::de::Error),

    /// A `[raw_exec]` regex pattern failed to compile: a load failure, since
    /// skipping a bad pattern could silently widen the allow surface. `hint` names
    /// the fix for the one known allow-side edge case ([`compile_allow_regex`]).
    #[error("invalid regex pattern {pattern:?}: {source}{hint}")]
    InvalidRegex {
        pattern: String,
        #[source]
        source: regex::Error,
        hint: String,
    },

    /// A Policy fragment is a symlink; the daemon refuses to start.
    #[error("Policy fragment {name:?} is a symlink; refusing to start (fail closed)")]
    FragmentSymlink { name: String },

    /// A Policy fragment is not a regular file; the daemon refuses to start.
    #[error("Policy fragment {name:?} is not a regular file; refusing to start (fail closed)")]
    FragmentNotRegularFile { name: String },

    /// A Policy fragment is group- or world-writable; the daemon refuses to
    /// start.
    #[error("Policy fragment {name:?} is group/world-writable (mode {mode:#o}); refusing to start (fail closed)")]
    FragmentInsecurePermissions { name: String, mode: u32 },

    /// A Policy fragment is owned by neither root nor the daemon's euid; the
    /// daemon refuses to start.
    #[error("Policy fragment {name:?} is owned by uid {uid}, not root or the daemon euid; refusing to start (fail closed)")]
    FragmentInsecureOwner { name: String, uid: u32 },

    /// A Policy fragment could not be opened or read (non-UTF-8 content
    /// included). The whole Policy is deny-all.
    #[error("Policy fragment {name:?} could not be read: {source}")]
    FragmentUnreadable {
        name: String,
        #[source]
        source: std::io::Error,
    },

    /// A Policy fragment failed to parse or compile. The whole Policy is
    /// deny-all.
    #[error("Policy fragment {name:?} is invalid: {source}")]
    FragmentInvalid {
        name: String,
        #[source]
        source: Box<PolicyError>,
    },

    /// A Policy fragment's file name is not UTF-8. The whole Policy is
    /// deny-all.
    #[error("a Policy fragment's file name is not UTF-8: {name:?}")]
    FragmentName { name: std::ffi::OsString },

    /// The Policy directory is a symlink; the daemon refuses to start.
    #[error("the Policy directory is a symlink; refusing to start (fail closed)")]
    PolicyDirectorySymlink,

    /// The Policy directory is not a directory; the daemon refuses to start.
    #[error("the Policy directory is not a directory; refusing to start (fail closed)")]
    PolicyDirectoryNotADirectory,

    /// The Policy directory is group- or world-writable; the daemon refuses to
    /// start. Whoever can write it can remove a root-owned deny fragment.
    #[error("the Policy directory is group/world-writable (mode {mode:#o}); refusing to start (fail closed)")]
    PolicyDirectoryInsecurePermissions { mode: u32 },

    /// The Policy directory is owned by neither root nor the daemon's euid; the
    /// daemon refuses to start.
    #[error("the Policy directory is owned by uid {uid}, not root or the daemon euid; refusing to start (fail closed)")]
    PolicyDirectoryInsecureOwner { uid: u32 },

    /// The Policy directory could not be listed. The whole Policy is deny-all.
    #[error("the Policy directory could not be read: {0}")]
    PolicyDirectoryIo(#[source] std::io::Error),
}

impl PolicyError {
    /// Whether the daemon must refuse to start on this error rather than run
    /// deny-all: a fragment that is a symlink, not a regular file or insecure,
    /// and an insecure Policy directory. Every Policy-file error, and a
    /// fragment or directory that merely cannot be read or parsed, leaves the
    /// daemon running deny-all (fail closed). The match has no wildcard arm, so
    /// a new variant has to be classified here.
    pub fn refuses_start(&self) -> bool {
        match self {
            PolicyError::FragmentSymlink { .. }
            | PolicyError::FragmentNotRegularFile { .. }
            | PolicyError::FragmentInsecurePermissions { .. }
            | PolicyError::FragmentInsecureOwner { .. }
            | PolicyError::PolicyDirectorySymlink
            | PolicyError::PolicyDirectoryNotADirectory
            | PolicyError::PolicyDirectoryInsecurePermissions { .. }
            | PolicyError::PolicyDirectoryInsecureOwner { .. } => true,
            PolicyError::InsecurePermissions { .. }
            | PolicyError::InsecureOwner { .. }
            | PolicyError::SymlinkPath
            | PolicyError::NotRegularFile
            | PolicyError::Io(_)
            | PolicyError::Parse(_)
            | PolicyError::InvalidRegex { .. }
            | PolicyError::FragmentUnreadable { .. }
            | PolicyError::FragmentInvalid { .. }
            | PolicyError::FragmentName { .. }
            | PolicyError::PolicyDirectoryIo(_) => false,
        }
    }
}

// ---------------------------------------------------------------------------
// Parse API (pure, no filesystem access)
// ---------------------------------------------------------------------------

/// The Policy file's label in the set fingerprint, whatever its configured name.
const POLICY_FILE_LABEL: &str = "policy.toml";

/// Domain tag opening the set fingerprint's stream, so it cannot collide with
/// the SHA-256 of a lone Policy file.
const FINGERPRINT_DOMAIN: &[u8] = b"relay-policy-set-v1\n";

/// One Policy fragment: its file name in the Policy directory and its text.
#[derive(Debug, Clone)]
pub struct Fragment {
    pub name: String,
    pub text: String,
}

/// The Policy fingerprint: 64 lowercase hex over raw bytes, so a cosmetic edit is
/// drift; `fragments` in composition order. With no fragment, `sha256sum` of the
/// Policy file; otherwise SHA-256 of [`FINGERPRINT_DOMAIN`] then per source
/// `<label> NUL <decimal length> LF <bytes>`, labelled `policy.toml` (absent if
/// there is no file) or `policy.d/<name>`. Injective, and never equal to a raw
/// form (TOML holds no NUL). Fragment names count; directory paths do not.
fn policy_fingerprint(policy_file: Option<&str>, fragments: &[&Fragment]) -> String {
    let digest = match policy_file {
        Some(policy_file) if fragments.is_empty() => {
            ring::digest::digest(&ring::digest::SHA256, policy_file.as_bytes())
        }
        _ => {
            let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
            ctx.update(FINGERPRINT_DOMAIN);
            let mut record = |label: &str, bytes: &[u8]| {
                ctx.update(label.as_bytes());
                ctx.update(b"\0");
                ctx.update(bytes.len().to_string().as_bytes());
                ctx.update(b"\n");
                ctx.update(bytes);
            };
            if let Some(policy_file) = policy_file {
                record(POLICY_FILE_LABEL, policy_file.as_bytes());
            }
            for fragment in fragments {
                record(
                    &format!("{POLICY_DIR_NAME}/{}", fragment.name),
                    fragment.text.as_bytes(),
                );
            }
            ctx.finish()
        }
    };
    let mut s = String::with_capacity(64);
    for b in digest.as_ref() {
        write!(&mut s, "{b:02x}").expect("write to String is infallible");
    }
    s
}

/// Parse and compile a Policy from a TOML string.
///
/// Pure function — no filesystem access. Used directly by tests (which supply
/// the fixture via `include_str!`). It is [`compose`] with no fragments.
///
/// Fails closed: a malformed regex in `[raw_exec]` returns `Err(InvalidRegex)`
/// rather than silently skipping the pattern.
pub fn from_toml_str(s: &str) -> Result<Policy, PolicyError> {
    compose(s, &[])
}

/// Parse and compile one Policy file and its fragments into ONE [`Policy`]
/// with one fingerprint.
///
/// Pure. Each rule list is concatenated in composition order (the Policy file,
/// then fragments sorted here by name, so the daemon and `policy check` agree);
/// [`Policy::decide`]'s deny pass over the whole list gives deny-beats-allow across
/// files (invariant 3). A fragment error is [`PolicyError::FragmentInvalid`].
pub fn compose(policy_file: &str, fragments: &[Fragment]) -> Result<Policy, PolicyError> {
    compose_sources(Some(policy_file), fragments)
}

/// [`compose`] for a Node with no Policy file: the fragments alone, composed
/// and fingerprinted by the same rules (DI-20, DI-36). Deny-by-default holds
/// as for any Policy: with no fragment the result has no rule and denies
/// everything. The loader never composes an empty set this way; a missing
/// Policy file with no fragment is a load error, so the daemon runs deny-all.
pub fn compose_fragments(fragments: &[Fragment]) -> Result<Policy, PolicyError> {
    compose_sources(None, fragments)
}

/// [`compose`] and [`compose_fragments`]: the Policy file when there is one,
/// then the fragments by name.
fn compose_sources(
    policy_file: Option<&str>,
    fragments: &[Fragment],
) -> Result<Policy, PolicyError> {
    let ordered = in_composition_order(fragments);

    let mut parts = Vec::with_capacity(ordered.len() + 1);
    if let Some(policy_file) = policy_file {
        parts.push(compile_source(toml::from_str(policy_file)?, policy_file)?);
    }
    for fragment in &ordered {
        let invalid = |source: PolicyError| PolicyError::FragmentInvalid {
            name: fragment.name.clone(),
            source: Box::new(source),
        };
        let parsed: PolicyFile = toml::from_str(&fragment.text).map_err(|e| invalid(e.into()))?;
        parts.push(compile_source(parsed, &fragment.text).map_err(invalid)?);
    }
    Ok(assemble(
        parts,
        policy_file.is_some(),
        policy_fingerprint(policy_file, &ordered),
    ))
}

/// References to `fragments` in composition order: file name, byte order.
fn in_composition_order(fragments: &[Fragment]) -> Vec<&Fragment> {
    let mut ordered: Vec<&Fragment> = fragments.iter().collect();
    ordered.sort_by(|a, b| a.name.cmp(&b.name));
    ordered
}

/// The 1-based source line a TOML span starts on, or `None` when the parser
/// gave no usable span. Counts bytes, so it never slices a `str`.
fn line_of(src: &str, span: Range<usize>) -> Option<usize> {
    if span.start >= span.end || span.end > src.len() {
        return None;
    }
    let newlines = src.as_bytes()[..span.start]
        .iter()
        .filter(|&&b| b == b'\n')
        .count();
    Some(newlines + 1)
}

/// The compiled rules of one source (the Policy file or one fragment).
struct Parts {
    operations: Vec<CompiledAllow>,
    denies: Vec<CompiledDeny>,
    raw_allow: Vec<CompiledRe>,
    raw_deny: Vec<CompiledRe>,
}

/// Compiles the parsed file into rules, recording where each sits in `source`
/// (the text `file` was parsed from). Indices are within `source`;
/// [`assemble`] renumbers them.
fn compile_source(file: PolicyFile, source: &str) -> Result<Parts, PolicyError> {
    let raw_allow = compile_regexes(
        file.raw_exec.allow,
        RuleSection::RawExecAllow,
        source,
        compile_allow_regex,
    )
    .map_err(with_allow_regex_hint)?;
    let raw_deny = compile_regexes(
        file.raw_exec.deny,
        RuleSection::RawExecDeny,
        source,
        compile_deny_regex,
    )?;

    let operations = file
        .operation
        .into_iter()
        .enumerate()
        .map(|(index, spanned)| {
            let at = RuleRef {
                section: RuleSection::Operation,
                index,
                line: line_of(source, spanned.span()),
            };
            let rule = spanned.into_inner();
            CompiledAllow {
                name: rule.name,
                matchers: compile_allow_args(&rule.allowed_args),
                source_args: rule.allowed_args,
                at,
            }
        })
        .collect();
    let denies = file
        .deny
        .into_iter()
        .enumerate()
        .map(|(index, spanned)| {
            let at = RuleRef {
                section: RuleSection::Deny,
                index,
                line: line_of(source, spanned.span()),
            };
            let rule = spanned.into_inner();
            CompiledDeny {
                name: rule.name,
                scope: compile_deny_args(&rule.args),
                source_args: rule.args,
                at,
            }
        })
        .collect();

    Ok(Parts {
        operations,
        denies,
        raw_allow,
        raw_deny,
    })
}

/// Concatenates `parts` (the Policy file's first, when `has_policy_file`) into
/// one [`Policy`].
///
/// Each rule's [`RuleRef::index`] becomes its position in the composed section,
/// which is what the `PolicySnapshot` lists use; a rule from a fragment loses
/// its line, because a line number without a file name would mislead.
fn assemble(parts: Vec<Parts>, has_policy_file: bool, fingerprint: String) -> Policy {
    let mut policy = Policy {
        operations: Vec::new(),
        denies: Vec::new(),
        raw_allow: Vec::new(),
        raw_deny: Vec::new(),
        fingerprint,
        without_policy_file: !has_policy_file,
    };
    for (source, part) in parts.into_iter().enumerate() {
        let from_fragment = source > 0 || !has_policy_file;
        let place = |at: &mut RuleRef, index: usize| {
            at.index = index;
            if from_fragment {
                at.line = None;
            }
        };
        for mut rule in part.operations {
            place(&mut rule.at, policy.operations.len());
            policy.operations.push(rule);
        }
        for mut rule in part.denies {
            place(&mut rule.at, policy.denies.len());
            policy.denies.push(rule);
        }
        for mut rule in part.raw_allow {
            place(&mut rule.at, policy.raw_allow.len());
            policy.raw_allow.push(rule);
        }
        for mut rule in part.raw_deny {
            place(&mut rule.at, policy.raw_deny.len());
            policy.raw_deny.push(rule);
        }
    }
    policy
}

/// Compiles a `[raw_exec] deny` pattern verbatim: a deny matches wherever its
/// pattern matches (joined command, raw element or canonical element; ADR-0019).
fn compile_deny_regex(pattern: &str) -> Result<Regex, regex::Error> {
    Regex::new(pattern)
}

/// Compiles a `[raw_exec] allow` pattern to match only the whole joined command
/// (ADR-0019). The pattern is validated alone first, so wrapping can never make an
/// invalid one (`a)|(?:b`) valid. Then `\A(?:pattern)\z`: `\A`/`\z` hold under any
/// inline flag (an `(?m)` cannot reach past them), and the group keeps `a|b` whole.
///
/// A `(?x)` pattern ending in an unterminated `#` comment swallows the `)\z` and
/// fails to compile: fail-closed (deny-all), never a silent widening.
fn compile_allow_regex(pattern: &str) -> Result<Regex, regex::Error> {
    Regex::new(pattern)?;
    Regex::new(&format!(r"\A(?:{pattern})\z"))
}

fn compile_regexes(
    patterns: Vec<toml::Spanned<String>>,
    section: RuleSection,
    source: &str,
    compile: fn(&str) -> Result<Regex, regex::Error>,
) -> Result<Vec<CompiledRe>, PolicyError> {
    patterns
        .into_iter()
        .enumerate()
        .map(|(index, spanned)| {
            let at = RuleRef {
                section,
                index,
                line: line_of(source, spanned.span()),
            };
            let pattern = spanned.into_inner();
            compile(&pattern)
                .map(|re| CompiledRe {
                    pattern: pattern.clone(),
                    re,
                    at,
                })
                .map_err(|source| PolicyError::InvalidRegex {
                    pattern,
                    source,
                    hint: String::new(),
                })
        })
        .collect()
}

/// Textual hint for the one known [`compile_allow_regex`] edge case, a `(?x)`
/// pattern ending in an unterminated `#` comment. Purely textual, so it may miss
/// unusual flag spellings; it only makes an "unclosed group" error actionable.
fn verbose_trailing_comment_hint(pattern: &str) -> String {
    let looks_verbose = [
        "(?x)", "(?x:", "(?xi)", "(?ix)", "(?xs)", "(?sx)", "(?xm)", "(?mx)",
    ]
    .iter()
    .any(|flag| pattern.contains(flag));
    if !looks_verbose {
        return String::new();
    }
    let last_line = pattern.rsplit('\n').next().unwrap_or(pattern);
    if last_line.contains('#') {
        " (a verbose-mode ((?x)) pattern must not end in a `#` comment with no trailing \
          newline; add a trailing newline after the comment)"
            .to_string()
    } else {
        String::new()
    }
}

/// Attaches [`verbose_trailing_comment_hint`] to an `InvalidRegex` error from
/// the allow list. Only the allow side's wrapping ([`compile_allow_regex`])
/// can turn this pattern shape from compiling into non-compiling, so the hint
/// is computed here rather than generically in [`compile_regexes`].
fn with_allow_regex_hint(err: PolicyError) -> PolicyError {
    match err {
        PolicyError::InvalidRegex {
            pattern, source, ..
        } => {
            let hint = verbose_trailing_comment_hint(&pattern);
            PolicyError::InvalidRegex {
                pattern,
                source,
                hint,
            }
        }
        other => other,
    }
}

// ---------------------------------------------------------------------------
// Loader (filesystem + fail-closed permission gate)
// ---------------------------------------------------------------------------

/// The Policy directory's name beside the Policy file: the daemon reads
/// fragments from `<parent of the Policy file>/policy.d`.
pub const POLICY_DIR_NAME: &str = "policy.d";

/// Load the Policy file at `path` and the fragments in `dir` into one [`Policy`]
/// ([`compose`]); local only, read once, applied at restart (DI-15). Every file
/// goes through [`open_hardened`]. Every entry of `dir` is a fragment; the
/// directory must be real, non-writable and owned by root or the euid, since its
/// writer could delete a deny fragment. A missing Policy file beside fragments
/// composes them alone (DI-20). An insecure fragment or directory
/// [`PolicyError::refuses_start`] and wins over any deny-all failure; nothing loads
/// partially. Parent rename-swap is threat-model R6.
pub fn load_policy(path: &Path, dir: &Path) -> Result<Policy, PolicyError> {
    let (fragments, directory_error) = match read_policy_directory(dir) {
        Ok(fragments) => (fragments, None),
        Err(e) if e.refuses_start() => return Err(e),
        Err(e) => (Vec::new(), Some(e)),
    };
    let text = match read_policy_file(path) {
        Ok(text) => Some(text),
        // With no Policy file the directory decides: its own deny-all error
        // names what failed, and with no fragment the missing file does.
        Err(PolicyError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(directory_error) = directory_error {
                return Err(directory_error);
            }
            if fragments.is_empty() {
                return Err(PolicyError::Io(e));
            }
            None
        }
        Err(e) => return Err(e),
    };
    if let Some(e) = directory_error {
        return Err(e);
    }
    match text {
        Some(text) => compose(&text, &fragments),
        None => compose_fragments(&fragments),
    }
}

/// Opens, validates and reads the Policy file at `path`.
fn read_policy_file(path: &Path) -> Result<String, PolicyError> {
    // Open once and validate the descriptor — checks 1-4 above, in that order —
    // in the shared hardened open (`hardened_open`, the same one templates
    // use): O_NOFOLLOW | O_NONBLOCK, no write flag, and every check an fstat
    // on the opened fd, never on the path. Each refusal is mapped back to this
    // loader's own error and logged here.
    let (mut file, _meta) = open_hardened(path).map_err(|rejection| match rejection {
        HardenedRejection::Symlink => {
            tracing::error!(
                path = %path.display(),
                "policy file path is a symlink; refusing to follow (fail closed)"
            );
            PolicyError::SymlinkPath
        }
        HardenedRejection::NotRegularFile => {
            tracing::error!(
                path = %path.display(),
                "policy file is not a regular file; refusing to load (fail closed)"
            );
            PolicyError::NotRegularFile
        }
        // Permission floor: group- or world-write means the file can be
        // modified by an attacker with group membership, which would let them
        // escalate privileges through the Policy. Fail closed.
        HardenedRejection::InsecurePermissions { mode } => {
            tracing::error!(
                path = %path.display(),
                mode = format!("{mode:#o}"),
                "policy file is group/world-writable; refusing to load (fail closed)"
            );
            PolicyError::InsecurePermissions { mode }
        }
        HardenedRejection::InsecureOwner { uid } => {
            tracing::error!(
                path = %path.display(),
                uid = uid,
                "policy file is not owned by root or the daemon euid; refusing to load (fail closed)"
            );
            PolicyError::InsecureOwner { uid }
        }
        HardenedRejection::Io(e) => PolicyError::Io(e),
    })?;

    // Read from the SAME descriptor that was validated above — this is the
    // line that closes the metadata/read TOCTOU race.
    let mut contents = String::new();
    file.read_to_string(&mut contents)?;
    Ok(contents)
}

/// Opens, validates and reads the Policy fragment at `path`, named `name` in
/// errors. The refusals are fragment-worded [`PolicyError`]s for which
/// [`PolicyError::refuses_start`] holds; the caller logs them once.
fn read_fragment(path: &Path, name: &str) -> Result<String, PolicyError> {
    let unreadable = |source: std::io::Error| PolicyError::FragmentUnreadable {
        name: name.to_string(),
        source,
    };
    let (mut file, _meta) = open_hardened(path).map_err(|rejection| match rejection {
        HardenedRejection::Symlink => PolicyError::FragmentSymlink {
            name: name.to_string(),
        },
        HardenedRejection::NotRegularFile => PolicyError::FragmentNotRegularFile {
            name: name.to_string(),
        },
        HardenedRejection::InsecurePermissions { mode } => {
            PolicyError::FragmentInsecurePermissions {
                name: name.to_string(),
                mode,
            }
        }
        HardenedRejection::InsecureOwner { uid } => PolicyError::FragmentInsecureOwner {
            name: name.to_string(),
            uid,
        },
        HardenedRejection::Io(e) => unreadable(e),
    })?;

    // Read from the SAME descriptor that was validated above.
    let mut contents = String::new();
    file.read_to_string(&mut contents).map_err(unreadable)?;
    Ok(contents)
}

/// Reads every fragment in the Policy directory `dir`, sorted by file name
/// ([`compose`] sorts again, so no caller depends on this order). An absent
/// directory has none.
///
/// The directory is checked by path with `symlink_metadata` (which does not
/// follow a symlink), then listed. A refusal ([`PolicyError::refuses_start`])
/// is returned at once; any other error is remembered and the scan continues,
/// so a refusal later in the directory still wins over it.
fn read_policy_directory(dir: &Path) -> Result<Vec<Fragment>, PolicyError> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(PolicyError::PolicyDirectoryIo(e)),
    };
    if meta.file_type().is_symlink() {
        return Err(PolicyError::PolicyDirectorySymlink);
    }
    if !meta.is_dir() {
        return Err(PolicyError::PolicyDirectoryNotADirectory);
    }
    let mode = meta.mode() & 0o777;
    if mode & 0o022 != 0 {
        return Err(PolicyError::PolicyDirectoryInsecurePermissions { mode });
    }
    let uid = meta.uid();
    if !hardened_open::owner_is_trusted(uid, rustix::process::geteuid().as_raw()) {
        return Err(PolicyError::PolicyDirectoryInsecureOwner { uid });
    }

    let mut deny_all: Option<PolicyError> = None;
    let mut entries = Vec::new();
    for entry in fs::read_dir(dir).map_err(PolicyError::PolicyDirectoryIo)? {
        match entry {
            Ok(entry) => entries.push(entry),
            Err(e) => {
                deny_all.get_or_insert(PolicyError::PolicyDirectoryIo(e));
            }
        }
    }
    entries.sort_by_key(|entry| entry.file_name());

    let mut fragments = Vec::new();
    for entry in entries {
        // The lossy rendering names the entry in refusals; a name that is not
        // UTF-8 is classified only after every refusal check has passed.
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy().into_owned();
        let file_type = match entry.file_type() {
            Ok(file_type) => file_type,
            Err(source) => {
                deny_all.get_or_insert(PolicyError::FragmentUnreadable { name, source });
                continue;
            }
        };
        if file_type.is_symlink() {
            return Err(PolicyError::FragmentSymlink { name });
        }
        if !file_type.is_file() {
            return Err(PolicyError::FragmentNotRegularFile { name });
        }
        match read_fragment(&entry.path(), &name) {
            Ok(text) => match file_name.into_string() {
                Ok(name) => fragments.push(Fragment { name, text }),
                Err(name) => {
                    deny_all.get_or_insert(PolicyError::FragmentName { name });
                }
            },
            Err(e) if e.refuses_start() => return Err(e),
            Err(e) => {
                deny_all.get_or_insert(e);
            }
        }
    }
    match deny_all {
        Some(e) => Err(e),
        None => Ok(fragments),
    }
}

// ---------------------------------------------------------------------------
// Lint API (collect-all diagnostics for `relay-daemon policy check`)
// ---------------------------------------------------------------------------

/// Severity of a single lint finding.
///
/// `Error` findings mean the Policy file cannot be trusted (parse error,
/// invalid regex, unknown Operation name) and must fail a pipeline. `Warning`
/// findings are Policy smells that do not invalidate the file (a fully
/// shadowed allow rule) — non-fatal unless `--strict` is given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LintSeverity {
    Error,
    Warning,
}

/// One lint finding, naming the offending rule by section + index + name.
///
/// Serde-parsed structs carry no source line numbers, so the rule is
/// identified positionally, e.g. `[[operation]] #<n> (name="pkg.remove")` or
/// `[raw_exec].allow[<n>]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LintFinding {
    pub severity: LintSeverity,
    pub location: String,
    pub message: String,
}

/// The result of linting a Policy file, or a Policy file and its fragments.
///
/// A parse error leaves nothing checkable, so `findings` is empty whenever
/// `parse_error` is `Some`. `parse_errors` holds one entry per failing source (the
/// Policy file, then fragments by name, each prefixed `<name>: ` Debug-escaped);
/// `parse_error` is them joined by newlines, `Some` exactly when any exist.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LintReport {
    pub parse_error: Option<String>,
    pub parse_errors: Vec<String>,
    pub findings: Vec<LintFinding>,
}

impl LintReport {
    /// `true` if the file cannot be trusted: a parse error or any
    /// `Error`-severity finding.
    pub fn has_errors(&self) -> bool {
        self.parse_error.is_some()
            || self
                .findings
                .iter()
                .any(|f| f.severity == LintSeverity::Error)
    }

    /// `true` if any `Warning`-severity finding is present.
    pub fn has_warnings(&self) -> bool {
        self.findings
            .iter()
            .any(|f| f.severity == LintSeverity::Warning)
    }
}

/// Test-only shorthand for [`lint_with_vocabulary`] with no template vocabulary.
/// Unlike the fail-closed [`from_toml_str`], linting collects every finding: parse
/// errors, invalid regexes (`Error`), unknown names, allows shadowed by a single
/// deny, deny no-ops ([`lint_deny_arg_noops`]) and unanchored or ungrouped-alternation
/// allows ([`lint_raw_exec_allow_anchoring`]). Shadowing by a union of denies, and regex
/// allow-vs-deny shadowing, are not attempted.
#[cfg(test)]
pub fn lint(toml: &str) -> LintReport {
    lint_with_vocabulary(toml, &[], false)
}

/// [`lint`], plus the Template Operation names that complete this Node's
/// vocabulary (ADR-0021).
///
/// With `vocabulary_complete` (a template root was supplied, even empty) a name
/// outside the vocabulary is provably unrunnable: `Error`. Without it, the name may
/// be a Template on the target Node, so it is a `Warning` naming `--templates`,
/// which `--strict` still fails. `[[deny]]` names follow the same rule: a no-op deny
/// an operator believes protects them must not pass silently.
pub fn lint_with_vocabulary(
    toml: &str,
    template_names: &[String],
    vocabulary_complete: bool,
) -> LintReport {
    lint_composed(toml, &[], template_names, vocabulary_complete)
}

/// One parsed source of a composed lint: the Policy file (`fragment` is
/// `None`) or one Policy fragment.
struct LintSource<'a> {
    fragment: Option<&'a str>,
    file: PolicyFile,
}

impl LintSource<'_> {
    /// Prefix for a finding's location: a fragment's findings name the
    /// fragment, the Policy file's are unchanged.
    fn locate(&self, location: String) -> String {
        match self.fragment {
            Some(name) => format!("{name:?}: {location}"),
            None => location,
        }
    }

    /// The clause that names this source where a message points at one of its
    /// rules; empty for the Policy file.
    fn in_clause(&self) -> String {
        match self.fragment {
            Some(name) => format!(" in {name:?}"),
            None => String::new(),
        }
    }
}

/// [`lint_with_vocabulary`] over a Policy file and its fragments, linted as
/// the daemon would load them: one pass reports every problem in every source.
///
/// A parse failure in any source stops the per-rule checks; every failing source is
/// listed. Per-rule checks run per source, locations counted per file and prefixed
/// with the fragment name; shadowing is checked across sources, as the daemon
/// composes one deny list. With no fragment the report is [`lint_with_vocabulary`]'s.
pub fn lint_composed(
    policy_file: &str,
    fragments: &[Fragment],
    template_names: &[String],
    vocabulary_complete: bool,
) -> LintReport {
    lint_sources(
        Some(policy_file),
        fragments,
        template_names,
        vocabulary_complete,
    )
}

/// [`lint_composed`] for a Node with no Policy file: the fragments alone, as
/// [`compose_fragments`] composes them.
pub fn lint_fragments(
    fragments: &[Fragment],
    template_names: &[String],
    vocabulary_complete: bool,
) -> LintReport {
    lint_sources(None, fragments, template_names, vocabulary_complete)
}

/// [`lint_composed`] and [`lint_fragments`]: the Policy file when there is
/// one, then the fragments by name.
fn lint_sources(
    policy_file: Option<&str>,
    fragments: &[Fragment],
    template_names: &[String],
    vocabulary_complete: bool,
) -> LintReport {
    let mut sources = Vec::new();
    let mut parse_errors = Vec::new();
    if let Some(policy_file) = policy_file {
        match toml::from_str::<PolicyFile>(policy_file) {
            Ok(file) => sources.push(LintSource {
                fragment: None,
                file,
            }),
            Err(e) => parse_errors.push(e.to_string()),
        }
    }
    for fragment in in_composition_order(fragments) {
        match toml::from_str::<PolicyFile>(&fragment.text) {
            Ok(file) => sources.push(LintSource {
                fragment: Some(&fragment.name),
                file,
            }),
            Err(e) => parse_errors.push(format!("{:?}: {e}", fragment.name)),
        }
    }
    if !parse_errors.is_empty() {
        return LintReport {
            parse_error: Some(parse_errors.join("\n")),
            parse_errors,
            findings: Vec::new(),
        };
    }

    let known =
        |name: &str| operations::is_native(name) || template_names.iter().any(|t| t == name);
    let (severity, hint) = if vocabulary_complete {
        (
            LintSeverity::Error,
            "not a Native Operation and not in the supplied template set",
        )
    } else {
        (
            LintSeverity::Warning,
            "not a Native Operation; if this names a Template Operation, pass \
             --templates <dir> so the linter can confirm it exists on the target Node \
             (vocabulary is per-Node, ADR-0021)",
        )
    };

    let mut findings = Vec::new();

    for source in &sources {
        let file = &source.file;
        let mut local = Vec::new();

        lint_raw_exec_regexes(
            &file.raw_exec.allow,
            "allow",
            compile_allow_regex,
            true,
            &mut local,
        );
        lint_raw_exec_regexes(
            &file.raw_exec.deny,
            "deny",
            compile_deny_regex,
            false,
            &mut local,
        );
        lint_raw_exec_allow_anchoring(&file.raw_exec.allow, &mut local);

        for (i, op) in file.operation.iter().map(|s| s.get_ref()).enumerate() {
            if !known(&op.name) {
                local.push(LintFinding {
                    severity,
                    location: format!("[[operation]] #{i} (name={:?})", op.name),
                    message: format!("unknown Operation name {:?}: {hint}", op.name),
                });
            }
        }

        for (i, deny) in file.deny.iter().map(|s| s.get_ref()).enumerate() {
            if !known(&deny.name) {
                local.push(LintFinding {
                    severity,
                    location: format!("[[deny]] #{i} (name={:?})", deny.name),
                    message: format!("unknown Operation name {:?}: {hint}", deny.name),
                });
            }
        }

        for mut finding in local {
            finding.location = source.locate(finding.location);
            findings.push(finding);
        }
    }

    lint_shadowed_allows(&sources, &mut findings);

    for source in &sources {
        let mut local = Vec::new();
        lint_deny_arg_noops(&source.file.deny, &mut local);
        for mut finding in local {
            finding.location = source.locate(finding.location);
            findings.push(finding);
        }
    }

    LintReport {
        parse_error: None,
        parse_errors: Vec::new(),
        findings,
    }
}

/// The ADR-0018 lexical canonical-form test for a path argument: absolute, and
/// with no empty, `.`, `..`, or trailing-slash segment.
///
/// Pure; it does not fold case or Unicode (an ADR-0018 residual). The single
/// definition behind [`Policy::decide`]'s path precondition for Native and
/// Template path slots; never add a second notion of "canonical".
pub fn path_is_canonical(path: &str) -> bool {
    path == "/"
        || (path.starts_with('/')
            && !path.ends_with('/')
            && !path
                .split('/')
                .skip(1)
                .any(|seg| seg.is_empty() || seg == "." || seg == ".."))
}

/// The `Decision` a non-canonical path argument produces, with the reason text
/// shared by every caller of [`path_is_canonical`] so the plan verdict, the
/// apply-path stderr, and the audit record all read identically. The quoted
/// path is caller-controlled and not yet validated here, so it is bounded by
/// [`reason_fragment`].
pub fn non_canonical_path_denial(path: &str) -> Decision {
    Decision::Deny {
        reason: format!(
            "path argument {:?} is not in canonical form (ADR-0018): must be absolute \
             with no '.', '..', '//', or trailing-slash segment",
            reason_fragment(path)
        ),
        rule: None,
    }
}

/// Checks every pattern in a `[raw_exec]` allow/deny list for regex validity.
///
/// Compiled with the same function the loader uses for that section, so the
/// verdict never diverges from load time. `is_allow` gates the trailing-comment
/// hint, since only the allow side wraps (as in `with_allow_regex_hint`).
fn lint_raw_exec_regexes(
    patterns: &[toml::Spanned<String>],
    section: &str,
    compile: fn(&str) -> Result<Regex, regex::Error>,
    is_allow: bool,
    findings: &mut Vec<LintFinding>,
) {
    for (i, pattern) in patterns.iter().map(|s| s.get_ref()).enumerate() {
        if let Err(e) = compile(pattern) {
            let hint = if is_allow {
                verbose_trailing_comment_hint(pattern)
            } else {
                String::new()
            };
            findings.push(LintFinding {
                severity: LintSeverity::Error,
                location: format!("[raw_exec].{section}[{i}]"),
                message: format!("invalid regex {pattern:?}: {e}{hint}"),
            });
        }
    }
}

/// Warns on a compiling `[raw_exec]` allow pattern not anchored at both ends:
/// allow patterns match the whole command (ADR-0019), so an unanchored one may not
/// mean what its author thinks. A leading flag group is skipped
/// ([`strip_leading_flag_group`]). An ungrouped top-level alternation with a
/// branch not anchored at both ends warns instead, with its own message
/// ([`allow_pattern_has_ungrouped_alternation`]).
fn lint_raw_exec_allow_anchoring(
    patterns: &[toml::Spanned<String>],
    findings: &mut Vec<LintFinding>,
) {
    for (i, pattern) in patterns.iter().map(|s| s.get_ref()).enumerate() {
        if compile_allow_regex(pattern).is_err() {
            // Already an Error from lint_raw_exec_regexes; don't pile on.
            continue;
        }
        if allow_pattern_has_ungrouped_alternation(pattern) {
            findings.push(LintFinding {
                severity: LintSeverity::Warning,
                location: format!("[raw_exec].allow[{i}]"),
                message: format!(
                    "allow pattern {pattern:?} has a top-level alternation that is not \
                     grouped, so ^ and $ bind to single branches, not the whole pattern; \
                     allow patterns match the WHOLE command (ADR-0019, amended 2026-09-16), \
                     so it matches only a command that is exactly one of its alternatives; \
                     write ^(?:...|...)$ so it says what it matches, or escape the | as \\| \
                     if it is meant literally"
                ),
            });
            continue;
        }
        if !allow_pattern_is_anchored(pattern) {
            findings.push(LintFinding {
                severity: LintSeverity::Warning,
                location: format!("[raw_exec].allow[{i}]"),
                message: format!(
                    "allow pattern {pattern:?} is not anchored ^...$: its meaning changed in \
                     this release -- allow patterns now match the WHOLE command (ADR-0019, \
                     amended 2026-09-16), so it no longer matches as a substring anywhere in \
                     the command; write it as ^...$ so it says what it matches"
                ),
            });
        }
    }
}

/// `true` if `pattern` is textually anchored at both the start (`^` or
/// `\A`) and the end (`$` or `\z`, the latter's own leading backslash not
/// itself escaped).
///
/// `\A`/`\z` count, so an author who wrote the full-match form gets no false alarm.
fn allow_pattern_is_anchored(pattern: &str) -> bool {
    let body = strip_leading_flag_group(pattern);
    let starts_anchored = body.starts_with('^') || body.starts_with(r"\A");

    let ends_anchored = if let Some(rest) = pattern.strip_suffix('$') {
        // An escaped `\$` must not count: count the run of trailing
        // backslashes immediately before the `$` — an even count means the
        // `$` itself is unescaped (each pair is a literal backslash).
        rest.chars().rev().take_while(|&c| c == '\\').count() % 2 == 0
    } else if let Some(rest) = pattern.strip_suffix(r"\z") {
        // Same test for the backslash that introduces `\z` itself: an odd
        // number of further backslashes before it would escape it away.
        rest.chars().rev().take_while(|&c| c == '\\').count() % 2 == 0
    } else {
        false
    };

    starts_anchored && ends_anchored
}

/// `true` if the pattern's top level is an alternation not wrapped in a group and
/// at least one branch is not anchored at both ends, read from the regex parser's
/// syntax tree, so escapes, classes, groups and verbose comments never count.
fn allow_pattern_has_ungrouped_alternation(pattern: &str) -> bool {
    use regex_syntax::ast::{parse::Parser, Ast};
    // A pattern that reaches here already compiled, so a parse error is unreachable.
    let Ok(ast) = Parser::new().parse(pattern) else {
        return false;
    };
    let Ast::Alternation(alt) = &ast else {
        return false;
    };
    !alt.asts.iter().all(branch_is_anchored)
}

/// `true` if the branch starts with `^` or `\A` and ends with `$` or `\z`, ignoring
/// leading bare flag groups.
fn branch_is_anchored(ast: &regex_syntax::ast::Ast) -> bool {
    use regex_syntax::ast::{AssertionKind, Ast};
    let Ast::Concat(concat) = ast else {
        return false;
    };
    let mut items = concat
        .asts
        .iter()
        .skip_while(|a| matches!(a, Ast::Flags(_)));
    let starts = matches!(
        items.next(),
        Some(Ast::Assertion(a)) if matches!(a.kind, AssertionKind::StartLine | AssertionKind::StartText)
    );
    let ends = matches!(
        concat.asts.last(),
        Some(Ast::Assertion(a)) if matches!(a.kind, AssertionKind::EndLine | AssertionKind::EndText)
    );
    starts && ends
}

/// Strips a single leading inline flag group (`(?i)`, `(?-s)`, ...) so
/// `(?i)^/bin/echo$` counts as anchored. Deliberately narrow: only `imsxU` and `-`;
/// a scoped, non-capturing or named group or a lookaround is left untouched.
fn strip_leading_flag_group(pattern: &str) -> &str {
    let Some(rest) = pattern.strip_prefix("(?") else {
        return pattern;
    };
    let Some(close) = rest.find(')') else {
        return pattern;
    };
    let flags = &rest[..close];
    let is_bare_flag_group = !flags.is_empty() && flags.chars().all(|c| "imsxU-".contains(c));
    if is_bare_flag_group {
        &rest[close + 1..]
    } else {
        pattern
    }
}

/// Warns on `[[deny]]` rules that can never fire: a silent no-op an operator
/// believes protects them. Deny args match by exact value, with no wildcard, so
/// `"*"` in a position matches only the literal `"*"`, and an empty inner list
/// matches nothing. The unconditional deny, an empty outer `args = []`, is not
/// flagged.
fn lint_deny_arg_noops(denies: &[toml::Spanned<DenyRuleRaw>], findings: &mut Vec<LintFinding>) {
    for (di, deny) in denies.iter().map(|s| s.get_ref()).enumerate() {
        // `args = []` is the legitimate unconditional deny-all, not a no-op.
        if deny.args.is_empty() {
            continue;
        }
        for (pos, vals) in deny.args.iter().enumerate() {
            if vals.is_empty() {
                findings.push(LintFinding {
                    severity: LintSeverity::Warning,
                    location: format!("[[deny]] #{di} (name={:?}) args[{pos}]", deny.name),
                    message: format!(
                        "empty value list at argument position {pos}: no value can satisfy it, so \
                         this deny rule can never fire (a silent no-op). To block every invocation \
                         of the operation, use an empty top-level args list (args = []) instead."
                    ),
                });
            } else if vals.iter().any(|v| v == "*") {
                findings.push(LintFinding {
                    severity: LintSeverity::Warning,
                    location: format!("[[deny]] #{di} (name={:?}) args[{pos}]", deny.name),
                    message: format!(
                        "\"*\" at argument position {pos} is matched literally in a deny rule, NOT \
                         as a wildcard (deny args are exact-match): it does not broaden this \
                         position to every value. To deny regardless of this argument, omit the \
                         position; to block the whole operation, use an empty args list (args = [])."
                    ),
                });
            }
        }
    }
}

/// Flags every `[[operation]]` allow rule that is fully shadowed by some
/// `[[deny]]` rule of the same name (see `DenyScope::covers`), in the same
/// source or in any other: the daemon composes all of them into one deny list.
///
/// A deny covers an allow iff the allow can never fire; a `"*"` allow position is
/// never subsumed, since a deny has no wildcard. The finding sits at the allow and
/// names the deny by its per-file index and fragment.
fn lint_shadowed_allows(sources: &[LintSource<'_>], findings: &mut Vec<LintFinding>) {
    for source in sources {
        for (ai, allow) in source
            .file
            .operation
            .iter()
            .map(|s| s.get_ref())
            .enumerate()
        {
            let allow_matchers = compile_allow_args(&allow.allowed_args);
            for other in sources {
                for (di, deny) in other.file.deny.iter().map(|s| s.get_ref()).enumerate() {
                    if deny.name != allow.name {
                        continue;
                    }
                    if compile_deny_args(&deny.args).covers(&allow_matchers) {
                        findings.push(LintFinding {
                            severity: LintSeverity::Warning,
                            location: source
                                .locate(format!("[[operation]] #{ai} (name={:?})", allow.name)),
                            message: format!(
                                "allow rule is fully shadowed by [[deny]] #{di} (name={:?}){}; \
                                 it can never fire",
                                deny.name,
                                other.in_clause()
                            ),
                        });
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Raw Exec deny-match reporting helpers
// ---------------------------------------------------------------------------

/// The first form of a Raw Exec command that a `[raw_exec]` deny pattern
/// matches, as `(form label, matched text)`; `None` if the pattern matches no
/// form.
///
/// Tried in the deny pass's order (joined, raw element, canonical element); it only
/// records which fired, since a canonical element (ADR-0019) need not appear in
/// argv and the reason must let an operator reconcile it with what they sent.
fn first_raw_deny_match<'a>(
    re: &Regex,
    joined: &'a str,
    argv: &'a [String],
    canonical: &[&'a str],
) -> Option<(&'static str, &'a str, MatchedOn)> {
    if re.is_match(joined) {
        return Some(("joined command", joined, MatchedOn::JoinedCommand));
    }
    if let Some((index, arg)) = argv.iter().enumerate().find(|(_, arg)| re.is_match(arg)) {
        return Some((
            "argv element",
            arg.as_str(),
            MatchedOn::ArgvElement { index },
        ));
    }
    if let Some((index, elem)) = canonical
        .iter()
        .enumerate()
        .find(|(_, elem)| re.is_match(elem))
    {
        return Some((
            "canonical element",
            elem,
            MatchedOn::CanonicalElement { index },
        ));
    }
    None
}

/// Character budget for matched text quoted into a Deny reason.
const REASON_FRAGMENT_BUDGET: usize = 120;

/// Bound a caller-controlled fragment before it is quoted into a Deny reason.
///
/// Every caller-controlled string quoted into a reason goes through here: the
/// reason reaches `PolicyVerdict.deciding_rule` and the audit trail, and a caller
/// must not choose the size of an audit record. Cuts on a character boundary, as a
/// byte slice would panic on attacker-controlled multi-byte argv.
fn reason_fragment(text: &str) -> String {
    match text.char_indices().nth(REASON_FRAGMENT_BUDGET) {
        Some((cut, _)) => format!("{}…", &text[..cut]),
        None => text.to_string(),
    }
}

// ---------------------------------------------------------------------------
// Evaluation engine (pure methods on Policy)
// ---------------------------------------------------------------------------

impl Policy {
    /// The Policy fingerprint, as a 64-character lowercase-hex string: the
    /// SHA-256 of the raw Policy file bytes when there is no fragment, else
    /// over the Policy file and its fragments (see `policy_fingerprint`). Safe
    /// to log; the Policy body is not (ADR-0002).
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Whether this Policy was composed from fragments alone because there was
    /// no Policy file (DI-20). Every deny that file would hold is absent, so
    /// the daemon says so when it starts.
    pub fn composed_without_policy_file(&self) -> bool {
        self.without_policy_file
    }

    /// Whether Raw Exec is enabled at all on this Node: `true` iff the
    /// `[raw_exec]` block has at least one allow pattern.
    ///
    /// Report-only (ADR-0002), for the `PolicySnapshot`; it grants nothing.
    pub fn raw_exec_enabled(&self) -> bool {
        !self.raw_allow.is_empty()
    }

    /// The `[raw_exec] allow` regex patterns, in composition order: the Policy
    /// file, then fragments by name.
    ///
    /// Report-only (ADR-0002), for the `PolicySnapshot`; not used for evaluation.
    pub fn raw_allow_patterns(&self) -> Vec<String> {
        self.raw_allow.iter().map(|c| c.pattern.clone()).collect()
    }

    /// The `[raw_exec] deny` regex patterns, in composition order.
    ///
    /// Report-only (ADR-0002) — see [`Policy::raw_allow_patterns`].
    pub fn raw_deny_patterns(&self) -> Vec<String> {
        self.raw_deny.iter().map(|c| c.pattern.clone()).collect()
    }

    /// The distinct `[[operation]]` allow-rule names, in first-appearance
    /// composition order.
    ///
    /// Report-only (ADR-0002). Denies are not folded in: that would reimplement
    /// `Policy::decide` (invariant 12).
    pub fn allowed_operations(&self) -> Vec<String> {
        let mut names = Vec::new();
        for op in &self.operations {
            if !names.contains(&op.name) {
                names.push(op.name.clone());
            }
        }
        names
    }

    /// Every `[[operation]]` allow block, in composition order.
    ///
    /// Report-only (ADR-0002): a verbatim copy of every block, not deduplicated by
    /// name and never re-evaluated (invariant 12).
    pub fn operation_allow_rules(&self) -> Vec<OperationAllowRule> {
        self.operations
            .iter()
            .map(|op| OperationAllowRule {
                name: op.name.clone(),
                allowed_args: op.source_args.clone(),
            })
            .collect()
    }

    /// Every `[[deny]]` block, in composition order.
    ///
    /// Report-only (ADR-0002): never folded with allows into a verdict
    /// (invariant 12).
    pub fn deny_rules(&self) -> Vec<OperationDenyRule> {
        self.denies
            .iter()
            .map(|d| OperationDenyRule {
                name: d.name.clone(),
                args: d.source_args.clone(),
            })
            .collect()
    }

    /// The one Policy decision: may this [`Request`] run?
    ///
    /// Every entry path makes exactly one call here (invariant 12). An Operation
    /// runs: canonical-path precondition (ADR-0018), deny, allow, deny-by-default.
    /// Raw Exec runs: empty-argv precondition, deny, whitespace guard, allow,
    /// deny-by-default (ADR-0019); a deny written for N arguments also blocks a
    /// shorter invocation. An allowed Raw Exec alone carries a [`RawExecPermit`].
    pub fn decide(&self, request: &Request<'_>) -> Explained {
        match request {
            Request::Operation {
                name,
                positional,
                path_positions,
            } => {
                if let Some(e) = self.evaluate_path_precondition(positional, path_positions) {
                    return e;
                }
                if let Some(e) = self.evaluate_operation_deny(name, positional) {
                    return e;
                }
                if let Some(e) = self.evaluate_operation_allow(name, positional) {
                    return e;
                }
                self.evaluate_operation_default(name, positional)
            }
            Request::RawExec { argv } => {
                let mut explained = 'chain: {
                    // Empty argv is always denied (nothing to run).
                    if argv.is_empty() {
                        break 'chain Explained {
                            decision: Decision::Deny {
                                reason: "empty argv".to_string(),
                                rule: None,
                            },
                            pass: Pass::Precondition,
                            rule: None,
                            matched_on: MatchedOn::EmptyArgv,
                            raw_exec_permit: None,
                        };
                    }

                    let joined = argv.join(" ");

                    // Canonical elements: the joined command re-split on
                    // whitespace. This collapses attacker-chosen element
                    // boundaries (merged, padded, empty, or tab/newline/CR-
                    // separated) onto one normal form, so an element-anchored
                    // deny sees the tokens an operator wrote it against
                    // (ADR-0019). Computed once; the deny lists are short.
                    let canonical: Vec<&str> = joined.split_whitespace().collect();

                    if let Some(e) = self.evaluate_raw_exec_deny(&joined, argv, &canonical) {
                        break 'chain e;
                    }
                    if let Some(e) = self.evaluate_raw_exec_guard(argv) {
                        break 'chain e;
                    }
                    if let Some(e) = self.evaluate_raw_exec_allow(&joined) {
                        break 'chain e;
                    }
                    self.evaluate_raw_exec_default()
                };
                if matches!(explained.decision, Decision::Allow(_)) {
                    explained.raw_exec_permit = Some(RawExecPermit {
                        argv: argv.to_vec(),
                    });
                }
                explained
            }
        }
    }

    /// Path-argument canonical-form precondition (ADR-0018).
    ///
    /// A non-canonical path argument is denied, so an exact-string deny such as
    /// `/etc/shadow` holds against `/etc/../etc/shadow`. The first non-canonical
    /// position wins; the executor re-checks the resolved target (layer 2).
    fn evaluate_path_precondition(
        &self,
        positional: &[String],
        path_positions: &[usize],
    ) -> Option<Explained> {
        for &position in path_positions {
            let Some(path) = positional.get(position) else {
                continue;
            };
            if !path_is_canonical(path) {
                return Some(Explained {
                    decision: non_canonical_path_denial(path),
                    pass: Pass::Precondition,
                    rule: None,
                    matched_on: MatchedOn::NonCanonicalPath { position },
                    raw_exec_permit: None,
                });
            }
        }
        None
    }

    /// Operation deny pass (deny-beats-allow, evaluated first).
    fn evaluate_operation_deny(&self, operation_name: &str, args: &[String]) -> Option<Explained> {
        for deny_rule in &self.denies {
            if deny_rule.name != operation_name {
                continue;
            }

            // An empty `args` list blocks any invocation of the operation;
            // otherwise each listed position must match, and positions beyond
            // args.len() are vacuously satisfied (a deny written for N args
            // also blocks shorter invocations).
            if deny_rule.scope.matches(args) {
                let matched_on = match deny_rule.scope {
                    DenyScope::Every => MatchedOn::WholeOperation,
                    DenyScope::Positions(_) => MatchedOn::Arguments,
                };
                return Some(Explained {
                    decision: Decision::Deny {
                        reason: format!("denied by explicit rule for operation '{operation_name}'"),
                        rule: Some(Rule::OperationDeny {
                            operation: operation_name.to_string(),
                        }),
                    },
                    pass: Pass::Deny,
                    rule: Some(deny_rule.at),
                    matched_on,
                    raw_exec_permit: None,
                });
            }
        }
        None
    }

    /// Operation allow pass: exact argument count, every position matched.
    fn evaluate_operation_allow(&self, operation_name: &str, args: &[String]) -> Option<Explained> {
        for op_rule in &self.operations {
            if op_rule.name != operation_name {
                continue;
            }

            // Argument count must match exactly.
            if args.len() != op_rule.matchers.len() {
                continue;
            }

            // Every position must be in the allowed set or be a wildcard.
            let allowed = op_rule
                .matchers
                .iter()
                .zip(args)
                .all(|(matcher, arg)| matcher.matches(arg));

            if allowed {
                return Some(Explained {
                    decision: Decision::Allow(Rule::OperationAllow {
                        operation: operation_name.to_string(),
                    }),
                    pass: Pass::Allow,
                    rule: Some(op_rule.at),
                    matched_on: MatchedOn::Arguments,
                    raw_exec_permit: None,
                });
            }
        }
        None
    }

    fn evaluate_operation_default(&self, operation_name: &str, args: &[String]) -> Explained {
        // --- Deny-by-default ------------------------------------------------
        // Both branches deny with `rule: None`; the text only says whether an
        // allow rule exists for other arguments, never enumerating allowed values.
        // The args are unvalidated caller input, so the whole Debug rendering is
        // bounded by `reason_fragment`: one budget whatever the arity. A cut may
        // land mid-escape; nothing parses this text.
        let (reason, matched_on) = if self.operations.iter().any(|op| op.name == operation_name) {
            (
                format!(
                    "no allow rule matched args {} for operation '{operation_name}' \
                     (allow rules exist for other arguments)",
                    reason_fragment(&format!("{args:?}"))
                ),
                MatchedOn::NoMatchingArguments,
            )
        } else {
            (
                format!("deny-by-default: no allow rule for operation '{operation_name}'"),
                MatchedOn::NoAllowRule,
            )
        };
        Explained {
            decision: Decision::Deny { reason, rule: None },
            pass: Pass::Default,
            rule: None,
            matched_on,
            raw_exec_permit: None,
        }
    }

    /// The Raw Exec deny pass (ADR-0019). Any match against the joined command, a
    /// raw `argv[i]` (the only form matching a deny written for a merged element,
    /// `^--force x$`) or a canonical element (which stops a denied token hiding
    /// inside a merged element) denies; the union is monotonic toward deny.
    ///
    /// Order is deny, whitespace guard, allow: an attributable deny keeps its rule,
    /// and no pattern can approve ambiguous element boundaries (invariant 1).
    fn evaluate_raw_exec_deny(
        &self,
        joined: &str,
        argv: &[String],
        canonical: &[&str],
    ) -> Option<Explained> {
        // --- Deny pass (deny-beats-allow, evaluated first) ------------------
        // Test deny patterns against the joined command, each raw element, AND
        // each canonical element. All three are kept: dropping the raw-element
        // pass would lose the only form that matches a deny written against a
        // merged element (`^--force x$`).
        for compiled in &self.raw_deny {
            if let Some((form, matched, matched_on)) =
                first_raw_deny_match(&compiled.re, joined, argv, canonical)
            {
                return Some(Explained {
                    decision: Decision::Deny {
                        reason: format!(
                            "raw exec denied by pattern {:?} (matched {form} {:?})",
                            compiled.pattern,
                            reason_fragment(matched)
                        ),
                        rule: Some(Rule::RawExecDeny {
                            pattern: compiled.pattern.clone(),
                        }),
                    },
                    pass: Pass::Deny,
                    rule: Some(compiled.at),
                    matched_on,
                    raw_exec_permit: None,
                });
            }
        }
        None
    }

    fn evaluate_raw_exec_guard(&self, argv: &[String]) -> Option<Explained> {
        // --- Whitespace guard (ADR-0019) ------------------------------------
        // `argv[0]` must be one non-empty token and no other element may hold
        // Unicode whitespace (as `split_whitespace` defines it). The first
        // offender is reported. `argv[0]` is quoted, bounded by `reason_fragment`;
        // a later element is named by index only, never by value: an argument can
        // carry a secret, and this reason reaches `deciding_rule`, the Task result
        // and the daemon log.
        for (i, elem) in argv.iter().enumerate() {
            if i == 0 {
                if elem.is_empty() || elem.chars().any(char::is_whitespace) {
                    return Some(guard_denial(
                        format!(
                            "raw exec argv[0] {:?} is not a single program token (empty or \
                             containing whitespace): the program to execute must be exactly one \
                             argv element (ADR-0019)",
                            reason_fragment(elem)
                        ),
                        i,
                    ));
                }
            } else if elem.chars().any(char::is_whitespace) {
                return Some(guard_denial(
                    format!(
                        "raw exec argv[{i}] contains whitespace: no Raw Exec argument may carry \
                         whitespace, so the command Policy matched is exactly the argv that \
                         runs; pass such an argument through a Template Operation (ADR-0019)"
                    ),
                    i,
                ));
            }
        }
        None
    }

    fn evaluate_raw_exec_allow(&self, joined: &str) -> Option<Explained> {
        // --- Allow pass -------------------------------------------------
        // `re` is the full-match regex `compile_allow_regex` compiled
        // (`\A(?:pattern)\z`): matching the joined command against it is
        // already a whole-command test, so the call below needs no change
        // from a substring `is_match` — only what `re` means changed.
        for compiled in &self.raw_allow {
            if compiled.re.is_match(joined) {
                return Some(Explained {
                    decision: Decision::Allow(Rule::RawExecAllow {
                        pattern: compiled.pattern.clone(),
                    }),
                    pass: Pass::Allow,
                    rule: Some(compiled.at),
                    matched_on: MatchedOn::WholeCommand,
                    raw_exec_permit: None,
                });
            }
        }
        None
    }

    fn evaluate_raw_exec_default(&self) -> Explained {
        // --- Deny-by-default ------------------------------------------------
        Explained {
            decision: Decision::Deny {
                reason: "deny-by-default: no raw_exec allow pattern matched".to_string(),
                rule: None,
            },
            pass: Pass::Default,
            rule: None,
            matched_on: MatchedOn::NoRawExecAllow,
            raw_exec_permit: None,
        }
    }
}

/// The Raw Exec whitespace guard's refusal for `argv[index]`.
fn guard_denial(reason: String, index: usize) -> Explained {
    Explained {
        decision: Decision::Deny { reason, rule: None },
        pass: Pass::Guard,
        rule: None,
        matched_on: MatchedOn::WhitespaceElement { index },
        raw_exec_permit: None,
    }
}

// Test shims: they keep the pre-`decide` call shape for the suites that predate
// it, and are compiled only for tests and the bin's `test-util` dev-dependency.
// Production must call `decide`; `tests/policy_decide_single_gate.rs` enforces it.
#[cfg(any(test, feature = "test-util"))]
impl Policy {
    /// Test shim; production must call `decide`. Treats `file.read`'s first
    /// argument as the path position, as the engine did before `Request`
    /// carried positions.
    pub fn evaluate(&self, name: &str, args: &[String]) -> Decision {
        let path_positions: &[usize] = if name == operations::FILE_READ {
            &[0]
        } else {
            &[]
        };
        self.decide(&Request::Operation {
            name,
            positional: args,
            path_positions,
        })
        .decision
    }

    /// Test shim; production must call `decide`. Drops the permit.
    pub fn evaluate_raw_exec(&self, argv: &[String]) -> Decision {
        self.decide(&Request::RawExec { argv }).decision
    }
}

// ---------------------------------------------------------------------------
// Tests: each suite is its own test-only file beside this one.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod decide_tests;
#[cfg(test)]
mod default_policy_tests;
#[allow(
    clippy::disallowed_methods,
    reason = "test fixtures; the non-test lib target is linted separately"
)]
#[cfg(test)]
mod loader_hardening_tests;
#[cfg(test)]
mod proptests;
#[cfg(test)]
mod raw_exec_redteam;
#[cfg(test)]
mod tests;
