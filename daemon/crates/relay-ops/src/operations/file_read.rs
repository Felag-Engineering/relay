//! `file.read` Operation — reads a file's bytes directly via `std::fs`.
//!
//! Not run through the executor: reading bytes is not a process, and spawning `cat`
//! would only widen the exec surface. `path` is data, never a shell string
//! (ADR-0001).
//!
//! This Operation does not restrict which paths may be read: Policy arg-constraints
//! do (the `relay-policy` crate, ADR-0002). A missing or unreadable file is
//! `OUTCOME_FAILURE`, not `OUTCOME_DENIED_BY_POLICY`.
//!
//! The ADR-0018 layer-2 open and resolve ([`open_regular_and_resolve`]) is
//! shared with a Template's `path` slots.

use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;

use super::registry::BlockingGate;
use crate::gen::{Outcome, PolicyRuleRef, TaskResult};
use crate::not_executed::{denied_by_policy_result, not_executed};

/// Result of the layer-2 resolved-target Policy re-check (ADR-0018): after the
/// executor opens the path and resolves the target it actually got, it asks
/// Policy again about that resolved path.
pub enum PathCheck {
    /// The resolved target is permitted — proceed to read.
    Allowed,
    /// The resolved target is denied by a Policy decision: the deny reason and
    /// the rule reference that decision reports.
    Denied { reason: String, rule: PolicyRuleRef },
}

/// Reads at most `cap` bytes from an already-open file.
///
/// Uses the read-one-past-cap trick to detect truncation at the exact boundary:
/// requests `cap + 1` bytes; if the read returned more than `cap`, the content
/// was truncated and the extra byte is discarded.
///
/// Returns `(bytes, truncated)` on success, or an `io::Error` if the file
/// cannot be read.
pub fn read_capped_from(f: std::fs::File, cap: usize) -> std::io::Result<(Vec<u8>, bool)> {
    let mut buf = Vec::new();
    // Read one byte past the cap so we can detect whether the file is larger.
    f.take((cap as u64) + 1).read_to_end(&mut buf)?;
    let truncated = buf.len() > cap;
    if truncated {
        buf.truncate(cap);
    }
    Ok((buf, truncated))
}

/// Reads `path` with a byte cap. ADR-0018 layer 2: opens `path` once, resolves the
/// target off the descriptor, and asks `recheck` about it; a denied or unresolvable
/// target is not read (`OUTCOME_DENIED_BY_POLICY`). Bytes come only from the checked
/// descriptor, so there is no check-to-read window. An I/O error is `OUTCOME_FAILURE`.
///
/// Blocking syscalls run behind `gate` ([`BlockingGate`]), never on a tokio worker
/// the tunnel and heartbeat share; the caller bounds the whole by the Task's timeout.
pub(crate) async fn file_read(
    gate: BlockingGate,
    task_id: String,
    path: String,
    cap: usize,
    recheck: impl FnOnce(&str) -> PathCheck,
) -> TaskResult {
    let opened = {
        let (task_id, path) = (task_id.clone(), path.clone());
        gate.run(move || open_and_resolve(&task_id, &path)).await
    };
    let (f, resolved) = match opened {
        Ok(opened) => opened,
        Err(result) => return result,
    };
    if let PathCheck::Denied { reason, rule } = recheck(&resolved) {
        return denied_by_policy(&task_id, &reason, Some(rule));
    }
    gate.run(move || read_opened(&task_id, &path, f, cap)).await
}

/// Why [`open_regular_and_resolve`] refused a path, before any byte is read.
#[derive(Debug)]
pub(crate) enum OpenRefusal {
    /// The open, or the `fstat` of the descriptor, failed.
    Io(std::io::Error),
    /// The path opened, but names a FIFO, socket, device or directory.
    NotRegularFile,
    /// The descriptor's target could not be read back; callers fail closed.
    Unresolvable(std::io::Error),
}

/// Opens `path` and resolves the target the descriptor actually points at
/// (ADR-0018 layer 2). Blocking. `Err` is the Task's final result: a failed
/// open, a non-regular file, or an unresolvable target (denied, fail-closed).
fn open_and_resolve(task_id: &str, path: &str) -> Result<(std::fs::File, String), TaskResult> {
    open_regular_and_resolve(path).map_err(|refusal| match refusal {
        OpenRefusal::Io(e) => read_failure(task_id, path, &e),
        OpenRefusal::NotRegularFile => not_regular_file_failure(task_id, path),
        // No rule decided: the daemon refused because it could not check.
        OpenRefusal::Unresolvable(e) => denied_by_policy(
            task_id,
            &format!(
                "cannot resolve opened path {path:?} for policy re-check (ADR-0018): {}",
                crate::limits::clean_io_error(&e)
            ),
            None,
        ),
    })
}

/// The ADR-0018 layer-2 open, shared by `file.read` and a Template's `path`
/// slots: opens `path` read-only without blocking, refuses anything but a
/// regular file, and returns the descriptor with the target it actually names.
/// Blocking.
pub(crate) fn open_regular_and_resolve(path: &str) -> Result<(std::fs::File, String), OpenRefusal> {
    // `O_NONBLOCK` so a writerless FIFO cannot pin a blocking-pool thread (the
    // Task's timeout cannot interrupt the syscall); it does not affect regular-file
    // reads. `O_NOCTTY` keeps a TTY from becoming the controlling terminal.
    // Deliberately not `O_NOFOLLOW`: ADR-0018 follows the link and re-checks the
    // resolved target.
    #[allow(
        clippy::disallowed_methods,
        reason = "the one ADR-0018 layer-2 read-only open, shared by file.read and Template path slots: .read(true) plus O_NONBLOCK|O_NOCTTY, never a write flag; chain pinned by clippy_write_ban.rs"
    )]
    let opened = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path);
    let f = opened.map_err(OpenRefusal::Io)?;

    // Only regular files are served: a FIFO or socket returns writer-controlled
    // data, a device unbounded bytes or read side effects. `metadata()` `fstat`s
    // the open descriptor, so there is no second path lookup.
    match f.metadata() {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => return Err(OpenRefusal::NotRegularFile),
        Err(e) => return Err(OpenRefusal::Io(e)),
    }

    // Resolve the path the descriptor actually points at, for the re-check.
    // A target that cannot be read back is refused by the caller, fail-closed.
    std::fs::read_link(format!("/proc/self/fd/{}", f.as_raw_fd()))
        .map(|p| (f, p.to_string_lossy().into_owned()))
        .map_err(OpenRefusal::Unresolvable)
}

/// Reads up to `cap` bytes from `f`, the descriptor [`open_and_resolve`] opened
/// and the re-check cleared. Blocking.
fn read_opened(task_id: &str, path: &str, f: std::fs::File, cap: usize) -> TaskResult {
    match read_capped_from(f, cap) {
        Ok((bytes, truncated)) => TaskResult {
            policy_rule: None,
            task_id: task_id.to_string(),
            outcome: Outcome::Success as i32,
            exit_code: 0,
            stdout: bytes,
            stderr: vec![],
            truncated,
            duration_millis: 0,
        },
        Err(e) => read_failure(task_id, path, &e),
    }
}

/// `OUTCOME_DENIED_BY_POLICY` result (the shared `denied_by_policy_result`).
fn denied_by_policy(task_id: &str, reason: &str, rule: Option<PolicyRuleRef>) -> TaskResult {
    denied_by_policy_result(task_id.to_string(), reason, rule)
}

/// `OUTCOME_FAILURE` result for a path that opened but is not a regular file
/// (FIFO, socket, device, directory). `file.read` serves regular files only.
fn not_regular_file_failure(task_id: &str, path: &str) -> TaskResult {
    not_executed(
        task_id.to_string(),
        Outcome::Failure,
        format!("read {path}: not a regular file"),
    )
}

/// `OUTCOME_FAILURE` result for an I/O error, naming the requested `path`.
fn read_failure(task_id: &str, path: &str, e: &std::io::Error) -> TaskResult {
    not_executed(
        task_id.to_string(),
        Outcome::Failure,
        format!("read {}: {}", path, crate::limits::clean_io_error(e)),
    )
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // PERMISSION-BIT CAVEAT (as in relay-policy's loader tests):
    //   If a permission-denied test is added later it must use
    //   `TempFile::with_forced_mode` (chmod, not `OpenOptions::mode`, because
    //   `OpenOptions::mode` is masked by the process umask), and must be
    //   skipped when `rustix::process::geteuid().is_root()` because root
    //   bypasses DAC read permissions.
    use crate::test_support::TempFile;

    // -----------------------------------------------------------------------
    // read_capped: exact content, no truncation
    // -----------------------------------------------------------------------

    fn open(path: &std::path::Path) -> std::fs::File {
        std::fs::File::open(path).unwrap()
    }

    #[test]
    fn read_capped_returns_known_content() {
        let content = b"hello, relay!";
        let tmp = TempFile::new("content", content);
        let (bytes, truncated) = read_capped_from(open(tmp.path()), 1024).unwrap();
        assert_eq!(bytes, content);
        assert!(!truncated);
    }

    // -----------------------------------------------------------------------
    // read_capped: file larger than cap → stdout.len() == cap, truncated true
    // -----------------------------------------------------------------------

    #[test]
    fn read_capped_truncates_past_cap() {
        let content = vec![0u8; 200];
        let tmp = TempFile::new("truncate", &content);
        let (bytes, truncated) = read_capped_from(open(tmp.path()), 100).unwrap();
        assert_eq!(bytes.len(), 100);
        assert!(truncated);
    }

    // -----------------------------------------------------------------------
    // read_capped: file exactly at cap → len == cap, truncated false
    // -----------------------------------------------------------------------

    #[test]
    fn read_capped_exact_boundary_not_truncated() {
        let content = vec![0u8; 100];
        let tmp = TempFile::new("boundary", &content);
        let (bytes, truncated) = read_capped_from(open(tmp.path()), 100).unwrap();
        assert_eq!(bytes.len(), 100);
        assert!(!truncated);
    }

    // -----------------------------------------------------------------------
    // file_read wrapper: missing path → OUTCOME_FAILURE, exit -1, stderr set
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn file_read_missing_path_is_failure() {
        let path = "/nonexistent/relay-test-file-read";
        let result = file_read(
            BlockingGate::data_only(),
            "t1".into(),
            path.into(),
            1024,
            |_| PathCheck::Allowed,
        )
        .await;
        assert_eq!(
            result.outcome,
            Outcome::Failure as i32,
            "missing file must yield OUTCOME_FAILURE"
        );
        assert_eq!(result.exit_code, -1);
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(
            stderr.contains(path),
            "stderr must name the requested path; got {stderr:?}"
        );
        assert!(
            stderr.contains("No such file or directory"),
            "got {stderr:?}"
        );
        assert!(!stderr.contains("(os error"), "got {stderr:?}");
        assert!(result.stdout.is_empty());
        assert!(!result.truncated);
    }

    // -----------------------------------------------------------------------
    // A FIFO must be refused promptly, never hang the caller. Without the
    // non-blocking open + regular-file guard, `open(2)` on a reader-only FIFO
    // with no writer blocks forever — an unbounded stall reachable via any
    // Policy-allowed directory an attacker can drop a FIFO into.
    // -----------------------------------------------------------------------

    #[test]
    fn file_read_fifo_is_refused_without_hanging() {
        use std::time::{Duration, SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "relay-file-read-fifo-{}-{}",
            std::process::id(),
            nanos
        ));
        let c_path = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        #[allow(
            clippy::disallowed_methods,
            reason = "test fixture: makes the FIFO the test refuses to read"
        )]
        // Safety: `mkfifo` takes a NUL-terminated path and a mode; no memory is
        // shared. Returns 0 on success.
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo failed: {}", std::io::Error::last_os_error());

        struct FifoGuard(std::path::PathBuf);
        impl Drop for FifoGuard {
            fn drop(&mut self) {
                #[allow(
                    clippy::disallowed_methods,
                    reason = "test fixture cleanup of the FIFO"
                )]
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let _guard = FifoGuard(path.clone());

        // Run on a separate thread with its own runtime so a regression (a
        // blocking open) surfaces as a test timeout rather than a silent hang of
        // the whole suite — a runtime waits for its blocking-pool threads when it
        // is dropped, so this test's own runtime could not be the one stuck.
        let p = path.to_str().unwrap().to_string();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .build()
                .expect("build a test runtime");
            let result = rt.block_on(file_read(
                BlockingGate::data_only(),
                "t-fifo".into(),
                p,
                1024,
                |_| PathCheck::Allowed,
            ));
            let _ = tx.send(result);
        });

        let result = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("file_read on a FIFO must return promptly, not block");
        assert_eq!(
            result.outcome,
            Outcome::Failure as i32,
            "a FIFO must be refused as a non-regular file"
        );
        assert!(
            String::from_utf8_lossy(&result.stderr).contains("not a regular file"),
            "stderr must explain the refusal; got {:?}",
            String::from_utf8_lossy(&result.stderr)
        );
    }

    // -----------------------------------------------------------------------
    // ADR-0018 layer 2: the executor re-checks the RESOLVED target off the
    // open descriptor. A normal read is allowed; a symlink whose resolved
    // target is denied is refused before any bytes are read.
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn resolved_target_recheck_allows_normal_read() {
        let content = b"ok";
        let tmp = TempFile::new("recheck-allow", content);
        let result = file_read(
            BlockingGate::data_only(),
            "t".into(),
            tmp.path_str(),
            1024,
            |_| PathCheck::Allowed,
        )
        .await;
        assert_eq!(
            result.outcome,
            Outcome::Success as i32,
            "stderr={:?}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(result.stdout, content);
    }

    // Proves EX-70 (the re-check's rule reference reaches the result).
    #[tokio::test]
    async fn resolved_target_recheck_denies_symlinked_deny_target() {
        use std::os::unix::fs::symlink;

        // A real target, plus a symlink whose NAME would slip an exact-string
        // deny but whose RESOLVED path is the (denied) target.
        let target = TempFile::new("recheck-target", b"secret");
        let real = std::fs::canonicalize(target.path())
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let link = std::path::PathBuf::from(format!("{}.link", target.path().display()));
        #[allow(
            clippy::disallowed_methods,
            reason = "test fixture: the symlink whose resolved target is denied"
        )]
        symlink(target.path(), &link).unwrap();

        struct LinkGuard(std::path::PathBuf);
        impl Drop for LinkGuard {
            fn drop(&mut self) {
                #[allow(
                    clippy::disallowed_methods,
                    reason = "test fixture cleanup of the symlink"
                )]
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let _guard = LinkGuard(link.clone());

        let link_path = link.to_str().unwrap().to_string();
        let result = file_read(
            BlockingGate::data_only(),
            "t".into(),
            link_path,
            1024,
            |resolved| {
                if resolved == real {
                    PathCheck::Denied {
                        reason: "resolved to a denied target".to_string(),
                        rule: PolicyRuleRef {
                            rule_index: 3,
                            ..Default::default()
                        },
                    }
                } else {
                    PathCheck::Allowed
                }
            },
        )
        .await;

        assert_eq!(
            result.outcome,
            Outcome::DeniedByPolicy as i32,
            "a symlink resolving to a denied target must be denied by the re-check; stderr={:?}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(
            result.stdout.is_empty(),
            "a denied read must not leak any file content"
        );
        // The rule the re-check reports is the one on the result.
        assert_eq!(result.policy_rule.map(|r| r.rule_index), Some(3));
    }
}
