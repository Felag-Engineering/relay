//! Persisted dedup store for at-most-once Task execution (invariant 4; DI-16).
//!
//! A marker is durably recorded before a Task executes, so a retry with the same
//! task_id, after a reconnect or a daemon restart, returns a benign result without
//! re-executing. A crash between record and execute costs the Task (0 executions):
//! no-execution is preferred to double execution. A record error fails closed.
//!
//! Format: `<state_dir>/seen-tasks/<hex(task_id)>`, one empty marker per Task, its
//! mtime the record time; directory 0700 and files 0600 requested, as umask-masked
//! ceilings (ADR-0036). Non-hex entries are skipped on reload.
//!
//! Retention is 24 h by mtime, with a 100,000-entry capacity cap that never evicts a
//! marker younger than `MIN_RETENTION`: under a flood the store grows past the cap
//! rather than drop a live marker.
//!
//! Markers hold the id only, never captured output, so a duplicate always returns a
//! synthesized SUCCESS, even when the original failed. Exactly one store may exist
//! per directory, and `run_once` is the only entry, so record-before-execute cannot
//! be bypassed. The fsyncs run under the lock to keep check+record atomic; a
//! duplicate is only a map lookup.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::future::Future;
use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::gen::{Outcome, TaskResult};
use crate::not_executed::not_executed;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const SEEN_SUBDIR: &str = "seen-tasks";

/// Default retention window: Task IDs are remembered for 24 hours after recording,
/// far beyond the minutes-long retry window.
const RETENTION: Duration = Duration::from_secs(24 * 60 * 60);

/// Capacity-eviction age floor: capacity pressure never evicts a marker younger than
/// this, even over [`MAX_ENTRIES`], since a redelivered Task could then execute twice
/// (invariant 4). One hour is ~12× the 5-minute execution cap, and leaves the
/// 1 h–24 h band evictable. Must be less than [`RETENTION`].
const MIN_RETENTION: Duration = Duration::from_secs(60 * 60);

/// Secondary capacity cap: bounds memory and disk growth in a long-lived daemon.
///
/// Best-effort, not a hard bound: rather than evict a marker younger than
/// [`MIN_RETENTION`], the store grows past the cap, to about accept-rate ×
/// `MIN_RETENTION` under a sustained flood.
const MAX_ENTRIES: usize = 100_000;

/// Directory mode for the seen-tasks directory: owner-only (root-owned daemon state).
const DIR_MODE: u32 = 0o700;

/// File mode for each marker: owner-only read/write.
const FILE_MODE: u32 = 0o600;

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// Persisted dedup store for at-most-once Task execution.
///
/// Create exactly one per `seen-tasks/` directory per process: two instances would
/// have independent in-memory maps, and a duplicate could slip through one.
pub struct DedupStore {
    /// Absolute path to `<state_dir>/seen-tasks/`.
    dir: PathBuf,
    /// In-memory index: task_id → unix milliseconds of the record time (= file mtime).
    inner: Mutex<HashMap<String, i64>>,
    /// Retention window in milliseconds. Defaults to [`RETENTION`]; overridable via
    /// [`DedupStore::open_with`] in tests.
    retention_millis: i64,
    /// Capacity-eviction age floor in milliseconds. Defaults to
    /// [`MIN_RETENTION`]; overridable via `open_with` in tests. Capacity eviction never
    /// removes a marker younger than this.
    min_retention_millis: i64,
    /// Capacity cap. Defaults to [`MAX_ENTRIES`]; overridable via `open_with` in tests.
    max_entries: usize,
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

impl DedupStore {
    /// Opens (creating if absent) the seen-tasks store under `state_dir`, loads every
    /// persisted marker, then evicts past retention and capacity.
    ///
    /// The directory mode 0700 is a ceiling the umask may tighten, never forced back
    /// (ADR-0036). A umask that leaves no marker creatable makes `run_once` refuse
    /// every Task: failing closed beats re-widening what the operator removed
    /// (`umask_tightened_dedup_directory_never_executes_unrecorded`).
    pub fn open(state_dir: &Path) -> io::Result<Self> {
        Self::open_with(
            state_dir,
            RETENTION.as_millis() as i64,
            MIN_RETENTION.as_millis() as i64,
            MAX_ENTRIES,
        )
    }

    /// Runs `exec` for `task_id` at most once, honoring ADR-0004.
    ///
    /// A seen `task_id` returns a benign already-processed [`TaskResult`] without
    /// calling `exec`. Otherwise the id is durably recorded under the lock, the lock
    /// is released, and `exec` runs. If the marker cannot be written, returns a
    /// FAILURE without calling `exec`: an unrecorded Task could run again on retry.
    pub async fn run_once<F, Fut>(&self, task_id: &str, exec: F) -> TaskResult
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = TaskResult>,
    {
        // Acquire the lock, check, and record — all in a synchronous block so the
        // MutexGuard is dropped before we ever reach the `.await` on `exec`.
        // clippy::await_holding_lock would flag a guard surviving past `.await`;
        // this block ensures it does not.
        let record_result = {
            let mut guard = self.inner.lock().expect("dedup Mutex not poisoned");
            if guard.contains_key(task_id) {
                // Lock is released as `guard` drops on return.
                return already_processed_result(task_id);
            }
            // Record durably while holding the lock: keeps check+record atomic so no two
            // concurrent run_once calls can both see "not seen" for the same task_id.
            record_marker(
                &mut guard,
                &self.dir,
                task_id,
                self.retention_millis,
                self.min_retention_millis,
                self.max_entries,
            )
            // `guard` drops here — before the `.await` below.
        };

        // Fail closed: if the durable record failed, do not execute. Without a
        // persisted marker, at-most-once cannot be guaranteed on a retry.
        if let Err(e) = record_result {
            return not_executed(
                task_id.to_string(),
                Outcome::Failure,
                format!("dedup: failed to record task id before execute: {e}"),
            );
        }

        // Lock released; exec runs with no lock held.
        exec().await
    }
}

// ---------------------------------------------------------------------------
// Internal implementation
// ---------------------------------------------------------------------------

impl DedupStore {
    /// Internal constructor, parameterized for tests.
    ///
    /// Not `pub`: callers use [`DedupStore::open`] with the production defaults.
    /// The parameters override [`RETENTION`], [`MIN_RETENTION`] and [`MAX_ENTRIES`].
    fn open_with(
        state_dir: &Path,
        retention_millis: i64,
        min_retention_millis: i64,
        max_entries: usize,
    ) -> io::Result<Self> {
        let dir = state_dir.join(SEEN_SUBDIR);

        // DIR_MODE is a ceiling, deliberately umask-masked; no `set_permissions`
        // follow-up (ADR-0036; see [`DedupStore::open`]).
        fs::DirBuilder::new()
            .recursive(true)
            .mode(DIR_MODE)
            .create(&dir)?;

        // Load persisted markers into the in-memory index.
        let mut map = HashMap::new();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let name_str = name.to_string_lossy();

            // Only entries whose names are valid lowercase hex are our markers;
            // skip anything else (other tools, partially-written entries, future formats).
            let task_id_bytes = match hex_decode(&name_str) {
                Some(b) => b,
                None => continue,
            };
            let task_id = match String::from_utf8(task_id_bytes) {
                Ok(s) => s,
                Err(_) => continue, // non-UTF-8 ids are not ours; skip
            };

            // Use file mtime as the record timestamp (milliseconds since UNIX_EPOCH).
            let mtime_millis = entry
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .map(|t| t.duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as i64)
                .unwrap_or(0);

            map.insert(task_id, mtime_millis);
        }

        let now_millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64;
        evict_locked(
            &mut map,
            &dir,
            now_millis,
            retention_millis,
            min_retention_millis,
            max_entries,
        );

        Ok(DedupStore {
            dir,
            inner: Mutex::new(map),
            retention_millis,
            min_retention_millis,
            max_entries,
        })
    }
}

/// Synthesizes a benign already-processed [`TaskResult`] for a duplicate task_id.
///
/// Returns OUTCOME_SUCCESS: the proto has no already-processed outcome, and markers
/// keep no prior outcome (no captured output at rest), so this is SUCCESS even when
/// the original run failed.
fn already_processed_result(task_id: &str) -> TaskResult {
    TaskResult {
        policy_rule: None,
        task_id: task_id.to_string(),
        outcome: Outcome::Success as i32,
        exit_code: 0,
        stdout: vec![],
        stderr: b"task already processed; deduplicated (at-most-once, not re-run)".to_vec(),
        truncated: false,
        duration_millis: 0,
    }
}

/// Durably records `task_id` as seen, then runs eviction.
///
/// Creates `dir/<hex(task_id)>` and fsyncs both the file and the directory, so the
/// marker survives a power loss before exec. Called under the lock (see `run_once`).
///
/// A task_id over 127 bytes would exceed NAME_MAX once hex-encoded; it is refused
/// with a descriptive [`io::Error`] so the caller fails closed with a useful message.
fn record_marker(
    map: &mut HashMap<String, i64>,
    dir: &Path,
    task_id: &str,
    retention_millis: i64,
    min_retention_millis: i64,
    max_entries: usize,
) -> io::Result<()> {
    let hex = hex_encode(task_id.as_bytes());

    // NAME_MAX guard: reject over-long ids with a descriptive error before the
    // kernel can return ENAMETOOLONG (which is less diagnosable).
    if hex.len() > 255 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "task_id too long: hex filename ({} bytes) exceeds NAME_MAX (255); \
                 task_id byte length: {}",
                hex.len(),
                task_id.len()
            ),
        ));
    }

    let path = dir.join(&hex);

    // O_EXCL is a safety net behind the in-memory check. FILE_MODE is a ceiling the
    // umask may tighten, with no `set_permissions` follow-up (ADR-0036).
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(FILE_MODE)
        .open(&path)?;
    // Flush the file's inode (including mtime) to durable storage.
    file.sync_all()?;
    drop(file);
    // Flush the directory entry (filename → inode link) to durable storage.
    // Without this, a crash could leave the inode flushed but the directory entry not
    // yet written, making the marker invisible on the next reload from disk.
    let dir_fd = fs::File::open(dir)?;
    dir_fd.sync_all()?;

    // Record in the in-memory index (timestamp = now).
    let now_millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64;
    map.insert(task_id.to_string(), now_millis);

    // Capacity eviction: keep the store within bounds after every new record.
    evict_locked(
        map,
        dir,
        now_millis,
        retention_millis,
        min_retention_millis,
        max_entries,
    );

    Ok(())
}

/// Evicts expired (age > `retention_millis`) and excess (count > `max_entries`) entries,
/// subject to the capacity-eviction age floor (`min_retention_millis`).
///
/// Age eviction runs first; capacity eviction then removes the oldest entries but
/// never one younger than the floor (see [`MIN_RETENTION`]). Each marker file is
/// removed before its in-memory entry, ignoring removal errors. Called under the lock.
fn evict_locked(
    map: &mut HashMap<String, i64>,
    dir: &Path,
    now_millis: i64,
    retention_millis: i64,
    min_retention_millis: i64,
    max_entries: usize,
) {
    // Age-based eviction: entries older than the retention window are stale.
    let cutoff = now_millis.saturating_sub(retention_millis);
    let expired: Vec<String> = map
        .iter()
        .filter_map(|(id, &ts)| if ts < cutoff { Some(id.clone()) } else { None })
        .collect();
    for id in expired {
        let _ = fs::remove_file(marker_path(dir, &id));
        map.remove(&id);
    }

    // Capacity-based eviction: oldest-first until within the cap, but only among
    // entries at or beyond the age floor. Entries younger than the floor are
    // guaranteed-live and must not be evicted, even if that leaves the store over the
    // cap.
    if map.len() <= max_entries {
        return;
    }
    let floor = now_millis.saturating_sub(min_retention_millis);
    let mut evictable: Vec<(String, i64)> = map
        .iter()
        .filter(|(_, &ts)| ts <= floor) // only markers older than the floor
        .map(|(id, &ts)| (id.clone(), ts))
        .collect();
    evictable.sort_by_key(|(_, ts)| *ts); // ascending = oldest first

    let excess = map.len() - max_entries;
    for (id, _) in evictable.into_iter().take(excess) {
        let _ = fs::remove_file(marker_path(dir, &id));
        map.remove(&id);
    }
}

/// Returns the marker file path for `task_id`.
fn marker_path(dir: &Path, task_id: &str) -> PathBuf {
    dir.join(hex_encode(task_id.as_bytes()))
}

/// Encodes `bytes` as a lowercase hex string.
fn hex_encode(bytes: &[u8]) -> String {
    const CHARS: &[u8] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(CHARS[(b >> 4) as usize] as char);
        out.push(CHARS[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodes a lowercase-hex string to bytes.
///
/// Returns `None` on any invalid character, including uppercase hex, odd length, or
/// non-hex characters. The strict lowercase-only requirement lets `open_with` use this
/// as a filter to skip any non-marker entry in the seen-tasks directory — our encoder
/// (`hex_encode`) only produces lowercase, so anything else is not our marker.
fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    s.as_bytes()
        .chunks(2)
        .map(|pair| {
            let hi = hex_nibble(pair[0])?;
            let lo = hex_nibble(pair[1])?;
            Some((hi << 4) | lo)
        })
        .collect()
}

/// Decodes a single lowercase hex character to its nibble value.
///
/// Returns `None` for any character not in `[0-9a-f]`; uppercase is intentionally
/// rejected (see `hex_decode` above).
fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gen::{Outcome, TaskResult};
    // Shared ceiling assertion (ADR-0036) — one helper for the whole daemon, so a
    // third mode-assertion shape is never invented.
    use crate::identity::mode_assert;
    use crate::test_support::TempDir;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    // -----------------------------------------------------------------------
    // Test helpers
    // -----------------------------------------------------------------------

    /// A distinctive exec result (non-empty stdout) so tests can distinguish it from
    /// the benign already-processed result (which has empty stdout).
    fn make_task_result(task_id: &str) -> TaskResult {
        TaskResult {
            policy_rule: None,
            task_id: task_id.to_string(),
            outcome: Outcome::Success as i32,
            exit_code: 0,
            stdout: b"exec output".to_vec(),
            stderr: vec![],
            truncated: false,
            duration_millis: 1,
        }
    }

    // -----------------------------------------------------------------------
    // Tests
    // -----------------------------------------------------------------------

    /// A fresh task_id executes exactly once and returns the exec result.
    #[tokio::test]
    async fn fresh_task_executes_once() {
        let state_dir = TempDir::new("fresh-exec");
        let store = DedupStore::open(state_dir.path()).expect("open");

        let counter = Arc::new(AtomicUsize::new(0));
        let c = counter.clone();
        let result = store
            .run_once("t1", move || async move {
                c.fetch_add(1, Ordering::SeqCst);
                make_task_result("t1")
            })
            .await;

        assert_eq!(
            counter.load(Ordering::SeqCst),
            1,
            "exec must run exactly once"
        );
        assert_eq!(result.outcome, Outcome::Success as i32);
        assert_eq!(
            result.stdout, b"exec output",
            "must return exec result, not the benign already-processed result"
        );
    }

    /// Invariant 4: a Task ID seen once is never executed twice.
    /// The daemon shares one DedupStore across every reconnect, so this is the store half of
    /// the reconnect property: a Task ID the store has recorded runs once.
    // Proves DI-16.
    #[tokio::test]
    async fn invariant_4_a_task_id_seen_twice_by_one_dedup_store_runs_once() {
        let state_dir = TempDir::new("same-id-twice");
        let store = DedupStore::open(state_dir.path()).expect("open");

        let counter = Arc::new(AtomicUsize::new(0));

        let c = counter.clone();
        store
            .run_once("t1", move || async move {
                c.fetch_add(1, Ordering::SeqCst);
                make_task_result("t1")
            })
            .await;

        let c = counter.clone();
        let result = store
            .run_once("t1", move || async move {
                c.fetch_add(1, Ordering::SeqCst);
                make_task_result("t1")
            })
            .await;

        assert_eq!(
            counter.load(Ordering::SeqCst),
            1,
            "exec must run only once for the same task_id"
        );
        assert!(
            result
                .stderr
                .windows(b"already processed".len())
                .any(|w| w == b"already processed"),
            "second result stderr must contain 'already processed'"
        );
    }

    /// Dedup survives a simulated reconnect: dropping the in-memory store and reloading
    /// from disk must still recognize the previously-seen task_id.
    /// [AC: dedup across reconnect]
    // Proves DI-16.
    #[tokio::test]
    async fn dedup_survives_reconnect_reload() {
        let state_dir = TempDir::new("reconnect");

        let counter = Arc::new(AtomicUsize::new(0));

        {
            let store = DedupStore::open(state_dir.path()).expect("open first");
            let c = counter.clone();
            store
                .run_once("t1", move || async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    make_task_result("t1")
                })
                .await;
        } // store dropped here: in-memory map gone (simulates reconnect)

        // Re-open from the same dir (loads persisted markers from disk).
        let store = DedupStore::open(state_dir.path()).expect("open second");
        let c = counter.clone();
        let result = store
            .run_once("t1", move || async move {
                c.fetch_add(1, Ordering::SeqCst);
                make_task_result("t1")
            })
            .await;

        assert_eq!(
            counter.load(Ordering::SeqCst),
            1,
            "exec must not run again after reconnect reload"
        );
        assert!(
            result
                .stderr
                .windows(b"already processed".len())
                .any(|w| w == b"already processed"),
            "result after reload must be the benign already-processed result"
        );
    }

    /// Invariant 4: a Task ID seen once is never executed twice.
    /// A new DedupStore opened on the same state dir reloads the marker and refuses the re-run.
    // Proves DI-16.
    #[tokio::test]
    async fn invariant_4_a_task_id_seen_before_a_daemon_restart_never_runs_again() {
        let state_dir = TempDir::new("restart");

        let counter = Arc::new(AtomicUsize::new(0));

        {
            let store = DedupStore::open(state_dir.path()).expect("open");
            let c = counter.clone();
            store
                .run_once("t1", move || async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    make_task_result("t1")
                })
                .await;
        }

        // Construct a brand-new DedupStore from the same dir (simulates daemon restart).
        let store2 = DedupStore::open(state_dir.path()).expect("open after restart");
        let c = counter.clone();
        let result = store2
            .run_once("t1", move || async move {
                c.fetch_add(1, Ordering::SeqCst);
                make_task_result("t1")
            })
            .await;

        assert_eq!(
            counter.load(Ordering::SeqCst),
            1,
            "exec must not run again after daemon restart"
        );
        assert!(
            result
                .stderr
                .windows(b"already processed".len())
                .any(|w| w == b"already processed"),
            "result after restart must be the benign already-processed result"
        );
    }

    /// Two distinct task_ids each execute exactly once.
    /// [AC: two distinct each execute exactly once]
    #[tokio::test]
    async fn two_distinct_ids_both_run() {
        let state_dir = TempDir::new("two-ids");
        let store = DedupStore::open(state_dir.path()).expect("open");

        let counter = Arc::new(AtomicUsize::new(0));

        let ca = counter.clone();
        let ra = store
            .run_once("a", move || async move {
                ca.fetch_add(1, Ordering::SeqCst);
                make_task_result("a")
            })
            .await;

        let cb = counter.clone();
        let rb = store
            .run_once("b", move || async move {
                cb.fetch_add(1, Ordering::SeqCst);
                make_task_result("b")
            })
            .await;

        assert_eq!(
            counter.load(Ordering::SeqCst),
            2,
            "both distinct task_ids must execute exactly once each"
        );
        assert_eq!(ra.stdout, b"exec output", "'a' must return the exec result");
        assert_eq!(rb.stdout, b"exec output", "'b' must return the exec result");
    }

    /// The synthesized already-processed result has the documented shape.
    ///
    /// Documents the id-only persistence decision: the prior outcome is never retained,
    /// so duplicates always get SUCCESS even if the original run failed.
    #[tokio::test]
    async fn duplicate_returns_benign_result() {
        let state_dir = TempDir::new("benign");
        let store = DedupStore::open(state_dir.path()).expect("open");

        // First call: registers t1.
        store
            .run_once("t1", || async { make_task_result("t1") })
            .await;

        // Second call: must return the synthesized benign result.
        let result = store
            .run_once("t1", || async { make_task_result("t1") })
            .await;

        assert_eq!(
            result.outcome,
            Outcome::Success as i32,
            "benign result must be OUTCOME_SUCCESS (dedup is not a failure)"
        );
        assert_eq!(result.exit_code, 0, "benign result exit_code must be 0");
        assert!(
            result.stdout.is_empty(),
            "benign result stdout must be empty (id-only persistence, no output retained)"
        );
        assert!(
            result
                .stderr
                .windows(b"already processed".len())
                .any(|w| w == b"already processed"),
            "benign result stderr must mention 'already processed'"
        );
        assert!(
            !result.truncated,
            "benign result must not be marked truncated"
        );
        assert_eq!(
            result.duration_millis, 0,
            "benign result duration must be 0 (no exec ran)"
        );
    }

    /// Marker files and the seen-tasks directory carry restrictive Unix permissions.
    ///
    /// The declared modes are **ceilings**, not exact values (ADR-0036): the process
    /// umask may tighten what `DirBuilder::mode()` and `OpenOptions::mode()` produce, and
    /// nothing here may widen them back. So this asserts the two properties that are
    /// actually load-bearing — no bit beyond the declared mode (a regression that widens
    /// the store, such as a re-added `set_permissions` or a looser constant, fails under
    /// every umask), and the group/world bits clear outright — via the shared
    /// `mode_assert::assert_within` helper rather than a third assertion shape.
    ///
    /// The ceilings below are **literals, not `DIR_MODE`/`FILE_MODE`**. Deriving them
    /// from the production constants would make the ceiling rise in lockstep with any
    /// edit to those constants, so the check could never fail on a widened one (#509).
    // Proves DI-13.
    #[test]
    fn marker_permissions_are_restrictive() {
        let state_dir = TempDir::new("perms");
        let store = DedupStore::open_with(
            state_dir.path(),
            RETENTION.as_millis() as i64,
            MIN_RETENTION.as_millis() as i64,
            MAX_ENTRIES,
        )
        .expect("open_with");

        {
            let mut map = store.inner.lock().unwrap();
            record_marker(
                &mut map,
                &store.dir,
                "perm-test-task",
                RETENTION.as_millis() as i64,
                MIN_RETENTION.as_millis() as i64,
                MAX_ENTRIES,
            )
            .expect("record_marker");
        }

        mode_assert::assert_within(&store.dir, 0o700, 0o077, "seen-tasks dir");

        let marker = marker_path(&store.dir, "perm-test-task");
        mode_assert::assert_within(&marker, 0o600, 0o177, "marker file");
    }

    /// The daemon requests modes and never forces them: nothing the dedup store creates,
    /// directories included, is wider than the umask allows. This test and the enrollment
    /// one in `relay-transport` cover the daemon's two file writers, `identity.rs` and
    /// `dedup.rs`; `daemon/tests/policy_never_opened_for_write.rs` pins that there are no
    /// others. The default lane runs under the host's umask; the strict-umask lane
    /// (`make test-strict-umask`, part of `make verify` and CI) runs this same test at 077,
    /// which is the tightened-umask proof. The state directory does not exist yet, so the
    /// store makes it.
    // Proves DI-11.
    #[test]
    fn dedup_store_mode_is_a_ceiling_under_umask() {
        use std::os::unix::fs::MetadataExt;

        // Read, never set: the umask is process-global.
        let status = fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
        let umask = status
            .lines()
            .find_map(|l| l.strip_prefix("Umask:"))
            .map(|v| u32::from_str_radix(v.trim(), 8).expect("the umask is octal"))
            .expect("the status file has a Umask: line");

        let state_dir = TempDir::new("umask-ceiling");
        let store = DedupStore::open_with(
            state_dir.path(),
            RETENTION.as_millis() as i64,
            MIN_RETENTION.as_millis() as i64,
            MAX_ENTRIES,
        )
        .expect("open_with");
        {
            let mut map = store.inner.lock().unwrap();
            record_marker(
                &mut map,
                &store.dir,
                "umask-test-task",
                RETENTION.as_millis() as i64,
                MIN_RETENTION.as_millis() as i64,
                MAX_ENTRIES,
            )
            .expect("record_marker");
        }

        fn walk(path: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            out.push(path.to_path_buf());
            if path.is_dir() {
                for entry in fs::read_dir(path).expect("read dir") {
                    walk(&entry.expect("dir entry").path(), out);
                }
            }
        }
        let mut entries = Vec::new();
        walk(state_dir.path(), &mut entries);
        // The state directory, seen-tasks/ and the marker; anything else is held to the same rules.
        assert!(entries.len() >= 3, "visited only {entries:?}");
        assert!(entries.contains(&marker_path(&store.dir, "umask-test-task")));
        for path in &entries {
            let meta = fs::symlink_metadata(path).expect("stat entry");
            let mode = meta.mode();
            assert!(!meta.file_type().is_symlink(), "{path:?} is a symlink");
            assert_eq!(
                mode & 0o777 & umask,
                0,
                "{path:?} has mode {:04o}, wider than umask {umask:04o} allows",
                mode & 0o777
            );
            if meta.is_dir() {
                let parent = fs::symlink_metadata(path.parent().expect("parent")).unwrap();
                assert_eq!(mode & 0o5000, 0, "{path:?} has setuid or sticky bits");
                // mkdir inherits setgid from the parent; the daemon sets none.
                assert_eq!(
                    mode & 0o2000,
                    parent.mode() & 0o2000,
                    "{path:?} gained a setgid bit its parent lacks"
                );
            } else {
                assert_eq!(mode & 0o6000, 0, "{path:?} has setuid or setgid bits");
            }
        }
    }

    /// Probes whether this process's privileges bypass Unix permission checks.
    ///
    /// Creates a directory the caller could not write into under ordinary DAC (0600 —
    /// no search bit) and tries to create a file in it. Success means the caller holds
    /// `CAP_DAC_OVERRIDE` (unconfined root, which is what a dev container and some CI
    /// images give you); failure means DAC applies. This probes the *capability*, not
    /// the uid, because the capability is what actually decides the outcome below.
    fn dac_is_bypassed() -> bool {
        let probe = TempDir::new("dac-probe");
        let dir = probe.path().join("no-search");
        // TempDir only names a path; DedupStore::open normally creates it.
        fs::create_dir_all(&dir).expect("probe dir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o600)).expect("probe chmod");
        let bypassed = fs::File::create(dir.join("x")).is_ok();
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        bypassed
    }

    /// The umask boundary's accepted consequence, demonstrated (ADR-0036, ADR-0004).
    ///
    /// A umask of `0o100` strips user-execute from the `0o700` directory this store
    /// requests, and a directory without user-execute cannot have files created in it.
    /// The store no longer forces the mode back, so that state is now reachable on a
    /// Node — and the claim that it is *safe* has to be demonstrated, not asserted.
    ///
    /// The directory is chmod'd here rather than by setting the umask: `umask(2)` is
    /// process-global, so a test that set it would corrupt every test running beside it
    /// (the strict-umask lane carries an ambient umask instead — see the Makefile). The
    /// resulting on-disk state is identical to what `umask 0100` leaves.
    ///
    /// Both privilege levels are asserted, because both are real and neither is a skip:
    ///
    /// - **DAC applies** (any unprivileged process; a root daemon whenever the umask
    ///   removes a bit its remaining capabilities do not restore — the shipped unit
    ///   bounds the daemon to `CAP_DAC_READ_SEARCH`, so it has no `CAP_DAC_OVERRIDE`):
    ///   the marker cannot be written, `run_once` **fails closed**, and `exec` never
    ///   runs. At-most-once (invariant 4) holds, and the failure is loud and
    ///   attributable to the operator's own setting.
    /// - **DAC is bypassed** (`CAP_DAC_OVERRIDE`): the tightened directory is still
    ///   usable, so the Task runs — exactly once, with its marker durably recorded.
    ///   At-most-once holds here too.
    ///
    /// There is no third outcome, and in particular no outcome where a Task executes
    /// without a marker behind it. That is the whole safety argument for removing the
    /// forced `set_permissions`.
    // Proves DI-13.
    #[tokio::test]
    async fn umask_tightened_dedup_directory_never_executes_unrecorded() {
        let state_dir = TempDir::new("no-exec-bit");
        let store = DedupStore::open_with(
            state_dir.path(),
            RETENTION.as_millis() as i64,
            MIN_RETENTION.as_millis() as i64,
            MAX_ENTRIES,
        )
        .expect("open_with");

        // Exactly what `umask 0100` would have left: 0700 & !0100 == 0600.
        fs::set_permissions(&store.dir, fs::Permissions::from_mode(0o600))
            .expect("drop the directory's user-execute bit");

        let task_id = "task-under-pathological-umask";
        let ran = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&ran);
        let result = store
            .run_once(task_id, move || async move {
                flag.store(true, Ordering::SeqCst);
                make_task_result(task_id)
            })
            .await;

        // Restore the bit first: every assertion below may panic, and TempDir's
        // recursive remove needs a traversable directory to clean up.
        let _ = fs::set_permissions(&store.dir, fs::Permissions::from_mode(0o700));

        if dac_is_bypassed() {
            assert!(
                ran.load(Ordering::SeqCst),
                "with CAP_DAC_OVERRIDE the tightened directory is still writable, so \
                 the Task must run"
            );
            assert_eq!(
                result.outcome,
                Outcome::Success as i32,
                "a Task that ran must report its own outcome"
            );
            assert!(
                marker_path(&store.dir, task_id).exists(),
                "a Task that ran must have left a durable marker behind it — executing \
                 without one is the at-least-once failure ADR-0004 forbids"
            );
            return;
        }

        assert!(
            !ran.load(Ordering::SeqCst),
            "exec must NOT run when the durable marker cannot be written — executing \
             here would be at-least-once (ADR-0004)"
        );
        assert_eq!(
            result.outcome,
            Outcome::Failure as i32,
            "an unrecordable Task must be refused as FAILURE, not silently succeed"
        );
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(
            stderr.contains("failed to record task id before execute"),
            "the refusal must name the durable-record failure so it is attributable to \
             the umask; got {stderr:?}"
        );
        assert!(
            !marker_path(&store.dir, task_id).exists(),
            "no marker may exist for a refused Task"
        );
    }

    /// Capacity eviction removes the oldest marker when the cap is exceeded.
    ///
    /// Uses direct timestamp control (not wall-clock ordering) for determinism on
    /// coarse-resolution CI clocks where consecutive records might share a timestamp.
    #[tokio::test]
    async fn capacity_cap_evicts_oldest() {
        let state_dir = TempDir::new("cap-evict");
        // max_entries=2: adding a third entry must evict the oldest. A zero age
        // floor isolates the capacity mechanics here — the dedicated floor test
        // (`age_floor_protects_a_young_marker_from_capacity_eviction`) covers #340.
        let store = DedupStore::open_with(state_dir.path(), RETENTION.as_millis() as i64, 0, 2)
            .expect("open_with");

        // Reference time: well within the 24h retention window for both a and b.
        let now_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        let ts_a = now_ts - 3_000; // oldest (3 s ago)
        let ts_b = now_ts - 2_000; // middle  (2 s ago)

        // Insert "a" and "b" directly with controlled timestamps so the oldest-first
        // eviction order is deterministic regardless of CI clock resolution.
        {
            let mut map = store.inner.lock().unwrap();

            let path_a = marker_path(&store.dir, "a");
            fs::File::create(&path_a).expect("create marker a");
            fs::set_permissions(&path_a, fs::Permissions::from_mode(FILE_MODE))
                .expect("chmod marker a");
            map.insert("a".to_string(), ts_a);

            let path_b = marker_path(&store.dir, "b");
            fs::File::create(&path_b).expect("create marker b");
            fs::set_permissions(&path_b, fs::Permissions::from_mode(FILE_MODE))
                .expect("chmod marker b");
            map.insert("b".to_string(), ts_b);
        }

        // run_once("c") calls record_marker → evict_locked (map has a,b,c = 3 > cap 2).
        // evict_locked sorts ascending and removes the first (oldest): "a".
        let counter = Arc::new(AtomicUsize::new(0));
        let c = counter.clone();
        store
            .run_once("c", move || async move {
                c.fetch_add(1, Ordering::SeqCst);
                make_task_result("c")
            })
            .await;
        assert_eq!(counter.load(Ordering::SeqCst), 1, "'c' must execute");

        // "a" must be evicted from both the map and disk.
        assert!(
            !store.inner.lock().unwrap().contains_key("a"),
            "'a' must be evicted from the in-memory map"
        );
        assert!(
            !marker_path(&store.dir, "a").exists(),
            "'a' marker file must be deleted from disk"
        );

        // "b" must be retained.
        assert!(
            store.inner.lock().unwrap().contains_key("b"),
            "'b' must remain in the in-memory map"
        );

        // run_once("a") must re-execute because "a" was evicted.
        let counter2 = Arc::new(AtomicUsize::new(0));
        let c2 = counter2.clone();
        let result = store
            .run_once("a", move || async move {
                c2.fetch_add(1, Ordering::SeqCst);
                make_task_result("a")
            })
            .await;
        assert_eq!(
            counter2.load(Ordering::SeqCst),
            1,
            "evicted 'a' must re-execute"
        );
        assert_eq!(
            result.stdout, b"exec output",
            "re-executed 'a' must return the exec result, not the benign already-processed result"
        );
    }

    /// Age floor (issue #340): capacity eviction must NOT drop a marker younger than
    /// the floor, even when the store is over the cap — dropping a still-live marker
    /// would let a redelivered Task execute twice (ADR-0004). Here the cap is 1 and the
    /// floor is 1 h, and every entry is recent, so the over-cap store must keep them all
    /// and a re-send of any id must still be deduplicated.
    ///
    /// Non-vacuous: the pre-#340 code (oldest-first with no floor) would evict "old" to
    /// satisfy cap=1, and the re-send of "old" below would then re-execute — exactly the
    /// at-most-once violation this guards.
    #[tokio::test]
    async fn age_floor_protects_a_young_marker_from_capacity_eviction() {
        let state_dir = TempDir::new("age-floor");
        // cap=1, floor=1h. A flood of fresh ids all sit inside the floor.
        let store = DedupStore::open_with(
            state_dir.path(),
            RETENTION.as_millis() as i64,
            MIN_RETENTION.as_millis() as i64,
            1,
        )
        .expect("open_with");

        let now_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;

        // Seed "old": recent (5 min ago) but the OLDEST — the entry oldest-first
        // eviction would target first. It is still well within the 1 h floor.
        {
            let mut map = store.inner.lock().unwrap();
            let path = marker_path(&store.dir, "old");
            fs::File::create(&path).expect("create marker old");
            fs::set_permissions(&path, fs::Permissions::from_mode(FILE_MODE)).expect("chmod");
            map.insert("old".to_string(), now_ts - 5 * 60 * 1_000);
        }

        // Record two more fresh ids via the real path. Each record runs capacity
        // eviction with the store at 2 then 3 entries, all over the cap of 1 — but
        // every entry is inside the floor, so NONE may be evicted.
        for id in ["mid", "new"] {
            store.run_once(id, || async { make_task_result("x") }).await;
        }

        // All three markers survive despite being 3× over the cap.
        for id in ["old", "mid", "new"] {
            assert!(
                store.inner.lock().unwrap().contains_key(id),
                "'{id}' is within the age floor and must not be capacity-evicted"
            );
            assert!(
                marker_path(&store.dir, id).exists(),
                "'{id}' marker file must remain on disk"
            );
        }

        // The load-bearing consequence: the oldest marker still dedups a re-send,
        // so a redelivered Task does not execute twice.
        let counter = Arc::new(AtomicUsize::new(0));
        let c = counter.clone();
        let result = store
            .run_once("old", move || async move {
                c.fetch_add(1, Ordering::SeqCst);
                make_task_result("old")
            })
            .await;
        assert_eq!(
            counter.load(Ordering::SeqCst),
            0,
            "the protected 'old' marker must still deduplicate its retry (no re-execution)"
        );
        assert!(
            result
                .stderr
                .windows(b"already processed".len())
                .any(|w| w == b"already processed"),
            "re-sent 'old' must return the benign already-processed result"
        );
    }

    /// Age-based eviction removes expired entries and retains recent ones.
    ///
    /// Uses direct timestamp control for determinism (not relying on actual file mtimes
    /// or wall-clock advancing between inserts).
    #[test]
    fn evict_removes_expired_by_age() {
        let state_dir = TempDir::new("evict-age");
        let store = DedupStore::open_with(
            state_dir.path(),
            RETENTION.as_millis() as i64,
            MIN_RETENTION.as_millis() as i64,
            MAX_ENTRIES,
        )
        .expect("open_with");

        let now_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;

        // "expired": 1 second past the 24h retention window.
        let expired_ts = now_ts - RETENTION.as_millis() as i64 - 1_000;
        // "recent": 1 second ago — well within the retention window.
        let recent_ts = now_ts - 1_000;

        {
            let mut map = store.inner.lock().unwrap();

            let path_exp = marker_path(&store.dir, "expired-task");
            fs::File::create(&path_exp).expect("create expired marker");
            map.insert("expired-task".to_string(), expired_ts);

            let path_rec = marker_path(&store.dir, "recent-task");
            fs::File::create(&path_rec).expect("create recent marker");
            map.insert("recent-task".to_string(), recent_ts);

            evict_locked(
                &mut map,
                &store.dir,
                now_ts,
                RETENTION.as_millis() as i64,
                MIN_RETENTION.as_millis() as i64,
                MAX_ENTRIES,
            );

            assert!(
                !map.contains_key("expired-task"),
                "'expired-task' must be evicted from the in-memory map"
            );
            assert!(
                !marker_path(&store.dir, "expired-task").exists(),
                "'expired-task' marker must be deleted from disk"
            );

            assert!(
                map.contains_key("recent-task"),
                "'recent-task' must remain in the in-memory map"
            );
            assert!(
                marker_path(&store.dir, "recent-task").exists(),
                "'recent-task' marker must remain on disk"
            );
        }
    }

    /// Two CONCURRENT `run_once` calls for the same task_id, racing on separate OS
    /// threads, must still execute exactly once — the central at-most-once invariant
    /// (ADR-0004 #4). All tests above call `run_once` sequentially, which cannot
    /// exercise the TOCTOU window between the in-memory `contains_key` check and
    /// `record_marker` (dedup.rs:168-184).
    ///
    /// Uses `tokio::spawn` (NOT `tokio::join!` on bare futures) on a multi-thread
    /// runtime with 2 worker threads, so the two `run_once` calls genuinely race on
    /// separate OS threads over the shared `std::sync::Mutex` critical section.
    /// `tokio::join!` on bare async fn calls (with no internal `.await` in the exec
    /// closure) would poll each to completion sequentially within a single task —
    /// structurally incapable of catching the exact TOCTOU this test exists to guard,
    /// a fresh instance of the bug this issue exists to fix.
    ///
    /// Looped: a single race is not guaranteed to hit a reintroduced TOCTOU window on
    /// every run, so iterate to raise detection confidence.
    ///
    /// Non-vacuous: the check+record block runs under one synchronous `Mutex` with no
    /// `.await` inside; a TOCTOU refactor that drops the lock between the check and the
    /// record would let both spawned tasks observe "not seen" and both call `exec`,
    /// making `counter == 2` and failing the assertion below.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_same_id_executes_once() {
        for i in 0..20 {
            let state_dir = TempDir::new(&format!("concurrent-{i}"));
            let store = Arc::new(DedupStore::open(state_dir.path()).expect("open"));
            let counter = Arc::new(AtomicUsize::new(0));

            let (s1, c1) = (Arc::clone(&store), Arc::clone(&counter));
            let h1 = tokio::spawn(async move {
                s1.run_once("dup", move || async move {
                    c1.fetch_add(1, Ordering::SeqCst);
                    make_task_result("dup")
                })
                .await
            });

            let (s2, c2) = (Arc::clone(&store), Arc::clone(&counter));
            let h2 = tokio::spawn(async move {
                s2.run_once("dup", move || async move {
                    c2.fetch_add(1, Ordering::SeqCst);
                    make_task_result("dup")
                })
                .await
            });

            let (ra, rb) = tokio::join!(h1, h2); // join! on JoinHandles: awaits both spawned tasks
            let (ra, rb) = (
                ra.expect("task 1 must not panic"),
                rb.expect("task 2 must not panic"),
            );

            assert_eq!(
                counter.load(Ordering::SeqCst),
                1,
                "iteration {i}: exec must run exactly once across two concurrent run_once \
                 calls for the same task_id"
            );

            let is_benign = |r: &TaskResult| {
                r.stdout.is_empty()
                    && r.stderr
                        .windows(b"already processed".len())
                        .any(|w| w == b"already processed")
            };
            let is_exec = |r: &TaskResult| r.stdout == b"exec output";
            let (a_exec, b_exec) = (is_exec(&ra), is_exec(&rb));
            let (a_benign, b_benign) = (is_benign(&ra), is_benign(&rb));

            assert!(
                a_exec != b_exec,
                "iteration {i}: exactly one of the two results must be the exec result; got a_exec={a_exec} b_exec={b_exec}"
            );
            assert!(
                a_benign != b_benign,
                "iteration {i}: exactly one of the two results must be the benign already-processed result; got a_benign={a_benign} b_benign={b_benign}"
            );
        }
    }

    /// Fail-closed on record error: when the marker cannot be durably recorded (here,
    /// the NAME_MAX guard at dedup.rs:330 rejects an over-long task_id), `run_once`
    /// must return FAILURE and NEVER call `exec` (dedup.rs:188-198). At-most-once means
    /// preferring no-execution over at-least-once when we cannot guarantee the marker
    /// will be found on retry.
    ///
    /// Non-vacuous: flipping fail-closed to fail-open (running exec / returning the exec
    /// result on a record error) would make `ran == true` and `outcome == Success`,
    /// failing every assertion below.
    #[tokio::test]
    async fn record_error_fails_closed() {
        let state_dir = TempDir::new("fail-closed");
        let store = DedupStore::open(state_dir.path()).expect("open");

        // 200-char task_id -> hex filename is 400 bytes, exceeding NAME_MAX (255) ->
        // record_marker returns Err before ever reaching exec.
        let task_id = "a".repeat(200);

        let ran = Arc::new(AtomicBool::new(false));
        let ran_c = Arc::clone(&ran);
        let result = store
            .run_once(&task_id, move || async move {
                ran_c.store(true, Ordering::SeqCst);
                make_task_result("x")
            })
            .await;

        assert!(
            !ran.load(Ordering::SeqCst),
            "exec must never run on a record error"
        );
        assert_eq!(result.outcome, Outcome::Failure as i32);
        assert_eq!(result.exit_code, -1);
        assert!(
            result
                .stderr
                .windows(b"failed to record task id before execute".len())
                .any(|w| w == b"failed to record task id before execute"),
            "stderr must contain the fail-closed message; got {:?}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
}
