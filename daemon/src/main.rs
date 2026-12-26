use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Channel;
use tonic::Streaming;
use tracing::{debug, error, info, warn};
use tracing_subscriber::prelude::*;
use tracing_subscriber::EnvFilter;

mod catalog;
mod config;
mod dedup;
mod dispatch;
mod join;
mod policy_check;
mod scheduler;
mod selfref;
mod services;
mod shutdown;
mod version;

use cancel::CancelRegistry;
use config::Config;
use scheduler::Scheduler;
use services::Services;
use shutdown::{Inflight, Shutdown, ShutdownContext};
use tunnel::{Backoff, RECONNECT_BACKOFF_BASE, RECONNECT_BACKOFF_CAP};

// Crate-private aliases so `crate::x::...` paths in the remaining modules resolve
// unchanged after the workspace split.
pub(crate) use relay_exec::{cancel, executor, not_executed};
pub(crate) use relay_log as log_field;
pub(crate) use relay_ops::{operations, templates};
pub(crate) use relay_policy as policy;
pub(crate) use relay_proto as gen;
#[cfg(test)]
pub(crate) use relay_test_support as test_support;
pub(crate) use relay_transport::{enroll, identity, renew, tunnel};

use relay_log::log_fmt_layer;
use relay_transport::rand_unit;

use gen::{
    daemon_message, relay_message, tunnel_client::TunnelClient, ArgMatcher, DaemonMessage,
    DenyRule, Facts, Heartbeat, Hello, OperationRule, PolicySnapshot, RelayMessage, TaskRequest,
};

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

/// The heartbeat period. Built in, not a setting: the Relay marks a Node
/// offline after three missed intervals, and `relay/cmd/relay` pins its copy of
/// this value to this one.
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(60);

/// The fraction each heartbeat delay is jittered by (±20%).
const HEARTBEAT_JITTER_FRACTION: f64 = 0.2;

/// Applies symmetric jitter to `interval`.
///
/// `jitter_frac` is the fraction of the interval to jitter by (e.g. 0.2 → ±20%).
/// `sample` must be in [0, 1); it is multiplied to produce a delay in
/// `[interval*(1-jitter_frac), interval*(1+jitter_frac)]`.
fn heartbeat_delay(interval: Duration, jitter_frac: f64, sample: f64) -> Duration {
    let scale = (1.0 + jitter_frac * (sample * 2.0 - 1.0)).max(0.0);
    interval.mul_f64(scale)
}

/// Loads the persisted identity of an enrolled Node. It never re-enrolls: four
/// identity files that do not load are an error, never a fresh enrollment, and
/// there is no plaintext fallback (ADR-0005, invariant 6).
fn load_enrolled() -> Result<(Config, crate::identity::Identity), Box<dyn std::error::Error>> {
    let config = Config::from_env().map_err(|e| e.to_string())?;
    let identity = identity::load_identity(&config.state_dir)?.ok_or(
        "identity files are present but do not hold a usable identity; \
         refusing to connect (fail closed, no re-enrollment)",
    )?;
    Ok((config, identity))
}

/// The Policy the daemon runs with, from the result of loading it.
///
/// A refused fragment or Policy directory is an error, so `main` exits non-zero
/// (DI-36). Any other failure, including an unreadable Policy file or a missing
/// one with no fragment (DI-20), falls back to deny-all with a warning naming what
/// failed. Fragment and directory outcomes are logged here; the loader logs a
/// Policy-file refusal itself.
fn startup_policy(
    loaded: Result<policy::Policy, policy::PolicyError>,
    path: &Path,
    dir: &Path,
) -> Result<policy::Policy, policy::PolicyError> {
    match loaded {
        Ok(p) => {
            if p.composed_without_policy_file() {
                // Not an error (DI-20), but every deny the file would hold is
                // gone, so a mistyped path or a removed file must be visible.
                tracing::warn!(
                    path = %path.display(),
                    dir = %dir.display(),
                    "no policy file; composing the Policy directory's fragments alone"
                );
            }
            info!(path = %path.display(), dir = %dir.display(), fingerprint = %p.fingerprint(), "policy loaded");
            Ok(p)
        }
        Err(e) if e.refuses_start() => {
            tracing::error!(
                path = %path.display(),
                dir = %dir.display(),
                error = %e,
                "policy fragment or Policy directory refused; refusing to start (fail closed)"
            );
            Err(e)
        }
        Err(e) => {
            // A TOML error spans several lines, its reason (an unknown key
            // included) last; Debug-escaping keeps the whole reason on the one
            // journal line that says the Policy is deny-all.
            tracing::warn!(
                path = %path.display(),
                dir = %dir.display(),
                error = ?e.to_string(),
                "policy load failed; using deny-all policy (fail closed)"
            );
            // from_toml_str("") produces a valid deny-all Policy: no allow
            // rules → every evaluate call returns Deny{rule: None}.
            Ok(policy::from_toml_str("").expect("empty TOML must produce deny-all Policy"))
        }
    }
}

/// Builds the `Hello` the relay-daemon opens the stream with.
///
/// It never sets `node_id`: the Relay takes a Node's identity only from the
/// verified client certificate (NC-38, ADR-0006). `..Default::default()` leaves
/// that deprecated field out without naming it.
fn hello(
    facts: Facts,
    node_labels: &[(String, String)],
    policy: &policy::Policy,
    templates: &templates::TemplateSet,
) -> Hello {
    Hello {
        // The build-stamped version (ADR-0014): this is the sole input to the
        // Relay's minimum-daemon-version dispatch gate, so it is always valid
        // semver and always ordered truthfully against the release it
        // precedes — see version.rs.
        daemon_version: version::version().to_string(),
        facts: Some(facts),
        labels: enroll::node_labels_to_proto(node_labels),
        policy_fingerprint: policy.fingerprint().to_string(),
        // Beside the Policy fingerprint, from the same live set the dispatch
        // path resolves against (ADR-0021): the Relay's fleet-wide
        // template-drift signal. Report-only — templates are locally rooted
        // and never settable over the wire (ADR-0002).
        template_set_fingerprint: templates.fingerprint().to_string(),
        ..Default::default()
    }
}

/// Assembles a `PolicySnapshot` from the live, loaded Policy for the Relay to
/// display.
///
/// Report-only (ADR-0002, ADR-0011): every field comes from `policy`'s own
/// accessors, with no re-evaluation, and the fingerprint is the one `Hello` sends.
/// The rule lists mirror every `[[operation]]`/`[[deny]]` block in composition
/// order.
fn policy_snapshot(policy: &policy::Policy) -> PolicySnapshot {
    PolicySnapshot {
        raw_exec_enabled: policy.raw_exec_enabled(),
        raw_allow_patterns: policy.raw_allow_patterns(),
        raw_deny_patterns: policy.raw_deny_patterns(),
        allowed_operations: policy.allowed_operations(),
        policy_fingerprint: policy.fingerprint().to_string(),
        operation_rules: policy
            .operation_allow_rules()
            .into_iter()
            .map(|r| OperationRule {
                name: r.name,
                allowed_args: r
                    .allowed_args
                    .into_iter()
                    .map(|values| ArgMatcher { values })
                    .collect(),
            })
            .collect(),
        deny_rules: policy
            .deny_rules()
            .into_iter()
            .map(|r| DenyRule {
                name: r.name,
                args: r
                    .args
                    .into_iter()
                    .map(|values| ArgMatcher { values })
                    .collect(),
            })
            .collect(),
    }
}

/// The outcome of one `run_tunnel` session, reported to `reconnect_loop` so it
/// can decide whether to reset the reconnect backoff.
///
/// "Healthy" means `client.open()` succeeded. A revoked or wrong-CA Node fails in
/// `connect_mtls` and never resets the backoff.
enum TunnelExit {
    /// `open()`/Hello send failed — the stream never authenticated. The
    /// backoff is not reset.
    NotEstablished(Box<dyn std::error::Error + Send + Sync>),
    /// The Relay closed the stream cleanly after a healthy `open()`. The
    /// backoff is reset.
    ClosedClean,
    /// The stream errored mid-session after a healthy `open()`. The backoff
    /// is reset.
    DroppedMidSession(Box<dyn std::error::Error + Send + Sync>),
    /// A shutdown signal was received; in-flight Tasks were drained (or
    /// killed at grace expiry) and the stream was closed cleanly. The caller
    /// must not reconnect: the process is exiting.
    ShutdownComplete,
}

/// Hard upper bound on Tasks held in flight at once, across risk classes: a local
/// DoS backstop, not a throughput knob. The scheduler bounds how many execute, not
/// how many are parked; without this, a Relay ignoring its blast cap (invariant 5),
/// or a compromised one, could exhaust the privileged daemon's memory.
///
/// Fixed and generous; a constant cannot be raised over the wire, which is the point.
const MAX_INFLIGHT_TASKS: usize = 1024;

/// The daemon's outbound half of the stream is gone: nothing more can be sent.
struct OutboundClosed;

/// Queues `body` as the next message to the Relay.
async fn send_body(
    tx: &mpsc::Sender<DaemonMessage>,
    body: daemon_message::Body,
) -> Result<(), OutboundClosed> {
    tx.send(DaemonMessage { body: Some(body) })
        .await
        .map_err(|_| OutboundClosed)
}

/// Queues what every stream opens with (NC-19): Hello, then the full
/// PolicySnapshot its `policy_fingerprint` summarizes, then the TemplateSnapshot
/// for the Relay's per-Node discovery view. The snapshots are report-only
/// (ADR-0002/0011/0021) and come from the live sets dispatch resolves against.
async fn send_opening_messages(
    tx: &mpsc::Sender<DaemonMessage>,
    facts: Facts,
    node_labels: &[(String, String)],
    services: &Services,
) -> Result<(), OutboundClosed> {
    let hello = hello(facts, node_labels, &services.policy, &services.templates);
    send_body(tx, daemon_message::Body::Hello(hello)).await?;
    let policy = policy_snapshot(&services.policy);
    send_body(tx, daemon_message::Body::Policy(policy)).await?;
    let templates = services.templates.snapshot();
    send_body(tx, daemon_message::Body::Templates(templates)).await
}

/// Emits a Heartbeat every [`HEARTBEAT_INTERVAL`], jittered, until the stream
/// closes. Jitter spreads send times across a bulk-restarted fleet so daemons do
/// not all arrive at the Relay simultaneously; each iteration re-samples so the
/// spread is maintained over the lifetime of the connection.
fn spawn_heartbeat(tx: mpsc::Sender<DaemonMessage>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(heartbeat_delay(
                HEARTBEAT_INTERVAL,
                HEARTBEAT_JITTER_FRACTION,
                rand_unit(),
            ))
            .await;
            let heartbeat = Heartbeat {
                unix_millis: now_millis(),
            };
            if send_body(&tx, daemon_message::Body::Heartbeat(heartbeat))
                .await
                .is_err()
            {
                break;
            }
        }
    })
}

/// Reads the Relay's first message, which must be its Ping (handshake
/// confirmation). Any other message is logged and the session goes on; `Err` is
/// the exit of a stream that ended instead.
async fn await_ping(inbound: &mut Streaming<RelayMessage>) -> Result<(), TunnelExit> {
    match inbound.message().await {
        Ok(Some(msg)) => match msg.body {
            Some(relay_message::Body::Ping(ping)) => {
                info!(unix_millis = ping.unix_millis, "received Ping from Relay");
            }
            Some(_) => error!("expected Ping as first RelayMessage"),
            None => error!("received empty RelayMessage body"),
        },
        Ok(None) => return Err(TunnelExit::ClosedClean),
        Err(e) => return Err(TunnelExit::DroppedMidSession(Box::new(e))),
    }
    Ok(())
}

/// One open stream's handling of the Relay's messages.
///
/// `handle` never awaits a Task or the scheduler, so `TaskCancel` and `PolicyQuery`
/// messages are served while Tasks run or queue.
struct Session<'a> {
    tx: mpsc::Sender<DaemonMessage>,
    services: Arc<Services>,
    /// Outlives the stream: its cancel registry and in-flight gauge reach a Task
    /// that outlived the connection it arrived on.
    ctx: &'a ShutdownContext,
}

impl Session<'_> {
    async fn handle(&self, body: Option<relay_message::Body>) -> Result<(), OutboundClosed> {
        match body {
            Some(relay_message::Body::Task(task_req)) => self.admit_task(task_req).await,
            Some(relay_message::Body::TaskCancel(tc)) => {
                // Unknown/finished task_id → no-op (ADR-0013).
                // Emits nothing: the spawned Task itself sends the one TaskResult.
                self.ctx.registry.cancel(&tc.task_id);
                Ok(())
            }
            Some(relay_message::Body::PolicyQuery(query)) => {
                // Read-only Policy evaluation (ADR-0011): no dedup, no executor.
                let verdict = dispatch::evaluate_policy_query(
                    &query,
                    &self.services.policy,
                    &self.services.templates,
                );
                send_body(&self.tx, daemon_message::Body::PolicyVerdict(verdict)).await
            }
            // Forward-compatibility: ignore unknown message types.
            Some(_) | None => Ok(()),
        }
    }

    /// Spawns the Task, or refuses it inline past [`MAX_INFLIGHT_TASKS`].
    ///
    /// Race-free: only the single inbound loop enters the gauge. A refused Task is
    /// neither registered nor recorded, so a re-send may still run.
    async fn admit_task(&self, task_req: TaskRequest) -> Result<(), OutboundClosed> {
        if self.ctx.inflight.count() < MAX_INFLIGHT_TASKS {
            self.spawn_task(task_req);
            return Ok(());
        }
        warn!(
            task_id = log_field::untrusted(&task_req.task_id),
            cap = MAX_INFLIGHT_TASKS,
            "refusing Task: daemon at in-flight backstop",
        );
        let refused = dispatch::overloaded_result(task_req.task_id);
        send_body(&self.tx, daemon_message::Body::TaskResult(refused)).await
    }

    /// Runs the Task detached, through dispatch's full pipeline, and sends its one
    /// `TaskResult`.
    fn spawn_task(&self, task_req: TaskRequest) {
        // The true receipt time, captured before spawning. The scheduler uses this
        // as the single clock origin for the Task's timeout budget, covering both
        // queue-wait time and execution time.
        let received_at = tokio::time::Instant::now();
        // Register before spawn, so no TaskCancel can precede the entry.
        // First-writer-wins: a redelivered in-flight id gets None; it still spawns
        // (dedup makes it a no-op) but must not deregister the live owner's handle.
        let registry = self.ctx.registry.clone();
        let cancel_rx = registry.register(&task_req.task_id);
        let owns_registration = cancel_rx.is_some();
        // Counts this Task until its result is enqueued on `tx`, past the registry
        // entry, so inflight-idle means "all results enqueued" for the shutdown
        // drain.
        let guard = self.ctx.inflight.enter();
        let services = Arc::clone(&self.services);
        let tx = self.tx.clone();
        tokio::spawn(async move {
            let result = dispatch::dispatch(&task_req, &services, received_at, cancel_rx).await;
            // Deregister before sending so a later TaskCancel is a no-op, but only
            // if this lifecycle owns the entry.
            if owns_registration {
                registry.deregister(&task_req.task_id);
            }
            if send_body(&tx, daemon_message::Body::TaskResult(result))
                .await
                .is_err()
            {
                error!("outbound channel closed while sending TaskResult");
            }
            // Dropped last: the guard must outlive the send above so the drain's
            // `wait_idle()` only wakes once the result is actually enqueued.
            drop(guard);
        });
    }

    /// Ends the session on a shutdown signal: drains whatever is in flight under
    /// the bounded grace period, then closes the outbound stream cleanly (DI-14).
    /// The caller has stopped reading, so no new Task is accepted.
    async fn drain_and_close(
        self,
        heartbeat: tokio::task::JoinHandle<()>,
        mut inbound: Streaming<RelayMessage>,
    ) {
        let Session { tx, ctx, .. } = self;
        // Aborted BEFORE the drain so its `tx` clone is released promptly —
        // otherwise it would keep the outbound stream open and the post-close
        // inbound read below would never see `None` within its budget.
        heartbeat.abort();
        let summary = shutdown::drain(&ctx.inflight, &ctx.registry, ctx.grace).await;
        info!(
            reason = ctx.shutdown.reason(),
            in_flight = summary.in_flight,
            drained = summary.drained,
            killed = summary.killed,
            "graceful shutdown: in-flight Tasks drained"
        );
        // Drop the last outbound sender: half-closes the request stream so the
        // Relay sees end-of-stream once its buffered TaskResults are consumed.
        drop(tx);
        // Confirm the buffered TaskResults flushed onto the wire — but only if
        // something was actually in flight. When nothing was in flight, no
        // TaskResult is waiting on the drain, so there is nothing to
        // confirm; skipping the read here gives an immediate clean exit on an
        // idle shutdown instead of an up-to-`FLUSH_CONFIRM_BUDGET` wait.
        if summary.in_flight > 0 {
            let _ = tokio::time::timeout(shutdown::FLUSH_CONFIRM_BUDGET, async {
                while let Ok(Some(_)) = inbound.message().await {}
            })
            .await;
        }
    }
}

/// Sends Hello and the report-only snapshots, drives the heartbeat, and processes
/// inbound messages until the stream ends; the [`TunnelExit`] tells
/// `reconnect_loop` whether the session was ever healthy.
///
/// A `Task` is cancel-registered before spawning and emits exactly one
/// `TaskResult` on every path; past [`MAX_INFLIGHT_TASKS`] it is refused inline.
/// The loop never touches the scheduler, so `TaskCancel` is never blocked.
/// `PolicyQuery` is answered inline with no dedup or executor (ADR-0011).
async fn run_tunnel(
    channel: Channel,
    facts: Facts,
    node_labels: Vec<(String, String)>,
    services: Arc<Services>,
    ctx: &ShutdownContext,
) -> TunnelExit {
    let mut client = TunnelClient::new(channel);
    let (tx, rx) = mpsc::channel::<DaemonMessage>(32);

    // Queued before the open, so Hello is the first message on the stream.
    if let Err(OutboundClosed) = send_opening_messages(&tx, facts, &node_labels, &services).await {
        return TunnelExit::NotEstablished("failed to buffer the opening messages".into());
    }
    let heartbeat = spawn_heartbeat(tx.clone());

    let mut inbound = match client.open(ReceiverStream::new(rx)).await {
        Ok(response) => response.into_inner(),
        Err(status) => return TunnelExit::NotEstablished(Box::new(status)),
    };
    // The stream is healthy from here on: open() succeeded, so a failure below
    // is a mid-session drop, not a failed stream establishment.
    if let Err(exit) = await_ping(&mut inbound).await {
        return exit;
    }

    let session = Session { tx, services, ctx };
    // Only a shutdown breaks out; every other end of the stream returns.
    loop {
        let received = tokio::select! {
            biased;
            _ = ctx.shutdown.requested_fut() => break,
            received = inbound.message() => received,
        };
        let body = match received {
            Ok(Some(msg)) => msg.body,
            Ok(None) => return TunnelExit::ClosedClean,
            Err(e) => return TunnelExit::DroppedMidSession(Box::new(e)),
        };
        if let Err(OutboundClosed) = session.handle(body).await {
            return TunnelExit::DroppedMidSession("outbound closed".into());
        }
    }
    session.drain_and_close(heartbeat, inbound).await;
    TunnelExit::ShutdownComplete
}

/// Drives connect → run → reconnect forever, surviving Relay restarts and
/// revocation. Each iteration reloads the identity to adopt a renewed cert
/// (ADR-0006), falling back to `startup_identity`; it never enrolls. The renew task
/// is rebound per channel, since tonic's `Channel` keeps the cert it connected with;
/// aborting it mid-renewal is safe (the persist has no `.await`). A wrong-CA or
/// revoked peer is refused and retried (invariant 6); only
/// `IdentityError::EndpointScheme` is fatal. A shutdown signal before or during
/// connect exits at once, before any Task could be accepted.
async fn reconnect_loop(
    config: &Config,
    startup_identity: identity::Identity,
    services: Arc<Services>,
    ctx: ShutdownContext,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut backoff = Backoff::new(RECONNECT_BACKOFF_BASE, RECONNECT_BACKOFF_CAP);
    let mut renew_handle: Option<tokio::task::JoinHandle<()>> = None;

    loop {
        // A signal that arrived while disconnected: no live stream, so no
        // Task can be in flight — exit immediately.
        if ctx.shutdown.is_requested() {
            return Ok(());
        }

        // Reload identity from disk to adopt any cert the renew task rotated;
        // fall back to the startup identity on None/Err. NEVER re-enroll here.
        let identity = identity::load_identity(&config.state_dir)
            .ok()
            .flatten()
            .unwrap_or_else(|| startup_identity.clone());

        // Race the connect against shutdown: `build_channel` sets no
        // connect_timeout, so without this race a signal arriving mid-connect
        // to an unreachable Relay would be invisible until connect() resolves.
        // No Task is at risk pre-connect (invariant 4).
        let outcome = tokio::select! {
            biased;
            _ = ctx.shutdown.requested_fut() => return Ok(()),
            res = tunnel::connect_mtls(
                config.endpoint.clone(),
                config.tls_server_name.clone(),
                &identity,
            ) => res,
        };

        match outcome {
            Ok(channel) => {
                // Rebind the renew task to the fresh channel + freshly-reloaded
                // identity on every reconnect (see the doc comment above).
                if let Some(h) = renew_handle.take() {
                    h.abort();
                }
                renew_handle = Some(tokio::spawn(renew::run(
                    channel.clone(),
                    config.state_dir.clone(),
                    identity.clone(),
                )));

                match run_tunnel(
                    channel,
                    config.facts.clone(),
                    config.node_labels.clone(),
                    Arc::clone(&services),
                    &ctx,
                )
                .await
                {
                    TunnelExit::ClosedClean => {
                        info!(relay = %config.relay_addr, "Relay closed stream; reconnecting");
                        backoff.reset();
                    }
                    TunnelExit::DroppedMidSession(e) => {
                        warn!(relay = %config.relay_addr, "stream dropped mid-session; reconnecting");
                        debug!(
                            error = log_field::untrusted(&format!("{e:?}")),
                            "mid-session drop detail"
                        );
                        backoff.reset();
                    }
                    TunnelExit::NotEstablished(e) => {
                        warn!(relay = %config.relay_addr, "Relay rejected stream open; will retry");
                        debug!(
                            error = log_field::untrusted(&format!("{e:?}")),
                            "stream-open failure detail"
                        );
                    }
                    TunnelExit::ShutdownComplete => {
                        if let Some(h) = renew_handle.take() {
                            h.abort();
                        }
                        info!("graceful shutdown complete; exiting");
                        return Ok(());
                    }
                }
                let delay = backoff.next_delay(rand_unit());
                if shutdown::sleep_or_shutdown(delay, &ctx.shutdown).await {
                    return Ok(());
                }
            }
            Err(identity::IdentityError::EndpointScheme { scheme }) => {
                // Fatal, non-transient config error: retrying can never
                // succeed. Fail closed and exit loudly (invariant 6).
                error!(%scheme, "endpoint scheme invalid (must be https); refusing to connect");
                return Err(Box::new(identity::IdentityError::EndpointScheme { scheme }));
            }
            Err(e) => {
                let delay = backoff.next_delay(rand_unit());
                tunnel::log_connect_failure(&e, &config.relay_addr, delay);
                if shutdown::sleep_or_shutdown(delay, &ctx.shutdown).await {
                    return Ok(());
                }
            }
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The offline subcommands are intercepted before Config, network, identity and
    // tracing setup: they never dial the Relay, and print directly since tracing
    // is not yet installed. `args.get(..)` keeps a bare startup panic-free.
    let args: Vec<String> = std::env::args().collect();

    // `--version` is checked first, so a binary can always be identified however
    // the rest would fail. Its three spellings match the Relay's
    // (relay/cmd/relay/main.go), so an operator never has to remember which
    // binary wants a single dash.
    if matches!(
        args.get(1).map(String::as_str),
        Some("--version") | Some("-version") | Some("-V")
    ) {
        let code = version::run();
        std::process::exit(code);
    }

    if args.get(1).map(String::as_str) == Some("policy")
        && args.get(2).map(String::as_str) == Some("check")
    {
        let code = policy_check::run(&args);
        std::process::exit(code);
    }

    // `policy explain` is the same offline, synchronous kind: it prints the
    // pass and rule that decided a verdict, straight to stdout/stderr.
    if args.get(1).map(String::as_str) == Some("policy")
        && args.get(2).map(String::as_str) == Some("explain")
    {
        let code = policy_check::run_explain(&args[3..]);
        std::process::exit(code);
    }

    // `dump-operation-schema` (ADR-0015) is the same kind of fully offline,
    // synchronous subcommand as `policy check` above: it prints the canonical
    // Operation schema JSON (operations::schema) and exits, so it too is
    // intercepted before Config/network/identity/tracing setup.
    if args.get(1).map(String::as_str) == Some("dump-operation-schema") {
        let code = operations::schema::run();
        std::process::exit(code);
    }

    // `join` (DI-42) enrolls in this process: it reads the join string from a
    // prompt or stdin, never argv, then pins the Relay's CA, enrolls, persists the
    // identity and starts the unit. Intercepted before tracing, so it prints to
    // stderr.
    if args.get(1).map(String::as_str) == Some("join") {
        let code = join::run(&args[2..]).await;
        std::process::exit(code);
    }

    tracing_subscriber::registry()
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with(log_fmt_layer(std::io::stdout))
        .init();

    // rustls 0.23 requires an explicit process-level CryptoProvider. ring is the
    // only compiled provider (aws-lc-rs excluded in Cargo.toml); install it here
    // as the explicit process default, matching rcgen's ring backend.
    rustls::crypto::ring::default_provider()
        .install_default()
        .expect("rustls CryptoProvider installation must succeed at startup");

    // A retired setting is refused by name before anything is read or dialled, so
    // a stale line in an existing environment file is noticed (DI-43).
    config::refuse_retired_settings(|name| std::env::var_os(name)).map_err(|e| e.to_string())?;

    // The startup plan (DI-25's exit rule) is decided before any Config,
    // network or Policy read, and has two outcomes: a Node with no identity file
    // exits cleanly, and one with an identity connects. A partial identity exits
    // non-zero. The daemon never enrolls; `relay-daemon join` does (EN-32).
    let plan = config::plan_startup(&enroll::state_dir_from_env()).map_err(|e| e.to_string())?;
    let (config, identity) = match plan {
        config::StartupPlan::Unconfigured => {
            // The one clean exit, with one log line. `Restart=on-failure` does
            // not retry it, and nothing watches for an identity to appear.
            info!(
                "no identity: nothing to connect with; exiting until this Node is enrolled \
                 with relay-daemon join"
            );
            return Ok(());
        }
        config::StartupPlan::Enrolled => load_enrolled()?,
    };

    info!(relay = %config.relay_addr, node_id = log_field::untrusted(&identity.node_id), "relay-daemon starting");

    // Open the dedup store before connecting (fail closed: must be writable).
    let dedup = dedup::DedupStore::open(&config.state_dir)?;

    // Load the Policy file and the Policy directory beside it, composed into one
    // Policy. A refused fragment or directory stops the daemon from starting;
    // any other failure leaves it running deny-all (see `startup_policy`).
    let policy = startup_policy(
        policy::load_policy(&config.policy_path, &config.policy_dir),
        &config.policy_path,
        &config.policy_dir,
    )
    .map_err(|e| e.to_string())?;

    // Load this Node's Template Operations from the local root-owned template
    // root (ADR-0021), never the wire. A missing root means no templates; any
    // other failure leaves no Template Operations and an `unloadable` fingerprint.
    let templates = templates::TemplateSet::load_or_fail_closed(&config.template_dir);

    // Per-Node concurrency scheduler (ADR-0012): mutate serial, read bounded.
    let scheduler = Scheduler::new();

    // Constructed once, shared across every reconnect (see `Services`). The renew
    // task is spawned per connect by reconnect_loop.
    let services = Arc::new(Services {
        policy,
        templates,
        dedup,
        scheduler,
    });

    // Graceful shutdown (DI-14): a signal listener triggers `shutdown`
    // on SIGTERM/SIGINT; `reconnect_loop`/`run_tunnel` react to it, draining
    // any in-flight Task under the bounded `grace` period before exiting.
    let shutdown = Shutdown::new();
    shutdown::spawn_signal_listener(shutdown.clone());
    let ctx = ShutdownContext {
        shutdown,
        inflight: Inflight::default(),
        grace: shutdown::grace_period(),
        // One registry for the whole process, shared across every reconnect so
        // cancellation survives a reconnect.
        registry: CancelRegistry::new(),
    };

    reconnect_loop(&config, identity, services, ctx).await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        daemon_message, dispatch, gen::Facts, heartbeat_delay, hello, now_millis, policy_snapshot,
        reconnect_loop, relay_message, run_tunnel, startup_policy, ArgMatcher, CancelRegistry,
        Config, DenyRule, Inflight, Scheduler, Services, Shutdown, ShutdownContext, TunnelExit,
        HEARTBEAT_INTERVAL, HEARTBEAT_JITTER_FRACTION, MAX_INFLIGHT_TASKS,
    };
    use crate::gen::{
        policy_query, task_request, Operation, Outcome, Ping, PolicyQuery, RawExec, RelayMessage,
        TaskCancel, TaskRequest, TaskResult,
    };
    use crate::test_support::fake_relay::{
        pki, start_fake_tunnel, start_fake_tunnel_requiring_client_cert, start_live_tunnel,
        ClientCert, LiveTunnel, TunnelAnswer, TunnelSeen,
    };
    use crate::test_support::TempDir;
    use crate::{enroll, policy, templates, version};
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Duration;

    /// The documented `journalctl -g` pattern must match what the production
    /// layer really writes: plain text (no ANSI splitting the target from its
    /// colon), and the install guide must show exactly this pattern.
    #[test]
    fn journalctl_pattern_matches_production_formatted_decision_lines() {
        use crate::policy::decision_log::{
            emit_allow, DecisionFields, Tier, ALLOW_TARGET, DENY_TARGET, JOURNALCTL_PATTERN,
        };
        let (buf, guard) = crate::test_support::trace_capture::capture_fmt();

        let fingerprint = "f".repeat(64);
        let fields = DecisionFields {
            task_id: "task-fmt-1",
            operation: "service.restart",
            tier: Tier::Native,
            risk_class: crate::gen::RiskClass::Mutate,
            argv_digest: "0".repeat(64),
            argc: 2,
            policy_fingerprint: &fingerprint,
        };
        emit_allow(
            &fields,
            &policy::Rule::OperationAllow {
                operation: "service.restart".to_string(),
            },
        );
        tracing::warn!(
            target: DENY_TARGET,
            task_id = %fields.task_id,
            operation = %fields.operation,
            "operation denied by policy"
        );
        drop(guard);

        let bytes = buf.0.lock().unwrap().clone();
        assert!(
            !bytes.contains(&0x1b),
            "log lines must carry no ANSI escape"
        );
        let text = String::from_utf8(bytes).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "one line per event: {text:?}");

        let pattern = regex::Regex::new(JOURNALCTL_PATTERN).unwrap();
        let prefix = regex::Regex::new(
            r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z  (INFO|WARN) relay_daemon::(allow|deny): ",
        )
        .unwrap();
        for line in &lines {
            assert!(pattern.is_match(line), "pattern must match {line:?}");
            assert!(prefix.is_match(line), "unexpected line prefix: {line:?}");
        }
        assert!(lines[0].contains(&format!(" INFO {ALLOW_TARGET}: policy allowed ")));
        assert!(lines[0].contains("task_id=\"task-fmt-1\""));
        assert!(lines[1].contains(&format!(" WARN {DENY_TARGET}: ")));

        let guide = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../docs/operations/relay-daemon-install.md"
        ))
        .expect("read the daemon install guide");
        assert!(
            guide.contains(&format!(
                "journalctl -u relay-daemon -g '{JOURNALCTL_PATTERN}'"
            )),
            "the install guide must show the tested journalctl pattern verbatim"
        );
    }

    #[test]
    fn facts_struct_construction() {
        let facts = Facts {
            hostname: "test-node".to_string(),
            os: "linux".to_string(),
            kernel: String::new(),
            arch: "x86_64".to_string(),
            ip_addresses: vec![],
        };
        assert_eq!(facts.hostname, "test-node");
        assert_eq!(facts.os, "linux");
        assert_eq!(facts.arch, "x86_64");
        assert!(facts.ip_addresses.is_empty());
    }

    #[test]
    fn now_millis_is_positive() {
        assert!(now_millis() > 0);
    }

    // -----------------------------------------------------------------------
    // heartbeat constants
    // -----------------------------------------------------------------------

    /// The Relay marks a Node offline after three missed intervals, so the
    /// interval and its jitter are a contract with `relay/cmd/relay`, which
    /// parses them from this file.
    /// Proves NC-8.
    #[test]
    fn heartbeat_interval_is_sixty_seconds_jittered_twenty_percent() {
        assert_eq!(HEARTBEAT_INTERVAL, Duration::from_secs(60));
        assert_eq!(HEARTBEAT_JITTER_FRACTION, 0.2);
    }

    // -----------------------------------------------------------------------
    // heartbeat_delay
    // -----------------------------------------------------------------------

    /// Proves NC-8.
    #[test]
    fn heartbeat_delay_bounds_and_midpoint() {
        let interval = Duration::from_secs(10);
        let frac = 0.2_f64;

        // sample=0.0 → scale = (1 + 0.2*(0*2-1)).max(0) = (1-0.2).max(0) = 0.8 → lower bound
        let lower = heartbeat_delay(interval, frac, 0.0);
        assert_eq!(
            lower,
            Duration::from_secs_f64(8.0),
            "sample=0.0 must give lower bound"
        );

        // sample=0.5 → scale = (1 + 0.2*(0.5*2-1)).max(0) = (1+0).max(0) = 1.0 → exactly interval
        let mid = heartbeat_delay(interval, frac, 0.5);
        assert_eq!(mid, interval, "sample=0.5 must give exactly interval");

        // sample=1.0 → scale = (1 + 0.2*(1*2-1)).max(0) = (1+0.2).max(0) = 1.2 → upper bound
        let upper = heartbeat_delay(interval, frac, 1.0);
        assert_eq!(
            upper,
            Duration::from_secs_f64(12.0),
            "sample=1.0 must give upper bound"
        );

        // All results must be within [interval*(1-frac), interval*(1+frac)].
        let min_delay = interval.mul_f64(1.0 - frac);
        let max_delay = interval.mul_f64(1.0 + frac);
        assert!(
            lower >= min_delay && lower <= max_delay,
            "lower out of bounds: {lower:?}"
        );
        assert!(
            mid >= min_delay && mid <= max_delay,
            "mid out of bounds: {mid:?}"
        );
        assert!(
            upper >= min_delay && upper <= max_delay,
            "upper out of bounds: {upper:?}"
        );
    }

    // -----------------------------------------------------------------------
    // policy_snapshot (#151)
    // -----------------------------------------------------------------------

    const FIXTURE: &str = include_str!("../policy.example.toml");

    /// Proves NC-19.
    #[test]
    fn policy_snapshot_from_fixture_populates_all_fields() {
        let p = policy::from_toml_str(FIXTURE).expect("fixture must parse");
        let snapshot = policy_snapshot(&p);

        assert_eq!(snapshot.raw_exec_enabled, p.raw_exec_enabled());
        assert_eq!(snapshot.raw_allow_patterns, p.raw_allow_patterns());
        assert_eq!(snapshot.raw_deny_patterns, p.raw_deny_patterns());
        assert_eq!(snapshot.allowed_operations, p.allowed_operations());
        assert_eq!(snapshot.policy_fingerprint, p.fingerprint());

        // operation_rules / deny_rules must map 1:1 to the accessors: same
        // name + ArgMatcher.values per position, in file order.
        let expected_rules = p.operation_allow_rules();
        assert_eq!(snapshot.operation_rules.len(), expected_rules.len());
        for (got, want) in snapshot.operation_rules.iter().zip(expected_rules.iter()) {
            assert_eq!(got.name, want.name);
            let got_args: Vec<Vec<String>> =
                got.allowed_args.iter().map(|m| m.values.clone()).collect();
            assert_eq!(got_args, want.allowed_args);
        }
        // The wildcard rule (file.read -> ["*"]) must be carried verbatim.
        let file_read = snapshot
            .operation_rules
            .iter()
            .find(|r| r.name == "file.read")
            .expect("fixture has a file.read allow rule");
        assert_eq!(
            file_read.allowed_args,
            vec![ArgMatcher {
                values: vec!["*".to_string()]
            }]
        );

        let expected_denies = p.deny_rules();
        assert_eq!(snapshot.deny_rules.len(), expected_denies.len());
        for (got, want) in snapshot.deny_rules.iter().zip(expected_denies.iter()) {
            assert_eq!(got.name, want.name);
            let got_args: Vec<Vec<String>> = got.args.iter().map(|m| m.values.clone()).collect();
            assert_eq!(got_args, want.args);
        }
        // The /etc/shadow deny must be present verbatim.
        assert_eq!(
            snapshot.deny_rules,
            vec![DenyRule {
                name: "file.read".to_string(),
                args: vec![ArgMatcher {
                    values: vec!["/etc/shadow".to_string()]
                }],
            }]
        );
    }

    #[test]
    fn policy_snapshot_fingerprint_matches_hello() {
        // The key consistency guarantee: the snapshot's fingerprint must be
        // identical to the fingerprint Hello sends, since both are computed
        // from the same policy.fingerprint() call on the same Arc<Policy>.
        let p = policy::from_toml_str(FIXTURE).expect("fixture must parse");
        assert_eq!(policy_snapshot(&p).policy_fingerprint, p.fingerprint());
    }

    // -----------------------------------------------------------------------
    // hello
    // -----------------------------------------------------------------------

    /// Proves NC-38, NC-19.
    #[test]
    #[allow(deprecated)] // reads Hello.node_id only to prove it is never set
    fn hello_never_sets_the_node_id() {
        use prost::Message;

        let p = policy::from_toml_str(FIXTURE).expect("fixture must parse");
        let t = templates::TemplateSet::empty();
        let facts = Facts {
            hostname: "host-1".to_string(),
            ..Default::default()
        };
        let labels = vec![("role".to_string(), "web".to_string())];

        let h = hello(facts.clone(), &labels, &p, &t);

        assert!(h.node_id.is_empty());
        // Field 1, wire type 2 encodes as tag byte 0x0a and leads the message
        // when set; daemon_version is non-empty, so the buffer is never empty.
        assert_ne!(h.encode_to_vec().first(), Some(&0x0a));

        assert_eq!(h.daemon_version, version::version());
        assert_eq!(h.policy_fingerprint, p.fingerprint());
        assert_eq!(h.template_set_fingerprint, t.fingerprint());
        assert_eq!(h.facts, Some(facts));
        assert_eq!(h.labels, enroll::node_labels_to_proto(&labels));
    }

    // -----------------------------------------------------------------------
    // startup_policy: refuse start versus deny-all
    // -----------------------------------------------------------------------

    fn fragment(name: &str, text: &str) -> policy::Fragment {
        policy::Fragment {
            name: name.to_string(),
            text: text.to_string(),
        }
    }

    // Proves DI-36.
    #[test]
    fn startup_policy_falls_back_to_deny_all_on_a_broken_fragment() {
        let allow_nginx =
            "[[operation]]\nname = \"service.restart\"\nallowed_args = [[\"nginx\"]]\n";
        let allowed = policy::compose("", &[fragment("ok.toml", allow_nginx)]).expect("composes");
        assert!(matches!(
            allowed.evaluate("service.restart", &["nginx".to_string()]),
            policy::Decision::Allow(_)
        ));

        let loaded = policy::compose(
            "",
            &[
                fragment("ok.toml", allow_nginx),
                fragment("broken.toml", "this is = = not toml"),
            ],
        );
        assert!(
            loaded.is_err(),
            "the broken fragment invalidates the whole Policy"
        );
        let running = startup_policy(
            loaded,
            Path::new("/p/policy.toml"),
            Path::new("/p/policy.d"),
        )
        .expect("a fragment that cannot be parsed is deny-all, not a refusal");

        assert_eq!(
            running.fingerprint(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "the deny-all fallback reports the empty-Policy fingerprint"
        );
        assert!(matches!(
            running.evaluate("service.restart", &["nginx".to_string()]),
            policy::Decision::Deny { .. }
        ));
    }

    // Proves DI-36.
    #[test]
    fn startup_policy_is_deny_all_when_a_fragment_has_an_unknown_key() {
        let allow_nginx =
            "[[operation]]\nname = \"service.restart\"\nallowed_args = [[\"nginx\"]]\n";
        let loaded = policy::compose(
            allow_nginx,
            &[fragment(
                "90-deny.toml",
                "[[denny]]\nname = \"service.restart\"\n",
            )],
        );
        let err = loaded
            .as_ref()
            .expect_err("the mistyped table is a parse error");
        assert!(!err.refuses_start());

        let running = startup_policy(
            loaded,
            Path::new("/p/policy.toml"),
            Path::new("/p/policy.d"),
        )
        .expect("an unparsable fragment is deny-all, not a refusal");
        assert_eq!(
            running.fingerprint(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert!(
            matches!(
                running.evaluate("service.restart", &["nginx".to_string()]),
                policy::Decision::Deny { .. }
            ),
            "the Policy file's allow is not active"
        );
    }

    // Proves DI-36.
    #[test]
    fn startup_policy_refuses_start_on_a_refused_fragment() {
        let refused = policy::PolicyError::FragmentSymlink {
            name: "evil.toml".to_string(),
        };
        let result = startup_policy(
            Err(refused),
            Path::new("/p/policy.toml"),
            Path::new("/p/policy.d"),
        );
        assert!(matches!(
            result,
            Err(policy::PolicyError::FragmentSymlink { .. })
        ));
    }

    #[test]
    fn startup_policy_keeps_a_policy_file_failure_deny_all() {
        let result = startup_policy(
            Err(policy::PolicyError::SymlinkPath),
            Path::new("/p/policy.toml"),
            Path::new("/p/policy.d"),
        );
        assert!(
            result.is_ok(),
            "a Policy-file failure never stops the daemon"
        );
    }

    // -----------------------------------------------------------------------
    // The Tunnel connection against a fake Relay
    // -----------------------------------------------------------------------

    /// How far below a backoff step's floor a measured gap may fall. Each gap is
    /// already at least the drawn delay, since the fake stamps a connection after
    /// the dial; this only absorbs the two stamps' scheduling jitter, so it is a
    /// tolerance on the floor and never a margin on an upper bound.
    const CLOCK_SLACK: Duration = Duration::from_millis(50);

    fn test_services(state_dir: &Path) -> Arc<Services> {
        Arc::new(Services {
            policy: policy::from_toml_str(FIXTURE).expect("fixture must parse"),
            templates: templates::TemplateSet::empty(),
            dedup: crate::dedup::DedupStore::open(state_dir).expect("open the dedup store"),
            scheduler: Scheduler::new(),
        })
    }

    fn test_ctx() -> ShutdownContext {
        ShutdownContext {
            shutdown: Shutdown::new(),
            inflight: Inflight::default(),
            grace: Duration::from_secs(1),
            registry: CancelRegistry::new(),
        }
    }

    /// A client identity that pins `ca_bundle_pem`. The fake Relay asks for no
    /// client certificate, so the certificate itself is never checked.
    fn test_identity(ca_bundle_pem: &str) -> crate::identity::Identity {
        let key = rcgen::KeyPair::generate().expect("keygen");
        let cert = rcgen::CertificateParams::new(vec!["client".to_string()])
            .expect("params")
            .self_signed(&key)
            .expect("self_signed");
        crate::identity::Identity {
            node_id: "test-node".to_string(),
            key_pem: key.serialize_pem(),
            cert_pem: cert.pem(),
            ca_bundle_pem: ca_bundle_pem.to_string(),
        }
    }

    /// `cert` as the identity a daemon holds, pinning `ca_bundle_pem`.
    fn identity_from(cert: &ClientCert, ca_bundle_pem: &str) -> crate::identity::Identity {
        crate::identity::Identity {
            node_id: "test-node".to_string(),
            key_pem: cert.key_pem.clone(),
            cert_pem: cert.cert_pem.clone(),
            ca_bundle_pem: ca_bundle_pem.to_string(),
        }
    }

    /// Writes `identity` into `dir` as the daemon's state directory holds it,
    /// each file by rename so a reader never sees half a file.
    /// `relay-transport`'s `persist_identity` is not visible from here.
    fn write_identity_files(dir: &Path, identity: &crate::identity::Identity) {
        std::fs::create_dir_all(dir).expect("create the state directory");
        for (name, body) in [
            ("key.pem", &identity.key_pem),
            ("cert.pem", &identity.cert_pem),
            ("ca_bundle.pem", &identity.ca_bundle_pem),
            ("node_id", &identity.node_id),
        ] {
            let tmp = dir.join(format!("{name}.tmp"));
            std::fs::write(&tmp, body).expect("write the identity file");
            std::fs::rename(&tmp, dir.join(name)).expect("rename the identity file into place");
        }
    }

    fn test_config(port: u16, state_dir: &Path) -> Config {
        let endpoint = format!("https://127.0.0.1:{port}");
        Config {
            relay_addr: endpoint.clone(),
            endpoint,
            tls_server_name: None,
            state_dir: state_dir.to_path_buf(),
            policy_path: state_dir.join("policy.toml"),
            policy_dir: state_dir.join("policy.d"),
            template_dir: state_dir.join("templates.d"),
            node_labels: vec![],
            facts: Facts::default(),
        }
    }

    fn gaps(instants: &[std::time::Instant]) -> Vec<Duration> {
        instants.windows(2).map(|w| w[1] - w[0]).collect()
    }

    /// Runs `reconnect_loop` against the fake Relay until `enough` says what it
    /// wanted to see has happened, then drops it. The loop must not return on
    /// its own: it retries until told to stop. Real clock, so the whole run is
    /// the sum of the backoff delays; `reconnect_loop`'s future is not `Send`,
    /// so it is raced here and not spawned.
    async fn run_until(
        config: &Config,
        identity: crate::identity::Identity,
        state_dir: &Path,
        seen: &TunnelSeen,
        enough: impl Fn(&TunnelSeen) -> bool,
    ) {
        let observer = async {
            while !enough(seen) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let overall = Duration::from_secs(30);
        tokio::select! {
            res = reconnect_loop(config, identity, test_services(state_dir), test_ctx()) => {
                panic!("reconnect_loop returned ({}) although nothing stopped it", res.is_ok());
            }
            outcome = tokio::time::timeout(overall, observer) => {
                outcome.expect("the daemon did not retry often enough within the time allowed");
            }
        }
    }

    /// The first thing a daemon sends on a new connection is the Hello, then its
    /// PolicySnapshot, which carries whether Raw Exec is enabled, then its
    /// TemplateSnapshot.
    ///
    /// Proves NC-19.
    #[tokio::test]
    async fn run_tunnel_opens_with_hello_then_the_policy_and_template_snapshots() {
        let state = TempDir::new("nc19");
        let services = test_services(state.path());
        let (port, seen) = start_fake_tunnel(None, TunnelAnswer::PingThenEnd).await;
        // run_tunnel takes any channel; the https rule belongs to the dial.
        let channel = tonic::transport::Endpoint::from_shared(format!("http://127.0.0.1:{port}"))
            .expect("endpoint")
            .connect()
            .await
            .expect("connect to the fake Relay");

        run_tunnel(
            channel,
            Facts::default(),
            vec![],
            Arc::clone(&services),
            &test_ctx(),
        )
        .await;

        assert_eq!(
            *seen.first_messages.lock().unwrap(),
            vec![vec!["hello", "policy", "templates"]]
        );
        assert!(
            services.policy.raw_exec_enabled(),
            "the fixture enables Raw Exec"
        );
        assert_eq!(*seen.raw_exec_reported.lock().unwrap(), vec![true]);
    }

    /// Services whose Policy allows a bare `/bin/sleep` and `system.facts`, and nothing else.
    fn session_services(state_dir: &Path) -> Arc<Services> {
        let policy = policy::from_toml_str(
            r#"
[[operation]]
name = "system.facts"
allowed_args = []

[raw_exec]
allow = ["^/bin/sleep [0-9]+$"]
"#,
        )
        .expect("policy must parse");
        Arc::new(Services {
            policy,
            templates: templates::TemplateSet::empty(),
            dedup: crate::dedup::DedupStore::open(state_dir).expect("open the dedup store"),
            scheduler: Scheduler::new(),
        })
    }

    fn sleep_task(task_id: &str, seconds: &str) -> relay_message::Body {
        relay_message::Body::Task(TaskRequest {
            task_id: task_id.to_string(),
            timeout_seconds: 60,
            action: Some(task_request::Action::RawExec(RawExec {
                argv: vec!["/bin/sleep".to_string(), seconds.to_string()],
            })),
            ..Default::default()
        })
    }

    fn facts_query(query_id: &str) -> relay_message::Body {
        relay_message::Body::PolicyQuery(PolicyQuery {
            query_id: query_id.to_string(),
            action: Some(policy_query::Action::Operation(Operation {
                name: "system.facts".to_string(),
                ..Default::default()
            })),
        })
    }

    async fn send(relay: &LiveTunnel, body: Option<relay_message::Body>) {
        relay
            .to_daemon
            .send(Ok(RelayMessage { body }))
            .await
            .expect("the session is still reading");
    }

    async fn next_body(relay: &mut LiveTunnel) -> daemon_message::Body {
        let message = relay.from_daemon.recv().await;
        message
            .expect("the daemon closed the stream")
            .body
            .expect("a daemon message has a body")
    }

    async fn next_result(relay: &mut LiveTunnel) -> TaskResult {
        match next_body(relay).await {
            daemon_message::Body::TaskResult(result) => result,
            other => panic!("expected a TaskResult, got {other:?}"),
        }
    }

    async fn expect_allowed_verdict(relay: &mut LiveTunnel, query_id: &str) {
        match next_body(relay).await {
            daemon_message::Body::PolicyVerdict(verdict) => {
                assert_eq!(verdict.query_id, query_id);
                assert!(verdict.allowed, "the Policy allows system.facts");
            }
            other => panic!("expected a PolicyVerdict, got {other:?}"),
        }
    }

    /// Runs `run_tunnel` against a live fake Relay. `drive` gets the Relay's end
    /// once the session is past its opening messages and the `Ping`; the exit is
    /// returned when both are done.
    async fn run_session<F: std::future::Future<Output = ()>>(
        ctx: &ShutdownContext,
        drive: impl FnOnce(LiveTunnel) -> F,
    ) -> TunnelExit {
        let state = TempDir::new("session");
        let mut relay = start_live_tunnel().await;
        let channel =
            tonic::transport::Endpoint::from_shared(format!("http://127.0.0.1:{}", relay.port))
                .expect("endpoint")
                .connect()
                .await
                .expect("connect to the fake Relay");
        let session = run_tunnel(
            channel,
            Facts::default(),
            vec![],
            session_services(state.path()),
            ctx,
        );
        let driver = async {
            for _ in 0..3 {
                next_body(&mut relay).await;
            }
            let ping = relay_message::Body::Ping(Ping { unix_millis: 0 });
            send(&relay, Some(ping)).await;
            drive(relay).await;
        };
        let both = async { tokio::join!(session, driver).0 };
        tokio::time::timeout(Duration::from_secs(20), both)
            .await
            .expect("the session did not end in time")
    }

    /// At the in-flight backstop a Task is refused inline and the loop keeps
    /// reading; the refused id was neither registered nor recorded, so the same
    /// Task runs once there is room.
    #[tokio::test]
    async fn run_tunnel_refuses_a_task_at_the_backstop_and_a_resend_still_runs() {
        let ctx = test_ctx();
        let inflight = ctx.inflight.clone();
        let exit = run_session(&ctx, |mut relay| async move {
            let full: Vec<_> = (0..MAX_INFLIGHT_TASKS).map(|_| inflight.enter()).collect();
            send(&relay, Some(sleep_task("t-1", "0"))).await;
            let refused = next_result(&mut relay).await;
            assert_eq!(refused, dispatch::overloaded_result("t-1".to_string()));

            send(&relay, Some(facts_query("q-1"))).await;
            expect_allowed_verdict(&mut relay, "q-1").await;
            drop(full);

            send(&relay, Some(sleep_task("t-1", "0"))).await;
            let ran = next_result(&mut relay).await;
            assert_eq!(ran.task_id, "t-1");
            assert_eq!(ran.outcome, Outcome::Success as i32);
        })
        .await;
        assert!(matches!(exit, TunnelExit::ClosedClean));
    }

    /// A `TaskCancel` and a `PolicyQuery` are both served while a Task is in flight, a
    /// message with no body is skipped, and the cancelled Task sends the one result.
    #[tokio::test]
    async fn run_tunnel_serves_queries_and_cancels_while_a_task_is_in_flight() {
        let ctx = test_ctx();
        let exit = run_session(&ctx, |mut relay| async move {
            send(&relay, Some(sleep_task("t-long", "30"))).await;
            send(&relay, None).await;
            send(&relay, Some(facts_query("q-1"))).await;
            expect_allowed_verdict(&mut relay, "q-1").await;

            let cancel = TaskCancel {
                task_id: "t-long".to_string(),
            };
            send(&relay, Some(relay_message::Body::TaskCancel(cancel))).await;
            let result = next_result(&mut relay).await;
            assert_eq!(result.task_id, "t-long");
            assert_eq!(result.outcome, Outcome::Cancelled as i32);
        })
        .await;
        assert!(matches!(exit, TunnelExit::ClosedClean));
        assert!(
            ctx.registry.register("t-long").is_some(),
            "the finished Task left its cancel handle behind"
        );
    }

    /// A shutdown takes no further Task, lets the running one finish, and closes
    /// the daemon's half of the stream only after that Task's result.
    #[tokio::test]
    async fn run_tunnel_shutdown_sends_the_running_tasks_result_then_closes_the_stream() {
        let ctx = ShutdownContext {
            grace: Duration::from_secs(10),
            ..test_ctx()
        };
        let (inflight, shutdown) = (ctx.inflight.clone(), ctx.shutdown.clone());
        let exit = run_session(&ctx, |mut relay| async move {
            send(&relay, Some(sleep_task("t-running", "2"))).await;
            while inflight.count() == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            shutdown.trigger("SIGTERM");
            send(&relay, Some(sleep_task("t-late", "0"))).await;

            let result = next_result(&mut relay).await;
            assert_eq!(result.task_id, "t-running");
            assert_eq!(result.outcome, Outcome::Success as i32);
            // Under the flush budget, so a sender still held open fails here.
            let closed = tokio::time::timeout(Duration::from_secs(2), relay.from_daemon.recv());
            assert!(
                closed.await.expect("the stream stayed open").is_none(),
                "the daemon sent more after the running Task's result"
            );
        })
        .await;
        assert!(matches!(exit, TunnelExit::ShutdownComplete));
    }

    /// A stream the Relay fails after the `Ping` is a mid-session drop.
    #[tokio::test]
    async fn run_tunnel_reports_a_failed_stream_as_a_mid_session_drop() {
        let ctx = test_ctx();
        let exit = run_session(&ctx, |relay| async move {
            let failed = Err(tonic::Status::internal("relay failure"));
            relay.to_daemon.send(failed).await.expect("still reading");
        })
        .await;
        assert!(matches!(exit, TunnelExit::DroppedMidSession(_)));
    }

    /// The daemon reads its identity from the state directory at each connect,
    /// not once at start: the first connect presents the certificate on disk and
    /// not the one it started with, and a certificate written there between two
    /// connects is what the next connect presents.
    ///
    /// Proves NC-5.
    #[tokio::test]
    async fn reconnect_loop_presents_the_identity_in_the_state_directory_at_each_connect() {
        let state = TempDir::new("nc5-reread");
        let server = pki("127.0.0.1");
        let startup = server.client_cert();
        let first = server.client_cert();
        let renewed = server.client_cert();
        write_identity_files(state.path(), &identity_from(&first, &server.ca_pem));
        let (port, seen) =
            start_fake_tunnel_requiring_client_cert(&server, TunnelAnswer::PingThenEnd).await;
        let config = test_config(port, state.path());

        // Races the loop against the observer, as `run_until` does: the loop's
        // future is not `Send`. Each connect ends with the fake's clean end and
        // the backoff waits at least 0.5 s before the loop rereads, which is
        // long after the observer's write.
        let observer = async {
            while seen.client_certs.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            write_identity_files(state.path(), &identity_from(&renewed, &server.ca_pem));
            while !seen.client_certs.lock().unwrap().contains(&renewed.der) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::select! {
            res = reconnect_loop(
                &config,
                identity_from(&startup, &server.ca_pem),
                test_services(state.path()),
                test_ctx(),
            ) => {
                panic!("reconnect_loop returned ({}) although nothing stopped it", res.is_ok());
            }
            outcome = tokio::time::timeout(Duration::from_secs(30), observer) => {
                outcome.expect("the renewed certificate was never presented");
            }
        }

        let presented = seen.client_certs.lock().unwrap().clone();
        assert_eq!(
            presented[0], first.der,
            "the first connect presented a certificate other than the one on disk"
        );
        let renewed_at = presented
            .iter()
            .position(|der| *der == renewed.der)
            .expect("the renewed certificate was presented");
        assert!(
            presented[..renewed_at].iter().all(|der| *der == first.der),
            "a certificate other than the one on disk was presented before the renewal"
        );
        assert!(
            !presented.contains(&startup.der),
            "the startup certificate was presented although the state directory held another"
        );
    }

    /// A Relay that refuses the daemon's expired client certificate at the
    /// handshake is retried on the backoff and no stream ever opens: the daemon
    /// keeps retrying and cannot succeed. Four attempts are a sample; the loop
    /// has no attempt limit (`backoff_never_runs_out`). The same fake first
    /// admits an in-date certificate, so the refusal is the expiry and not a
    /// fake that refuses every certificate.
    ///
    /// Proves NC-31.
    #[tokio::test]
    async fn reconnect_loop_keeps_retrying_a_relay_that_refuses_its_expired_certificate() {
        let server = pki("127.0.0.1");
        let (port, seen) =
            start_fake_tunnel_requiring_client_cert(&server, TunnelAnswer::PingThenEnd).await;

        // The first leg's spawned renewal task outlives its future; it is idle and harmless.
        let in_date_state = TempDir::new("nc31-in-date");
        run_until(
            &test_config(port, in_date_state.path()),
            identity_from(&server.client_cert(), &server.ca_pem),
            in_date_state.path(),
            &seen,
            |s| !s.client_certs.lock().unwrap().is_empty(),
        )
        .await;
        let opens_before = seen.opens.lock().unwrap().len();
        let certs_before = seen.client_certs.lock().unwrap().len();
        let accepts_before = seen.accepts.lock().unwrap().len();

        let expired_state = TempDir::new("nc31-expired");
        run_until(
            &test_config(port, expired_state.path()),
            identity_from(&server.expired_client_cert(), &server.ca_pem),
            expired_state.path(),
            &seen,
            |s| s.accepts.lock().unwrap().len() >= accepts_before + 4,
        )
        .await;

        assert_eq!(
            seen.opens.lock().unwrap().len(),
            opens_before,
            "a stream was opened with an expired certificate"
        );
        assert_eq!(
            seen.client_certs.lock().unwrap().len(),
            certs_before,
            "an expired certificate reached the service"
        );
    }

    /// A Relay that refuses every `Open` never resets the backoff: the waits
    /// between attempts keep growing, each at least half its step.
    ///
    /// Proves NC-16.
    #[tokio::test]
    async fn reconnect_loop_backoff_keeps_growing_while_the_relay_refuses_the_open() {
        let state = TempDir::new("nc16-refused");
        let server = pki("127.0.0.1");
        let (port, seen) = start_fake_tunnel(Some(&server), TunnelAnswer::RefuseOpen).await;
        let config = test_config(port, state.path());

        run_until(
            &config,
            test_identity(&server.ca_pem),
            state.path(),
            &seen,
            |s| s.opens.lock().unwrap().len() >= 4,
        )
        .await;

        let opens = seen.opens.lock().unwrap().clone();
        for (gap, floor_secs) in gaps(&opens).into_iter().zip([0.5, 1.0, 2.0]) {
            assert!(
                gap + CLOCK_SLACK >= Duration::from_secs_f64(floor_secs),
                "gap {gap:?} is below the {floor_secs} s floor of its backoff step"
            );
        }
    }

    /// After an `Open` that succeeded, the next wait is back at the base step,
    /// so the gaps never grow: without the reset the fourth would be at least 4 s.
    ///
    /// Proves NC-16.
    #[tokio::test]
    async fn reconnect_loop_backoff_returns_to_base_after_an_open_that_succeeded() {
        let state = TempDir::new("nc16-reset");
        let server = pki("127.0.0.1");
        let (port, seen) = start_fake_tunnel(Some(&server), TunnelAnswer::PingThenEnd).await;
        let config = test_config(port, state.path());

        run_until(
            &config,
            test_identity(&server.ca_pem),
            state.path(),
            &seen,
            |s| s.opens.lock().unwrap().len() >= 5,
        )
        .await;

        let opens = seen.opens.lock().unwrap().clone();
        for gap in gaps(&opens) {
            assert!(
                gap + CLOCK_SLACK >= Duration::from_millis(500) && gap < Duration::from_secs(3),
                "gap {gap:?} is outside the base step [0.5 s, 1 s] plus the connect"
            );
        }
    }

    /// Against a Relay whose certificate is outside the CA the daemon pins, the
    /// daemon sends nothing, Hello included, and retries without end on a
    /// growing backoff: the TCP connection is accepted and no `Open` ever
    /// reaches the service. Four attempts are a sample of "indefinitely"; the
    /// loop has no attempt limit (`backoff_never_runs_out`), and the one fatal
    /// error is a non-https endpoint (`http_endpoint_is_rejected`).
    ///
    /// Proves NC-4, NC-16, NC-17, NC-30.
    #[tokio::test]
    async fn reconnect_loop_retries_a_relay_outside_the_pinned_ca_and_sends_it_nothing() {
        let state = TempDir::new("nc17-wrong-ca");
        let relay_pki = pki("127.0.0.1");
        let pinned_pki = pki("127.0.0.1");
        let (port, seen) = start_fake_tunnel(Some(&relay_pki), TunnelAnswer::PingThenEnd).await;
        let config = test_config(port, state.path());

        run_until(
            &config,
            test_identity(&pinned_pki.ca_pem),
            state.path(),
            &seen,
            |s| s.accepts.lock().unwrap().len() >= 4,
        )
        .await;

        assert!(
            seen.opens.lock().unwrap().is_empty(),
            "a stream was opened to a Relay outside the pinned CA"
        );
        assert!(seen.first_messages.lock().unwrap().is_empty());
        let accepts = seen.accepts.lock().unwrap().clone();
        for (gap, floor_secs) in gaps(&accepts).into_iter().zip([0.5, 1.0, 2.0]) {
            assert!(
                gap + CLOCK_SLACK >= Duration::from_secs_f64(floor_secs),
                "gap {gap:?} is below the {floor_secs} s floor of its backoff step"
            );
        }
    }

    /// The one error that ends the loop is a non-https endpoint: it is refused
    /// before any dial and `reconnect_loop` returns it rather than retrying.
    ///
    /// Proves NC-17.
    #[tokio::test]
    async fn reconnect_loop_returns_an_error_for_a_non_https_endpoint() {
        let state = TempDir::new("nc17-http");
        let server = pki("127.0.0.1");
        let mut config = test_config(1, state.path());
        config.endpoint = "http://127.0.0.1:1".to_string();

        let res = tokio::time::timeout(
            Duration::from_secs(5),
            reconnect_loop(
                &config,
                test_identity(&server.ca_pem),
                test_services(state.path()),
                test_ctx(),
            ),
        )
        .await
        .expect("a non-https endpoint ends the loop at once and does not retry");

        let err = res.expect_err("a non-https endpoint is fatal");
        assert!(
            err.to_string().contains("http"),
            "the error names the bad scheme: {err}"
        );
    }
}
