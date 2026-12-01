//! Task dispatch pipeline — dedup → class check → Policy → execute (ADR-0002,
//! ADR-0004, ADR-0042).
//!
//! Wires the already-merged primitives (Policy engine, executor, Native
//! Operations, Raw Exec, DedupStore) into a single entry point that an inbound
//! `TaskRequest` flows through.
//!
//! Ordering (matches the issue requirement):
//! 1. `dedup.run_once` — check and record the task_id marker before running
//!    the pipeline. A denied Task also consumes a dedup marker, so a retry
//!    with the same task_id always returns the benign already-processed result
//!    even if the first run was denied by Policy.
//! 2. Class check — a Task dispatched as `read` whose action this Node
//!    classifies `mutate` is refused without executing (ADR-0042). Like a
//!    Policy deny, it consumes the dedup marker.
//! 3. Policy gate — deny-before-execute (ADR-0002 invariant 3, deny-by-default).
//! 4. Execute — only if Policy allows.

use std::future::Future;
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::time::Instant;

use crate::config::MAX_OUTPUT_BYTES;
#[cfg(test)]
use crate::dedup::DedupStore;
use crate::executor::{execute, ExecRequest};
use crate::gen::{
    policy_query, task_request, Operation, Outcome, PolicyQuery, PolicyRuleRef, PolicyVerdict,
    RawExec, RiskClass, TaskRequest, TaskResult,
};
use crate::log_field;
use crate::not_executed::{denied_by_policy_result, not_executed, not_executed_after};
#[cfg(test)]
use crate::operations;
use crate::operations::registry::{self, FnRunner, OpCtx, OpRegistration, ResolvedOp};
#[cfg(test)]
use crate::operations::schema::{OP_ARG_NAME, OP_ARG_PATH, OP_ARG_UNIT, OP_ARG_VERSION};
use crate::policy::decision_log::{self, argv_digest, DecisionFields, DenyDetail, Tier};
use crate::policy::{Decision, Explained, MatchedOn, Policy, Request};
use crate::scheduler::{QueuedOutcome, Scheduler};
use crate::services::Services;
use crate::templates::TemplateSet;
use relay_ops::policy_wire::policy_rule_ref;

// ---------------------------------------------------------------------------
// Daemon-level v0.0.3 constants
// ---------------------------------------------------------------------------

/// Default per-Task timeout applied when `TaskRequest.timeout_seconds` is ≤ 0.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// Hard upper bound on per-Task wall-clock time (ADR-0004).
///
/// Any request for more is silently clamped to this value. ADR-0004's
/// Policy-configurable cap is not built, so this constant is the only cap on
/// the budget. The budget runs from receipt and covers the whole Task — queue
/// wait, execution, and the drain of the command's output. The executor
/// overruns it only by its fixed kill and drain graces (`executor::execute`),
/// unless the kernel holds a process in uninterruptible sleep, which no signal
/// can end; a process that left the Task's process group is not killed at all.
const MAX_TIMEOUT: Duration = Duration::from_secs(300);

// MAX_OUTPUT_BYTES (per-Task output byte cap for stdout/stderr independently,
// ADR-0004) is defined in `config.rs` — the daemon's single home for
// compile-time hard limits — and imported above.

// v1 arg-key contract (`OP_ARG_PATH`/`OP_ARG_UNIT`/`OP_ARG_NAME`/`OP_ARG_VERSION`):
// defined in `operations::schema` (ADR-0015) and consumed by this pipeline
// through each Operation's registered arg-shape (`operations::registry`,
// issue #289) — dispatch no longer names individual keys; the `#[cfg(test)]`
// re-import above exists only for the test fixtures below.

// ---------------------------------------------------------------------------
// Public dispatch entry
// ---------------------------------------------------------------------------

/// Ordered dispatch pipeline: dedup → class check → schedule → Policy → execute.
///
/// Wraps [`dispatch_scheduled_with_runner`] with the real [`execute`] runner.
/// The scheduler acquires a concurrency slot keyed off the Task's ADR-0012 risk
/// class before Policy is evaluated. If the Task's deadline expires while queued
/// or an explicit cancel signal arrives, the Task reports `OUTCOME_TIMEOUT` or
/// `OUTCOME_CANCELLED` without ever executing.
///
/// `received_at` is the `tokio::time::Instant` captured at true receipt in the
/// tunnel loop — it is the single clock origin for both the queue-wait budget and
/// the in-executor remaining budget (ADR-0004).
///
/// `cancel` is forwarded through scheduling into the executor so the in-flight
/// cancel path (ADR-0013 honest-race) is intact for Tasks that make it past the
/// queue.
///
/// `services` is the process-lifetime [`Services`] bundle (Policy, templates,
/// dedup, scheduler), shared across every reconnect (ADR-0004).
pub async fn dispatch(
    task: &TaskRequest,
    services: &Services,
    received_at: Instant,
    cancel: Option<oneshot::Receiver<()>>,
) -> TaskResult {
    dispatch_scheduled_with_runner(task, services, received_at, execute, cancel).await
}

// ---------------------------------------------------------------------------
// Testable core (runner-injected, test-only)
// ---------------------------------------------------------------------------

/// Dedup → Policy → execute with an injected runner for hermeticity.
///
/// The `run` closure is the sole process-spawning seam: [`execute`] in
/// production; a fake that records argv in tests. `service.restart`,
/// `pkg.install`, Templates and Raw Exec all run through the runner;
/// `system.facts` and `file.read` are data-only.
///
/// **Dedup ordering** (ADR-0004, invariant 4): `dedup.run_once` records the
/// task_id marker BEFORE invoking the pipeline (deny-or-execute). A denied
/// Task also consumes a marker: a retry with the same task_id returns the
/// benign already-processed result, even if the first run was denied by Policy.
/// A cancelled Task's id is equally recorded before execution; a re-send is
/// deduplicated (at-most-once holds across cancel, ADR-0004).
///
/// `cancel` is moved into the `run_once` closure (FnOnce); a dedup hit drops
/// it without sending — no accidental cancel effect.
///
/// Production Tasks flow through [`dispatch_scheduled_with_runner`] instead;
/// this function is kept for the existing test suite that exercises the
/// dedup → Policy → execute pipeline directly without a scheduler.
#[cfg(test)]
async fn dispatch_with_runner<R, Fut>(
    task: &TaskRequest,
    policy: &Policy,
    templates: &TemplateSet,
    dedup: &DedupStore,
    run: R,
    cancel: Option<oneshot::Receiver<()>>,
) -> TaskResult
where
    R: Fn(ExecRequest) -> Fut + Sync,
    Fut: Future<Output = TaskResult> + Send + 'static,
{
    dedup
        .run_once(&task.task_id, move || async move {
            let timeout = effective_timeout(task.timeout_seconds);
            evaluate_and_execute(task, timeout, policy, templates, run, cancel).await
        })
        .await
}

// ---------------------------------------------------------------------------
// Scheduler-aware testable core (runner-injected)
// ---------------------------------------------------------------------------

/// Dedup → schedule → Policy → execute with an injected runner and scheduler.
///
/// This is the production-path core. All invariants hold in a single nested
/// structure:
///
/// - `dedup.run_once` is the **outermost** wrapper (ADR-0004 dedup-before-enqueue):
///   the `task_id` marker is recorded before the closure enters the queue. A
///   Task whose deadline expires or is cancelled while queued still has its id
///   recorded — a re-send is deduplicated (at-most-once holds for queued exits).
/// - `scheduler.acquire` blocks inside the closure until a slot is available,
///   the deadline fires, or cancel fires. The permit is held across execution
///   (mutate serial invariant).
/// - A single timeout clock runs from `received_at`: `deadline = received_at +
///   effective_timeout`. The executor receives only the REMAINING budget so the
///   clock never restarts at dispatch time.
/// - The still-owned `cancel` receiver is forwarded to the executor so the
///   in-flight cancel path and honest-race (ADR-0013) remain intact.
async fn dispatch_scheduled_with_runner<R, Fut>(
    task: &TaskRequest,
    services: &Services,
    received_at: Instant,
    run: R,
    cancel: Option<oneshot::Receiver<()>>,
) -> TaskResult
where
    R: Fn(ExecRequest) -> Fut + Sync,
    Fut: Future<Output = TaskResult> + Send + 'static,
{
    let Services {
        policy,
        templates,
        dedup,
        scheduler,
    } = services;
    dedup
        .run_once(&task.task_id, move || async move {
            let effective = effective_timeout(task.timeout_seconds);
            let deadline = received_at + effective;
            // A class-mismatched Task is refused BEFORE it queues: it will
            // never run, so it must not wait in the serial mutate lane behind
            // real work and time out instead of explaining itself (ADR-0042).
            // Inside run_once, so it consumes the marker like a Policy deny.
            if class_mismatch(task, templates) {
                return class_mismatch_result(task.task_id.clone());
            }
            // Classify against the per-Node vocabulary: a `mutate` Template
            // Operation must take the serial lane exactly like a native one
            // (ADR-0004/0012), and an unknown name stays conservatively mutate.
            let class = Scheduler::classify(task, templates);
            let mut cancel = cancel;
            match scheduler.acquire(class, deadline, &mut cancel).await {
                Err(QueuedOutcome::Timeout) => timeout_result(task.task_id.clone(), received_at),
                Err(QueuedOutcome::Cancelled) => {
                    cancelled_result(task.task_id.clone(), received_at)
                }
                Ok(_permit) => {
                    // Single clock from receipt: give the executor only the
                    // REMAINING wall-clock budget, not a fresh effective_timeout.
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        // Deadline elapsed between acquire returning and now:
                        // report timeout without executing (no race with the
                        // executor — permit is held, so no other mutate Task ran).
                        timeout_result(task.task_id.clone(), received_at)
                    } else {
                        // _permit held across evaluate_and_execute: keeps the gate
                        // occupied for the duration of execution (mutate serial).
                        evaluate_and_execute(task, remaining, policy, templates, run, cancel).await
                    }
                    // _permit drops here, releasing the gate for the next Task.
                }
            }
        })
        .await
}

// ---------------------------------------------------------------------------
// Read-only PolicyQuery evaluator (ADR-0011)
// ---------------------------------------------------------------------------

/// Evaluate a hypothetical `Operation` or `RawExec` against the loaded Policy.
///
/// This function takes **no** `DedupStore` and never reaches the executor — it
/// is structurally incapable of recording a marker or spawning a process
/// (ADR-0011). It resolves the name through the same [`resolve`] vocabulary
/// lookup and makes the one `Policy::decide` call ([`decide_query`]) over the
/// same [`Request`] the execution path builds, so the verdict can never diverge
/// from what a real Task dispatch would decide (ADR-0011 invariant 12) —
/// including the `unsupported` answer.
pub fn evaluate_policy_query(
    query: &PolicyQuery,
    policy: &Policy,
    templates: &TemplateSet,
) -> PolicyVerdict {
    let query_id = query.query_id.clone();
    match decide_query(query.action.as_ref(), policy, templates) {
        QueryDecision::Unsupported => PolicyVerdict {
            query_id,
            allowed: false,
            deciding_rule: UNSUPPORTED_REASON.to_string(),
            unsupported: true,
            ..Default::default()
        },
        // Malformed query with no action: deny with a non-empty deciding_rule so
        // the caller can distinguish a protocol error from a Policy deny.
        QueryDecision::NoAction => PolicyVerdict {
            query_id,
            allowed: false,
            deciding_rule: "empty policy query action".to_string(),
            unsupported: false,
            ..Default::default()
        },
        QueryDecision::Decided(explained) => decision_to_verdict(query_id, explained),
    }
}

/// What a hypothetical action resolves to: not in this Node's vocabulary, not an
/// action at all, or a Policy decision with the pass and rule behind it.
pub(crate) enum QueryDecision {
    Unsupported,
    NoAction,
    Decided(Explained),
}

/// The plan side's one `Policy::decide` call, shared by the `PolicyQuery`
/// verdict and `policy check --would-allow` / `policy explain`.
///
/// Vocabulary before Policy, exactly as on the execution path
/// (`gate_and_invoke`) — otherwise a Plan would report deny-by-default for a
/// name a real dispatch reports `unsupported`, which is precisely the plan/apply
/// divergence ADR-0011 forbids. The Request is built by [`operation_inputs`],
/// the same mapping the execution path uses, so the ADR-0018 canonical-path
/// precondition holds here too (issue #339). A Raw Exec permit in the result
/// is dropped with it: a hypothetical never runs anything.
pub(crate) fn decide_query(
    action: Option<&policy_query::Action>,
    policy: &Policy,
    templates: &TemplateSet,
) -> QueryDecision {
    let (positional, path_positions);
    let request = match action {
        None => return QueryDecision::NoAction,
        Some(policy_query::Action::Operation(op)) => {
            let Some(entry) = resolve(&registry::REGISTRY, templates, &op.name) else {
                return QueryDecision::Unsupported;
            };
            (positional, path_positions) = operation_inputs(entry, op);
            Request::Operation {
                name: &op.name,
                positional: &positional,
                path_positions: &path_positions,
            }
        }
        Some(policy_query::Action::RawExec(raw)) => Request::RawExec { argv: &raw.argv },
    };
    QueryDecision::Decided(policy.decide(&request))
}

/// The positional vector and path-argument positions a resolved Operation is
/// decided on — the one mapping the execution path and the plan path share, so
/// they cannot drift between "would allow" and "actually allows" (ADR-0011).
fn operation_inputs(entry: &dyn ResolvedOp, op: &Operation) -> (Vec<String>, Vec<usize>) {
    (entry.positional_args(op), entry.path_arg_positions())
}

/// Convert an engine `Explained` into a `PolicyVerdict`.
///
/// `deciding_rule` is the engine's own `reason` string verbatim, for every
/// deny sub-case (explicit operation deny, explicit raw_exec deny, or
/// deny-by-default with or without an args-mismatch). This is the same
/// `reason` `denied_by_policy_result` writes to stderr on the execution
/// path, so the plan-verdict text and the apply-path stderr text are
/// identical for the same input — one shared source, no re-decision, no
/// parallel evaluator (ADR-0011).
///
/// The pass, rule reference and matched-on are copied from the same
/// `Explained` that `policy explain` prints, on allow and deny alike. The
/// Raw Exec permit is dropped: a hypothetical never runs anything.
fn decision_to_verdict(query_id: String, explained: Explained) -> PolicyVerdict {
    let rule = policy_rule_ref(&explained);
    let (allowed, deciding_rule) = match explained.decision {
        Decision::Allow(_) => (true, String::new()),
        Decision::Deny { reason, .. } => (false, reason),
    };
    PolicyVerdict {
        query_id,
        allowed,
        deciding_rule,
        unsupported: false,
        pass: rule.pass,
        rule_section: rule.rule_section,
        rule_index: rule.rule_index,
        rule_line: rule.rule_line,
        matched_on: explained.matched_on.to_string(),
    }
}

// The named-args → positional mapping lives on the resolved entry itself
// (`ResolvedOp::positional_args` — the single mapping definition, ADR-0011), so
// the execution path (`gate_and_invoke`) and the query path
// (`evaluate_policy_query`) derive args through the very same call
// ([`operation_inputs`]) and can never drift between "would allow" and
// "actually allows". Both reach it through [`resolve`], so both see the same
// per-Node vocabulary too (issue #291).

// ---------------------------------------------------------------------------
// Policy gate and handler dispatch
// ---------------------------------------------------------------------------

async fn evaluate_and_execute<R, Fut>(
    task: &TaskRequest,
    timeout: Duration,
    policy: &Policy,
    templates: &TemplateSet,
    run: R,
    cancel: Option<oneshot::Receiver<()>>,
) -> TaskResult
where
    R: Fn(ExecRequest) -> Fut + Sync,
    Fut: Future<Output = TaskResult> + Send + 'static,
{
    let task_id = task.task_id.clone();

    // Before Policy, after the vocabulary: a Task dispatched as `read` whose
    // action this Node classifies as `mutate` is refused without executing
    // (ADR-0042). See `class_mismatch`.
    if class_mismatch(task, templates) {
        return class_mismatch_result(task_id);
    }

    match &task.action {
        Some(task_request::Action::RawExec(raw)) => {
            // Raw Exec: reached only from this protocol oneof arm, never by
            // name. Fully gated by Policy regex before any spawn (ADR-0001,
            // ADR-0002): the gate is here, and running it needs the permit
            // the gate mints.
            gate_and_invoke_raw_exec(task_id, raw, timeout, policy, run, cancel).await
        }
        Some(task_request::Action::Operation(op)) => {
            handle_operation(task_id, op, timeout, policy, templates, run, cancel).await
        }
        None => {
            // Missing action: protocol error → FAILURE (not DENIED_BY_POLICY).
            // cancel drops naturally here (no process spawned).
            failure_result(task_id, b"missing task action")
        }
    }
}

/// The borrowed handles an Operation dispatch shares between vocabulary
/// resolution and the Policy gate: the Native entries, the Template
/// Operations loaded on this Node, and the Policy that decides. Production
/// binds `entries` to `registry::REGISTRY`; the structural tests point it
/// at an extended slice.
#[derive(Clone, Copy)]
struct DispatchContext<'a> {
    entries: &'a [OpRegistration],
    templates: &'a TemplateSet,
    policy: &'a Policy,
}

/// Production Operation path: [`handle_operation_in`] bound to the single
/// vocabulary registry ([`registry::REGISTRY`]) plus this Node's loaded
/// Template Operations.
async fn handle_operation<R, Fut>(
    task_id: String,
    op: &Operation,
    timeout: Duration,
    policy: &Policy,
    templates: &TemplateSet,
    run: R,
    cancel: Option<oneshot::Receiver<()>>,
) -> TaskResult
where
    R: Fn(ExecRequest) -> Fut + Sync,
    Fut: Future<Output = TaskResult> + Send + 'static,
{
    handle_operation_in(
        DispatchContext {
            entries: &registry::REGISTRY,
            templates,
            policy,
        },
        task_id,
        op,
        timeout,
        run,
        cancel,
    )
    .await
}

/// Resolve an Operation name against this Node's **effective vocabulary**:
/// Native Operations first (frozen at four, ADR-0021), then the Template
/// Operations loaded from local root-owned files (issue #291).
///
/// Natives win by construction, and the loader refuses a template that would
/// shadow one ([`TemplateSet::load`]), so the two halves can never disagree
/// about which entry a name resolves to.
///
/// `None` means the name is not in this Node's vocabulary at all — the
/// `unsupported` case, not a Policy question.
fn resolve<'a>(
    entries: &'a [OpRegistration],
    templates: &'a TemplateSet,
    name: &str,
) -> Option<&'a dyn ResolvedOp> {
    registry::lookup_in(entries, name)
        .map(|e| e as &dyn ResolvedOp)
        .or_else(|| templates.lookup(name).map(|t| t as &dyn ResolvedOp))
}

/// Policy gate + registry-resolved handler invocation, over an explicit entry
/// slice (issue #289: the structural test proves a new Operation needs only a
/// registration by pointing this exact function at an extended slice — there
/// is no per-name match arm left to edit).
async fn handle_operation_in<R, Fut>(
    ctx: DispatchContext<'_>,
    task_id: String,
    op: &Operation,
    timeout: Duration,
    run: R,
    cancel: Option<oneshot::Receiver<()>>,
) -> TaskResult
where
    R: Fn(ExecRequest) -> Fut + Sync,
    Fut: Future<Output = TaskResult> + Send + 'static,
{
    // Resolve the registration and gate + invoke it through the uniform
    // `&dyn ResolvedOp` seam. Native Operations resolve from `entries`,
    // Template Operations from the Node's loaded set (issue #291) — the same
    // `gate_and_invoke` core serves both with no per-name arm.
    gate_and_invoke(
        resolve(ctx.entries, ctx.templates, &op.name),
        task_id,
        op,
        timeout,
        ctx.policy,
        run,
        cancel,
    )
    .await
}

/// The single Policy gate + handler-invocation core, over a resolved entry
/// (`&dyn ResolvedOp`) or `None` (not in this Node's vocabulary).
///
/// This is where a Template Operation attains **exact Policy parity** with a
/// Native Operation: the positional vector comes from the entry's
/// `positional_args` (ADR-0011 single mapping) and is gated by the one
/// `policy.decide(..)` call — deny-by-default, deny-beats-allow,
/// argument-level constraints — before any handler runs. A denied action never
/// reaches `invoke`.
///
/// **Vocabulary before Policy** (ADR-0021, issue #291): a name this Node does
/// not implement short-circuits to `OUTCOME_UNSUPPORTED` *without consulting
/// Policy*, because there is nothing to decide — the Node was never asked. This
/// replaces the pre-template behavior, where an unknown name fell through to
/// deny-by-default (and, if some Policy allowed the name anyway, to a FAILURE
/// "unknown operation"). Both old answers were true but misleading once the
/// vocabulary is per-Node: `denied_by_policy` reads as "this Node refuses to do
/// it", when the truth is "this Node has never heard of it — ask a Node that
/// has, or install the template pack here". Nothing executes either way, so the
/// deny-by-default guarantee (ADR-0002, invariant 3) is untouched: an entry
/// must exist AND Policy must allow before any handler runs.
async fn gate_and_invoke<R, Fut>(
    entry: Option<&dyn ResolvedOp>,
    task_id: String,
    op: &Operation,
    timeout: Duration,
    policy: &Policy,
    run: R,
    cancel: Option<oneshot::Receiver<()>>,
) -> TaskResult
where
    R: Fn(ExecRequest) -> Fut + Sync,
    Fut: Future<Output = TaskResult> + Send + 'static,
{
    let Some(entry) = entry else {
        // cancel drops naturally here — nothing was spawned, nothing queued.
        let _ = cancel;
        tracing::info!(
            task_id = log_field::untrusted(&task_id),
            operation = log_field::untrusted(&op.name),
            "operation is not in this Node's vocabulary; reporting unsupported"
        );
        return unsupported_result(task_id);
    };

    let (positional, path_positions) = operation_inputs(entry, op);

    // The digest covers the vector Policy evaluates here (name + positional, as
    // requested), never a Template's script; none of it reaches a log as argv.
    // A Template `path` slot's shell argument is its resolved target (ADR-0018
    // layer 2), which can be a different spelling than the one digested.
    let mut digest_parts = Vec::with_capacity(1 + positional.len());
    digest_parts.push(op.name.as_str());
    digest_parts.extend(positional.iter().map(String::as_str));
    let fields = DecisionFields {
        task_id: &task_id,
        operation: &op.name,
        tier: entry.tier(),
        risk_class: entry.risk(),
        argv_digest: argv_digest(&digest_parts),
        argc: digest_parts.len(),
        policy_fingerprint: policy.fingerprint(),
    };

    // Policy gate: deny-before-execute, deny-by-default (ADR-0002, invariant 3).
    // The ADR-0018 canonical-form precondition for path arguments (issue #293)
    // is `decide`'s first step, over the path positions the entry reports — the
    // very request the plan path builds (issue #339).
    let request = Request::Operation {
        name: &op.name,
        positional: &positional,
        path_positions: &path_positions,
    };
    // cancel drops naturally on a deny — nothing was spawned.
    if let Err((reason, rule)) = policy_gate(
        policy,
        &request,
        &fields,
        DenyDetail::Args(&positional),
        "operation denied by policy",
    ) {
        return denied_by_policy_result(task_id, &reason, Some(rule));
    }

    let runner = FnRunner(run);
    let ctx = OpCtx {
        task_id,
        positional,
        timeout,
        max_output_bytes: MAX_OUTPUT_BYTES,
        policy,
        cancel,
        runner: &runner,
    };
    entry.invoke(ctx).await
}

/// The apply side's one `Policy::decide` call: decide, then write the decision
/// log. `Err` carries the Deny reason and the rule reference the wire reports
/// for it; `Ok` carries the [`Explained`], whose Raw Exec permit, if any, is
/// what lets Raw Exec run.
///
/// A non-canonical path is decided before any rule is read, so its log line
/// names no rule and quotes nothing the caller chose.
fn policy_gate(
    policy: &Policy,
    request: &Request<'_>,
    fields: &DecisionFields<'_>,
    detail: DenyDetail<'_>,
    deny_message: &'static str,
) -> Result<Explained, (String, PolicyRuleRef)> {
    let explained = policy.decide(request);
    match &explained.decision {
        Decision::Deny { reason, rule } => {
            if matches!(explained.matched_on, MatchedOn::NonCanonicalPath { .. }) {
                decision_log::emit_deny(
                    fields,
                    None,
                    reason,
                    DenyDetail::None,
                    "path argument is not in canonical form (ADR-0018 precondition)",
                );
            } else {
                decision_log::emit_deny(fields, rule.as_ref(), reason, detail, deny_message);
            }
            Err((reason.clone(), policy_rule_ref(&explained)))
        }
        Decision::Allow(rule) => {
            decision_log::emit_allow(fields, rule);
            Ok(explained)
        }
    }
}

/// The Raw Exec gate: Policy decides, and only the permit it mints on Allow
/// runs anything (`run_raw_exec` cannot be called without one).
async fn gate_and_invoke_raw_exec<R, Fut>(
    task_id: String,
    raw: &RawExec,
    timeout: Duration,
    policy: &Policy,
    run: R,
    cancel: Option<oneshot::Receiver<()>>,
) -> TaskResult
where
    R: Fn(ExecRequest) -> Fut + Sync,
    Fut: Future<Output = TaskResult> + Send + 'static,
{
    // Never log the full argv: Raw Exec arguments are caller-supplied and may
    // embed credentials (e.g. `curl -H "Authorization: ..."`, a `--password`
    // flag). A Deny logs the program name (`argv[0]`) plus the argument count; an
    // Allow logs the argv digest plus the count only. The Policy `reason` is
    // already bounded to a short, char-boundary-safe fragment (policy
    // `reason_fragment`), so attribution survives without dumping the whole
    // command line into the log.
    let program = raw.argv.first().map_or("", String::as_str);
    let fields = DecisionFields {
        task_id: &task_id,
        operation: "raw_exec",
        tier: Tier::RawExec,
        risk_class: relay_ops::raw_exec::RAW_EXEC_RISK_CLASS,
        argv_digest: argv_digest(&raw.argv),
        argc: raw.argv.len(),
        policy_fingerprint: policy.fingerprint(),
    };

    // cancel drops naturally on a deny — nothing was spawned.
    let explained = match policy_gate(
        policy,
        &Request::RawExec { argv: &raw.argv },
        &fields,
        DenyDetail::Program(program),
        "raw exec denied by policy",
    ) {
        Ok(explained) => explained,
        Err((reason, rule)) => return denied_by_policy_result(task_id, &reason, Some(rule)),
    };
    let Some(permit) = explained.raw_exec_permit else {
        // Unreachable by construction: `decide` mints a permit on every Raw
        // Exec Allow. Fail closed rather than run without one.
        tracing::error!("raw exec allowed without a Policy permit; refusing");
        return failure_result(
            task_id,
            b"raw exec allowed without a Policy permit; refusing",
        );
    };
    relay_ops::raw_exec::run_raw_exec(task_id, permit, timeout, MAX_OUTPUT_BYTES, cancel, |req| {
        run(req)
    })
    .await
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Clamps `timeout_seconds` to `[DEFAULT_TIMEOUT, MAX_TIMEOUT]`.
///
/// `≤0` → `DEFAULT_TIMEOUT` (absent or unset by the AI-agent).
/// `>0` → `min(requested, MAX_TIMEOUT)` — the daemon hard cap (ADR-0004).
/// This only computes the budget; the scheduler (queue wait) and the handlers
/// (execution, including the executor's output drain) enforce it.
fn effective_timeout(timeout_seconds: i32) -> Duration {
    if timeout_seconds <= 0 {
        DEFAULT_TIMEOUT
    } else {
        Duration::from_secs(timeout_seconds as u64).min(MAX_TIMEOUT)
    }
}

/// Synthesizes an `OUTCOME_TIMEOUT` [`TaskResult`] for a Task that expired in the queue.
///
/// `duration_millis` is measured from `received_at` (true receipt), covering
/// both queue-wait time and the zero execution time.
fn timeout_result(task_id: String, received_at: Instant) -> TaskResult {
    not_executed_after(task_id, Outcome::Timeout, Vec::new(), received_at.elapsed())
}

/// Synthesizes an `OUTCOME_CANCELLED` [`TaskResult`] for a Task cancelled while queued.
///
/// `duration_millis` is measured from `received_at`, covering queue-wait time.
/// The Task never executed — no process was spawned.
fn cancelled_result(task_id: String, received_at: Instant) -> TaskResult {
    not_executed_after(
        task_id,
        Outcome::Cancelled,
        Vec::new(),
        received_at.elapsed(),
    )
}

/// The one reason string for an out-of-vocabulary Operation, shared by the
/// execution path (`unsupported_result`'s stderr) and the query path
/// (`evaluate_policy_query`'s `deciding_rule`) so a Plan and a real dispatch
/// explain the same input with the same bytes (ADR-0011 parity).
///
/// A fixed string: it deliberately does **not** echo the requested name, which
/// is caller-controlled and unbounded. The Relay already knows which Operation
/// it dispatched, and per-Node vocabulary is discoverable through
/// `describe_node`/`list_operations`.
pub(crate) const UNSUPPORTED_REASON: &str =
    "operation is not in this Node's vocabulary (no Native Operation and no loaded Template \
     Operation of that name); nothing executed and Policy was not consulted";

/// Synthesizes an `OUTCOME_UNSUPPORTED` result: the Operation name is not in
/// this Node's vocabulary, so nothing ran and Policy was never consulted
/// (ADR-0021, issue #291).
fn unsupported_result(task_id: String) -> TaskResult {
    not_executed(task_id, Outcome::Unsupported, UNSUPPORTED_REASON)
}

/// The stderr reason on a Task refused because it was dispatched as `read`
/// while this Node classifies its action as `mutate` (ADR-0042). A fixed
/// string, like [`UNSUPPORTED_REASON`]: it echoes nothing caller-controlled.
pub(crate) const CLASS_MISMATCH_REASON: &str =
    "dispatched as read, but this Node's own vocabulary declares this action mutate (its Template \
     catalog changed, by a daemon restart, after the report the Relay resolved against); nothing \
     executed and Policy was not consulted. This Task ID is now spent: dispatch it again as a new \
     Job and the Relay will re-resolve its class";

/// Whether `task` was dispatched as `read` while this Node classifies its
/// action as `mutate` (ADR-0042, invariant 13).
///
/// The Relay resolves a Template's class from the Nodes' own reports; this is
/// the Node holding the Relay to the class it is about to run under. Templates
/// load once per process, so the window this closes is a daemon restart with a
/// changed catalog between the report the Relay resolved against and the
/// Task's arrival (a Task parked for approval can wait a long time). Only a declared `read` is checked: a declared
/// `mutate` is stricter than anything, and an unspecified class (an older
/// Relay) makes no claim. A name outside this Node's vocabulary is not a
/// mismatch — it is `unsupported`, answered later by the normal path. Raw Exec
/// is always `mutate` (ADR-0012).
fn class_mismatch(task: &TaskRequest, templates: &TemplateSet) -> bool {
    if task.risk_class() != RiskClass::Read {
        return false;
    }
    let own = match &task.action {
        Some(task_request::Action::RawExec(_)) => Some(RiskClass::Mutate),
        Some(task_request::Action::Operation(op)) => {
            resolve(&registry::REGISTRY, templates, &op.name).map(|e| e.risk())
        }
        None => None,
    };
    matches!(own, Some(class) if class != RiskClass::Read)
}

/// Synthesizes the `OUTCOME_FAILURE` result for a class-mismatched Task: a
/// never-executed protocol refusal, like the overloaded and missing-action
/// ones, which the proto's FAILURE comment covers.
fn class_mismatch_result(task_id: String) -> TaskResult {
    tracing::warn!(
        task_id = log_field::untrusted(&task_id),
        "Task dispatched as read, but this Node classifies its action as mutate; refusing"
    );
    failure_result(task_id, CLASS_MISMATCH_REASON.as_bytes())
}

/// Synthesizes an `OUTCOME_FAILURE` result for protocol errors.
fn failure_result(task_id: String, stderr: &[u8]) -> TaskResult {
    not_executed(task_id, Outcome::Failure, stderr)
}

/// The stderr reason on an admission-rejected Task (issue #338).
///
/// A fixed string, like [`UNSUPPORTED_REASON`]: it carries no attacker- or
/// operator-controlled bytes. It says plainly that nothing ran and the Task is
/// safe to retry once the daemon has capacity — the daemon's local in-flight
/// backstop tripped, not Policy.
pub(crate) const OVERLOADED_REASON: &str =
    "daemon at its concurrent-Task backstop; nothing executed, Policy was not consulted, \
     and this Task was neither deduplicated nor cancel-registered — safe to retry";

/// Synthesizes the `OUTCOME_FAILURE` result for a Task refused at admission
/// because the daemon is already at its in-flight backstop (issue #338).
///
/// Reuses `OUTCOME_FAILURE` (there is no "overloaded" wire outcome and adding
/// one is a `/proto` change out of scope here) with the never-executed exit
/// code `-1`, mirroring `failure_result`/`unsupported_result`. The Task is
/// deliberately *not* recorded in the DedupStore or the CancelRegistry: it
/// never ran, so a later re-send must be free to execute (ADR-0004 at-most-once
/// is about not running twice, not about refusing a retry of something that
/// never ran once).
pub(crate) fn overloaded_result(task_id: String) -> TaskResult {
    failure_result(task_id, OVERLOADED_REASON.as_bytes())
}

// format_facts_as_kv (the `system.facts` stdout encoding) moved to
// `operations::system_facts` with the issue #289 registry refactor — it is
// consumed by the `system.facts` handler in `operations::registry`.

// ---------------------------------------------------------------------------
// Tests — pipeline acceptance criteria (a)–(e) Rust-half
// ---------------------------------------------------------------------------

/// Test-only: the per-process [`Services`] bundle for a test that dispatches a
/// Task — the given Policy and dedup store, no Template Operations, and a
/// fresh scheduler, exactly what each such test used to build separately.
#[cfg(test)]
fn test_services(policy: Policy, dedup: DedupStore) -> Services {
    Services {
        policy,
        templates: TemplateSet::empty(),
        dedup,
        scheduler: Scheduler::new(),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::SystemTime;
    use std::time::UNIX_EPOCH;

    use super::*;
    use crate::executor::execute;
    use crate::gen::{Outcome, TaskResult};
    use crate::operations;
    use crate::policy::from_toml_str;
    use crate::test_support::{TempDir, TempFile};

    // -----------------------------------------------------------------------
    // Shared helpers
    // -----------------------------------------------------------------------

    const FIXTURE: &str = include_str!("../policy.example.toml");

    /// `file`'s canonical path: what a Template `path` slot's layer-2
    /// re-check resolves it to (ADR-0018).
    fn canonical_path(file: &TempFile) -> String {
        std::fs::canonicalize(file.path())
            .expect("canonicalize a temp file")
            .to_string_lossy()
            .into_owned()
    }

    fn fixture_policy() -> Policy {
        from_toml_str(FIXTURE).expect("policy.example.toml must parse cleanly")
    }

    fn make_task_file_read(task_id: &str, path: &str) -> TaskRequest {
        let mut args = std::collections::HashMap::new();
        args.insert(OP_ARG_PATH.to_string(), path.to_string());
        TaskRequest {
            risk_class: 0,
            task_id: task_id.to_string(),
            timeout_seconds: 5,
            action: Some(task_request::Action::Operation(crate::gen::Operation {
                name: operations::FILE_READ.to_string(),
                args,
            })),
        }
    }

    fn make_task_service_restart(task_id: &str, unit: &str) -> TaskRequest {
        let mut args = std::collections::HashMap::new();
        args.insert(OP_ARG_UNIT.to_string(), unit.to_string());
        TaskRequest {
            risk_class: 0,
            task_id: task_id.to_string(),
            timeout_seconds: 5,
            action: Some(task_request::Action::Operation(crate::gen::Operation {
                name: operations::SERVICE_RESTART.to_string(),
                args,
            })),
        }
    }

    fn make_task_pkg_install(task_id: &str, name: &str, version: &str) -> TaskRequest {
        let mut args = std::collections::HashMap::new();
        args.insert(OP_ARG_NAME.to_string(), name.to_string());
        if !version.is_empty() {
            args.insert(OP_ARG_VERSION.to_string(), version.to_string());
        }
        TaskRequest {
            risk_class: 0,
            task_id: task_id.to_string(),
            timeout_seconds: 5,
            action: Some(task_request::Action::Operation(crate::gen::Operation {
                name: operations::PKG_INSTALL.to_string(),
                args,
            })),
        }
    }

    fn make_task_system_facts(task_id: &str) -> TaskRequest {
        TaskRequest {
            risk_class: 0,
            task_id: task_id.to_string(),
            timeout_seconds: 5,
            action: Some(task_request::Action::Operation(crate::gen::Operation {
                name: operations::SYSTEM_FACTS.to_string(),
                args: Default::default(),
            })),
        }
    }

    fn make_task_raw_exec(task_id: &str, argv: Vec<String>) -> TaskRequest {
        TaskRequest {
            risk_class: 0,
            task_id: task_id.to_string(),
            timeout_seconds: 5,
            action: Some(task_request::Action::RawExec(crate::gen::RawExec { argv })),
        }
    }

    // -----------------------------------------------------------------------
    // (a) file.read of a temp file → SUCCESS + stdout == contents
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn file_read_returns_contents() {
        let state_dir = TempDir::created("file-read");
        let dedup = crate::dedup::DedupStore::open(state_dir.path()).expect("open dedup");
        let policy = from_toml_str(
            r#"
[[operation]]
name = "file.read"
allowed_args = [["*"]]
"#,
        )
        .expect("parse policy");

        let content = b"hello from dispatch test\n";
        let tmp = TempFile::with_requested_mode("content", content, 0o600);
        let task = make_task_file_read("t-file-read", &tmp.path_str());

        let result = dispatch_with_runner(
            &task,
            &policy,
            TemplateSet::empty_static(),
            &dedup,
            execute,
            None,
        )
        .await;

        assert_eq!(result.task_id, "t-file-read");
        assert_eq!(
            result.outcome,
            Outcome::Success as i32,
            "file.read must succeed; stderr={:?}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(result.stdout, content, "stdout must equal file contents");
        assert!(!result.truncated);
    }

    // -----------------------------------------------------------------------
    // (a) raw_exec allowed by policy → SUCCESS (full pipeline)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn raw_exec_allowed_returns_success() {
        let state_dir = TempDir::created("raw-exec-allow");
        let dedup = crate::dedup::DedupStore::open(state_dir.path()).expect("open dedup");
        let policy = from_toml_str(
            r#"
[raw_exec]
allow = ["^/bin/echo hello$"]
"#,
        )
        .expect("parse policy");

        let task = make_task_raw_exec(
            "t-raw-allow",
            vec!["/bin/echo".to_string(), "hello".to_string()],
        );

        let result = dispatch_with_runner(
            &task,
            &policy,
            TemplateSet::empty_static(),
            &dedup,
            execute,
            None,
        )
        .await;

        assert_eq!(result.outcome, Outcome::Success as i32);
        assert_eq!(result.stdout, b"hello\n");
    }

    // -----------------------------------------------------------------------
    // (b) denied raw_exec → DENIED_BY_POLICY, side-effect file absent
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn raw_exec_denied_does_not_spawn() {
        let state_dir = TempDir::created("raw-exec-deny");
        let dedup = crate::dedup::DedupStore::open(state_dir.path()).expect("open dedup");

        // Policy that does NOT allow /bin/sh (deny-by-default).
        let policy = from_toml_str(
            r#"
[raw_exec]
allow = ["^/bin/echo hello$"]
"#,
        )
        .expect("parse policy");

        // Side-effect marker: would be created by /bin/sh if the command ran.
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let marker = std::env::temp_dir().join(format!(
            "relay-dispatch-deny-marker-{}-{}",
            std::process::id(),
            nanos
        ));
        let marker_str = marker.to_string_lossy().into_owned();

        let cmd = format!("echo x > {marker_str}");
        let task = make_task_raw_exec(
            "t-raw-deny",
            vec!["/bin/sh".to_string(), "-c".to_string(), cmd],
        );

        let result = dispatch_with_runner(
            &task,
            &policy,
            TemplateSet::empty_static(),
            &dedup,
            execute,
            None,
        )
        .await;

        assert_eq!(
            result.outcome,
            Outcome::DeniedByPolicy as i32,
            "denied raw_exec must yield DENIED_BY_POLICY"
        );
        assert_eq!(result.exit_code, -1);
        assert!(
            !marker.exists(),
            "side-effect marker must not exist — no process must have been spawned"
        );

        let _ = fs::remove_file(&marker);
    }

    // -----------------------------------------------------------------------
    // (c) service.restart with fake runner:
    //     nginx → runner called with [systemctl, restart, nginx] → SUCCESS
    //     sshd  → DENIED_BY_POLICY, runner never called
    // -----------------------------------------------------------------------

    /// Invariant 1: nothing on the wire can compose or escalate a command.
    /// A Native Operation starts a process only with an argv its own code fixes, each value one
    /// element, never a shell. The data Natives never reach the executor.
    // Proves EX-17.
    #[tokio::test]
    async fn invariant_1_a_native_operation_reaches_the_executor_as_its_fixed_argv() {
        use crate::operations::pkg_install::{pkg_install_with_manager, Package, PackageManager};

        let state_dir = TempDir::created("inv1-native");
        let dedup = crate::dedup::DedupStore::open(state_dir.path()).expect("open dedup");
        let policy = fixture_policy(); // nginx allowed, sshd denied

        let recorded = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
        let recorder = |recorded: Arc<Mutex<Vec<Vec<String>>>>| {
            move |req: ExecRequest| {
                recorded.lock().unwrap().push(req.argv.clone());
                let task_id = req.task_id.clone();
                async move {
                    TaskResult {
                        policy_rule: None,
                        task_id,
                        outcome: Outcome::Success as i32,
                        exit_code: 0,
                        stdout: vec![],
                        stderr: vec![],
                        truncated: false,
                        duration_millis: 0,
                    }
                }
            }
        };

        // service.restart through the real dispatch path.
        let task = make_task_service_restart("t-nginx", "nginx");
        let result = dispatch_with_runner(
            &task,
            &policy,
            TemplateSet::empty_static(),
            &dedup,
            recorder(recorded.clone()),
            None,
        )
        .await;
        assert_eq!(
            result.outcome,
            Outcome::Success as i32,
            "nginx restart must succeed"
        );
        assert_eq!(
            recorded.lock().unwrap().as_slice(),
            [["systemctl", "restart", "nginx"]],
            "runner must receive [systemctl, restart, nginx]"
        );

        // pkg.install: detection is host-dependent, so drive the seam just below it.
        let before = recorded.lock().unwrap().len();
        for mgr in [
            PackageManager::Apt,
            PackageManager::Dnf,
            PackageManager::Yum,
        ] {
            let result = pkg_install_with_manager(
                "t-inv1-pkg".to_string(),
                Some(mgr),
                Package {
                    name: "nginx",
                    version: None,
                },
                Duration::from_secs(5),
                MAX_OUTPUT_BYTES,
                None,
                recorder(recorded.clone()),
            )
            .await;
            assert_eq!(result.outcome, Outcome::Success as i32);
        }
        {
            let argvs = recorded.lock().unwrap();
            assert_eq!(
                &argvs[before..],
                [
                    ["apt-get", "install", "-y", "nginx"],
                    ["dnf", "install", "-y", "nginx"],
                    ["yum", "install", "-y", "nginx"],
                ],
                "pkg.install argv must be exactly the package manager, install, -y, the name"
            );
        }

        // A version is fixed into the same element as the name, by the daemon's own code.
        let before = recorded.lock().unwrap().len();
        for mgr in [PackageManager::Apt, PackageManager::Dnf] {
            let result = pkg_install_with_manager(
                "t-inv1-pkgver".to_string(),
                Some(mgr),
                Package {
                    name: "nginx",
                    version: Some("1.18.0"),
                },
                Duration::from_secs(5),
                MAX_OUTPUT_BYTES,
                None,
                recorder(recorded.clone()),
            )
            .await;
            assert_eq!(result.outcome, Outcome::Success as i32);
        }
        {
            let argvs = recorded.lock().unwrap();
            assert_eq!(
                &argvs[before..],
                [
                    ["apt-get", "install", "-y", "nginx=1.18.0"],
                    ["dnf", "install", "-y", "nginx-1.18.0"],
                ],
                "name and version must be one argv element, joined by the daemon"
            );
        }

        // file.read and system.facts are data-only: they never reach the executor.
        let before = recorded.lock().unwrap().len();
        let tmp = TempFile::with_requested_mode("inv1-read", b"data", 0o600);
        for task in [
            make_task_file_read("t-inv1-read", &canonical_path(&tmp)),
            make_task_system_facts("t-inv1-facts"),
        ] {
            let result = dispatch_with_runner(
                &task,
                &policy,
                TemplateSet::empty_static(),
                &dedup,
                recorder(recorded.clone()),
                None,
            )
            .await;
            assert_eq!(
                result.outcome,
                Outcome::Success as i32,
                "{} must succeed",
                task.task_id
            );
        }
        assert_eq!(
            recorded.lock().unwrap().len(),
            before,
            "a data Native must never reach the executor"
        );

        // Whatever reached the executor was never a shell invocation.
        let argvs = recorded.lock().unwrap();
        assert!(!argvs.is_empty());
        for argv in argvs.iter() {
            assert!(
                !["/bin/sh", "sh", "/bin/bash", "bash", "/usr/bin/env"].contains(&argv[0].as_str()),
                "argv[0] must not be a shell: {argv:?}"
            );
            assert_ne!(
                argv.get(1).map(String::as_str),
                Some("-c"),
                "argv must not be a shell -c invocation: {argv:?}"
            );
        }
    }

    #[tokio::test]
    async fn service_restart_sshd_denied_runner_not_called() {
        let state_dir = TempDir::created("svc-sshd");
        let dedup = crate::dedup::DedupStore::open(state_dir.path()).expect("open dedup");
        let policy = fixture_policy(); // sshd not in allowed list → deny-by-default

        let runner_called = Arc::new(AtomicUsize::new(0));
        let calls = runner_called.clone();
        let fake_run = move |req: ExecRequest| {
            calls.fetch_add(1, Ordering::SeqCst);
            let task_id = req.task_id.clone();
            async move {
                TaskResult {
                    policy_rule: None,
                    task_id,
                    outcome: Outcome::Success as i32,
                    exit_code: 0,
                    stdout: vec![],
                    stderr: vec![],
                    truncated: false,
                    duration_millis: 0,
                }
            }
        };

        let task = make_task_service_restart("t-sshd", "sshd");
        let result = dispatch_with_runner(
            &task,
            &policy,
            TemplateSet::empty_static(),
            &dedup,
            fake_run,
            None,
        )
        .await;

        assert_eq!(
            result.outcome,
            Outcome::DeniedByPolicy as i32,
            "sshd restart must be denied"
        );
        assert_eq!(
            runner_called.load(Ordering::SeqCst),
            0,
            "runner must never be called for a denied operation"
        );
    }

    // -----------------------------------------------------------------------
    // pkg.install netcat (not in the fixture's {nginx, curl} allow list) →
    // DENIED_BY_POLICY, runner never called. Host-independent: Policy denies
    // before dispatch ever reaches pkg_install's detect_package_manager, so
    // this test is hermetic regardless of what package manager (if any) is
    // installed on the machine running the test suite. The allow+argv path
    // is covered at the unit level in operations/pkg_install.rs (an injected
    // PackageManager and fake runner — no real package manager needed).
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn pkg_install_netcat_denied_runner_not_called() {
        let state_dir = TempDir::created("pkg-netcat");
        let dedup = crate::dedup::DedupStore::open(state_dir.path()).expect("open dedup");
        let policy = fixture_policy(); // netcat not in allowed list → deny-by-default

        let runner_called = Arc::new(AtomicUsize::new(0));
        let calls = runner_called.clone();
        let fake_run = move |req: ExecRequest| {
            calls.fetch_add(1, Ordering::SeqCst);
            let task_id = req.task_id.clone();
            async move {
                TaskResult {
                    policy_rule: None,
                    task_id,
                    outcome: Outcome::Success as i32,
                    exit_code: 0,
                    stdout: vec![],
                    stderr: vec![],
                    truncated: false,
                    duration_millis: 0,
                }
            }
        };

        let task = make_task_pkg_install("t-pkg-netcat", "netcat", "");
        let result = dispatch_with_runner(
            &task,
            &policy,
            TemplateSet::empty_static(),
            &dedup,
            fake_run,
            None,
        )
        .await;

        assert_eq!(
            result.outcome,
            Outcome::DeniedByPolicy as i32,
            "netcat install must be denied"
        );
        assert_eq!(
            runner_called.load(Ordering::SeqCst),
            0,
            "runner must never be called for a denied operation"
        );
    }

    // -----------------------------------------------------------------------
    // (d) dedup: same task_id twice → runner ran once, 2nd result is benign
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn dedup_same_task_id_runs_once() {
        let state_dir = TempDir::created("dedup-once");
        let dedup = crate::dedup::DedupStore::open(state_dir.path()).expect("open dedup");
        let policy = fixture_policy();

        let runner_calls = Arc::new(AtomicUsize::new(0));
        let calls = runner_calls.clone();
        let fake_run = move |req: ExecRequest| {
            calls.fetch_add(1, Ordering::SeqCst);
            let task_id = req.task_id.clone();
            async move {
                TaskResult {
                    policy_rule: None,
                    task_id,
                    outcome: Outcome::Success as i32,
                    exit_code: 0,
                    stdout: b"exec output".to_vec(),
                    stderr: vec![],
                    truncated: false,
                    duration_millis: 1,
                }
            }
        };

        let task = make_task_service_restart("dedup-id-1", "nginx");

        let r1 = dispatch_with_runner(
            &task,
            &policy,
            TemplateSet::empty_static(),
            &dedup,
            fake_run.clone(),
            None,
        )
        .await;
        let r2 = dispatch_with_runner(
            &task,
            &policy,
            TemplateSet::empty_static(),
            &dedup,
            fake_run,
            None,
        )
        .await;

        assert_eq!(
            runner_calls.load(Ordering::SeqCst),
            1,
            "runner must run exactly once for the same task_id"
        );
        assert_eq!(
            r1.stdout, b"exec output",
            "first result must be the exec result"
        );
        // Second result: benign already-processed (dedup.run_once synthesizes this).
        assert!(
            r2.stderr
                .windows(b"already processed".len())
                .any(|w| w == b"already processed"),
            "second result stderr must contain 'already processed'"
        );
    }

    // -----------------------------------------------------------------------
    // (e) policy immutability (Rust-half):
    //     &Policy is a shared borrow — no setter; dispatch only reads it.
    //     raw_exec that would edit the policy file is denied by policy.
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn raw_exec_editing_policy_file_is_denied() {
        // A policy with no raw_exec allow rules → deny-by-default for all raw exec.
        let policy = from_toml_str("").expect("empty policy must parse");
        let state_dir = TempDir::created("policy-immut");
        let dedup = crate::dedup::DedupStore::open(state_dir.path()).expect("open dedup");

        // Construct a raw_exec that would overwrite the policy file if executed.
        // The actual policy path doesn't matter for this test: deny-by-default
        // fires before any process is spawned, regardless of the target file.
        let task = make_task_raw_exec(
            "t-immut-raw",
            vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "echo 'allow all' > /etc/relay-daemon/policy.toml".to_string(),
            ],
        );

        let result = dispatch_with_runner(
            &task,
            &policy,
            TemplateSet::empty_static(),
            &dedup,
            execute,
            None,
        )
        .await;

        assert_eq!(
            result.outcome,
            Outcome::DeniedByPolicy as i32,
            "raw_exec targeting the policy file must be denied (deny-by-default, no raw_exec allow rule)"
        );
        // No process was spawned → no side effect.
        assert_eq!(result.exit_code, -1);

        // Compile-time proof: Policy has no setter. The following would not compile:
        //   policy.set_operations(vec![]);     // no such method
        //   policy.operations = vec![];        // field is private
        // Verified by the fact that this file compiles with &Policy (shared borrow only).
    }

    // -----------------------------------------------------------------------
    // system.facts (pipeline smoke): allowed → non-empty stdout with key=value
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn system_facts_returns_kv_stdout() {
        let state_dir = TempDir::created("sys-facts");
        let dedup = crate::dedup::DedupStore::open(state_dir.path()).expect("open dedup");
        let policy = from_toml_str(
            r#"
[[operation]]
name = "system.facts"
allowed_args = []
"#,
        )
        .expect("parse policy");

        let task = make_task_system_facts("t-facts");
        let result = dispatch_with_runner(
            &task,
            &policy,
            TemplateSet::empty_static(),
            &dedup,
            execute,
            None,
        )
        .await;

        assert_eq!(
            result.outcome,
            Outcome::Success as i32,
            "system.facts must succeed"
        );
        let stdout = String::from_utf8(result.stdout).expect("stdout must be utf-8");
        assert!(
            stdout.contains("hostname="),
            "stdout must contain 'hostname='"
        );
        assert!(stdout.contains("os="), "stdout must contain 'os='");
        assert!(stdout.contains("arch="), "stdout must contain 'arch='");
    }

    // -----------------------------------------------------------------------
    // effective_timeout unit tests
    // -----------------------------------------------------------------------

    // Proves EX-24.
    #[test]
    fn effective_timeout_zero_gives_default() {
        assert_eq!(effective_timeout(0), DEFAULT_TIMEOUT);
    }

    #[test]
    fn effective_timeout_negative_gives_default() {
        assert_eq!(effective_timeout(-1), DEFAULT_TIMEOUT);
    }

    #[test]
    fn effective_timeout_positive_within_max() {
        assert_eq!(effective_timeout(10), Duration::from_secs(10));
    }

    // Proves EX-24.
    #[test]
    fn effective_timeout_exceeds_max_is_clamped() {
        // 1000 s > MAX_TIMEOUT (300 s) → clamped to MAX_TIMEOUT.
        assert_eq!(effective_timeout(1000), MAX_TIMEOUT);
    }

    // The default Task timeout is 30 s and the ceiling is 300 s, as the spec states them.
    // Proves EX-24.
    #[test]
    fn the_default_timeout_is_thirty_seconds_and_the_ceiling_three_hundred() {
        assert_eq!(DEFAULT_TIMEOUT, Duration::from_secs(30));
        assert_eq!(MAX_TIMEOUT, Duration::from_secs(300));
        assert_eq!(effective_timeout(0), Duration::from_secs(30));
        assert_eq!(effective_timeout(301), Duration::from_secs(300));
    }

    #[test]
    fn effective_timeout_exact_max() {
        assert_eq!(effective_timeout(300), MAX_TIMEOUT);
    }

    // -----------------------------------------------------------------------
    // PolicyQuery tests (acceptance criteria for issue #92)
    // -----------------------------------------------------------------------

    /// Policy used by query tests: explicit allow/deny rules covering all five
    /// matrix cases without reaching the filesystem or spawning real services.
    fn make_query_test_policy() -> crate::policy::Policy {
        from_toml_str(
            r#"
[[operation]]
name = "service.restart"
allowed_args = [["nginx"]]

[[operation]]
name = "file.read"
allowed_args = [["*"]]

[[operation]]
name = "pkg.install"
allowed_args = [["nginx", "curl"], ["*"]]

[[deny]]
name = "file.read"
args = [["/etc/shadow"]]

[raw_exec]
allow = ["^/bin/echo .+$"]
deny = ["secret"]
"#,
        )
        .expect("query test policy must parse")
    }

    fn make_policy_query_operation(
        query_id: &str,
        name: &str,
        key: &str,
        val: &str,
    ) -> crate::gen::PolicyQuery {
        let mut args = std::collections::HashMap::new();
        if !key.is_empty() {
            args.insert(key.to_string(), val.to_string());
        }
        crate::gen::PolicyQuery {
            query_id: query_id.to_string(),
            action: Some(policy_query::Action::Operation(crate::gen::Operation {
                name: name.to_string(),
                args,
            })),
        }
    }

    fn make_policy_query_raw_exec(query_id: &str, argv: Vec<String>) -> crate::gen::PolicyQuery {
        crate::gen::PolicyQuery {
            query_id: query_id.to_string(),
            action: Some(policy_query::Action::RawExec(crate::gen::RawExec { argv })),
        }
    }

    /// Every pass reaches the wire with the rule reference and matched-on the
    /// engine reported (ADR-0011); unsupported and action-less queries leave
    /// all of it zero.
    #[test]
    fn policy_verdict_carries_pass_rule_and_matched_on() {
        use crate::gen::{PolicyPass as P, PolicyRuleSection as S};
        let policy = from_toml_str(
            "\
[[operation]]
name = \"file.read\"
allowed_args = [[\"*\"]]

[[deny]]
name = \"file.read\"
args = [[\"/etc/shadow\"]]

[raw_exec]
allow = [\"^/bin/echo .+$\"]
deny = [\"secret\"]
",
        )
        .expect("policy must parse");
        let read =
            |path: &str| make_policy_query_operation("q", operations::FILE_READ, OP_ARG_PATH, path);
        let raw = |argv: &[&str]| {
            make_policy_query_raw_exec("q", argv.iter().map(|a| a.to_string()).collect())
        };

        struct Want {
            label: &'static str,
            query: crate::gen::PolicyQuery,
            allowed: bool,
            pass: P,
            section: S,
            index: u32,
            line: u32,
            matched_on: &'static str,
        }
        let cases = vec![
            Want {
                label: "allow",
                query: read("/var/log/x"),
                allowed: true,
                pass: P::Allow,
                section: S::Operation,
                index: 0,
                line: 1,
                matched_on: "the invocation's arguments",
            },
            Want {
                label: "deny by rule",
                query: read("/etc/shadow"),
                allowed: false,
                pass: P::Deny,
                section: S::Deny,
                index: 0,
                line: 5,
                matched_on: "the invocation's arguments",
            },
            Want {
                label: "default",
                query: make_policy_query_operation("q", operations::SYSTEM_FACTS, "", ""),
                allowed: false,
                pass: P::Default,
                section: S::Unspecified,
                index: 0,
                line: 0,
                matched_on: "no allow rule for this operation",
            },
            Want {
                label: "precondition",
                query: read("/a/../b"),
                allowed: false,
                pass: P::Precondition,
                section: S::Unspecified,
                index: 0,
                line: 0,
                matched_on: "argument 0 is not a canonical path",
            },
            Want {
                label: "guard",
                query: raw(&["/bin/echo", "XYZZY value"]),
                allowed: false,
                pass: P::Guard,
                section: S::Unspecified,
                index: 0,
                line: 0,
                matched_on: "argv[1] is empty or contains whitespace (not a single token)",
            },
            Want {
                label: "raw exec deny",
                query: raw(&["/bin/echo", "secret"]),
                allowed: false,
                pass: P::Deny,
                section: S::RawExecDeny,
                index: 0,
                line: 11,
                matched_on: "the joined command",
            },
        ];
        for c in cases {
            let v = evaluate_policy_query(&c.query, &policy, TemplateSet::empty_static());
            assert_eq!(v.allowed, c.allowed, "{}", c.label);
            assert!(!v.unsupported, "{}", c.label);
            assert_eq!(v.pass, c.pass as i32, "{}", c.label);
            assert_eq!(v.rule_section, c.section as i32, "{}", c.label);
            assert_eq!(v.rule_index, c.index, "{}", c.label);
            assert_eq!(v.rule_line, c.line, "{}", c.label);
            assert_eq!(v.matched_on, c.matched_on, "{}", c.label);
            assert!(!v.matched_on.contains("XYZZY"), "{}", c.label);
        }

        let unsupported = evaluate_policy_query(
            &make_policy_query_operation("q", "no.such.op", "", ""),
            &policy,
            TemplateSet::empty_static(),
        );
        let no_action = evaluate_policy_query(
            &crate::gen::PolicyQuery {
                query_id: "q".to_string(),
                action: None,
            },
            &policy,
            TemplateSet::empty_static(),
        );
        for (label, v) in [("unsupported", unsupported), ("no action", no_action)] {
            assert_eq!(v.pass, 0, "{label}");
            assert_eq!(v.rule_section, 0, "{label}");
            assert_eq!(v.rule_index, 0, "{label}");
            assert_eq!(v.rule_line, 0, "{label}");
            assert!(v.matched_on.is_empty(), "{label}");
        }
    }

    /// Policy query verdict must match the outcome of actually dispatching the same
    /// action (ADR-0011: the same engine methods are called; no divergence possible).
    ///
    /// The matrix covers seven distinct cases: allowed operation, denied operation
    /// (deny-by-default), denied operation (deny-beats-allow), allowed raw exec,
    /// denied raw exec (deny-beats-allow), and an allowed/denied `pkg.install` pair
    /// (deny-by-default, argument-level — ADR-0002). Each case is checked against
    /// BOTH the query verdict and the dispatch result so a single test enforces
    /// consistency.
    // Proves EX-70 (the rule reference matches the verdict's on every denial).
    #[tokio::test]
    async fn policy_query_verdict_matches_execution() {
        let policy = make_query_test_policy();
        let state_dir = TempDir::created("pq-matrix");
        let dedup = crate::dedup::DedupStore::open(state_dir.path()).expect("open dedup");

        // Fake runner: always returns Success — hermetic for service.restart.
        // Raw exec runs through `run` too, via run_raw_exec once the Policy gate has allowed it.
        let fake_run = move |req: ExecRequest| {
            let task_id = req.task_id.clone();
            async move {
                TaskResult {
                    policy_rule: None,
                    task_id,
                    outcome: Outcome::Success as i32,
                    exit_code: 0,
                    stdout: vec![],
                    stderr: vec![],
                    truncated: false,
                    duration_millis: 0,
                }
            }
        };

        struct Case {
            label: &'static str,
            query: crate::gen::PolicyQuery,
            task: TaskRequest,
            expected_allowed: bool,
        }

        let cases = vec![
            // (1) service.restart nginx -> allowed
            Case {
                label: "service.restart nginx",
                query: make_policy_query_operation(
                    "q1",
                    operations::SERVICE_RESTART,
                    OP_ARG_UNIT,
                    "nginx",
                ),
                task: make_task_service_restart("pq-t1", "nginx"),
                expected_allowed: true,
            },
            // (2) service.restart sshd -> deny-by-default
            Case {
                label: "service.restart sshd",
                query: make_policy_query_operation(
                    "q2",
                    operations::SERVICE_RESTART,
                    OP_ARG_UNIT,
                    "sshd",
                ),
                task: make_task_service_restart("pq-t2", "sshd"),
                expected_allowed: false,
            },
            // (3) file.read /etc/shadow -> deny-beats-allow
            Case {
                label: "file.read /etc/shadow",
                query: make_policy_query_operation(
                    "q3",
                    operations::FILE_READ,
                    OP_ARG_PATH,
                    "/etc/shadow",
                ),
                task: make_task_file_read("pq-t3", "/etc/shadow"),
                expected_allowed: false,
            },
            // (4) /bin/echo hi -> allowed raw exec
            Case {
                label: "/bin/echo hi (allowed)",
                query: make_policy_query_raw_exec("q4", vec!["/bin/echo".into(), "hi".into()]),
                task: make_task_raw_exec("pq-t4", vec!["/bin/echo".into(), "hi".into()]),
                expected_allowed: true,
            },
            // (5) /bin/echo secret -> deny-beats-allow (deny pattern "secret")
            Case {
                label: "/bin/echo secret (denied)",
                query: make_policy_query_raw_exec("q5", vec!["/bin/echo".into(), "secret".into()]),
                task: make_task_raw_exec("pq-t5", vec!["/bin/echo".into(), "secret".into()]),
                expected_allowed: false,
            },
            // (6) pkg.install nginx -> allowed. NOTE: the dispatch side calls the
            // production pkg_install entry, which runs detect_package_manager()
            // against the real host — outside this test's control. The core
            // assertion below only checks "not DENIED_BY_POLICY" (exec_allowed),
            // never Outcome::Success, so this case is host-independent: whether
            // the host has apt/dnf/yum installed, a Policy-allowed install is
            // never DENIED_BY_POLICY.
            Case {
                label: "pkg.install nginx",
                query: make_policy_query_operation(
                    "q6",
                    operations::PKG_INSTALL,
                    OP_ARG_NAME,
                    "nginx",
                ),
                task: make_task_pkg_install("pq-t6", "nginx", ""),
                expected_allowed: true,
            },
            // (7) pkg.install netcat -> deny-by-default (not in {nginx, curl})
            Case {
                label: "pkg.install netcat",
                query: make_policy_query_operation(
                    "q7",
                    operations::PKG_INSTALL,
                    OP_ARG_NAME,
                    "netcat",
                ),
                task: make_task_pkg_install("pq-t7", "netcat", ""),
                expected_allowed: false,
            },
        ];

        for case in &cases {
            let verdict = evaluate_policy_query(&case.query, &policy, TemplateSet::empty_static());
            let result = dispatch_with_runner(
                &case.task,
                &policy,
                TemplateSet::empty_static(),
                &dedup,
                fake_run,
                None,
            )
            .await;

            // Core assertion: verdict matches execution outcome.
            let exec_allowed = result.outcome != Outcome::DeniedByPolicy as i32;
            assert_eq!(
                verdict.allowed,
                exec_allowed,
                "[{label}] verdict.allowed ({}) != exec_allowed ({})",
                verdict.allowed,
                exec_allowed,
                label = case.label,
            );
            assert_eq!(
                verdict.allowed,
                case.expected_allowed,
                "[{label}] verdict.allowed ({}) != expected ({})",
                verdict.allowed,
                case.expected_allowed,
                label = case.label,
            );

            // Plan/apply parity (ADR-0011): a denial reports on the TaskResult
            // the pass and rule reference the verdict reports.
            if !exec_allowed {
                let rule = result.policy_rule.expect("a denial carries policy_rule");
                assert_eq!(rule.pass, verdict.pass, "[{}] pass", case.label);
                assert_eq!(
                    rule.rule_section, verdict.rule_section,
                    "[{}] rule_section",
                    case.label
                );
                assert_eq!(
                    rule.rule_index, verdict.rule_index,
                    "[{}] rule_index",
                    case.label
                );
                assert_eq!(
                    rule.rule_line, verdict.rule_line,
                    "[{}] rule_line",
                    case.label
                );
            }

            // Deny verdicts must carry a non-empty deciding_rule.
            if !verdict.allowed {
                assert!(
                    !verdict.deciding_rule.is_empty(),
                    "[{}] deny verdict must have a non-empty deciding_rule",
                    case.label,
                );
            }
        }

        // Case (3): file.read /etc/shadow — deny-beats-allow; deciding_rule must name the rule.
        {
            let verdict =
                evaluate_policy_query(&cases[2].query, &policy, TemplateSet::empty_static());
            assert!(
                verdict.deciding_rule.contains("file.read"),
                "case (3) deciding_rule must name the file.read deny rule; got {:?}",
                verdict.deciding_rule,
            );
        }

        // Case (5): /bin/echo secret — deny-beats-allow; deciding_rule must name the deny pattern.
        {
            let verdict =
                evaluate_policy_query(&cases[4].query, &policy, TemplateSet::empty_static());
            assert!(
                verdict.deciding_rule.contains("secret"),
                "case (5) deciding_rule must name the deny pattern; got {:?}",
                verdict.deciding_rule,
            );
        }
    }

    /// A Task the Policy denies reports the pass and the deciding rule on
    /// `policy_rule`, the same values the Policy preflight's `PolicyVerdict` reports.
    // Proves EX-70.
    #[tokio::test]
    async fn denied_task_result_carries_the_deciding_rule_reference() {
        use crate::gen::{PolicyPass as P, PolicyRuleSection as S};
        let policy = make_query_test_policy();
        let state_dir = TempDir::created("policy-rule-ref");
        let dedup = crate::dedup::DedupStore::open(state_dir.path()).expect("open dedup");
        let services = test_services(policy, dedup);

        struct Want {
            label: &'static str,
            task: TaskRequest,
            pass: P,
            section: S,
            has_line: bool,
        }
        let cases = vec![
            Want {
                label: "explicit [[deny]]",
                task: make_task_file_read("pr-deny", "/etc/shadow"),
                pass: P::Deny,
                section: S::Deny,
                has_line: true,
            },
            Want {
                label: "argument mismatch is deny-by-default",
                task: make_task_service_restart("pr-default", "sshd"),
                pass: P::Default,
                section: S::Unspecified,
                has_line: false,
            },
            Want {
                label: "[raw_exec].deny",
                task: make_task_raw_exec("pr-raw", vec!["/bin/echo".into(), "secret".into()]),
                pass: P::Deny,
                section: S::RawExecDeny,
                has_line: true,
            },
            Want {
                label: "non-canonical path precondition",
                task: make_task_file_read("pr-pre", "/a/../b"),
                pass: P::Precondition,
                section: S::Unspecified,
                has_line: false,
            },
        ];
        for c in cases {
            let result = dispatch(&c.task, &services, tokio::time::Instant::now(), None).await;
            assert_eq!(
                result.outcome,
                Outcome::DeniedByPolicy as i32,
                "{}",
                c.label
            );
            let rule = result
                .policy_rule
                .unwrap_or_else(|| panic!("{}: a Policy denial carries policy_rule", c.label));
            assert_eq!(rule.pass, c.pass as i32, "{}", c.label);
            assert_eq!(rule.rule_section, c.section as i32, "{}", c.label);
            assert_eq!(rule.rule_index, 0, "{}", c.label);
            assert_eq!(rule.rule_line != 0, c.has_line, "{}", c.label);
        }
    }

    /// Only a Policy decision sets `policy_rule`: an allowed Task, an
    /// unsupported Operation and a protocol refusal leave it absent.
    // Proves EX-70.
    #[tokio::test]
    async fn allowed_unsupported_and_refused_results_carry_no_policy_rule() {
        let policy = make_query_test_policy();
        let state_dir = TempDir::created("policy-rule-absent");
        let dedup = crate::dedup::DedupStore::open(state_dir.path()).expect("open dedup");
        let services = test_services(policy, dedup);

        let mut unsupported = make_task_service_restart("pr-unsupported", "nginx");
        unsupported.action = Some(task_request::Action::Operation(crate::gen::Operation {
            name: "no.such.op".to_string(),
            args: Default::default(),
        }));
        let mut no_action = make_task_service_restart("pr-no-action", "nginx");
        no_action.action = None;
        // A mutate Operation declared `read` is refused before Policy runs.
        let mut mismatched = make_task_service_restart("pr-class-mismatch", "nginx");
        mismatched.risk_class = RiskClass::Read as i32;

        for (label, task, want) in [
            ("unsupported", unsupported, Outcome::Unsupported),
            ("missing action", no_action, Outcome::Failure),
            ("class mismatch", mismatched, Outcome::Failure),
        ] {
            let result = dispatch(&task, &services, tokio::time::Instant::now(), None).await;
            assert_eq!(result.outcome, want as i32, "{label}");
            assert!(result.policy_rule.is_none(), "{label}");
        }

        let allowed = dispatch_with_runner(
            &make_task_raw_exec("pr-allowed", vec!["/bin/echo".into(), "hi".into()]),
            &services.policy,
            TemplateSet::empty_static(),
            &services.dedup,
            |req: ExecRequest| async move {
                not_executed(req.task_id, Outcome::Success, Vec::<u8>::new())
            },
            None,
        )
        .await;
        assert_eq!(allowed.outcome, Outcome::Success as i32);
        assert!(allowed.policy_rule.is_none());
    }

    /// Identity test (issue #186): for each Policy-deny form on the Operation
    /// path (no-rule, args-mismatch, explicit-deny), the plan-verdict
    /// `deciding_rule` from `evaluate_policy_query` must be byte-for-byte
    /// identical to the apply-path stderr from a real `dispatch`, for the
    /// same input. This is the DoD's "identical for the same input" check,
    /// exercised through both real code paths — not just the shared `reason`
    /// source in isolation — mirroring the harness in
    /// `policy_query_verdict_matches_execution` above.
    #[tokio::test]
    async fn deny_reason_identical_between_verdict_and_stderr() {
        let policy = make_query_test_policy();
        let state_dir = TempDir::created("deny-reason-identity");
        let dedup = crate::dedup::DedupStore::open(state_dir.path()).expect("open dedup");
        let services = test_services(policy, dedup);

        struct Case {
            label: &'static str,
            query: crate::gen::PolicyQuery,
            task: TaskRequest,
        }

        let cases = vec![
            // (a) no-rule: an Operation this Node implements (so it IS in the
            // vocabulary — the `unsupported` short-circuit does not apply) but
            // which the Policy has no rule for at all → deny-by-default.
            Case {
                label: "no-rule (system.facts, no Policy rule)",
                query: make_policy_query_operation("q-no-rule", operations::SYSTEM_FACTS, "", ""),
                task: TaskRequest {
                    risk_class: 0,
                    task_id: "identity-no-rule".to_string(),
                    timeout_seconds: 5,
                    action: Some(task_request::Action::Operation(crate::gen::Operation {
                        name: operations::SYSTEM_FACTS.to_string(),
                        args: Default::default(),
                    })),
                },
            },
            // (b) args-mismatch: service.restart is an allowed operation, but
            // "sshd" is not an allowed arg.
            Case {
                label: "args-mismatch (service.restart sshd)",
                query: make_policy_query_operation(
                    "q-args-mismatch",
                    operations::SERVICE_RESTART,
                    OP_ARG_UNIT,
                    "sshd",
                ),
                task: make_task_service_restart("identity-args-mismatch", "sshd"),
            },
            // (c) explicit-deny: file.read /etc/shadow (deny-beats-allow).
            Case {
                label: "explicit-deny (file.read /etc/shadow)",
                query: make_policy_query_operation(
                    "q-explicit-deny",
                    operations::FILE_READ,
                    OP_ARG_PATH,
                    "/etc/shadow",
                ),
                task: make_task_file_read("identity-explicit-deny", "/etc/shadow"),
            },
        ];

        for case in &cases {
            let verdict =
                evaluate_policy_query(&case.query, &services.policy, TemplateSet::empty_static());
            let result = dispatch(&case.task, &services, tokio::time::Instant::now(), None).await;

            assert_eq!(
                result.outcome,
                Outcome::DeniedByPolicy as i32,
                "[{}] must be denied by policy",
                case.label,
            );
            assert_eq!(
                verdict.deciding_rule,
                String::from_utf8_lossy(&result.stderr),
                "[{}] plan-verdict deciding_rule must be identical to the apply-path stderr",
                case.label,
            );
        }
    }

    /// A PolicyQuery allowed by Policy must not spawn any process and must not
    /// record a dedup marker — the query path is structurally incapable of both
    /// (it takes no DedupStore and never reaches the executor).
    ///
    /// The absence of a `DedupStore` parameter on `evaluate_policy_query` is the
    /// compile-time proof that it cannot record a dedup marker.
    #[test]
    fn policy_query_spawns_no_process_and_records_no_dedup() {
        // Policy that allows /bin/sh -c <script> so the verdict is "allowed"
        // — proving the test exercises the allow path, not the deny path.
        let policy = from_toml_str(
            r#"
[raw_exec]
allow = ["^/bin/sh -c .+$"]
"#,
        )
        .expect("policy must parse");

        // Marker file: would be created by the shell if anything were spawned.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let marker = std::env::temp_dir().join(format!(
            "relay-pq-spawn-marker-{}-{}",
            std::process::id(),
            nanos
        ));
        let marker_str = marker.to_string_lossy().into_owned();

        // A whitespace-free redirect: an ordinary `echo x > marker` script
        // would put a space inside argv[2], which the ADR-0019 guard now
        // refuses before the allow pattern is even consulted. This assumes
        // `std::env::temp_dir()` contains no whitespace, true on CI.
        let cmd = format!(":>{marker_str}");
        let query =
            make_policy_query_raw_exec("pq-no-spawn", vec!["/bin/sh".into(), "-c".into(), cmd]);

        let verdict = evaluate_policy_query(&query, &policy, TemplateSet::empty_static());

        // Verdict must be "allowed" so we know the policy gate passed.
        assert!(
            verdict.allowed,
            "verdict must be allowed; policy allows /bin/sh"
        );
        // Nothing was spawned — the marker must not exist.
        assert!(
            !marker.exists(),
            "marker must not exist — evaluate_policy_query must never spawn a process"
        );
        let _ = fs::remove_file(&marker);

        // No-dedup: build a fresh DedupStore and verify the seen-tasks dir has
        // zero entries after calling evaluate_policy_query (which takes no store).
        let state_dir = TempDir::created("pq-no-dedup");
        // evaluate_policy_query is a sync fn; call it — compile-time proof that
        // it does not accept a DedupStore parameter.
        let _verdict2 = evaluate_policy_query(&query, &policy, TemplateSet::empty_static());

        // The seen-tasks dir may not even exist (DedupStore was never opened).
        // Treat "absent or empty" as pass.
        let seen_dir = state_dir.path().join("seen-tasks");
        if seen_dir.exists() {
            let entries: Vec<_> = fs::read_dir(&seen_dir).expect("read seen-tasks").collect();
            assert!(
                entries.is_empty(),
                "seen-tasks dir must be empty; evaluate_policy_query must not record any dedup markers"
            );
        }
    }

    /// Malformed PolicyQuery actions must always produce a deny verdict with a
    /// non-empty deciding_rule — never a panic, never a dropped message.
    #[test]
    fn policy_query_malformed_action_denies() {
        let policy = from_toml_str("").expect("empty policy must parse");

        // (a) action: None — protocol error; must deny with deciding_rule set.
        let query_none = crate::gen::PolicyQuery {
            query_id: "pq-malformed-none".to_string(),
            action: None,
        };
        let verdict = evaluate_policy_query(&query_none, &policy, TemplateSet::empty_static());
        assert!(!verdict.allowed, "None action must be denied");
        assert!(
            !verdict.deciding_rule.is_empty(),
            "None action deny must carry a non-empty deciding_rule; got {:?}",
            verdict.deciding_rule,
        );

        // (b) A name outside this Node's vocabulary — never allowed, and
        // reported as `unsupported` rather than a Policy deny (ADR-0021): the
        // Node was never asked to decide. No panic either way.
        let query_unknown =
            make_policy_query_operation("pq-malformed-op", "completely.unknown.operation", "", "");
        let verdict_unknown =
            evaluate_policy_query(&query_unknown, &policy, TemplateSet::empty_static());
        assert!(
            !verdict_unknown.allowed,
            "an out-of-vocabulary operation is never allowed"
        );
        assert!(
            verdict_unknown.unsupported,
            "an out-of-vocabulary operation must be flagged unsupported, not a Policy deny"
        );
        assert!(
            !verdict_unknown.deciding_rule.is_empty(),
            "an unsupported verdict must still explain itself; got {:?}",
            verdict_unknown.deciding_rule,
        );
    }

    // -----------------------------------------------------------------------
    // ACCEPTANCE-CRITICAL [AC3] (issue #90): a cancelled task_id stays in the
    // dedup store. A re-sent TaskRequest with the same id is deduped, not re-run.
    // -----------------------------------------------------------------------
    #[tokio::test]
    async fn cancelled_task_id_is_deduped_on_resend() {
        let state_dir = TempDir::created("dedup-cancel");
        let dedup = crate::dedup::DedupStore::open(state_dir.path()).expect("open dedup");

        // Policy allows the sleep command via raw exec. A single-argument
        // sleep, not `/bin/sh -c "sleep 30"`: the shell-script form's
        // argv[2] would carry whitespace, which the ADR-0019 guard now
        // refuses before any allow pattern runs.
        let policy = from_toml_str(
            r#"
[raw_exec]
allow = ["^/bin/sleep [0-9]+$"]
"#,
        )
        .expect("parse policy");

        let task = make_task_raw_exec(
            "cancel-dedup-id-1",
            vec!["/bin/sleep".to_string(), "30".to_string()],
        );

        // Send cancel before the dispatch future is awaited. The signal is buffered
        // in the oneshot channel. When execute's select! runs, the child (sleep 30)
        // hasn't exited, so the cancel arm fires immediately → Cancelled.
        let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
        cancel_tx
            .send(())
            .expect("cancel send must succeed (buffered)");

        // First dispatch: real execute runner; cancel fires immediately.
        let r1 = dispatch_with_runner(
            &task,
            &policy,
            TemplateSet::empty_static(),
            &dedup,
            execute,
            Some(cancel_rx),
        )
        .await;

        assert_eq!(
            r1.outcome,
            Outcome::Cancelled as i32,
            "first dispatch must yield Cancelled"
        );

        // Second dispatch: same task_id, no cancel — must be deduped (runner not called).
        let runner_calls = Arc::new(AtomicUsize::new(0));
        let calls = runner_calls.clone();
        let fake_run = move |req: ExecRequest| {
            calls.fetch_add(1, Ordering::SeqCst);
            let task_id = req.task_id.clone();
            async move {
                TaskResult {
                    policy_rule: None,
                    task_id,
                    outcome: Outcome::Success as i32,
                    exit_code: 0,
                    stdout: vec![],
                    stderr: vec![],
                    truncated: false,
                    duration_millis: 0,
                }
            }
        };

        let r2 = dispatch_with_runner(
            &task,
            &policy,
            TemplateSet::empty_static(),
            &dedup,
            fake_run,
            None,
        )
        .await;

        assert_eq!(
            runner_calls.load(Ordering::SeqCst),
            0,
            "runner must NOT be called on re-send of a cancelled task_id (deduped)"
        );
        assert!(
            r2.stderr
                .windows(b"already processed".len())
                .any(|w| w == b"already processed"),
            "second result must be benign already-processed"
        );
    }

    // -----------------------------------------------------------------------
    // ACCEPTANCE-CRITICAL [AC1] (issue #91): two mutate Tasks dispatched
    // concurrently via the scheduler must never execute simultaneously.
    // An injected slow runner asserts the concurrency gauge never exceeds 1.
    // -----------------------------------------------------------------------
    // Proves EX-23.
    #[tokio::test]
    async fn ac1_two_mutate_tasks_never_overlap() {
        let state_dir = TempDir::created("sched-m-overlap");
        let dedup = crate::dedup::DedupStore::open(state_dir.path()).expect("open dedup");
        let policy = fixture_policy(); // nginx allowed (service.restart = MUTATE)
        let services = test_services(policy, dedup);
        let received_at = tokio::time::Instant::now();

        let current = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));

        let cur1 = Arc::clone(&current);
        let pk1 = Arc::clone(&peak);
        let slow_run = move |req: ExecRequest| {
            let cur = Arc::clone(&cur1);
            let pk = Arc::clone(&pk1);
            let task_id = req.task_id.clone();
            async move {
                let n = cur.fetch_add(1, Ordering::SeqCst) + 1;
                pk.fetch_max(n, Ordering::SeqCst);
                tokio::time::sleep(std::time::Duration::from_millis(40)).await;
                cur.fetch_sub(1, Ordering::SeqCst);
                TaskResult {
                    policy_rule: None,
                    task_id,
                    outcome: Outcome::Success as i32,
                    exit_code: 0,
                    stdout: vec![],
                    stderr: vec![],
                    truncated: false,
                    duration_millis: 40,
                }
            }
        };

        // Two distinct task IDs for nginx — both are MUTATE (service.restart).
        let task1 = make_task_service_restart("sched-m1", "nginx");
        let task2 = make_task_service_restart("sched-m2", "nginx");

        let (r1, r2) = tokio::join!(
            dispatch_scheduled_with_runner(&task1, &services, received_at, slow_run.clone(), None),
            dispatch_scheduled_with_runner(&task2, &services, received_at, slow_run, None),
        );

        assert_eq!(r1.outcome, Outcome::Success as i32, "task1 must succeed");
        assert_eq!(r2.outcome, Outcome::Success as i32, "task2 must succeed");
        assert_eq!(
            peak.load(Ordering::SeqCst),
            1,
            "mutate Tasks must NEVER overlap: peak concurrent runners must be 1"
        );
    }

    // -----------------------------------------------------------------------
    // A cancel that lands while the executor is draining a finished command's
    // output — the command exited, but a process it backgrounded still holds
    // its stdout — ends the Task and releases the mutate permit (ADR-0004,
    // ADR-0013). Before the drain was bounded, the cancel was ignored there and
    // the permit stayed held for as long as the background process lived,
    // blocking every later mutate Task on this Node.
    // -----------------------------------------------------------------------
    #[tokio::test]
    async fn cancel_during_output_drain_releases_the_mutate_permit() {
        let state_dir = TempDir::created("drain-cancel-permit");
        let dedup = crate::dedup::DedupStore::open(state_dir.path()).expect("open dedup");
        // Raw Exec argv elements may not contain whitespace, so the command is a
        // script file run by /bin/sh rather than an `sh -c` string.
        let policy = from_toml_str(
            r#"
[raw_exec]
allow = ['^/bin/sh /\S+$']
"#,
        )
        .expect("parse policy");
        let services = test_services(policy, dedup);

        let work = TempDir::created("drain-cancel-permit-work");
        let leader_pid_file = work.path().join("leader.pid");
        let script = work.write(
            "holder.sh",
            &format!(
                "echo $$ > {}\nsleep 30 &\necho $!\n",
                leader_pid_file.display()
            ),
        );
        let task = make_task_raw_exec(
            "t-drain-cancel-permit",
            vec!["/bin/sh".to_string(), script.to_string_lossy().into_owned()],
        );

        let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
        let run = dispatch(&task, &services, Instant::now(), Some(cancel_rx));
        // The leader being reaped means the executor's own wait collected it, so
        // the run phase is over and the cancel lands in the drain.
        let cancel_in_drain = async {
            let leader = crate::test_support::read_pid_file(&leader_pid_file).await;
            crate::test_support::wait_until_reaped(leader, Duration::from_secs(3)).await;
            cancel_tx
                .send(())
                .expect("the Task still holds its cancel receiver");
        };
        // Shorter than the Task's own 5 s timeout, so a cancel that is ignored
        // fails here instead of passing as a timeout.
        let (result, ()) = tokio::time::timeout(Duration::from_secs(4), async {
            tokio::join!(run, cancel_in_drain)
        })
        .await
        .expect("a cancel during the output drain must end the Task promptly");

        assert_eq!(result.outcome, Outcome::Cancelled as i32);
        assert_eq!(result.exit_code, -1);
        assert!(result.truncated);
        let holder: i32 = String::from_utf8_lossy(&result.stdout)
            .trim()
            .parse()
            .expect("stdout keeps the background holder's pid");
        crate::test_support::wait_until_reaped(holder, Duration::from_secs(2)).await;

        // The mutate lane is free again.
        let mut no_cancel = None;
        let _permit = services
            .scheduler
            .acquire(
                crate::scheduler::Class::Mutate,
                Instant::now() + Duration::from_secs(1),
                &mut no_cancel,
            )
            .await
            .expect("the cancelled Task must have released the mutate permit");
    }

    // -----------------------------------------------------------------------
    // Queued-timeout: a Task whose deadline expires while waiting in the queue
    // reports OUTCOME_TIMEOUT, the runner is never called, and the task_id is
    // deduped on re-send (ADR-0004 at-most-once for queued exits).
    // -----------------------------------------------------------------------
    #[tokio::test]
    async fn queued_timeout_outcome_no_runner_then_deduped() {
        let state_dir = TempDir::created("sched-qt");
        let dedup = crate::dedup::DedupStore::open(state_dir.path()).expect("open dedup");
        // Policy allows the operation (Policy gate must not fire before scheduler).
        let policy = fixture_policy();
        let services = test_services(policy, dedup);

        let runner_calls = Arc::new(AtomicUsize::new(0));
        let calls = Arc::clone(&runner_calls);
        let fake_run = move |req: ExecRequest| {
            calls.fetch_add(1, Ordering::SeqCst);
            let task_id = req.task_id.clone();
            async move {
                TaskResult {
                    policy_rule: None,
                    task_id,
                    outcome: Outcome::Success as i32,
                    exit_code: 0,
                    stdout: vec![],
                    stderr: vec![],
                    truncated: false,
                    duration_millis: 0,
                }
            }
        };

        // Use a received_at far in the past so the deadline is already expired.
        // effective_timeout(5) = 5s; deadline = (now - 100s) + 5s = now - 95s (past).
        let received_at = tokio::time::Instant::now() - std::time::Duration::from_secs(100);

        let task = make_task_service_restart("sched-qt-1", "nginx");
        let result =
            dispatch_scheduled_with_runner(&task, &services, received_at, fake_run.clone(), None)
                .await;

        assert_eq!(
            result.outcome,
            Outcome::Timeout as i32,
            "expired deadline must yield OUTCOME_TIMEOUT"
        );
        assert_eq!(result.exit_code, -1, "queued-timeout exit_code must be -1");
        assert_eq!(
            runner_calls.load(Ordering::SeqCst),
            0,
            "runner must never be called when Task expires in the queue"
        );

        // Re-dispatch same task_id → deduped benign (at-most-once: id recorded before queue).
        let result2 = dispatch_scheduled_with_runner(
            &task,
            &services,
            tokio::time::Instant::now(),
            fake_run,
            None,
        )
        .await;
        assert!(
            result2
                .stderr
                .windows(b"already processed".len())
                .any(|w| w == b"already processed"),
            "re-dispatched queued-timeout task_id must be deduped (already processed)"
        );
        assert_eq!(
            runner_calls.load(Ordering::SeqCst),
            0,
            "runner must not be called on the deduped re-send"
        );
    }

    // -----------------------------------------------------------------------
    // Queued-cancel: a Task cancelled while waiting in the queue reports
    // OUTCOME_CANCELLED, the runner is never called, and the task_id is deduped
    // on re-send (ADR-0004, ADR-0013: queued-cancel never spawns; id stays recorded).
    // -----------------------------------------------------------------------
    #[tokio::test]
    async fn queued_cancel_outcome_no_runner_then_deduped() {
        let state_dir = TempDir::created("sched-qc");
        let dedup = crate::dedup::DedupStore::open(state_dir.path()).expect("open dedup");
        let policy = fixture_policy();
        let services = test_services(policy, dedup);

        // Occupy the mutate gate so the Task queues (doesn't acquire immediately).
        let mut blocker_cancel = None;
        let _blocker_permit = services
            .scheduler
            .acquire(
                crate::scheduler::Class::Mutate,
                tokio::time::Instant::now() + std::time::Duration::from_secs(60),
                &mut blocker_cancel,
            )
            .await
            .expect("blocker must acquire mutate gate");

        let runner_calls = Arc::new(AtomicUsize::new(0));
        let calls = Arc::clone(&runner_calls);
        let fake_run = move |req: ExecRequest| {
            calls.fetch_add(1, Ordering::SeqCst);
            let task_id = req.task_id.clone();
            async move {
                TaskResult {
                    policy_rule: None,
                    task_id,
                    outcome: Outcome::Success as i32,
                    exit_code: 0,
                    stdout: vec![],
                    stderr: vec![],
                    truncated: false,
                    duration_millis: 0,
                }
            }
        };

        // Set up cancel: fire after a short delay (after the dispatch is queued).
        let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            let _ = cancel_tx.send(());
        });

        let task = make_task_service_restart("sched-qc-1", "nginx");
        let received_at = tokio::time::Instant::now();
        let result = dispatch_scheduled_with_runner(
            &task,
            &services,
            received_at,
            fake_run.clone(),
            Some(cancel_rx),
        )
        .await;

        assert_eq!(
            result.outcome,
            Outcome::Cancelled as i32,
            "queued cancel must yield OUTCOME_CANCELLED"
        );
        assert_eq!(result.exit_code, -1, "queued-cancel exit_code must be -1");
        assert_eq!(
            runner_calls.load(Ordering::SeqCst),
            0,
            "runner must never be called when Task is cancelled in the queue"
        );

        // Re-dispatch same task_id → deduped benign (id stays recorded per ADR-0004).
        drop(_blocker_permit); // release the gate so the re-send can proceed
        let result2 = dispatch_scheduled_with_runner(
            &task,
            &services,
            tokio::time::Instant::now(),
            fake_run,
            None,
        )
        .await;
        assert!(
            result2
                .stderr
                .windows(b"already processed".len())
                .any(|w| w == b"already processed"),
            "re-dispatched queued-cancel task_id must be deduped (already processed)"
        );
        assert_eq!(
            runner_calls.load(Ordering::SeqCst),
            0,
            "runner must not be called on the deduped re-send"
        );
    }

    // -----------------------------------------------------------------------
    // M4: queued timeout-clock carryover (issue #127).
    //
    // queued_timeout_outcome_no_runner_then_deduped above only proves the
    // deadline is rooted at received_at using an ALREADY-EXPIRED deadline,
    // which fires on the very first select! poll — a good but limited proxy.
    // The two tests below use tokio's paused/virtual clock (already enabled
    // by the dev-only `test-util` feature and used by the executor's
    // `timeout_beats_buffered_cancel_biased`) to
    // prove the stronger, previously-untested properties: (a) a deadline that
    // is genuinely in the FUTURE at dispatch still fires while the Task
    // remains queued behind a live blocker, and (b) time spent queued is
    // deducted from the executor's budget from a SINGLE clock (not reset to
    // a fresh effective_timeout once the gate frees up).
    //
    // NOT tested here: the `remaining.is_zero()` post-acquire branch at
    // dispatch.rs:193 (a deadline that elapses in the narrow window between
    // `scheduler.acquire` returning `Ok` and the subsequent `Instant::now()`
    // read). This is intentionally not covered — see the comment above
    // `queued_task_deadline_fires_while_genuinely_queued` below for why it is
    // not deterministically reachable at this seam without a product-side
    // clock injection point (out of scope for a test-only change).
    // -----------------------------------------------------------------------

    // M4(a): a Task whose deadline is genuinely in the future at dispatch
    // still times out while queued behind a live (never-released) blocker —
    // as opposed to the already-past-deadline case covered by
    // queued_timeout_outcome_no_runner_then_deduped above.
    // Proves EX-24, EX-25.
    #[tokio::test(start_paused = true)]
    async fn queued_task_deadline_fires_while_genuinely_queued() {
        let state_dir = TempDir::created("sched-qt-live");
        let dedup = crate::dedup::DedupStore::open(state_dir.path()).expect("open dedup");
        let policy = fixture_policy();
        let services = test_services(policy, dedup);

        // Occupy the mutate gate with a permit that is never released within
        // this test, so the Task under test genuinely queues rather than
        // acquiring immediately.
        let mut blocker_cancel = None;
        let _blocker_permit = services
            .scheduler
            .acquire(
                crate::scheduler::Class::Mutate,
                tokio::time::Instant::now() + std::time::Duration::from_secs(3600),
                &mut blocker_cancel,
            )
            .await
            .expect("blocker must acquire mutate gate");

        let runner_calls = Arc::new(AtomicUsize::new(0));
        let calls = Arc::clone(&runner_calls);
        let fake_run = move |req: ExecRequest| {
            calls.fetch_add(1, Ordering::SeqCst);
            let task_id = req.task_id.clone();
            async move {
                TaskResult {
                    policy_rule: None,
                    task_id,
                    outcome: Outcome::Success as i32,
                    exit_code: 0,
                    stdout: vec![],
                    stderr: vec![],
                    truncated: false,
                    duration_millis: 0,
                }
            }
        };

        // received_at = t0 (paused clock). make_task_service_restart sets
        // timeout_seconds = 5, so effective_timeout(5) = 5s -> deadline =
        // t0 + 5s, IN THE FUTURE at dispatch (the distinguishing property vs.
        // queued_timeout_outcome_no_runner_then_deduped's 100s-past
        // received_at, which fires on the very first poll). The blocker
        // never releases the gate, so the only pending timer for the whole
        // test is acquire's `sleep_until(deadline)`; with nothing else
        // runnable, the paused runtime auto-advances virtual time to it.
        let received_at = tokio::time::Instant::now();
        let task = make_task_service_restart("sched-qt-live-1", "nginx");
        let result =
            dispatch_scheduled_with_runner(&task, &services, received_at, fake_run, None).await;

        assert_eq!(
            result.outcome,
            Outcome::Timeout as i32,
            "deadline firing while genuinely queued must yield OUTCOME_TIMEOUT"
        );
        assert_eq!(result.exit_code, -1, "queued-timeout exit_code must be -1");
        assert_eq!(
            runner_calls.load(Ordering::SeqCst),
            0,
            "runner must never be called when the Task times out while queued"
        );
        // Paused-clock elapsed time is exactly 5000ms (not merely "close to"
        // or "at least"): received_at.elapsed() in virtual time proves the
        // clock genuinely ran across ~5s of queue-wait, not a first-poll
        // expiry. A clock rooted at dispatch-time (not received_at) would
        // never reach the deadline while queued and this would never fire.
        assert_eq!(
            result.duration_millis, 5000,
            "queued-timeout duration_millis must be exactly the 5s effective \
             timeout measured from received_at"
        );
    }

    // M4(b): the single received_at clock deducts real queue-wait time from
    // the executor's budget — a Task that waits ~3s behind a live blocker
    // must receive ~2s remaining, not a fresh 5s effective_timeout.
    // Proves EX-24.
    #[tokio::test(start_paused = true)]
    async fn queued_wait_deducts_from_exec_budget_single_clock() {
        let state_dir = TempDir::created("sched-carryover");
        let dedup = crate::dedup::DedupStore::open(state_dir.path()).expect("open dedup");
        let policy = fixture_policy();
        let services = test_services(policy, dedup);
        let received_at = tokio::time::Instant::now();

        // task1 (blocker): acquires the single mutate permit immediately and
        // holds it for 3 virtual seconds before completing.
        let blocker_run = |req: ExecRequest| {
            let task_id = req.task_id.clone();
            async move {
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                TaskResult {
                    policy_rule: None,
                    task_id,
                    outcome: Outcome::Success as i32,
                    exit_code: 0,
                    stdout: vec![],
                    stderr: vec![],
                    truncated: false,
                    duration_millis: 3000,
                }
            }
        };

        // task2 (under test): records the REMAINING budget the executor
        // actually receives and returns immediately.
        let recorded_timeout: Arc<Mutex<Option<Duration>>> = Arc::new(Mutex::new(None));
        let rec = Arc::clone(&recorded_timeout);
        let probe_run = move |req: ExecRequest| {
            *rec.lock().unwrap() = Some(req.timeout);
            let task_id = req.task_id.clone();
            async move {
                TaskResult {
                    policy_rule: None,
                    task_id,
                    outcome: Outcome::Success as i32,
                    exit_code: 0,
                    stdout: vec![],
                    stderr: vec![],
                    truncated: false,
                    duration_millis: 0,
                }
            }
        };

        let task1 = make_task_service_restart("sched-co-blocker", "nginx");
        let task2 = make_task_service_restart("sched-co-probe", "nginx");

        // join! polls task1 first: it takes the (single) mutate permit and
        // suspends on its 3s sleep, still holding the permit. task2 then
        // queues on the semaphore. The only pending timers are task1's 3s
        // sleep and task2's 5s deadline; the paused clock auto-advances to
        // the earlier one (3s), releasing the permit to task2, which then
        // computes remaining = deadline(t0+5s) - now(t0+3s) = exactly 2s.
        let (r1, r2) = tokio::join!(
            dispatch_scheduled_with_runner(&task1, &services, received_at, blocker_run, None,),
            dispatch_scheduled_with_runner(&task2, &services, received_at, probe_run, None,),
        );

        assert_eq!(
            r1.outcome,
            Outcome::Success as i32,
            "blocker task must succeed"
        );
        assert_eq!(
            r2.outcome,
            Outcome::Success as i32,
            "probe task must succeed"
        );

        let got = recorded_timeout
            .lock()
            .unwrap()
            .expect("probe runner must have been called");
        assert_eq!(
            got,
            Duration::from_secs(2),
            "the executor must receive the REMAINING budget (5s effective - \
             3s queue-wait = 2s), not a fresh 5s effective_timeout; a \
             regression handing the executor a fresh budget would record 5s \
             here instead"
        );
    }

    // -----------------------------------------------------------------------
    // Structural proof (issue #289 acceptance): adding an Operation requires
    // ONLY a registration — one `OpRegistration` — with no dispatch edits.
    //
    // The test appends a test-only Operation to a copy of the production
    // registry and drives it through `handle_operation_in`, the EXACT
    // function the production Operation path calls (via `handle_operation`,
    // which merely binds `registry::REGISTRY`). Arg mapping, the Policy
    // gate, handler invocation, and risk class all derive from the single
    // registration; there is no per-name match arm left to edit.
    // -----------------------------------------------------------------------

    use crate::gen::RiskClass;
    use crate::operations::registry::{lookup_in, OpFuture, REGISTRY};
    use crate::operations::schema::{ArgKind, ArgSpec};

    /// The test-only Operation's arg-shape: one required, unconstrained-data
    /// argument (the only `ArgSpec` form constructible outside `schema.rs` —
    /// deliberately restrictive; see `ArgSpec::data_only`).
    static TEST_ECHO_ARGS: [ArgSpec; 1] = [ArgSpec::data_only("msg", ArgKind::Required)];

    /// The test-only handler: data-only echo of the single positional arg.
    fn test_echo_handler(ctx: OpCtx<'_>) -> OpFuture<'_> {
        Box::pin(async move {
            TaskResult {
                policy_rule: None,
                task_id: ctx.task_id,
                outcome: Outcome::Success as i32,
                exit_code: 0,
                stdout: ctx
                    .positional
                    .first()
                    .cloned()
                    .unwrap_or_default()
                    .into_bytes(),
                stderr: vec![],
                truncated: false,
                duration_millis: 0,
            }
        })
    }

    /// The registration — the ONLY thing a new Operation adds.
    const TEST_ECHO: OpRegistration = OpRegistration {
        name: "test.echo",
        risk: RiskClass::Read,
        args: &TEST_ECHO_ARGS,
        handler: test_echo_handler,
    };

    #[tokio::test]
    async fn registering_a_test_operation_requires_no_dispatch_edits() {
        // Registration is the whole change: production table + one entry.
        let mut entries: Vec<OpRegistration> = REGISTRY.to_vec();
        entries.push(TEST_ECHO);

        let policy = from_toml_str(
            r#"
[[operation]]
name = "test.echo"
allowed_args = [["*"]]
"#,
        )
        .expect("test.echo policy must parse");

        let mut args = std::collections::HashMap::new();
        args.insert("msg".to_string(), "hello registry".to_string());
        let op = crate::gen::Operation {
            name: "test.echo".to_string(),
            args,
        };

        // End-to-end through the real Operation path (Policy gate included),
        // pointed at the extended registry — zero dispatch edits.
        let result = handle_operation_in(
            DispatchContext {
                entries: &entries,
                templates: TemplateSet::empty_static(),
                policy: &policy,
            },
            "t-echo".to_string(),
            &op,
            Duration::from_secs(5),
            execute,
            None,
        )
        .await;
        assert_eq!(
            result.outcome,
            Outcome::Success as i32,
            "registered test.echo must execute; stderr={:?}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(result.stdout, b"hello registry");

        // Arg mapping and risk class equally derive from the registration.
        let entry = lookup_in(&entries, "test.echo").expect("registered entry must resolve");
        assert_eq!(entry.positional_args(&op), ["hello registry"]);
        assert_eq!(entry.risk, RiskClass::Read);

        // Deny path still Policy-owned: an arg outside the allow rule denies
        // before the handler runs, exactly like any native Operation.
        let deny_policy = from_toml_str(
            r#"
[[operation]]
name = "test.echo"
allowed_args = [["only-this"]]
"#,
        )
        .expect("deny-side policy must parse");
        let denied = handle_operation_in(
            DispatchContext {
                entries: &entries,
                templates: TemplateSet::empty_static(),
                policy: &deny_policy,
            },
            "t-echo-denied".to_string(),
            &op,
            Duration::from_secs(5),
            execute,
            None,
        )
        .await;
        assert_eq!(denied.outcome, Outcome::DeniedByPolicy as i32);

        // WITHOUT the registration, the same request stays outside this Node's
        // vocabulary: the production registry does not resolve it and no
        // template supplies it, so even a Policy that allows the (argless) name
        // yields OUTCOME_UNSUPPORTED — nothing runs, and Policy is never
        // consulted (ADR-0021; the pre-template answer here was a FAILURE
        // "unknown operation").
        assert!(lookup_in(&REGISTRY, "test.echo").is_none());
        let allow_argless_policy = from_toml_str(
            r#"
[[operation]]
name = "test.echo"
allowed_args = []
"#,
        )
        .expect("argless policy must parse");
        let unregistered = handle_operation_in(
            DispatchContext {
                entries: &REGISTRY,
                templates: TemplateSet::empty_static(),
                policy: &allow_argless_policy,
            },
            "t-echo-unregistered".to_string(),
            &op,
            Duration::from_secs(5),
            execute,
            None,
        )
        .await;
        assert_eq!(
            unregistered.outcome,
            Outcome::Unsupported as i32,
            "a name outside this Node's vocabulary reports unsupported, even when \
             Policy would have allowed it — the Node was never asked to decide"
        );
        assert_eq!(unregistered.stderr, UNSUPPORTED_REASON.as_bytes());
    }

    // -----------------------------------------------------------------------
    // Admission backstop synthesizer (issue #338).
    // -----------------------------------------------------------------------

    #[test]
    fn overloaded_result_is_a_never_executed_failure_that_echoes_no_input() {
        // A caller-controlled, adversarial task_id: the result must carry it
        // back verbatim in the id field (so the Relay can correlate) but must
        // NOT leak any of it into stderr, which is the fixed reason only.
        let hostile = "'; rm -rf / #\n\u{1b}[2J".to_string();
        let r = overloaded_result(hostile.clone());

        assert_eq!(r.task_id, hostile, "id echoes back for correlation");
        assert_eq!(
            r.outcome,
            Outcome::Failure as i32,
            "refused-at-admission reuses OUTCOME_FAILURE (no 'overloaded' wire outcome)"
        );
        assert_eq!(
            r.exit_code, -1,
            "nothing ran, so the never-executed sentinel"
        );
        assert!(r.stdout.is_empty());
        assert_eq!(r.stderr, OVERLOADED_REASON.as_bytes());
        assert!(
            !r.stderr.windows(3).any(|w| w == b"rm "),
            "stderr must be the fixed reason, never an echo of the requested id"
        );
        assert!(!r.truncated);
        assert_eq!(r.duration_millis, 0);
    }

    // -----------------------------------------------------------------------
    // Per-Node vocabulary wiring (issue #291, ADR-0021): a LOADED template is
    // reachable through the production resolution path, and a name this Node
    // does not have reports `unsupported` on both the apply and the plan path.
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn a_loaded_template_resolves_through_the_production_operation_path() {
        let templates = crate::templates::TemplateSet::for_test(&[TemplateDef {
            name: "disk.usage".to_string(),
            risk_class: crate::operations::template::RiskClassDef::Read,
            body: "df -PT {{path}}".to_string(),
            slots: vec![SlotDef {
                name: "path".to_string(),
                ty: SlotType::Path,
            }],
        }]);

        // A path slot names a regular file (ADR-0018 layer 2 opens it).
        let file = TempFile::new("tmpl-loaded", b"x");
        let path = canonical_path(&file);
        let policy = from_toml_str(&format!(
            r#"
[[operation]]
name = "disk.usage"
allowed_args = [["{path}"]]
"#
        ))
        .expect("policy parses");

        let recorded = Arc::new(Mutex::new(None::<Vec<String>>));
        let rec = recorded.clone();
        let fake_run = move |req: ExecRequest| {
            *rec.lock().unwrap() = Some(req.argv.clone());
            let task_id = req.task_id.clone();
            async move {
                TaskResult {
                    policy_rule: None,
                    task_id,
                    outcome: Outcome::Success as i32,
                    exit_code: 0,
                    stdout: vec![],
                    stderr: vec![],
                    truncated: false,
                    duration_millis: 0,
                }
            }
        };

        let mut args = std::collections::HashMap::new();
        args.insert("path".to_string(), path.clone());
        let op = crate::gen::Operation {
            name: "disk.usage".to_string(),
            args,
        };

        // Resolution is the whole wiring: no dispatch arm names the template.
        let result = handle_operation_in(
            DispatchContext {
                entries: &REGISTRY,
                templates: &templates,
                policy: &policy,
            },
            "t-tmpl-loaded".to_string(),
            &op,
            Duration::from_secs(5),
            fake_run.clone(),
            None,
        )
        .await;
        assert_eq!(result.outcome, Outcome::Success as i32);
        assert_eq!(
            recorded.lock().unwrap().clone().expect("runner must run"),
            vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "df -PT \"$1\"".to_string(),
                "relay-template".to_string(),
                path,
            ],
        );

        // The SAME name on a Node without the template is `unsupported` — not a
        // Policy deny, even though this Policy would allow it.
        let elsewhere = handle_operation_in(
            DispatchContext {
                entries: &REGISTRY,
                templates: TemplateSet::empty_static(),
                policy: &policy,
            },
            "t-tmpl-missing".to_string(),
            &op,
            Duration::from_secs(5),
            fake_run,
            None,
        )
        .await;
        assert_eq!(elsewhere.outcome, Outcome::Unsupported as i32);
        assert_eq!(elsewhere.exit_code, -1, "nothing ran, so no exit status");
    }

    /// ADR-0018 applied to the template tier (issue #293): a `path`-slotted
    /// template's argument is held to the canonical-form precondition BEFORE
    /// Policy runs, so an exact-path `[[deny]]` — the shipped default Policy's
    /// confidentiality list — cannot be evaded by a non-canonical spelling.
    /// Without this gate the deny would miss on the string compare and the
    /// value would only fail later, inside the template's own slot validation.
    #[tokio::test]
    async fn a_non_canonical_template_path_is_denied_before_policy() {
        let templates = crate::templates::TemplateSet::for_test(&[TemplateDef {
            name: "file.checksum".to_string(),
            risk_class: crate::operations::template::RiskClassDef::Read,
            body: "sha256sum -- {{path}}".to_string(),
            slots: vec![SlotDef {
                name: "path".to_string(),
                ty: SlotType::Path,
            }],
        }]);

        // Wildcard allow + an exact-path deny: precisely the shipped shape.
        let policy = from_toml_str(
            r#"
[[operation]]
name = "file.checksum"
allowed_args = [["*"]]

[[deny]]
name = "file.checksum"
args = [["/etc/shadow"]]
"#,
        )
        .expect("policy parses");

        let ran = Arc::new(Mutex::new(false));
        let flag = ran.clone();
        let fake_run = move |req: ExecRequest| {
            *flag.lock().unwrap() = true;
            let task_id = req.task_id.clone();
            async move {
                TaskResult {
                    policy_rule: None,
                    task_id,
                    outcome: Outcome::Success as i32,
                    exit_code: 0,
                    stdout: vec![],
                    stderr: vec![],
                    truncated: false,
                    duration_millis: 0,
                }
            }
        };

        let checksum_of = |path: &str| {
            let mut args = std::collections::HashMap::new();
            args.insert("path".to_string(), path.to_string());
            crate::gen::Operation {
                name: "file.checksum".to_string(),
                args,
            }
        };

        // The direct spelling is denied by the rule itself.
        let direct = handle_operation_in(
            DispatchContext {
                entries: &REGISTRY,
                templates: &templates,
                policy: &policy,
            },
            "t-checksum-direct".to_string(),
            &checksum_of("/etc/shadow"),
            Duration::from_secs(5),
            fake_run.clone(),
            None,
        )
        .await;
        assert_eq!(direct.outcome, Outcome::DeniedByPolicy as i32);

        // ...and so is every non-canonical alias, by the precondition.
        for spelling in [
            "/etc/../etc/shadow",
            "//etc/shadow",
            "/etc/./shadow",
            "/etc/shadow/",
        ] {
            let result = handle_operation_in(
                DispatchContext {
                    entries: &REGISTRY,
                    templates: &templates,
                    policy: &policy,
                },
                format!("t-checksum-{spelling}"),
                &checksum_of(spelling),
                Duration::from_secs(5),
                fake_run.clone(),
                None,
            )
            .await;
            assert_eq!(
                result.outcome,
                Outcome::DeniedByPolicy as i32,
                "{spelling} must be DENIED_BY_POLICY, not merely fail later"
            );
            assert!(
                String::from_utf8_lossy(&result.stderr).contains("canonical form"),
                "the denial must cite the canonical-form precondition; got {:?}",
                String::from_utf8_lossy(&result.stderr)
            );
        }

        assert!(
            !*ran.lock().unwrap(),
            "no denied spelling may ever reach the runner"
        );

        // A canonical, non-denied path still runs — the gate is a precondition,
        // not a blanket refusal.
        let allowed = TempFile::new("checksum-ok", b"x");
        let ok = handle_operation_in(
            DispatchContext {
                entries: &REGISTRY,
                templates: &templates,
                policy: &policy,
            },
            "t-checksum-ok".to_string(),
            &checksum_of(&canonical_path(&allowed)),
            Duration::from_secs(5),
            fake_run,
            None,
        )
        .await;
        assert_eq!(ok.outcome, Outcome::Success as i32);
    }

    /// ADR-0018 layer 2 on a Template `path` slot, through the production
    /// operation path: a `/proc/self/root` alias is canonical in form, so it
    /// passes the gate's precondition and the exact-path deny's string compare,
    /// and only the resolved-target re-check refuses it.
    #[tokio::test]
    async fn a_proc_self_root_alias_in_a_template_path_slot_is_denied_end_to_end() {
        let templates = crate::templates::TemplateSet::for_test(&[TemplateDef {
            name: "file.checksum".to_string(),
            risk_class: crate::operations::template::RiskClassDef::Read,
            body: "sha256sum -- {{path}}".to_string(),
            slots: vec![SlotDef {
                name: "path".to_string(),
                ty: SlotType::Path,
            }],
        }]);
        let denied = TempFile::new("checksum-denied", b"secret");
        let denied_path = canonical_path(&denied);
        let policy = from_toml_str(&format!(
            r#"
[[operation]]
name = "file.checksum"
allowed_args = [["*"]]

[[deny]]
name = "file.checksum"
args = [["{denied_path}"]]
"#
        ))
        .expect("policy parses");

        let ran = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
        let rec = ran.clone();
        let fake_run = move |req: ExecRequest| {
            rec.lock().unwrap().push(req.argv.clone());
            let task_id = req.task_id.clone();
            async move {
                TaskResult {
                    task_id,
                    outcome: Outcome::Success as i32,
                    ..Default::default()
                }
            }
        };
        let checksum_of = |path: &str| {
            let mut args = std::collections::HashMap::new();
            args.insert("path".to_string(), path.to_string());
            crate::gen::Operation {
                name: "file.checksum".to_string(),
                args,
            }
        };

        let alias = handle_operation_in(
            DispatchContext {
                entries: &REGISTRY,
                templates: &templates,
                policy: &policy,
            },
            "t-checksum-alias".to_string(),
            &checksum_of(&format!("/proc/self/root{denied_path}")),
            Duration::from_secs(5),
            fake_run.clone(),
            None,
        )
        .await;
        assert_eq!(
            alias.outcome,
            Outcome::DeniedByPolicy as i32,
            "stderr={:?}",
            String::from_utf8_lossy(&alias.stderr)
        );
        assert!(
            ran.lock().unwrap().is_empty(),
            "a denied alias never reaches the runner"
        );

        // The same Policy still runs an allowed file.
        let allowed = TempFile::new("checksum-allowed", b"x");
        let ok = handle_operation_in(
            DispatchContext {
                entries: &REGISTRY,
                templates: &templates,
                policy: &policy,
            },
            "t-checksum-allowed".to_string(),
            &checksum_of(&canonical_path(&allowed)),
            Duration::from_secs(5),
            fake_run,
            None,
        )
        .await;
        assert_eq!(ok.outcome, Outcome::Success as i32);
        assert_eq!(ran.lock().unwrap().len(), 1);
    }

    /// ADR-0011 parity for the ADR-0018 canonical-path precondition on a
    /// TEMPLATE path slot (issue #339). Plan mode used to skip the precondition
    /// — `evaluate_policy_query` went straight to `policy.evaluate` — so a Plan
    /// reported `allow` for a non-canonical spelling that a real dispatch
    /// denies. Both paths now run the one shared predicate, so they must agree:
    /// same deny, same reason bytes.
    #[tokio::test]
    async fn plan_and_apply_agree_on_a_non_canonical_template_path() {
        let templates = crate::templates::TemplateSet::for_test(&[TemplateDef {
            name: "file.checksum".to_string(),
            risk_class: crate::operations::template::RiskClassDef::Read,
            body: "sha256sum -- {{path}}".to_string(),
            slots: vec![SlotDef {
                name: "path".to_string(),
                ty: SlotType::Path,
            }],
        }]);
        // A wildcard allow: Policy itself would ALLOW the value. Only the
        // canonical-path precondition stands between the request and execution,
        // so this isolates exactly the divergence #339 was about.
        let policy = from_toml_str(
            r#"
[[operation]]
name = "file.checksum"
allowed_args = [["*"]]
"#,
        )
        .expect("policy parses");

        let noncanonical = "/etc/../etc/shadow";

        // Plan path.
        let query =
            make_policy_query_operation("q-noncanon", "file.checksum", "path", noncanonical);
        let verdict = evaluate_policy_query(&query, &policy, &templates);
        assert!(
            !verdict.allowed,
            "plan mode must DENY a non-canonical template path, not allow it"
        );
        assert!(
            verdict.deciding_rule.contains("canonical form"),
            "the plan verdict must cite the canonical-form precondition; got {:?}",
            verdict.deciding_rule
        );

        // Apply path.
        let result =
            handle_operation_in(
                DispatchContext {
                    entries: &REGISTRY,
                    templates: &templates,
                    policy: &policy,
                },
                "t-noncanon".to_string(),
                &{
                    let mut args = std::collections::HashMap::new();
                    args.insert("path".to_string(), noncanonical.to_string());
                    crate::gen::Operation {
                        name: "file.checksum".to_string(),
                        args,
                    }
                },
                Duration::from_secs(5),
                |_req: ExecRequest| async move {
                    unreachable!("a denied path must never reach the runner")
                },
                None,
            )
            .await;
        assert_eq!(result.outcome, Outcome::DeniedByPolicy as i32);

        // The point of the fix: identical conclusion AND identical bytes.
        assert_eq!(
            verdict.deciding_rule,
            String::from_utf8_lossy(&result.stderr),
            "plan and apply must explain the non-canonical denial with the same bytes",
        );
    }

    /// ADR-0011 parity for the `unsupported` answer: a Plan on a Node without
    /// the template and a real dispatch on the same Node must agree — same
    /// "won't run" conclusion, same explanation bytes.
    #[tokio::test]
    async fn plan_and_apply_agree_on_unsupported() {
        let policy = from_toml_str(
            r#"
[[operation]]
name = "disk.usage"
allowed_args = [["*"]]
"#,
        )
        .expect("policy parses");
        let state_dir = TempDir::created("unsupported-parity");
        let dedup = crate::dedup::DedupStore::open(state_dir.path()).expect("open dedup");
        let services = test_services(policy, dedup);

        let query = make_policy_query_operation("q-unsupported", "disk.usage", "path", "/var");
        let verdict = evaluate_policy_query(&query, &services.policy, TemplateSet::empty_static());
        assert!(!verdict.allowed);
        assert!(verdict.unsupported);

        let mut args = std::collections::HashMap::new();
        args.insert("path".to_string(), "/var".to_string());
        let task = TaskRequest {
            risk_class: 0,
            task_id: "t-unsupported-parity".to_string(),
            timeout_seconds: 5,
            action: Some(task_request::Action::Operation(crate::gen::Operation {
                name: "disk.usage".to_string(),
                args,
            })),
        };
        let result = dispatch(&task, &services, tokio::time::Instant::now(), None).await;

        assert_eq!(result.outcome, Outcome::Unsupported as i32);
        assert_eq!(
            verdict.deciding_rule,
            String::from_utf8_lossy(&result.stderr),
            "plan and apply must explain an unsupported Operation with the same bytes",
        );
    }

    // -----------------------------------------------------------------------
    // Template-tier structural + Policy-parity proof (issue #290, ADR-0021).
    //
    // A compiled Template Operation is driven through `gate_and_invoke` — the
    // EXACT Policy-gate + invoke core the production Operation path calls (via
    // handle_operation_in) — as a `&dyn ResolvedOp`. This proves, through the
    // same code, that:
    //   (1) a template registers with ZERO dispatch edits (no per-name arm);
    //   (2) Policy governs it exactly like a Native Operation: an allowed arg
    //       runs, a denied arg is DENIED_BY_POLICY before the runner is called,
    //       and deny-beats-allow fires — all from the one policy.evaluate call;
    //   (3) a parameter that violates the slot's typed validation is refused
    //       daemon-side (OUTCOME_FAILURE), NEVER spawning — even when Policy
    //       allowed the raw value (the template's stricter second gate).
    // -----------------------------------------------------------------------

    // -----------------------------------------------------------------------
    // Class carried on the Task (ADR-0042): a Task dispatched as `read` whose
    // action this Node classifies as `mutate` is refused before Policy and
    // never runs; every other combination proceeds as before.
    // -----------------------------------------------------------------------

    fn class_test_templates() -> TemplateSet {
        use crate::operations::template::{RiskClassDef, TemplateDef};
        TemplateSet::for_test(&[
            TemplateDef {
                name: "svc.restart".to_string(),
                risk_class: RiskClassDef::Mutate,
                body: "echo restart".to_string(),
                slots: vec![],
            },
            TemplateDef {
                name: "svc.status".to_string(),
                risk_class: RiskClassDef::Read,
                body: "echo status".to_string(),
                slots: vec![],
            },
        ])
    }

    fn class_test_task(name: &str, class: RiskClass) -> TaskRequest {
        TaskRequest {
            task_id: format!("t-class-{name}-{}", class.as_str_name()),
            timeout_seconds: 5,
            action: Some(task_request::Action::Operation(crate::gen::Operation {
                name: name.to_string(),
                args: std::collections::HashMap::new(),
            })),
            risk_class: class as i32,
        }
    }

    /// Runs `task` through the production gate with an allow-all Policy for
    /// the class-test names, returning the result and whether the runner ran.
    async fn run_class_test(task: &TaskRequest) -> (TaskResult, bool) {
        let policy = from_toml_str(
            r#"
[[operation]]
name = "svc.restart"
allowed_args = []

[[operation]]
name = "svc.status"
allowed_args = []

[raw_exec]
allow = ["^/bin/true$"]
"#,
        )
        .expect("policy parses");
        let templates = class_test_templates();
        let ran = Arc::new(Mutex::new(false));
        let r = ran.clone();
        let run = move |req: ExecRequest| {
            *r.lock().unwrap() = true;
            let task_id = req.task_id.clone();
            async move {
                TaskResult {
                    policy_rule: None,
                    task_id,
                    outcome: Outcome::Success as i32,
                    exit_code: 0,
                    stdout: vec![],
                    stderr: vec![],
                    truncated: false,
                    duration_millis: 0,
                }
            }
        };
        let result =
            evaluate_and_execute(task, Duration::from_secs(5), &policy, &templates, run, None)
                .await;
        let ran = *ran.lock().unwrap();
        (result, ran)
    }

    // Proves EX-43.
    #[tokio::test]
    async fn task_dispatched_as_read_for_a_mutate_template_is_refused_and_never_runs() {
        let (result, ran) = run_class_test(&class_test_task("svc.restart", RiskClass::Read)).await;
        assert_eq!(result.outcome, Outcome::Failure as i32);
        assert_eq!(
            String::from_utf8_lossy(&result.stderr),
            CLASS_MISMATCH_REASON
        );
        assert!(!ran, "a class-mismatched Task must never reach the runner");
    }

    #[tokio::test]
    async fn task_dispatched_as_read_for_a_mutate_native_is_refused() {
        let mut task = make_task_service_restart("t-class-native", "nginx");
        task.risk_class = RiskClass::Read as i32;
        let (result, ran) = run_class_test(&task).await;
        assert_eq!(
            String::from_utf8_lossy(&result.stderr),
            CLASS_MISMATCH_REASON
        );
        assert!(!ran);
    }

    #[tokio::test]
    async fn raw_exec_dispatched_as_read_is_refused() {
        let mut task = make_task_raw_exec("t-class-raw", vec!["/bin/true".to_string()]);
        task.risk_class = RiskClass::Read as i32;
        let (result, ran) = run_class_test(&task).await;
        assert_eq!(
            String::from_utf8_lossy(&result.stderr),
            CLASS_MISMATCH_REASON
        );
        assert!(!ran);
    }

    #[tokio::test]
    async fn matching_stricter_or_unspecified_classes_run() {
        for task in [
            class_test_task("svc.restart", RiskClass::Mutate),
            class_test_task("svc.status", RiskClass::Read),
            class_test_task("svc.status", RiskClass::Mutate),
            class_test_task("svc.restart", RiskClass::Unspecified),
        ] {
            let (result, ran) = run_class_test(&task).await;
            assert_eq!(
                result.outcome,
                Outcome::Success as i32,
                "{}: stderr {:?}",
                task.task_id,
                String::from_utf8_lossy(&result.stderr)
            );
            assert!(ran, "{} did not run", task.task_id);
        }
    }

    // Proves EX-44.
    #[tokio::test]
    async fn an_unknown_name_dispatched_as_read_is_unsupported_not_a_mismatch() {
        let (result, ran) = run_class_test(&class_test_task("not.here", RiskClass::Read)).await;
        assert_eq!(result.outcome, Outcome::Unsupported as i32);
        assert!(!ran);
    }

    /// Through the production entry (`dispatch_scheduled_with_runner`): the
    /// refusal happens, it happens without queueing behind the mutate lane,
    /// and it spends the Task ID — a resend of the same ID is deduplicated,
    /// not re-checked and not run (ADR-0004 at-most-once).
    #[tokio::test]
    async fn class_mismatch_on_the_production_path_spends_the_task_id() {
        let policy = from_toml_str(
            r#"
[[operation]]
name = "svc.restart"
allowed_args = []
"#,
        )
        .expect("policy parses");
        let state_dir = TempDir::created("class-mismatch-dedup");
        let dedup = crate::dedup::DedupStore::open(state_dir.path()).expect("open dedup");
        let mut services = test_services(policy, dedup);
        services.templates = class_test_templates();

        // Hold the serial mutate lane: a mismatched Task must not wait on it.
        let _held = services
            .scheduler
            .acquire(
                crate::scheduler::Class::Mutate,
                tokio::time::Instant::now() + Duration::from_secs(60),
                &mut None::<oneshot::Receiver<()>>,
            )
            .await
            .expect("acquire mutate lane");

        let ran = Arc::new(Mutex::new(false));
        let make_run = |ran: Arc<Mutex<bool>>| {
            move |req: ExecRequest| {
                *ran.lock().unwrap() = true;
                let task_id = req.task_id.clone();
                async move {
                    TaskResult {
                        policy_rule: None,
                        task_id,
                        outcome: Outcome::Success as i32,
                        exit_code: 0,
                        stdout: vec![],
                        stderr: vec![],
                        truncated: false,
                        duration_millis: 0,
                    }
                }
            }
        };
        let task = class_test_task("svc.restart", RiskClass::Read);

        let first = tokio::time::timeout(
            Duration::from_secs(5),
            dispatch_scheduled_with_runner(
                &task,
                &services,
                tokio::time::Instant::now(),
                make_run(ran.clone()),
                None,
            ),
        )
        .await
        .expect("a mismatched Task must be refused without waiting for the mutate lane");
        assert_eq!(first.outcome, Outcome::Failure as i32);
        assert_eq!(
            String::from_utf8_lossy(&first.stderr),
            CLASS_MISMATCH_REASON
        );

        let second = dispatch_scheduled_with_runner(
            &task,
            &services,
            tokio::time::Instant::now(),
            make_run(ran.clone()),
            None,
        )
        .await;
        assert_ne!(
            String::from_utf8_lossy(&second.stderr),
            CLASS_MISMATCH_REASON,
            "a resend of the same Task ID must be deduplicated, not re-checked"
        );
        assert!(!*ran.lock().unwrap(), "neither send may run");
    }

    #[tokio::test]
    async fn class_check_edge_cases() {
        // A read Native declared read is not a mismatch.
        let mut file_read = make_task_file_read("t-class-file-read", "/etc/hostname");
        file_read.risk_class = RiskClass::Read as i32;
        let (result, _) = run_class_test(&file_read).await;
        assert_ne!(
            String::from_utf8_lossy(&result.stderr),
            CLASS_MISMATCH_REASON
        );

        // An out-of-range class reads as unspecified: not checked.
        let mut garbage = class_test_task("svc.restart", RiskClass::Read);
        garbage.risk_class = 7;
        let (result, ran) = run_class_test(&garbage).await;
        assert_eq!(result.outcome, Outcome::Success as i32);
        assert!(ran);

        // No action, declared read: still the missing-action protocol error.
        let mut empty = class_test_task("svc.restart", RiskClass::Read);
        empty.action = None;
        let (result, ran) = run_class_test(&empty).await;
        assert_eq!(
            String::from_utf8_lossy(&result.stderr),
            "missing task action"
        );
        assert!(!ran);
    }

    // A Task with no action is a protocol error: it resolves failure, never
    // denied_by_policy, and nothing runs.
    // Proves EX-43.
    #[tokio::test]
    async fn a_task_with_no_action_resolves_failure_never_denied_by_policy() {
        let mut task = class_test_task("svc.restart", RiskClass::Unspecified);
        task.action = None;
        let (result, ran) = run_class_test(&task).await;
        assert_eq!(result.outcome, Outcome::Failure as i32);
        assert_eq!(
            String::from_utf8_lossy(&result.stderr),
            "missing task action"
        );
        assert!(!ran);
    }

    use crate::operations::template::{self, RiskClassDef, SlotDef, SlotType, TemplateDef};

    fn build_template() -> template::TemplateOp {
        template::compile(&TemplateDef {
            name: "svc.status".to_string(),
            risk_class: RiskClassDef::Read,
            body: "systemctl status {{unit}}".to_string(),
            slots: vec![SlotDef {
                name: "unit".to_string(),
                ty: SlotType::Identifier,
            }],
        })
        .expect("template must compile")
    }

    fn svc_status_op(unit: &str) -> crate::gen::Operation {
        let mut args = std::collections::HashMap::new();
        args.insert("unit".to_string(), unit.to_string());
        crate::gen::Operation {
            name: "svc.status".to_string(),
            args,
        }
    }

    #[tokio::test]
    async fn template_registers_and_is_policy_governed_with_zero_dispatch_edits() {
        let tmpl = build_template();
        // The registration is the whole change: a &dyn ResolvedOp handed to the
        // production gate+invoke core. No dispatch match arm exists to edit.
        let entry: &dyn ResolvedOp = &tmpl;

        // The resolved contract is the full name→(handler, arg-shape, risk class)
        // lookup: name + risk class come from the same entry a Native Operation
        // would expose (ADR-0012 risk class is mandatory on every template).
        assert_eq!(entry.name(), "svc.status");
        assert_eq!(entry.risk(), crate::gen::RiskClass::Read);

        // Positional mapping is the SAME contract as a Native Operation, so the
        // Policy engine evaluates the template identically.
        assert_eq!(entry.positional_args(&svc_status_op("nginx")), ["nginx"]);

        // Recording runner: proves the template rendered `/bin/sh -c <cmd>` and
        // that a denied/refused path NEVER reaches it.
        let recorded = Arc::new(Mutex::new(None::<Vec<String>>));
        let rec = recorded.clone();
        let fake_run = move |req: ExecRequest| {
            *rec.lock().unwrap() = Some(req.argv.clone());
            let task_id = req.task_id.clone();
            async move {
                TaskResult {
                    policy_rule: None,
                    task_id,
                    outcome: Outcome::Success as i32,
                    exit_code: 0,
                    stdout: vec![],
                    stderr: vec![],
                    truncated: false,
                    duration_millis: 0,
                }
            }
        };

        // (a) Policy ALLOWS unit=nginx → renders + runs; argv is the fixed
        //     script with the value passed beside it.
        let allow_policy = from_toml_str(
            r#"
[[operation]]
name = "svc.status"
allowed_args = [["nginx"]]
"#,
        )
        .expect("allow policy parses");
        let r = gate_and_invoke(
            Some(entry),
            "t-tmpl-allow".to_string(),
            &svc_status_op("nginx"),
            Duration::from_secs(5),
            &allow_policy,
            fake_run.clone(),
            None,
        )
        .await;
        assert_eq!(r.outcome, Outcome::Success as i32);
        assert_eq!(
            recorded.lock().unwrap().clone().expect("runner called"),
            ["/bin/sh", "-c", "systemctl status \"$1\"", "relay-template", "nginx"],
            "template must render a fixed /bin/sh -c script with the value as a positional parameter"
        );

        // (b) Policy DENIES unit=sshd (not in allow list) → DENIED_BY_POLICY,
        //     runner never called. Same deny-by-default as a Native Operation.
        *recorded.lock().unwrap() = None;
        let denied = gate_and_invoke(
            Some(entry),
            "t-tmpl-deny".to_string(),
            &svc_status_op("sshd"),
            Duration::from_secs(5),
            &allow_policy,
            fake_run.clone(),
            None,
        )
        .await;
        assert_eq!(denied.outcome, Outcome::DeniedByPolicy as i32);
        assert!(
            recorded.lock().unwrap().is_none(),
            "a Policy-denied template must never reach the runner"
        );

        // (c) deny-beats-allow: an explicit [[deny]] overrides the allow, exactly
        //     as for a Native Operation.
        let deny_beats = from_toml_str(
            r#"
[[operation]]
name = "svc.status"
allowed_args = [["*"]]

[[deny]]
name = "svc.status"
args = [["nginx"]]
"#,
        )
        .expect("deny-beats-allow policy parses");
        *recorded.lock().unwrap() = None;
        let dba = gate_and_invoke(
            Some(entry),
            "t-tmpl-dba".to_string(),
            &svc_status_op("nginx"),
            Duration::from_secs(5),
            &deny_beats,
            fake_run.clone(),
            None,
        )
        .await;
        assert_eq!(dba.outcome, Outcome::DeniedByPolicy as i32);
        assert!(recorded.lock().unwrap().is_none());

        // (d) Policy ALLOWS the raw value (wildcard) but it fails the slot's
        //     typed validation → OUTCOME_FAILURE, runner never called. The
        //     template's stricter typed gate stops the injection before spawn.
        let wildcard = from_toml_str(
            r#"
[[operation]]
name = "svc.status"
allowed_args = [["*"]]
"#,
        )
        .expect("wildcard policy parses");
        *recorded.lock().unwrap() = None;
        let injected = gate_and_invoke(
            Some(entry),
            "t-tmpl-inject".to_string(),
            &svc_status_op("nginx; reboot"),
            Duration::from_secs(5),
            &wildcard,
            fake_run,
            None,
        )
        .await;
        assert_eq!(
            injected.outcome,
            Outcome::Failure as i32,
            "an injection that Policy's wildcard allowed must still be refused by the slot's typed validation"
        );
        assert!(
            recorded.lock().unwrap().is_none(),
            "a validation-refused template must never reach the runner (fail closed, no spawn)"
        );
    }
}

// ---------------------------------------------------------------------------
// Property tests (issue #218) — bounded proptest fuzzing of the dispatch
// pipeline, the risk-class/timeout helpers, and the Operation validators.
// ---------------------------------------------------------------------------
//
// Red-team posture: this suite ATTACKS the dedup -> schedule -> Policy ->
// execute pipeline for panics and invariant violations. It asserts only
// invariants the pipeline already implements — a Deny never reaches the
// runner, the gate-allowed argv is byte-identical to the runner-received
// argv (ADR-0001), at-most-once dedup (ADR-0004), the strict risk-class lane
// (ADR-0012), and the bounded timeout — and never changes dispatch, the
// scheduler, or the validators. A drift between an assertion and the real
// behavior is a TEST bug — fix the test, never the production code.
//
// Regression seeds are tracked, not ignored (#259): commit
// `daemon/proptest-regressions/` files with the fix; the full rule is in
// the header of `daemon/crates/relay-policy/src/proptests.rs`.
//
// This module is a sibling of `mod tests` above; it never edits it and
// builds its own fixtures and its own self-cleaning temp-dir helper rather
// than sharing the `crate::test_support::TempDir` that sibling uses.
#[cfg(test)]
mod proptests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use proptest::prelude::*;

    use super::*;
    use crate::gen::RawExec;
    use crate::policy::from_toml_str;
    use crate::scheduler::Class;

    // -------------------------------------------------------------------
    // Self-cleaning temp dir for a fresh `DedupStore` per proptest case.
    // Deliberately NOT the `crate::test_support::TempDir` that `mod tests`
    // uses (disjointness: this module keeps its own fixtures).
    // -------------------------------------------------------------------

    static PT_SEQ: AtomicU64 = AtomicU64::new(0);

    struct PtTempDir(PathBuf);

    impl PtTempDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "relay-pt-{}-{}",
                std::process::id(),
                PT_SEQ.fetch_add(1, Ordering::SeqCst)
            ));
            fs::create_dir_all(&path).expect("create PtTempDir");
            PtTempDir(path)
        }

        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for PtTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// A canned `OUTCOME_SUCCESS` result — existing tests inline this; a
    /// helper keeps the fake runners in this module terse.
    fn ok_result(task_id: String) -> TaskResult {
        TaskResult {
            policy_rule: None,
            task_id,
            outcome: Outcome::Success as i32,
            exit_code: 0,
            stdout: vec![],
            stderr: vec![],
            truncated: false,
            duration_millis: 0,
        }
    }

    /// The ONLY policy used by the pipeline properties (P1, P3): allows
    /// `service.restart` with any single unit, everything else is
    /// deny-by-default. This is the single design choice that keeps the
    /// pipeline properties fully hermetic and host-independent — every
    /// fuzzed action other than an allowed `service.restart` is denied
    /// before any spawn / file-read / `detect_package_manager` call, and the
    /// one path that does reach the injected recording runner produces the
    /// deterministic argv `[systemctl, restart, <unit>]`.
    fn pipeline_policy() -> Policy {
        from_toml_str("[[operation]]\nname = \"service.restart\"\nallowed_args = [[\"*\"]]\n")
            .expect("pipeline_policy TOML must parse")
    }

    // -------------------------------------------------------------------
    // Bounded strategies
    // -------------------------------------------------------------------

    /// A non-empty, short task id — `record_marker` (dedup.rs) never fails
    /// on a filename this small.
    fn arb_task_id() -> impl Strategy<Value = String> {
        prop::string::string_regex("[A-Za-z0-9._-]{1,24}").unwrap()
    }

    /// One argv/arg element: full-Unicode (including control chars), 0-8
    /// chars — bounded but wide enough to probe the panic surface.
    fn arb_argv_elem() -> impl Strategy<Value = String> {
        prop::collection::vec(any::<char>(), 0..8).prop_map(|cs| cs.into_iter().collect())
    }

    /// A bounded argv vector, 0-6 elements.
    fn arb_argv() -> impl Strategy<Value = Vec<String>> {
        prop::collection::vec(arb_argv_elem(), 0..6)
    }

    /// A `service.restart` unit: usually a plausible name, occasionally an
    /// arbitrary (possibly charset-invalid) element.
    fn arb_unit() -> impl Strategy<Value = String> {
        prop_oneof![
            Just("nginx".to_string()),
            Just("curl".to_string()),
            arb_argv_elem(),
        ]
    }

    /// One `TaskRequest::action` variant: RawExec, one of the four known
    /// Operations, or an unknown Operation name.
    fn arb_action() -> impl Strategy<Value = task_request::Action> {
        prop_oneof![
            arb_argv().prop_map(|argv| task_request::Action::RawExec(RawExec { argv })),
            arb_unit().prop_map(|unit| {
                let mut args = std::collections::HashMap::new();
                args.insert(OP_ARG_UNIT.to_string(), unit);
                task_request::Action::Operation(Operation {
                    name: operations::SERVICE_RESTART.to_string(),
                    args,
                })
            }),
            arb_argv_elem().prop_map(|path| {
                let mut args = std::collections::HashMap::new();
                args.insert(OP_ARG_PATH.to_string(), path);
                task_request::Action::Operation(Operation {
                    name: operations::FILE_READ.to_string(),
                    args,
                })
            }),
            (arb_argv_elem(), arb_argv_elem()).prop_map(|(name, version)| {
                let mut args = std::collections::HashMap::new();
                args.insert(OP_ARG_NAME.to_string(), name);
                args.insert(OP_ARG_VERSION.to_string(), version);
                task_request::Action::Operation(Operation {
                    name: operations::PKG_INSTALL.to_string(),
                    args,
                })
            }),
            arb_argv_elem().prop_map(|name| {
                task_request::Action::Operation(Operation {
                    name,
                    args: std::collections::HashMap::new(),
                })
            }),
        ]
    }

    /// A full `TaskRequest`: bounded task id, an arbitrary (possibly
    /// out-of-range) timeout, and an optional action — `Just(None)` covers
    /// the missing-action protocol-error case.
    fn arb_task() -> impl Strategy<Value = TaskRequest> {
        (
            arb_task_id(),
            any::<i32>(),
            prop_oneof![arb_action().prop_map(Some), Just(None)],
            // Unspecified, read, mutate, and anything else (ADR-0042).
            prop_oneof![Just(0), Just(1), Just(2), any::<i32>()],
        )
            .prop_map(
                |(task_id, timeout_seconds, action, risk_class)| TaskRequest {
                    risk_class,
                    task_id,
                    timeout_seconds,
                    action,
                },
            )
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        // ---------------------------------------------------------------
        // P1 `pipeline_never_panics_deny_never_reaches_runner_argv_identity`
        // ---------------------------------------------------------------
        #[test]
        fn pipeline_never_panics_deny_never_reaches_runner_argv_identity(task in arb_task()) {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let pt_dir = PtTempDir::new();
            let dedup = DedupStore::open(pt_dir.path()).expect("open dedup");
            let policy = pipeline_policy();
            let services = test_services(policy, dedup);

            let recorded: Arc<Mutex<Option<Vec<String>>>> = Arc::new(Mutex::new(None));
            let rec = Arc::clone(&recorded);
            let run = move |req: ExecRequest| {
                *rec.lock().unwrap() = Some(req.argv.clone());
                let task_id = req.task_id.clone();
                async move { ok_result(task_id) }
            };

            let result = rt.block_on(dispatch_scheduled_with_runner(
                &task,
                &services,
                tokio::time::Instant::now(),
                run,
                None,
            ));

            // Never panics is implicit — the case completes. task_id is echoed
            // on every outcome.
            prop_assert_eq!(&result.task_id, &task.task_id, "task_id must be echoed");

            let recorded_snapshot = recorded.lock().unwrap().clone();

            if result.outcome == Outcome::DeniedByPolicy as i32 {
                prop_assert!(
                    recorded_snapshot.is_none(),
                    "a Deny must never reach the runner"
                );
            }

            // ADR-0042: a Task declared read for a mutate action (a mutate
            // Native, or Raw Exec) is refused and never reaches the runner,
            // whatever else it carries.
            let mutate_action = match &task.action {
                Some(task_request::Action::RawExec(_)) => true,
                Some(task_request::Action::Operation(op)) => {
                    op.name == operations::SERVICE_RESTART || op.name == operations::PKG_INSTALL
                }
                None => false,
            };
            if task.risk_class() == RiskClass::Read && mutate_action {
                prop_assert!(recorded_snapshot.is_none(), "a class-mismatched Task must never run");
                prop_assert_eq!(
                    String::from_utf8_lossy(&result.stderr).to_string(),
                    CLASS_MISMATCH_REASON.to_string()
                );
            }

            // IMPLEMENTATION NOTE: an ALLOWED service.restart whose unit passes
            // Policy but FAILS validate_unit_name's charset check (e.g. a
            // leading '-' or a non-ASCII unit — reachable because arb_unit()
            // includes arb_argv_elem()) returns Outcome::Failure with
            // recorded == None. So recorded_snapshot.is_none() can ALSO occur
            // for an allowed service.restart, not only for a Deny. Therefore
            // assert argv-identity ONLY on the recorded == Some(argv) branch
            // below, and do NOT assert the converse ("allowed => runner
            // always called") — an allowed-but-invalid-unit case legitimately
            // leaves the runner uncalled.
            if let Some(argv) = recorded_snapshot {
                match &task.action {
                    Some(task_request::Action::Operation(op))
                        if op.name == operations::SERVICE_RESTART =>
                    {
                        let unit = op.args.get(OP_ARG_UNIT).cloned().unwrap_or_default();
                        prop_assert_eq!(
                            argv,
                            vec!["systemctl".to_string(), "restart".to_string(), unit],
                            "the gate-allowed argv must be byte-identical to the \
                             runner-received argv (no mutation between decision \
                             and exec, ADR-0001)"
                        );
                    }
                    _ => prop_assert!(
                        false,
                        "under pipeline_policy() the runner is reachable only \
                         via an allowed service.restart"
                    ),
                }
            }
        }

        // ---------------------------------------------------------------
        // P3 `dedup_holds_across_duplicate_task_ids`
        // ---------------------------------------------------------------
        #[test]
        fn dedup_holds_across_duplicate_task_ids(task in arb_task()) {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let pt_dir = PtTempDir::new();
            let dedup = DedupStore::open(pt_dir.path()).expect("open dedup");
            let policy = pipeline_policy();
            let services = test_services(policy, dedup);

            let calls = Arc::new(AtomicUsize::new(0));
            let c = Arc::clone(&calls);
            let run = move |req: ExecRequest| {
                c.fetch_add(1, Ordering::SeqCst);
                let task_id = req.task_id.clone();
                async move { ok_result(task_id) }
            };

            let r2 = rt.block_on(async {
                let _r1 = dispatch_scheduled_with_runner(
                    &task,
                    &services,
                    tokio::time::Instant::now(),
                    run.clone(),
                    None,
                )
                .await;
                dispatch_scheduled_with_runner(
                    &task,
                    &services,
                    tokio::time::Instant::now(),
                    run,
                    None,
                )
                .await
            });

            prop_assert!(
                calls.load(Ordering::SeqCst) <= 1,
                "at-most-once: runner called {} times for the same task_id",
                calls.load(Ordering::SeqCst)
            );
            prop_assert!(
                r2.stderr
                    .windows(b"already processed".len())
                    .any(|w| w == b"already processed"),
                "the second dispatch of a duplicate task_id must be the benign \
                 already-processed result"
            );
            prop_assert_eq!(&r2.task_id, &task.task_id);
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        // ---------------------------------------------------------------
        // P4 `classify_strict_lane` — proves RawExec/unknown-op/missing-action
        // -> Mutate (ADR-0012 risk lane).
        // ---------------------------------------------------------------
        #[test]
        fn classify_strict_lane(task in arb_task()) {
            let class = Scheduler::classify(&task, TemplateSet::empty_static());
            match &task.action {
                None => prop_assert_eq!(class, Class::Mutate, "missing action must classify Mutate"),
                Some(task_request::Action::RawExec(_)) => {
                    prop_assert_eq!(class, Class::Mutate, "RawExec must always classify Mutate")
                }
                Some(task_request::Action::Operation(op)) => match op.name.as_str() {
                    operations::SYSTEM_FACTS | operations::FILE_READ => {
                        prop_assert_eq!(class, Class::Read, "{} must classify Read", op.name)
                    }
                    _ => prop_assert_eq!(
                        class,
                        Class::Mutate,
                        "{} (mutate or unknown) must classify Mutate",
                        op.name
                    ),
                },
            }
        }

        // ---------------------------------------------------------------
        // P5 `effective_timeout_always_bounded`
        // ---------------------------------------------------------------
        #[test]
        fn effective_timeout_always_bounded(secs in any::<i32>()) {
            let d = effective_timeout(secs);

            prop_assert!(d <= MAX_TIMEOUT, "effective_timeout must never exceed MAX_TIMEOUT");
            prop_assert!(d >= Duration::from_secs(1), "effective_timeout must never be below 1s");

            if secs <= 0 {
                prop_assert_eq!(d, DEFAULT_TIMEOUT);
            } else if secs >= 300 {
                prop_assert_eq!(d, MAX_TIMEOUT);
            } else {
                prop_assert_eq!(d, Duration::from_secs(secs as u64));
            }
        }

        // ---------------------------------------------------------------
        // P6 `validators_never_panic_ok_implies_charset` — mirrors the
        // exhaustive proof style in operations/schema.rs:390.
        // ---------------------------------------------------------------
        #[test]
        fn validators_never_panic_ok_implies_charset(
            s in prop_oneof![
                arb_argv_elem(),
                // Second arm biases toward Ok-hits so the Ok branch is
                // actually exercised, not just the reject branch.
                prop::string::string_regex("[A-Za-z0-9@._:+~-]{0,12}").unwrap(),
            ],
        ) {
            if crate::operations::service_restart::validate_unit_name(&s).is_ok() {
                prop_assert!(!s.is_empty());
                prop_assert!(!s.starts_with('-'));
                prop_assert!(s.chars().all(|c| matches!(
                    c,
                    'A'..='Z' | 'a'..='z' | '0'..='9' | '@' | '.' | '_' | '-'
                )));
            }

            if crate::operations::pkg_install::validate_pkg_name(&s).is_ok() {
                prop_assert!(s.chars().all(|c| matches!(
                    c,
                    'A'..='Z' | 'a'..='z' | '0'..='9' | '+' | '.' | '_' | '-'
                )));
                prop_assert!(s.chars().next().unwrap().is_ascii_alphanumeric());
                prop_assert!(s.chars().next_back().unwrap().is_ascii_alphanumeric());
            }

            if crate::operations::pkg_install::validate_pkg_version(&s).is_ok() {
                prop_assert!(s.chars().all(|c| matches!(
                    c,
                    'A'..='Z' | 'a'..='z' | '0'..='9' | '+' | '.' | ':' | '~' | '_' | '-'
                )));
                prop_assert!(s.chars().next().unwrap().is_ascii_alphanumeric());
                prop_assert!(s.chars().next_back().unwrap().is_ascii_alphanumeric());
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The Node's own record of Policy decisions (#888): one `relay_daemon::allow`
// event per Allow, a `relay_daemon::deny` event per Deny, never argv.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod decision_log_tests {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use super::*;
    use crate::operations::template::{RiskClassDef, SlotDef, SlotType, TemplateDef};
    use crate::policy::decision_log::{argv_digest, ALLOW_TARGET, DENY_TARGET};
    use crate::policy::from_toml_str;
    use crate::test_support::trace_capture::{capture, CapturedEvent};
    use crate::test_support::{TempDir, TempFile};

    /// `file`'s canonical path: what a Template `path` slot's layer-2
    /// re-check resolves it to (ADR-0018).
    fn canonical_path(file: &TempFile) -> String {
        std::fs::canonicalize(file.path())
            .expect("canonicalize a temp file")
            .to_string_lossy()
            .into_owned()
    }

    const SHARED_FIELDS: [&str; 8] = [
        "argc",
        "argv_digest",
        "message",
        "operation",
        "policy_fingerprint",
        "risk_class",
        "task_id",
        "tier",
    ];

    fn ok_result(req: &ExecRequest) -> TaskResult {
        TaskResult {
            policy_rule: None,
            task_id: req.task_id.clone(),
            outcome: Outcome::Success as i32,
            exit_code: 0,
            stdout: vec![],
            stderr: vec![],
            truncated: false,
            duration_millis: 0,
        }
    }

    fn operation_task(task_id: &str, name: &str, args: &[(&str, &str)]) -> TaskRequest {
        let args: HashMap<String, String> = args
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        TaskRequest {
            risk_class: 0,
            task_id: task_id.to_string(),
            timeout_seconds: 5,
            action: Some(task_request::Action::Operation(Operation {
                name: name.to_string(),
                args,
            })),
        }
    }

    fn dedup_in(label: &str) -> (TempDir, DedupStore) {
        let dir = TempDir::created(label);
        let dedup = DedupStore::open(dir.path()).expect("open dedup");
        (dir, dedup)
    }

    fn all_values(e: &CapturedEvent) -> String {
        e.fields.values().cloned().collect::<Vec<_>>().join("\n")
    }

    fn sorted(mut names: Vec<&str>) -> Vec<&str> {
        names.sort_unstable();
        names
    }

    fn counting_runner(
        calls: Arc<AtomicUsize>,
    ) -> impl Fn(ExecRequest) -> std::future::Ready<TaskResult> + Sync + Clone {
        move |req: ExecRequest| {
            calls.fetch_add(1, Ordering::SeqCst);
            std::future::ready(ok_result(&req))
        }
    }

    fn disk_usage_templates() -> TemplateSet {
        TemplateSet::for_test(&[TemplateDef {
            name: "disk.usage".to_string(),
            risk_class: RiskClassDef::Read,
            body: "df -PT {{path}}".to_string(),
            slots: vec![SlotDef {
                name: "path".to_string(),
                ty: SlotType::Path,
            }],
        }])
    }

    #[tokio::test]
    async fn native_allow_emits_one_allow_event_with_named_fields_and_no_argv() {
        let (captured, _guard) = capture();
        let (_dir, dedup) = dedup_in("dl-native");
        let policy = from_toml_str(
            r#"
[[operation]]
name = "service.restart"
allowed_args = [["*"]]
"#,
        )
        .unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let task = operation_task(
            "t-dl-native",
            "service.restart",
            &[(OP_ARG_UNIT, "sentinel-unit-7f3a")],
        );

        dispatch_with_runner(
            &task,
            &policy,
            TemplateSet::empty_static(),
            &dedup,
            counting_runner(calls.clone()),
            None,
        )
        .await;

        let events = captured.events_with_target(ALLOW_TARGET);
        assert_eq!(events.len(), 1, "exactly one Allow event");
        let e = &events[0];
        assert_eq!(
            sorted(e.field_names()),
            sorted([&SHARED_FIELDS[..], &["rule"]].concat())
        );
        assert_eq!(e.fields["task_id"], "\"t-dl-native\"");
        assert_eq!(e.fields["operation"], "\"service.restart\"");
        assert_eq!(e.fields["tier"], "native");
        assert_eq!(e.fields["risk_class"], "mutate");
        assert_eq!(e.fields["argc"], "2");
        assert_eq!(
            e.fields["argv_digest"],
            argv_digest(&["service.restart", "sentinel-unit-7f3a"])
        );
        assert_eq!(
            e.fields["argv_digest"],
            "89b11f9eeb9515e5a439097caf3e50e90b2d44fecdd781e73bef981599516a1d"
        );
        assert_eq!(e.fields["policy_fingerprint"], policy.fingerprint());
        assert!(!all_values(e).contains("sentinel-unit-7f3a"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn template_allow_event_reports_template_tier() {
        let (captured, _guard) = capture();
        let (_dir, dedup) = dedup_in("dl-template");
        let templates = disk_usage_templates();
        let policy = from_toml_str(
            r#"
[[operation]]
name = "disk.usage"
allowed_args = [["*"]]
"#,
        )
        .unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let sentinel = TempFile::new("sentinel-file", b"x");
        let path = canonical_path(&sentinel);
        let task = operation_task("t-dl-template", "disk.usage", &[("path", &path)]);

        dispatch_with_runner(
            &task,
            &policy,
            &templates,
            &dedup,
            counting_runner(calls.clone()),
            None,
        )
        .await;

        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let events = captured.events_with_target(ALLOW_TARGET);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].fields["tier"], "template");
        assert_eq!(events[0].fields["risk_class"], "read");
        assert!(!all_values(&events[0]).contains("sentinel-file"));
    }

    /// The Allow event's digest covers the Operation name and its positional
    /// arguments as Policy evaluated them (`docs/operations/relay-daemon-install.md`),
    /// never the script, and the values never appear in the event. A canonical
    /// path to a regular file resolves to itself, so here that is also what
    /// the Template's shell receives.
    #[tokio::test]
    async fn template_decision_digest_covers_the_policy_evaluated_vector() {
        let (captured, _guard) = capture();
        let (_dir, dedup) = dedup_in("dl-template-digest");
        let templates = disk_usage_templates();
        let policy = from_toml_str(
            r#"
[[operation]]
name = "disk.usage"
allowed_args = [["*"]]
"#,
        )
        .unwrap();
        let argv_seen = Arc::new(std::sync::Mutex::new(None::<Vec<String>>));
        let seen = argv_seen.clone();
        let runner = move |req: ExecRequest| {
            *seen.lock().unwrap() = Some(req.argv.clone());
            std::future::ready(ok_result(&req))
        };
        let sentinel = TempFile::new("sentinel-file", b"x");
        let path = canonical_path(&sentinel);
        let task = operation_task("t-dl-template-digest", "disk.usage", &[("path", &path)]);

        dispatch_with_runner(&task, &policy, &templates, &dedup, runner, None).await;

        let argv = argv_seen.lock().unwrap().clone().expect("runner must run");
        let shell_args: Vec<&str> = argv[4..].iter().map(String::as_str).collect();
        assert_eq!(shell_args, [path.as_str()]);

        let events = captured.events_with_target(ALLOW_TARGET);
        assert_eq!(events.len(), 1);
        let digested: Vec<&str> = std::iter::once("disk.usage").chain(shell_args).collect();
        assert_eq!(events[0].fields["argv_digest"], argv_digest(&digested));
        assert_eq!(events[0].fields["argc"], "2");
        let all = all_values(&events[0]);
        assert!(!all.contains("sentinel-file"));
        assert!(
            !all.contains(&argv[2]),
            "the script never reaches the event"
        );
    }

    /// For an aliased `path` slot the digest covers the spelling Policy
    /// evaluated at the gate, while the shell receives the resolved target the
    /// layer-2 re-check cleared (ADR-0018). The divergence is deliberate: the
    /// Allow event records the decision, not the run.
    #[tokio::test]
    async fn template_decision_digest_covers_the_requested_path_not_the_resolved_one() {
        let (captured, _guard) = capture();
        let (_dir, dedup) = dedup_in("dl-template-alias");
        let templates = disk_usage_templates();
        let policy = from_toml_str(
            r#"
[[operation]]
name = "disk.usage"
allowed_args = [["*"]]
"#,
        )
        .unwrap();
        let argv_seen = Arc::new(std::sync::Mutex::new(None::<Vec<String>>));
        let seen = argv_seen.clone();
        let runner = move |req: ExecRequest| {
            *seen.lock().unwrap() = Some(req.argv.clone());
            std::future::ready(ok_result(&req))
        };
        let sentinel = TempFile::new("sentinel-file", b"x");
        let resolved = canonical_path(&sentinel);
        let requested = format!("/proc/self/root{resolved}");
        let task = operation_task("t-dl-template-alias", "disk.usage", &[("path", &requested)]);

        dispatch_with_runner(&task, &policy, &templates, &dedup, runner, None).await;

        let argv = argv_seen.lock().unwrap().clone().expect("runner must run");
        assert_eq!(argv[4], resolved, "the shell receives the resolved target");

        let events = captured.events_with_target(ALLOW_TARGET);
        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0].fields["argv_digest"],
            argv_digest(&["disk.usage", requested.as_str()])
        );
        assert_ne!(
            events[0].fields["argv_digest"],
            argv_digest(&["disk.usage", resolved.as_str()])
        );
        assert!(!all_values(&events[0]).contains("sentinel-file"));
    }

    #[tokio::test]
    async fn file_read_allow_emits_exactly_one_allow_event() {
        let (captured, _guard) = capture();
        let (_dir, dedup) = dedup_in("dl-file-read");
        let policy = from_toml_str(
            r#"
[[operation]]
name = "file.read"
allowed_args = [["*"]]
"#,
        )
        .unwrap();
        let tmp = TempFile::with_requested_mode("dl-content", b"x", 0o600);
        let path = tmp.path_str();
        let task = operation_task("t-dl-file-read", "file.read", &[(OP_ARG_PATH, &path)]);

        let result = dispatch_with_runner(
            &task,
            &policy,
            TemplateSet::empty_static(),
            &dedup,
            execute,
            None,
        )
        .await;

        assert_eq!(result.outcome, Outcome::Success as i32);
        // The layer-2 re-check calls policy.evaluate again, outside the gate.
        let events = captured.events_with_target(ALLOW_TARGET);
        assert_eq!(events.len(), 1);
        assert!(!all_values(&events[0]).contains(&path));
    }

    #[tokio::test]
    async fn deny_emits_no_allow_event_and_a_deny_event_with_the_shared_fields() {
        let (captured, _guard) = capture();
        let (_dir, dedup) = dedup_in("dl-deny");
        let policy = from_toml_str(
            r#"
[[operation]]
name = "service.restart"
allowed_args = [["nginx"]]
"#,
        )
        .unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let task = operation_task("t-dl-deny", "service.restart", &[(OP_ARG_UNIT, "sshd")]);

        let result = dispatch_with_runner(
            &task,
            &policy,
            TemplateSet::empty_static(),
            &dedup,
            counting_runner(calls.clone()),
            None,
        )
        .await;

        assert_eq!(result.outcome, Outcome::DeniedByPolicy as i32);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(captured.events_with_target(ALLOW_TARGET).is_empty());
        let denies = captured.events_with_target(DENY_TARGET);
        assert_eq!(denies.len(), 1);
        let names = denies[0].field_names();
        for shared in SHARED_FIELDS {
            assert!(names.contains(&shared), "deny event lacks {shared}");
        }
        assert_eq!(denies[0].fields["tier"], "native");
        assert_eq!(denies[0].fields["policy_fingerprint"], policy.fingerprint());
    }

    #[tokio::test]
    async fn non_canonical_template_path_deny_is_logged_at_the_deny_target() {
        let (captured, _guard) = capture();
        let (_dir, dedup) = dedup_in("dl-noncanon");
        let templates = disk_usage_templates();
        let policy = from_toml_str(
            r#"
[[operation]]
name = "disk.usage"
allowed_args = [["*"]]
"#,
        )
        .unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let task = operation_task(
            "t-dl-noncanon",
            "disk.usage",
            &[("path", "/etc/../etc/hosts")],
        );

        let result = dispatch_with_runner(
            &task,
            &policy,
            &templates,
            &dedup,
            counting_runner(calls.clone()),
            None,
        )
        .await;

        assert_eq!(result.outcome, Outcome::DeniedByPolicy as i32);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(captured.events_with_target(ALLOW_TARGET).is_empty());
        let denies = captured.events_with_target(DENY_TARGET);
        assert_eq!(denies.len(), 1);
        assert_eq!(denies[0].fields["tier"], "template");
        assert!(!denies[0].fields.contains_key("rule"), "no rule fired");
    }

    /// `task_id` and the Operation name come off the wire unchecked, and the
    /// journal splits on newlines: a hostile value must not start a forged
    /// decision line, through the production formatting layer.
    #[tokio::test]
    async fn newline_in_task_id_or_operation_cannot_forge_a_decision_line() {
        let (buf, _guard) = crate::test_support::trace_capture::capture_fmt();

        let (_dir, dedup) = dedup_in("dl-inject");
        let policy = from_toml_str(
            r#"
[[operation]]
name = "service.restart"
allowed_args = [["nginx"]]
"#,
        )
        .unwrap();
        let forged = "\nFORGED relay_daemon::allow: policy allowed";
        let calls = Arc::new(AtomicUsize::new(0));

        // Allow, Policy Deny, and an unknown (wire-supplied) Operation name.
        let tasks = [
            operation_task(
                &format!("t-inject-allow{forged}\r{forged}"),
                "service.restart",
                &[(OP_ARG_UNIT, "nginx")],
            ),
            operation_task(
                &format!("t-inject-deny{forged}\r{forged}"),
                "service.restart",
                &[(OP_ARG_UNIT, "sshd")],
            ),
            operation_task("t-inject-op", &format!("no.such.op{forged}\r{forged}"), &[]),
        ];
        for task in &tasks {
            dispatch_with_runner(
                task,
                &policy,
                TemplateSet::empty_static(),
                &dedup,
                counting_runner(calls.clone()),
                None,
            )
            .await;
        }

        let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert!(!text.contains('\r'), "raw CR reached the log: {text:?}");
        for line in text.lines() {
            assert!(
                !line.starts_with("FORGED"),
                "forged text started a line: {line:?}"
            );
        }
        let decision_lines = text
            .lines()
            .filter(|l| l.contains(ALLOW_TARGET) || l.contains(DENY_TARGET))
            .count();
        assert_eq!(
            decision_lines,
            text.lines().count(),
            "every line is a real event: {text:?}"
        );
        assert!(
            decision_lines >= 3,
            "allow and deny events present: {text:?}"
        );
    }

    #[tokio::test]
    async fn dedup_replay_emits_no_second_allow_event() {
        let (captured, _guard) = capture();
        let (_dir, dedup) = dedup_in("dl-dedup");
        let policy = from_toml_str(
            r#"
[[operation]]
name = "service.restart"
allowed_args = [["*"]]
"#,
        )
        .unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let task = operation_task("t-dl-dedup", "service.restart", &[(OP_ARG_UNIT, "nginx")]);

        for _ in 0..2 {
            dispatch_with_runner(
                &task,
                &policy,
                TemplateSet::empty_static(),
                &dedup,
                counting_runner(calls.clone()),
                None,
            )
            .await;
        }

        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(captured.events_with_target(ALLOW_TARGET).len(), 1);
    }

    #[test]
    fn policy_query_emits_no_allow_event() {
        let (captured, _guard) = capture();
        let policy = from_toml_str(
            r#"
[[operation]]
name = "service.restart"
allowed_args = [["*"]]

[raw_exec]
allow = ["^/bin/echo .+$"]
"#,
        )
        .unwrap();
        let op_query = PolicyQuery {
            query_id: "q-op".to_string(),
            action: Some(policy_query::Action::Operation(Operation {
                name: "service.restart".to_string(),
                args: [(OP_ARG_UNIT.to_string(), "nginx".to_string())].into(),
            })),
        };
        let raw_query = PolicyQuery {
            query_id: "q-raw".to_string(),
            action: Some(policy_query::Action::RawExec(crate::gen::RawExec {
                argv: vec!["/bin/echo".to_string(), "hi".to_string()],
            })),
        };

        let ops = evaluate_policy_query(&op_query, &policy, TemplateSet::empty_static());
        let raw = evaluate_policy_query(&raw_query, &policy, TemplateSet::empty_static());

        assert!(ops.allowed && raw.allowed, "both hypotheticals are allowed");
        assert!(captured.events_with_target(ALLOW_TARGET).is_empty());
    }
}

// ---------------------------------------------------------------------------
// The Raw Exec gate (#898): Policy decides in `gate_and_invoke_raw_exec`, not in
// `run_raw_exec`. These tests moved here from the relay-ops runner's own test
// module, with their assertions unchanged, because the gate they exercise moved.
// Only their setup and invoke lines changed: they build a Task and go through
// `dispatch_with_runner` with the real `execute`, instead of calling
// `run_raw_exec` with a Policy.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod raw_exec_gate_tests {
    use super::*;
    use crate::policy::decision_log::{argv_digest, ALLOW_TARGET, DENY_TARGET};
    use crate::policy::from_toml_str;
    use crate::test_support::args as argv;
    use crate::test_support::TempDir;

    /// Same shape as `mod tests`' private `make_task_raw_exec`.
    fn raw_task(task_id: &str, argv: Vec<String>) -> TaskRequest {
        TaskRequest {
            risk_class: 0,
            task_id: task_id.to_string(),
            timeout_seconds: 5,
            action: Some(task_request::Action::RawExec(crate::gen::RawExec { argv })),
        }
    }

    async fn run_raw(task_id: &str, raw_argv: Vec<String>, policy: &Policy) -> TaskResult {
        let state_dir = TempDir::created("raw-gate");
        let dedup = DedupStore::open(state_dir.path()).expect("open dedup");
        dispatch_with_runner(
            &raw_task(task_id, raw_argv),
            policy,
            TemplateSet::empty_static(),
            &dedup,
            execute,
            None,
        )
        .await
    }

    // -----------------------------------------------------------------------
    // 2. Denied command spawns nothing (deny-by-default; no marker file created)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn denied_raw_exec_spawns_nothing() {
        use std::time::{SystemTime, UNIX_EPOCH};

        // Unique marker path so parallel test runs don't collide.
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let marker = std::env::temp_dir().join(format!(
            "relay-raw-exec-test-{}-{}",
            std::process::id(),
            nanos
        ));
        let marker_str = marker.to_string_lossy().into_owned();

        // argv[2] (the shell script) contains whitespace, so the ADR-0019
        // whitespace guard refuses this before any allow pattern runs, and
        // deny-by-default is moot here — no process is spawned either way.
        let policy = from_toml_str(
            r#"
[raw_exec]
allow = ["^/bin/echo .+$"]
"#,
        )
        .expect("policy must parse");

        let cmd = format!("echo x > {marker_str}");
        let result = run_raw("t-deny", argv(&["/bin/sh", "-c", &cmd]), &policy).await;

        assert_eq!(
            result.outcome,
            Outcome::DeniedByPolicy as i32,
            "must be denied by policy"
        );
        assert_eq!(result.exit_code, -1);

        // No process was spawned, so the marker must not exist.
        assert!(
            !marker.exists(),
            "marker file must not exist — no process must have been spawned"
        );

        // Cleanup in case the assertion above fires and the file somehow exists.
        let _ = std::fs::remove_file(&marker);
    }

    // -----------------------------------------------------------------------
    // 2a. A secret-bearing whitespace argument never appears in the Deny
    // reason. `denied_by_policy_result` puts the reason verbatim into
    // `TaskResult.stderr`, and the gate logs the same `reason` string -- the
    // full argv is never logged for exactly this reason (a Raw Exec argument
    // may embed a credential, e.g. a `curl -H "Authorization: ..."` header).
    // The ADR-0019 whitespace-guard reason must uphold that: it names the
    // offending index, never the argument's value.
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn secret_bearing_whitespace_argument_never_appears_in_deny_reason() {
        let policy = from_toml_str(
            r#"
[raw_exec]
allow = ["^/bin/curl .+$"]
"#,
        )
        .expect("policy must parse");

        // argv[2] carries whitespace, so the ADR-0019 guard denies this
        // before any allow pattern is consulted -- no allow pattern needs to
        // "leak" the secret; the guard's own Deny reason must not either.
        let secret = "Authorization: Bearer topsecrettoken";
        let result = run_raw("t-secret", argv(&["/bin/curl", "-H", secret]), &policy).await;

        assert_eq!(
            result.outcome,
            Outcome::DeniedByPolicy as i32,
            "must be denied by the whitespace guard"
        );

        // The Task result's stderr IS the Deny reason (denied_by_policy_result).
        let reason = String::from_utf8_lossy(&result.stderr);
        assert!(
            reason.contains("argv[2]"),
            "the reason must name the offending index; got {reason:?}"
        );
        assert!(
            !reason.contains("topsecrettoken") && !reason.contains(secret),
            "the Deny reason must never quote a caller-controlled argument, which may hold a \
             secret (ADR-0019; AGENTS.md security posture: never log secrets); got {reason:?}"
        );
    }

    // -----------------------------------------------------------------------
    // 3. Deny beats an overlapping allow (deny-beats-allow)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn deny_beats_overlapping_allow() {
        let policy = from_toml_str(
            r#"
[raw_exec]
allow = ["^/bin/echo .+$"]
deny = ["secret"]
"#,
        )
        .expect("policy must parse");

        // Joined argv "/bin/echo secret" matches the allow regex, but the
        // deny pattern "secret" matches the element "secret" — deny wins.
        let result = run_raw(
            "t-deny-beats-allow",
            argv(&["/bin/echo", "secret"]),
            &policy,
        )
        .await;

        assert_eq!(
            result.outcome,
            Outcome::DeniedByPolicy as i32,
            "deny must beat an overlapping allow"
        );
    }

    // -----------------------------------------------------------------------
    // 6. The Node's decision log (#888): Allow carries digest + argc only
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn raw_exec_allow_event_carries_digest_and_argc_only() {
        use crate::test_support::trace_capture::capture;

        let (captured, _guard) = capture();
        // Neither the sentinel nor "/bin/echo" appears in the pattern, because
        // the event logs the matched rule.
        let policy = from_toml_str(
            r#"
[raw_exec]
allow = ["^/bin/ech[o] [a-z0-9-]+$"]
"#,
        )
        .unwrap();

        let result = run_raw(
            "t-raw-log",
            argv(&["/bin/echo", "s3cret-token-91"]),
            &policy,
        )
        .await;
        assert_eq!(result.outcome, Outcome::Success as i32);

        let events = captured.events_with_target(ALLOW_TARGET);
        assert_eq!(events.len(), 1, "exactly one Allow event");
        let e = &events[0];
        let mut names = e.field_names();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "argc",
                "argv_digest",
                "message",
                "operation",
                "policy_fingerprint",
                "risk_class",
                "rule",
                "task_id",
                "tier"
            ]
        );
        assert_eq!(e.fields["argc"], "2");
        assert_eq!(e.fields["operation"], "\"raw_exec\"");
        assert_eq!(e.fields["tier"], "raw_exec");
        assert_eq!(e.fields["risk_class"], "mutate");
        assert_eq!(
            e.fields["argv_digest"],
            argv_digest(&["/bin/echo", "s3cret-token-91"])
        );
        assert_eq!(
            e.fields["argv_digest"],
            "2b36a31b7a7bbef040fac5ff92a17a71d3377ae79814e72c1e1fcc504951872c"
        );
        for value in e.fields.values() {
            assert!(!value.contains("s3cret-token-91"), "argv leaked: {value}");
            assert!(!value.contains("/bin/echo"), "argv[0] leaked: {value}");
        }
    }

    #[tokio::test]
    async fn raw_exec_deny_logs_at_deny_target_with_shared_fields() {
        use crate::test_support::trace_capture::capture;

        let (captured, _guard) = capture();
        let policy = from_toml_str(
            r#"
[raw_exec]
allow = ["^/bin/echo hello$"]
"#,
        )
        .unwrap();

        let result = run_raw("t-raw-deny-log", argv(&["/bin/echo", "nope"]), &policy).await;
        assert_eq!(result.outcome, Outcome::DeniedByPolicy as i32);

        assert!(captured.events_with_target(ALLOW_TARGET).is_empty());
        let denies = captured.events_with_target(DENY_TARGET);
        assert_eq!(denies.len(), 1);
        let e = &denies[0];
        for shared in [
            "task_id",
            "operation",
            "tier",
            "risk_class",
            "argv_digest",
            "argc",
            "policy_fingerprint",
        ] {
            assert!(e.fields.contains_key(shared), "deny event lacks {shared}");
        }
        assert_eq!(e.fields["operation"], "\"raw_exec\"");
        assert_eq!(e.fields["tier"], "raw_exec");
        assert_eq!(e.fields["policy_fingerprint"], policy.fingerprint());
        assert!(
            !e.fields.values().any(|v| v.contains("nope")),
            "no argument value may reach the log"
        );
    }
}

// ---------------------------------------------------------------------------
// Plan and apply agree (#898, ADR-0011): for every generated request, the
// `PolicyQuery` verdict equals what the real apply path decides, and the argv a
// Raw Exec runs is the argv Policy allowed.
//
// Hermetic by fixture. No generated case reaches `execute` or spawns anything:
// Raw Exec, service.restart, pkg.install and the Template all go through the
// recording runner. The only host contact is (i) `file.read`'s one read-only
// `open(2)` of `/nonexistent/relay-plan-apply`, the single path the fixture
// allows, which fails with ENOENT -> `Outcome::Failure` (the layer-2 recheck is
// never reached), (ii) `pkg.install`'s `detect_package_manager()`, three
// read-only `Path::exists` probes; with no package manager it returns Failure
// without calling the runner, and (iii) a `disk.usage` case's layer-2 read-only
// open of its generated path. Plan and apply still agree there: `disk.usage`
// has no deny, so the re-check of a resolved target cannot deny it, and a
// failed open is a Failure, not a denial. No assertion depends on file
// contents, on which package manager the host has, or on whether the runner
// was called for an allowed case.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod plan_apply_proptests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use proptest::prelude::*;

    use super::*;
    use crate::operations::template::{RiskClassDef, SlotDef, SlotType, TemplateDef};
    use crate::policy::{from_toml_str, Pass};

    const POLICY: &str = r#"
[[operation]]
name = "service.restart"
allowed_args = [["nginx", "sshd"]]

[[deny]]
name = "service.restart"
args = [["sshd"]]

[[operation]]
name = "file.read"
allowed_args = [["/nonexistent/relay-plan-apply"]]

[[deny]]
name = "file.read"
args = [["/etc/shadow"]]

[[operation]]
name = "pkg.install"
allowed_args = [["curl"], ["*"]]

[[operation]]
name = "disk.usage"
allowed_args = [["*"]]

[raw_exec]
allow = ["^/bin/echo [a-z]*$", "^/bin/true$"]
deny = ["--force", "^rm$"]
"#;

    fn disk_usage_templates() -> TemplateSet {
        TemplateSet::for_test(&[TemplateDef {
            name: "disk.usage".to_string(),
            risk_class: RiskClassDef::Read,
            body: "df -PT {{path}}".to_string(),
            slots: vec![SlotDef {
                name: "path".to_string(),
                ty: SlotType::Path,
            }],
        }])
    }

    #[derive(Debug, Clone)]
    enum Case {
        Raw(Vec<String>),
        Op(String, HashMap<String, String>),
    }

    fn raw_argv() -> impl Strategy<Value = Vec<String>> {
        let elem = prop_oneof![
            prop::sample::select(vec![
                "/bin/echo",
                "/bin/true",
                "rm",
                "--force",
                "",
                "a b",
                "x\ty"
            ])
            .prop_map(str::to_string),
            "\\PC{0,8}",
        ];
        prop::collection::vec(elem, 0..7)
    }

    fn op_case() -> impl Strategy<Value = Case> {
        let name = prop_oneof![
            prop::sample::select(vec![
                "system.facts",
                "file.read",
                "service.restart",
                "pkg.install",
                "disk.usage",
            ])
            .prop_map(str::to_string),
            "[a-z.]{0,10}",
        ];
        let key =
            prop::sample::select(vec!["unit", "path", "name", "version"]).prop_map(str::to_string);
        let value = prop_oneof![
            prop::sample::select(vec![
                "nginx",
                "sshd",
                "curl",
                "/etc/shadow",
                "/etc/../etc/shadow",
                "//etc/shadow",
                "/nonexistent/relay-plan-apply",
                "/nonexistent/../nonexistent/relay-plan-apply",
            ])
            .prop_map(str::to_string),
            "\\PC{0,8}",
        ];
        (name, prop::collection::hash_map(key, value, 0..4)).prop_map(|(n, a)| Case::Op(n, a))
    }

    fn case() -> impl Strategy<Value = Case> {
        prop_oneof![raw_argv().prop_map(Case::Raw), op_case()]
    }

    fn task_for(case: &Case) -> TaskRequest {
        let action = match case {
            Case::Raw(argv) => task_request::Action::RawExec(RawExec { argv: argv.clone() }),
            Case::Op(name, args) => task_request::Action::Operation(Operation {
                name: name.clone(),
                args: args.clone(),
            }),
        };
        TaskRequest {
            risk_class: 0,
            task_id: "t-plan-apply".to_string(),
            timeout_seconds: 5,
            action: Some(action),
        }
    }

    fn query_for(case: &Case) -> PolicyQuery {
        let action = match case {
            Case::Raw(argv) => policy_query::Action::RawExec(RawExec { argv: argv.clone() }),
            Case::Op(name, args) => policy_query::Action::Operation(Operation {
                name: name.clone(),
                args: args.clone(),
            }),
        };
        PolicyQuery {
            query_id: "q".to_string(),
            action: Some(action),
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        #[test]
        fn plan_and_apply_agree_for_every_generated_request(case in case()) {
            let policy = from_toml_str(POLICY).unwrap();
            let templates = disk_usage_templates();
            let task = task_for(&case);
            let query = query_for(&case);

            let ran: Mutex<Vec<Vec<String>>> = Mutex::new(Vec::new());
            let recording = |req: ExecRequest| {
                ran.lock().unwrap().push(req.argv.clone());
                std::future::ready(TaskResult {
                    policy_rule: None,
                    task_id: req.task_id,
                    outcome: Outcome::Success as i32,
                    exit_code: 0,
                    stdout: vec![],
                    stderr: vec![],
                    truncated: false,
                    duration_millis: 0,
                })
            };

            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let result = runtime.block_on(evaluate_and_execute(
                &task,
                Duration::from_secs(5),
                &policy,
                &templates,
                recording,
                None,
            ));
            let verdict = evaluate_policy_query(&query, &policy, &templates);

            let outcome = result.outcome;
            let unsupported = outcome == Outcome::Unsupported as i32;
            let denied = outcome == Outcome::DeniedByPolicy as i32;
            prop_assert_eq!(verdict.unsupported, unsupported);
            prop_assert_eq!(verdict.allowed, !unsupported && !denied);

            if denied {
                prop_assert_eq!(
                    &verdict.deciding_rule,
                    &String::from_utf8(result.stderr.clone()).unwrap()
                );
                prop_assert!(ran.lock().unwrap().is_empty(), "a denied Task spawned something");
            }

            match decide_query(query.action.as_ref(), &policy, &templates) {
                QueryDecision::Unsupported => prop_assert!(unsupported),
                QueryDecision::NoAction => prop_assert!(false, "a generated query has an action"),
                QueryDecision::Decided(e) => {
                    prop_assert!(!unsupported);
                    prop_assert_eq!(e.pass == Pass::Allow, verdict.allowed);
                    if let Case::Raw(argv) = &case {
                        prop_assert_eq!(e.raw_exec_permit.is_some(), verdict.allowed);
                        // The argv that ran is the argv Policy allowed.
                        if verdict.allowed {
                            let ran = ran.lock().unwrap();
                            prop_assert!(ran.len() <= 1);
                            if let Some(first) = ran.first() {
                                prop_assert_eq!(first, argv);
                            }
                        }
                    }
                }
            }
        }
    }
}
