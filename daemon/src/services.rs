//! The daemon's per-process shared services, bundled as one value.

use std::sync::Arc;

use crate::dedup::DedupStore;
use crate::policy::Policy;
use crate::scheduler::Scheduler;
use crate::templates::TemplateSet;

/// The objects every Task on this Node shares: the live Policy, the loaded
/// Template Operations, the dedup store and the concurrency scheduler.
///
/// Constructed once per process, in `main`, and never rebuilt on a reconnect:
/// `dedup` carries at-most-once across a redelivery (invariant 4), `scheduler`
/// keeps the mutate lane serial across connections, and `policy` and `templates`
/// are locally rooted (invariant 2), so their `Hello` fingerprints are stable.
/// Plumbing only: the dedup → schedule → Policy → execute ordering is `dispatch`'s.
pub struct Services {
    /// The live Policy (ADR-0002/0011).
    pub policy: Policy,
    /// This Node's Template Operations (ADR-0021).
    pub templates: TemplateSet,
    /// The at-most-once task_id store (ADR-0004).
    pub dedup: DedupStore,
    /// The per-risk-class concurrency gates (ADR-0012). An `Arc` because that
    /// is the shape [`Scheduler::new`] hands out.
    pub scheduler: Arc<Scheduler>,
}
