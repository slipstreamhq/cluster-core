//! Pure `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` Wing-Gong per-key
//! register linearizability checker and cluster safety invariant oracle.
//!
//! Re-exported from the standalone Tier 0 [`dst_sim::oracle`] engine so
//! deterministic simulation tests ([`crate::partitioned::SimAppCluster`]),
//! live Tokio / Linux `io_uring` chaos harnesses, and bare-metal QEMU Jepsen
//! runners all share the exact same formal oracle.

pub use dst_sim::oracle::{
    ClusterSafetyViolation, KvOp, KvOpKind, KvOutcome, LinearizabilityError,
    LinearizabilityHistory, SetHistory, SetOp, SetOpKind, SetOutcome,
};
