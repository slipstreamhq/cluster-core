//! Pure `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` Wing-Gong per-key
//! register linearizability checker and cluster safety invariant oracle.
//!
//! Designed so deterministic simulation tests ([`crate::partitioned::SimAppCluster`]),
//! live Tokio / Linux `io_uring` chaos harnesses, and bare-metal QEMU Jepsen
//! runners can verify strong consistency, monotonic reads, zero lost
//! acknowledged writes, and zero split-brain dual writers with the exact same
//! formal oracle.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::String,
    vec,
    vec::Vec,
};
use core::fmt;

/// Logical key-value register operation recorded during a chaos run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KvOpKind {
    /// Atomic register write (`PUT /kv/<key>`).
    Put {
        /// Logical routing key.
        key: String,
        /// Value bytes written.
        value: Vec<u8>,
    },
    /// Atomic register read (`GET /kv/<key>`).
    Get {
        /// Logical routing key.
        key: String,
    },
    /// Atomic compare-and-swap (`PUT /kv/<key>?cas=<expected>`).
    Cas {
        /// Logical routing key.
        key: String,
        /// Expected current register value (`None` = key must be absent).
        expected: Option<Vec<u8>>,
        /// Replacement value written iff current state equals `expected`.
        new_value: Vec<u8>,
    },
}

impl KvOpKind {
    /// Returns the logical key targeted by this operation.
    #[must_use]
    pub fn key(&self) -> &str {
        match self {
            Self::Put { key, .. } | Self::Get { key } | Self::Cas { key, .. } => key,
        }
    }
}

/// Observed client outcome of one [`KvOpKind`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KvOutcome {
    /// Write completed with `200 OK` (MUST linearize inside `[invoke_ns, complete_ns]`).
    PutOk,
    /// Read completed with `200 OK` (`Some(bytes)`) or `404 Not Found` (`None`).
    GetOk(Option<Vec<u8>>),
    /// Atomic CAS succeeded (`200 OK`): state equaled `expected` and became `new_value`.
    CasOk,
    /// Atomic CAS observed mismatch (`412 Precondition Failed`): state did NOT equal `expected`.
    CasFailed,
    /// Operation was cleanly rejected (`503 quorum_lost`, `503 hydrating`, `409 not_owner`)
    /// without mutating state.
    Rejected,
    /// Operation ended indeterminately (e.g. client timeout or connection reset
    /// during a crash/partition): a `Put` or `Cas` MAY or MAY NOT have taken effect.
    Indeterminate,
}

/// One timestamped client operation invocation/completion record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KvOp {
    /// Unique monotonic client operation ID.
    pub id: u64,
    /// Cluster node ID that received the request.
    pub node_id: u32,
    /// Global logical timestamp (ns) when the client invoked the operation.
    pub invoke_ns: u64,
    /// Global logical timestamp (ns) when the client observed completion (`>= invoke_ns`).
    pub complete_ns: u64,
    /// Register operation kind.
    pub kind: KvOpKind,
    /// Observed client outcome.
    pub outcome: KvOutcome,
}

/// Violation reported by [`LinearizabilityHistory::check`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinearizabilityError {
    /// Register key whose history failed linearizability.
    pub key: String,
    /// Total non-rejected operations evaluated for `key`.
    pub op_count: usize,
    /// Human-readable diagnostic summary.
    pub detail: String,
}

impl fmt::Display for LinearizabilityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "linearizability violation on key {:?} ({} ops): {}",
            self.key, self.op_count, self.detail
        )
    }
}

impl core::error::Error for LinearizabilityError {}

/// Safety invariant violation detected across live cluster nodes at a tick.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClusterSafetyViolation {
    /// Short invariant identifier (`"election-safety"`, `"dual-writer"`, `"epoch-regression"`, etc.).
    pub invariant: &'static str,
    /// Human-readable diagnostic detail.
    pub detail: String,
}

impl fmt::Display for ClusterSafetyViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "safety violation [{}]: {}", self.invariant, self.detail)
    }
}

impl core::error::Error for ClusterSafetyViolation {}

/// Append-only history of timestamped client operations for Wing-Gong
/// linearizability checking.
#[derive(Clone, Debug, Default)]
pub struct LinearizabilityHistory {
    ops: Vec<KvOp>,
    next_id: u64,
}

impl LinearizabilityHistory {
    /// Creates an empty history.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ops: Vec::new(),
            next_id: 1,
        }
    }

    /// Appends one completed operation to the history and returns its assigned ID.
    pub fn record(
        &mut self,
        node_id: u32,
        invoke_ns: u64,
        complete_ns: u64,
        kind: KvOpKind,
        outcome: KvOutcome,
    ) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.ops.push(KvOp {
            id,
            node_id,
            invoke_ns,
            complete_ns: complete_ns.max(invoke_ns),
            kind,
            outcome,
        });
        id
    }

    /// Borrows all recorded operations.
    #[inline]
    #[must_use]
    pub fn ops(&self) -> &[KvOp] {
        &self.ops
    }

    /// Counts operations with [`KvOutcome::PutOk`].
    #[must_use]
    pub fn ok_puts(&self) -> usize {
        self.ops
            .iter()
            .filter(|op| matches!(op.outcome, KvOutcome::PutOk))
            .count()
    }

    /// Counts operations with [`KvOutcome::GetOk`].
    #[must_use]
    pub fn ok_gets(&self) -> usize {
        self.ops
            .iter()
            .filter(|op| matches!(op.outcome, KvOutcome::GetOk(_)))
            .count()
    }

    /// Counts operations with [`KvOutcome::CasOk`].
    #[must_use]
    pub fn ok_cas(&self) -> usize {
        self.ops
            .iter()
            .filter(|op| matches!(op.outcome, KvOutcome::CasOk))
            .count()
    }

    /// Counts operations with [`KvOutcome::CasFailed`].
    #[must_use]
    pub fn failed_cas(&self) -> usize {
        self.ops
            .iter()
            .filter(|op| matches!(op.outcome, KvOutcome::CasFailed))
            .count()
    }

    /// Counts operations rejected fail-closed (`503` / `409`).
    #[must_use]
    pub fn rejected_ops(&self) -> usize {
        self.ops
            .iter()
            .filter(|op| matches!(op.outcome, KvOutcome::Rejected))
            .count()
    }

    /// Verifies exact per-key atomic register linearizability across every key
    /// in the history.
    ///
    /// - Every `PutOk` MUST take effect at some linearization point in
    ///   `[invoke_ns, complete_ns]`.
    /// - Every `GetOk(val)` MUST observe the exact state of the register at
    ///   some linearization point in `[invoke_ns, complete_ns]`.
    /// - `Indeterminate` writes MAY be linearized (at most once) or omitted.
    /// - `Rejected` ops and `Indeterminate` reads are excluded from the
    ///   register state transitions.
    pub fn check(&self) -> Result<(), LinearizabilityError> {
        let mut by_key: BTreeMap<&str, Vec<&KvOp>> = BTreeMap::new();
        for op in &self.ops {
            match (&op.kind, &op.outcome) {
                (_, KvOutcome::Rejected) => continue,
                (KvOpKind::Get { .. }, KvOutcome::Indeterminate) => continue,
                _ => by_key.entry(op.kind.key()).or_default().push(op),
            }
        }
        for (key, mut key_ops) in by_key {
            key_ops.sort_by_key(|op| (op.complete_ns, op.invoke_ns, op.id));
            check_single_key_linearizability(key, &key_ops)?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RegEventKind {
    Put,
    IndeterminatePut,
    Get,
    CasOk,
    CasFailed,
    IndeterminateCas,
}

impl RegEventKind {
    #[inline]
    const fn is_optional(self) -> bool {
        matches!(self, Self::IndeterminatePut | Self::IndeterminateCas)
    }
}

struct RegOp<'a> {
    id: u64,
    invoke_ns: u64,
    complete_ns: u64,
    kind: RegEventKind,
    /// Encoded value ID (`0` = `None` / absent, `1..` = interned byte slice).
    val_id: u32,
    /// Encoded expected value ID for CAS operations (`0` = `None` / absent).
    expected_id: u32,
    raw: &'a KvOp,
}

fn check_single_key_linearizability<'a>(
    key: &str,
    ops: &[&'a KvOp],
) -> Result<(), LinearizabilityError> {
    if ops.is_empty() {
        return Ok(());
    }

    // Intern unique byte values as compact `u32` IDs (`0` == None).
    let mut dict: BTreeMap<&'a [u8], u32> = BTreeMap::new();
    let mut next_val: u32 = 1;
    let mut intern = |bytes: &'a [u8]| -> u32 {
        if let Some(&id) = dict.get(bytes) {
            id
        } else {
            let id = next_val;
            next_val = next_val.saturating_add(1);
            dict.insert(bytes, id);
            id
        }
    };

    let mut reg_ops: Vec<RegOp<'_>> = Vec::with_capacity(ops.len());
    for &op in ops {
        match (&op.kind, &op.outcome) {
            (KvOpKind::Put { value, .. }, KvOutcome::PutOk) => {
                let vid = intern(value.as_slice());
                reg_ops.push(RegOp {
                    id: op.id,
                    invoke_ns: op.invoke_ns,
                    complete_ns: op.complete_ns,
                    kind: RegEventKind::Put,
                    val_id: vid,
                    expected_id: 0,
                    raw: op,
                });
            }
            (KvOpKind::Put { value, .. }, KvOutcome::Indeterminate) => {
                let vid = intern(value.as_slice());
                reg_ops.push(RegOp {
                    id: op.id,
                    invoke_ns: op.invoke_ns,
                    complete_ns: op.complete_ns,
                    kind: RegEventKind::IndeterminatePut,
                    val_id: vid,
                    expected_id: 0,
                    raw: op,
                });
            }
            (KvOpKind::Get { .. }, KvOutcome::GetOk(opt)) => {
                let vid = match opt {
                    Some(b) => intern(b.as_slice()),
                    None => 0,
                };
                reg_ops.push(RegOp {
                    id: op.id,
                    invoke_ns: op.invoke_ns,
                    complete_ns: op.complete_ns,
                    kind: RegEventKind::Get,
                    val_id: vid,
                    expected_id: 0,
                    raw: op,
                });
            }
            (
                KvOpKind::Cas {
                    expected,
                    new_value,
                    ..
                },
                KvOutcome::CasOk,
            ) => {
                let exp_id = match expected {
                    Some(b) => intern(b.as_slice()),
                    None => 0,
                };
                let vid = intern(new_value.as_slice());
                reg_ops.push(RegOp {
                    id: op.id,
                    invoke_ns: op.invoke_ns,
                    complete_ns: op.complete_ns,
                    kind: RegEventKind::CasOk,
                    val_id: vid,
                    expected_id: exp_id,
                    raw: op,
                });
            }
            (KvOpKind::Cas { expected, .. }, KvOutcome::CasFailed) => {
                let exp_id = match expected {
                    Some(b) => intern(b.as_slice()),
                    None => 0,
                };
                reg_ops.push(RegOp {
                    id: op.id,
                    invoke_ns: op.invoke_ns,
                    complete_ns: op.complete_ns,
                    kind: RegEventKind::CasFailed,
                    val_id: 0,
                    expected_id: exp_id,
                    raw: op,
                });
            }
            (
                KvOpKind::Cas {
                    expected,
                    new_value,
                    ..
                },
                KvOutcome::Indeterminate,
            ) => {
                let exp_id = match expected {
                    Some(b) => intern(b.as_slice()),
                    None => 0,
                };
                let vid = intern(new_value.as_slice());
                reg_ops.push(RegOp {
                    id: op.id,
                    invoke_ns: op.invoke_ns,
                    complete_ns: op.complete_ns,
                    kind: RegEventKind::IndeterminateCas,
                    val_id: vid,
                    expected_id: exp_id,
                    raw: op,
                });
            }
            _ => {}
        }
    }

    if reg_ops.is_empty() {
        return Ok(());
    }

    // Fast path: if all operations are strictly non-overlapping (`prev.complete_ns <= next.invoke_ns`
    // and no indeterminate mutations), verify directly in O(N) time.
    let strictly_sequential = reg_ops.windows(2).all(|w| w[0].complete_ns <= w[1].invoke_ns)
        && reg_ops.iter().all(|o| !o.kind.is_optional());
    if strictly_sequential {
        let mut state: u32 = 0;
        for op in &reg_ops {
            match op.kind {
                RegEventKind::Put => state = op.val_id,
                RegEventKind::Get => {
                    if op.val_id != state {
                        return Err(LinearizabilityError {
                            key: String::from(key),
                            op_count: reg_ops.len(),
                            detail: format!(
                                "sequential GET op#{} on node-{} at [{}, {}] observed {:?} instead of expected state",
                                op.id,
                                op.raw.node_id,
                                op.invoke_ns,
                                op.complete_ns,
                                op.raw.outcome
                            ),
                        });
                    }
                }
                RegEventKind::CasOk => {
                    if op.expected_id != state {
                        return Err(LinearizabilityError {
                            key: String::from(key),
                            op_count: reg_ops.len(),
                            detail: format!(
                                "sequential CAS-OK op#{} on node-{} at [{}, {}] expected state {} but current state is {}",
                                op.id,
                                op.raw.node_id,
                                op.invoke_ns,
                                op.complete_ns,
                                op.expected_id,
                                state
                            ),
                        });
                    }
                    state = op.val_id;
                }
                RegEventKind::CasFailed => {
                    if op.expected_id == state {
                        return Err(LinearizabilityError {
                            key: String::from(key),
                            op_count: reg_ops.len(),
                            detail: format!(
                                "sequential CAS-FAILED op#{} on node-{} at [{}, {}] spuriously failed when state equaled expected {}",
                                op.id, op.raw.node_id, op.invoke_ns, op.complete_ns, state
                            ),
                        });
                    }
                }
                RegEventKind::IndeterminatePut | RegEventKind::IndeterminateCas => {}
            }
        }
        return Ok(());
    }

    // General Wing-Gong / Lowe segment-decomposed backtracking search.
    // Split into independent time segments wherever all active ops completed
    // before the next invocation starts, carrying forward the set of reachable
    // register values across segment boundaries!
    let mut seg_start = 0usize;
    let mut reachable_states: BTreeSet<u32> = BTreeSet::new();
    reachable_states.insert(0);

    // Sort by invoke_ns to identify zero-overlap segment cut points cleanly.
    reg_ops.sort_by_key(|o| (o.invoke_ns, o.complete_ns, o.id));
    while seg_start < reg_ops.len() {
        let mut max_complete = reg_ops[seg_start].complete_ns;
        let mut seg_end = seg_start + 1;
        while seg_end < reg_ops.len() && reg_ops[seg_end].invoke_ns <= max_complete {
            max_complete = max_complete.max(reg_ops[seg_end].complete_ns);
            seg_end += 1;
        }
        let seg = &reg_ops[seg_start..seg_end];
        let mut next_reachable = BTreeSet::new();
        for &init_val in &reachable_states {
            collect_segment_end_states(seg, init_val, &mut next_reachable);
        }
        if next_reachable.is_empty() {
            let summary: Vec<String> = seg
                .iter()
                .take(8)
                .map(|o| {
                    format!(
                        "#{}({:?}@node-{},[{}..{}],{:?})",
                        o.id, o.kind, o.raw.node_id, o.invoke_ns, o.complete_ns, o.raw.outcome
                    )
                })
                .collect();
            return Err(LinearizabilityError {
                key: String::from(key),
                op_count: reg_ops.len(),
                detail: format!(
                    "no valid linearization for concurrent segment of {} ops (reachable_in={:?}): {}",
                    seg.len(),
                    reachable_states,
                    summary.join(", ")
                ),
            });
        }
        reachable_states = next_reachable;
        seg_start = seg_end;
    }

    Ok(())
}

/// Memoized Wing-Gong backtracking over one overlapping segment `seg`.
/// Finds all valid end register values reachable from `init_val`.
fn collect_segment_end_states(seg: &[RegOp<'_>], init_val: u32, out_end_states: &mut BTreeSet<u32>) {
    let n = seg.len();
    // Precompute strict happens-before bitsets (`must_precede[j]` has bit `i`
    // iff `seg[i].complete_ns < seg[j].invoke_ns`).
    // Use dynamic `Vec<u64>` words so segments > 64 ops still work seamlessly!
    let words = n.div_ceil(64).max(1);
    let mut must_precede: Vec<Vec<u64>> = vec![vec![0u64; words]; n];
    // `cannot_follow[i]` has bit `k` set iff `seg[i].complete_ns < seg[k].invoke_ns`
    // (i.e., if `k` is already linearized in `done`, `i` cannot be linearized after `k`).
    let mut cannot_follow: Vec<Vec<u64>> = vec![vec![0u64; words]; n];
    for j in 0..n {
        for i in 0..n {
            if i != j && seg[i].complete_ns < seg[j].invoke_ns {
                must_precede[j][i / 64] |= 1u64 << (i % 64);
                cannot_follow[i][j / 64] |= 1u64 << (j % 64);
            }
        }
    }

    let mut mandatory_mask = vec![0u64; words];
    for (i, op) in seg.iter().enumerate() {
        if !op.kind.is_optional() {
            mandatory_mask[i / 64] |= 1u64 << (i % 64);
        }
    }

    let mut visited: BTreeSet<(Vec<u64>, u32)> = BTreeSet::new();
    let mut stack: Vec<(Vec<u64>, u32)> = Vec::new();
    let init_done = vec![0u64; words];
    visited.insert((init_done.clone(), init_val));
    stack.push((init_done, init_val));

    // Guard against pathological adversarial concurrency explosions while
    // remaining exact for realistic concurrent segments.
    const MAX_SEARCH_STATES: usize = 50_000;

    while let Some((done, cur_val)) = stack.pop() {
        // Check if every mandatory operation has been linearized.
        // Do NOT stop early: remaining overlapping optional writes may still
        // linearize after the final mandatory op and reach additional end states.
        let all_mandatory_done = done
            .iter()
            .zip(mandatory_mask.iter())
            .all(|(&d, &m)| (d & m) == m);
        if all_mandatory_done {
            out_end_states.insert(cur_val);
        }
        if visited.len() >= MAX_SEARCH_STATES {
            break;
        }

        // Wing-Gong minimal-completion pruning: find the earliest `complete_ns`
        // among remaining mandatory operations. Any valid next step must have
        // `invoke_ns <= min_mandatory_complete`.
        let mut min_complete = u64::MAX;
        for (i, op) in seg.iter().enumerate() {
            if !op.kind.is_optional()
                && (done[i / 64] & (1u64 << (i % 64))) == 0
                && op.complete_ns < min_complete
            {
                min_complete = op.complete_ns;
            }
        }

        for (i, op) in seg.iter().enumerate() {
            if (done[i / 64] & (1u64 << (i % 64))) != 0 {
                continue;
            }
            if op.invoke_ns > min_complete {
                continue;
            }
            // Never linearize `i` after an already-linearized op `k` that started
            // strictly after `i` completed.
            let violates_past = cannot_follow[i]
                .iter()
                .zip(done.iter())
                .any(|(&cf, &d)| (cf & d) != 0);
            if violates_past {
                continue;
            }
            // All mandatory predecessors of `i` must already be linearized.
            let preds_satisfied = must_precede[i]
                .iter()
                .zip(mandatory_mask.iter())
                .zip(done.iter())
                .all(|((&p, &m), &d)| {
                    let req = p & m;
                    (d & req) == req
                });
            if !preds_satisfied {
                continue;
            }

            let next_val = match op.kind {
                RegEventKind::Put | RegEventKind::IndeterminatePut => op.val_id,
                RegEventKind::Get => {
                    if op.val_id != cur_val {
                        continue;
                    }
                    cur_val
                }
                RegEventKind::CasOk | RegEventKind::IndeterminateCas => {
                    if op.expected_id != cur_val {
                        continue;
                    }
                    op.val_id
                }
                RegEventKind::CasFailed => {
                    if op.expected_id == cur_val {
                        continue;
                    }
                    cur_val
                }
            };

            let mut next_done = done.clone();
            next_done[i / 64] |= 1u64 << (i % 64);
            // Once an indeterminate op's completion window is strictly passed by
            // a linearized op, we leave its bit unset so it stays omitted.
            let key = (next_done, next_val);
            if visited.insert(key.clone()) {
                stack.push(key);
            }
        }
    }
}

/// Logical Jepsen set-append operation (`POST /append/<key>` and `GET /kv/<key>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SetOpKind {
    /// Append unique `element` to the durable set stored at `key`.
    Append {
        /// Logical routing key.
        key: String,
        /// Unique element token appended.
        element: String,
    },
    /// Read all elements currently present in the set stored at `key`.
    Read {
        /// Logical routing key.
        key: String,
    },
}

impl SetOpKind {
    /// Returns the logical key targeted by this operation.
    #[must_use]
    pub fn key(&self) -> &str {
        match self {
            Self::Append { key, .. } | Self::Read { key } => key,
        }
    }
}

/// Observed client outcome of one [`SetOpKind`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SetOutcome {
    /// Element append acknowledged (`200 OK`).
    AppendOk,
    /// Full set read returned `elements` (`200 OK`, or empty vec on `404`).
    ReadOk(Vec<String>),
    /// Operation was cleanly rejected (`503` / `409`) without mutating state.
    Rejected,
    /// Indeterminate outcome (timeout / network drop): an append MAY or MAY NOT have succeeded.
    Indeterminate,
}

/// One timestamped Jepsen set-append operation record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetOp {
    /// Unique monotonic operation ID.
    pub id: u64,
    /// Cluster node ID that received the request.
    pub node_id: u32,
    /// Global logical timestamp (ns) when invoked.
    pub invoke_ns: u64,
    /// Global logical timestamp (ns) when completed (`>= invoke_ns`).
    pub complete_ns: u64,
    /// Set operation kind.
    pub kind: SetOpKind,
    /// Observed client outcome.
    pub outcome: SetOutcome,
}

/// Jepsen Set-Append / monotonic read-your-writes history checker.
///
/// Verifies three classic Kyle Kingsbury invariants across partitions,
/// failovers, pauses, and S3/WAL recoveries:
/// 1. **Zero phantom elements:** no read ever observes an element that was
///    never attempted (or was cleanly `Rejected`).
/// 2. **Zero lost acknowledged writes:** every `AppendOk(e)` MUST appear in
///    every `ReadOk` invoked strictly after `AppendOk` completed.
/// 3. **Monotonic visibility (no disappearing elements / rollback):** once any
///    element `e` (including an `Indeterminate` append) appears in a `ReadOk`
///    completing at `t1`, `e` MUST appear in every `ReadOk` invoked at
///    `t2 > t1`.
#[derive(Clone, Debug, Default)]
pub struct SetHistory {
    ops: Vec<SetOp>,
    next_id: u64,
}

impl SetHistory {
    /// Creates an empty set history.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ops: Vec::new(),
            next_id: 1,
        }
    }

    /// Appends one completed set operation to the history and returns its ID.
    pub fn record(
        &mut self,
        node_id: u32,
        invoke_ns: u64,
        complete_ns: u64,
        kind: SetOpKind,
        outcome: SetOutcome,
    ) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.ops.push(SetOp {
            id,
            node_id,
            invoke_ns,
            complete_ns: complete_ns.max(invoke_ns),
            kind,
            outcome,
        });
        id
    }

    /// Borrows all recorded set operations.
    #[inline]
    #[must_use]
    pub fn ops(&self) -> &[SetOp] {
        &self.ops
    }

    /// Counts acknowledged appends (`SetOutcome::AppendOk`).
    #[must_use]
    pub fn ok_appends(&self) -> usize {
        self.ops
            .iter()
            .filter(|op| matches!(op.outcome, SetOutcome::AppendOk))
            .count()
    }

    /// Counts completed reads (`SetOutcome::ReadOk`).
    #[must_use]
    pub fn ok_reads(&self) -> usize {
        self.ops
            .iter()
            .filter(|op| matches!(op.outcome, SetOutcome::ReadOk(_)))
            .count()
    }

    /// Verifies zero phantom elements, zero lost acknowledged appends, and
    /// strict real-time monotonicity across every key in the history.
    pub fn check(&self) -> Result<(), LinearizabilityError> {
        let mut by_key: BTreeMap<&str, Vec<&SetOp>> = BTreeMap::new();
        for op in &self.ops {
            by_key.entry(op.kind.key()).or_default().push(op);
        }

        for (key, ops) in by_key {
            let mut attempted: BTreeSet<&str> = BTreeSet::new();
            let mut acked: Vec<(&str, &SetOp)> = Vec::new();
            let mut reads: Vec<(&SetOp, BTreeSet<&str>)> = Vec::new();

            for &op in &ops {
                match (&op.kind, &op.outcome) {
                    (SetOpKind::Append { element, .. }, SetOutcome::AppendOk) => {
                        attempted.insert(element.as_str());
                        acked.push((element.as_str(), op));
                    }
                    (SetOpKind::Append { element, .. }, SetOutcome::Indeterminate) => {
                        attempted.insert(element.as_str());
                    }
                    (SetOpKind::Read { .. }, SetOutcome::ReadOk(elems)) => {
                        let mut set = BTreeSet::new();
                        for e in elems {
                            if !attempted.contains(e.as_str()) {
                                return Err(LinearizabilityError {
                                    key: String::from(key),
                                    op_count: ops.len(),
                                    detail: format!(
                                        "phantom element {:?} observed by READ op#{} on node-{} at [{}, {}]",
                                        e, op.id, op.node_id, op.invoke_ns, op.complete_ns
                                    ),
                                });
                            }
                            set.insert(e.as_str());
                        }
                        reads.push((op, set));
                    }
                    _ => {}
                }
            }

            // 1. Every acknowledged append MUST appear in every read invoked strictly after it.
            for (elem, app_op) in &acked {
                for (rd_op, rd_set) in &reads {
                    if app_op.complete_ns < rd_op.invoke_ns && !rd_set.contains(elem) {
                        return Err(LinearizabilityError {
                            key: String::from(key),
                            op_count: ops.len(),
                            detail: format!(
                                "lost acknowledged append {:?} (op#{} on node-{} completed at {}) missing from READ op#{} on node-{} invoked at {}",
                                elem,
                                app_op.id,
                                app_op.node_id,
                                app_op.complete_ns,
                                rd_op.id,
                                rd_op.node_id,
                                rd_op.invoke_ns
                            ),
                        });
                    }
                }
            }

            // 2. Monotonicity: once an element appears in read r1, it MUST appear in every read r2 invoked after r1 completed.
            for (r1, set1) in &reads {
                for (r2, set2) in &reads {
                    if r1.complete_ns < r2.invoke_ns {
                        for &elem in set1 {
                            if !set2.contains(elem) {
                                return Err(LinearizabilityError {
                                    key: String::from(key),
                                    op_count: ops.len(),
                                    detail: format!(
                                        "element {:?} disappeared (rollback): observed by READ op#{} (node-{}, completed {}) but missing from later READ op#{} (node-{}, invoked {})",
                                        elem,
                                        r1.id,
                                        r1.node_id,
                                        r1.complete_ns,
                                        r2.id,
                                        r2.node_id,
                                        r2.invoke_ns
                                    ),
                                });
                            }
                        }
                    }
                }
            }
        }

        Ok(())
    }
}
