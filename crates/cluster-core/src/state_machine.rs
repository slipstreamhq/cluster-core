//! Unified [`raft_fsm::StateMachine`] adapter ([`TopologyRaftSm`]) over
//! [`tablet_topology::TopologyStateMachine<u32>`] with non-voting learner
//! tracking for zero-downtime dynamic node join.

use alloc::{collections::BTreeSet, vec, vec::Vec};

use raft_fsm::StateMachine;
use tablet_topology::{
    RouteEpoch, TabletTable, TopologyCommand, TopologyEffect, TopologySnapshot,
    TopologyStateMachine,
};

/// Replicated Raft state machine owning cluster node registration, monotonic
/// quarantine, and two-phase lease-fenced virtual-tablet ownership.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TopologyRaftSm {
    inner: TopologyStateMachine<u32>,
    learners: BTreeSet<u32>,
}

impl TopologyRaftSm {
    /// Initializes a deterministic round-robin topology across `initial_nodes`.
    #[must_use]
    pub fn new(num_tablets: usize, initial_nodes: &[(u32, u16)]) -> Self {
        let nodes: Vec<(u32, u16)> = if initial_nodes.is_empty() {
            vec![(1, 1)]
        } else {
            initial_nodes.to_vec()
        };
        let table = TabletTable::round_robin(num_tablets.max(1), &nodes, RouteEpoch(1));
        Self {
            inner: TopologyStateMachine::new(table, &nodes),
            learners: BTreeSet::new(),
        }
    }

    /// Wraps an already-constructed [`TopologyStateMachine<u32>`].
    #[must_use]
    pub const fn from_state_machine(inner: TopologyStateMachine<u32>) -> Self {
        Self {
            inner,
            learners: BTreeSet::new(),
        }
    }

    /// Borrows the underlying [`TopologyStateMachine<u32>`].
    #[inline]
    #[must_use]
    pub const fn topology(&self) -> &TopologyStateMachine<u32> {
        &self.inner
    }

    /// Registers a newly discovered peer as a non-voting Raft learner so the
    /// leader streams `InstallSnapshot` + `AppendEntries` to catch it up before
    /// promoting it via `propose_add_voter`.
    pub fn add_learner(&mut self, node_id: u32) {
        self.learners.insert(node_id);
    }

    /// Removes `node_id` from the non-voting learner set (for example after voter promotion).
    pub fn remove_learner(&mut self, node_id: u32) {
        self.learners.remove(&node_id);
    }

    /// Returns `true` if `node_id` is currently tracked as a non-voting learner.
    #[inline]
    #[must_use]
    pub fn is_learner(&self, node_id: u32) -> bool {
        self.learners.contains(&node_id)
    }

    /// Returns all currently tracked non-voting learner node IDs.
    #[must_use]
    pub fn learners(&self) -> Vec<u32> {
        self.learners.iter().copied().collect()
    }
}

impl StateMachine<u32> for TopologyRaftSm {
    type Command = TopologyCommand<u32>;
    type Effect = TopologyEffect<u32>;
    type Snapshot = TopologySnapshot<u32>;

    fn apply(&mut self, command: &Self::Command) -> Vec<Self::Effect> {
        self.inner.apply(command)
    }

    fn snapshot(&self) -> Self::Snapshot {
        self.inner.to_snapshot()
    }

    fn restore(&mut self, snapshot: &Self::Snapshot) {
        self.inner = TopologyStateMachine::from_snapshot(snapshot);
    }

    fn replication_peers(&self) -> Vec<u32> {
        self.learners.iter().copied().collect()
    }
}
