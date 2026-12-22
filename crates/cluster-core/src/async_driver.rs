//! Shared `#![no_std]` asynchronous driver ([`ControlPlaneDriver`]) bridging
//! the sans-IO [`ClusterControlPlane`] onto any [`ControlTransport`] and
//! [`RaftStatePersistence`] implementation.
//!
//! Preserves the strict Raft durability invariant: every `PersistRaftState`
//! action is `.await`ed and durably committed BEFORE any subsequent
//! `SendControl(Raft)` envelope in the same action batch is transmitted.

use alloc::{sync::Arc, vec::Vec};
use core::fmt;

use spin::RwLock;
use tablet_topology::{NodeId, TabletTable};

use crate::{
    control::{ClusterControlPlane, ControlAction},
    handoff::{RaftStatePersistence, TabletLifecycleAction},
    policy::PolicyViolation,
    transport::{ControlTransport, InboundControl, TransportError},
};

/// Shared lock-free-friendly handle exposing the latest committed
/// [`TabletTable<NodeId>`] to data-plane callers across shards.
#[derive(Clone)]
pub struct SharedTopologyHandle {
    inner: Arc<RwLock<(u64, TabletTable<NodeId>)>>,
}

impl fmt::Debug for SharedTopologyHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let g = self.inner.read();
        f.debug_struct("SharedTopologyHandle")
            .field("generation", &g.0)
            .field("num_tablets", &g.1.num_tablets())
            .finish()
    }
}

impl SharedTopologyHandle {
    /// Creates a handle initialized with `(generation, table)`.
    #[must_use]
    pub fn new(generation: u64, table: TabletTable<NodeId>) -> Self {
        Self {
            inner: Arc::new(RwLock::new((generation, table))),
        }
    }

    /// Updates the published routing table monotonically.
    pub fn publish(&self, generation: u64, table: TabletTable<NodeId>) {
        let mut g = self.inner.write();
        if generation >= g.0 {
            *g = (generation, table);
        }
    }

    /// Returns a cloned snapshot of the current routing table.
    #[must_use]
    pub fn current_table(&self) -> TabletTable<NodeId> {
        self.inner.read().1.clone()
    }

    /// Returns the current monotonic generation counter.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.inner.read().0
    }
}

/// Error returned when starting or stepping [`ControlPlaneDriver`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DriverError {
    /// Policy validation failed at startup (fail-closed).
    Policy(PolicyViolation),
    /// Transport I/O or framing error.
    Transport(TransportError),
    /// Raft WAL/persistence error.
    Persistence(crate::handoff::PersistenceError),
}

impl fmt::Display for DriverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Policy(v) => write!(f, "driver startup policy error: {v}"),
            Self::Transport(e) => write!(f, "driver transport error: {e}"),
            Self::Persistence(e) => write!(f, "driver persistence error: {e}"),
        }
    }
}

impl core::error::Error for DriverError {}

/// Runtime-agnostic async driver executing [`ControlAction`] batches from
/// [`ClusterControlPlane`] over any [`ControlTransport`] and [`RaftStatePersistence`].
pub struct ControlPlaneDriver<T: ControlTransport, P: RaftStatePersistence> {
    plane: ClusterControlPlane,
    transport: T,
    persistence: P,
    topology_handle: SharedTopologyHandle,
}

impl<T: ControlTransport, P: RaftStatePersistence> fmt::Debug for ControlPlaneDriver<T, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlPlaneDriver")
            .field("plane", &self.plane)
            .field("persistence", &self.persistence)
            .finish()
    }
}

impl<T: ControlTransport, P: RaftStatePersistence> ControlPlaneDriver<T, P> {
    /// Validates `transport` and `persistence` fail-closed against `plane.policy()`
    /// before constructing the driver.
    pub fn try_new(
        plane: ClusterControlPlane,
        transport: T,
        persistence: P,
    ) -> Result<Self, DriverError> {
        plane
            .validate_transport(&transport.capabilities())
            .map_err(DriverError::Policy)?;
        plane
            .validate_raft_persistence(persistence.is_durable())
            .map_err(DriverError::Policy)?;
        let topology_handle =
            SharedTopologyHandle::new(plane.topology_gen(), plane.tablet_table().clone());
        Ok(Self {
            plane,
            transport,
            persistence,
            topology_handle,
        })
    }

    /// Borrows the underlying sans-IO [`ClusterControlPlane`].
    #[inline]
    #[must_use]
    pub const fn plane(&self) -> &ClusterControlPlane {
        &self.plane
    }

    /// Mutably borrows the underlying [`ClusterControlPlane`].
    #[inline]
    pub fn plane_mut(&mut self) -> &mut ClusterControlPlane {
        &mut self.plane
    }

    /// Borrows the underlying [`ControlTransport`].
    #[inline]
    #[must_use]
    pub const fn transport(&self) -> &T {
        &self.transport
    }

    /// Returns a cloneable handle to the published [`TabletTable<NodeId>`].
    #[inline]
    #[must_use]
    pub fn topology_handle(&self) -> SharedTopologyHandle {
        self.topology_handle.clone()
    }

    /// Executes a periodic control tick, persisting Raft state strictly before
    /// sending any Raft RPCs, and returning any workload [`TabletLifecycleAction`]s.
    pub async fn step_tick(
        &mut self,
        now_ns: u64,
    ) -> Result<Vec<TabletLifecycleAction>, DriverError> {
        let actions = self.plane.tick(now_ns);
        self.execute_actions(actions).await
    }

    /// Feeds one [`InboundControl`] packet/frame into the control plane and
    /// executes resulting persistence/send actions in strict Raft safety order.
    pub async fn step_inbound(
        &mut self,
        msg: InboundControl,
        now_ns: u64,
    ) -> Result<Vec<TabletLifecycleAction>, DriverError> {
        let actions = self
            .plane
            .on_control_packet(msg.from_addr, msg.channel, &msg.payload, now_ns);
        self.execute_actions(actions).await
    }

    /// Executes an arbitrary [`ControlAction`] batch with strict Raft ordering:
    /// all `PersistRaftState` writes complete BEFORE any subsequent `SendControl`
    /// envelopes are sent on the wire.
    pub async fn execute_actions(
        &mut self,
        actions: Vec<ControlAction>,
    ) -> Result<Vec<TabletLifecycleAction>, DriverError> {
        // Pass 1: persist all Raft durable state strictly before emitting any wire packets.
        for act in &actions {
            if let ControlAction::PersistRaftState { bytes } = act {
                self.persistence
                    .persist(bytes.clone())
                    .await
                    .map_err(DriverError::Persistence)?;
            }
        }
        // Pass 2: emit wire packets, publish topology updates, and collect lifecycle events.
        let mut lifecycle = Vec::new();
        for act in actions {
            match act {
                ControlAction::PersistRaftState { .. } => {}
                ControlAction::SendControl(env) => {
                    // Best-effort delivery on unreachable peers so transient network
                    // drops never abort the control loop.
                    let _ = self.transport.send_control(env).await;
                }
                ControlAction::TabletLifecycle(lc) => lifecycle.push(lc),
                ControlAction::TopologyUpdated { generation, table } => {
                    self.topology_handle.publish(generation, table);
                }
                ControlAction::MembershipEvent(_) | ControlAction::PolicyRejected { .. } => {}
            }
        }
        Ok(lifecycle)
    }
}
