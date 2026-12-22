//! Zero-dependency `#![no_std]` + `alloc` in-memory multi-node cluster
//! simulator ([`SimAppCluster`]) testing any [`PartitionedApp`] across IPv4,
//! IPv6, S3 checkpoint handoff, direct P2P handoff, stateless handoff, Raft CP,
//! Gossip AP, and custom Ops [`ClusterPolicy`] rules.

use alloc::{collections::BTreeMap, format, string::String, vec, vec::Vec};
use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use glommio_cluster_inspect::AdminConfig;

use crate::{
    discovery::{ClusterBootConfig, SeedPeer},
    partitioned::{
        app::{AppOutcome, AppRequest, AppResponse, PartitionedApp},
        engine::{ClusterAction, ClusterEngine},
    },
    policy::{ClusterPolicy, ClusterProfile},
    transport::ControlChannel,
    wire::{MuxFrameDecoder, encode_mux_frame},
};

struct SimNode<A: PartitionedApp> {
    ip: IpAddr,
    swim_port: u16,
    raft_port: u16,
    app: A,
    engine: ClusterEngine<A::Partition>,
}

/// Deterministic in-memory cluster simulator hosting any [`PartitionedApp`]
/// over simulated UDP or 1-port `MuxCodec` transport, S3 or P2P handoff, and WAL.
pub struct SimAppCluster<A: PartitionedApp> {
    nodes: BTreeMap<u32, SimNode<A>>,
    s3_objects: BTreeMap<String, Vec<u8>>,
    now_ns: u64,
    num_tablets: u32,
    use_mux_framing: bool,
}

impl<A: PartitionedApp> core::fmt::Debug for SimAppCluster<A> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SimAppCluster")
            .field("nodes", &self.nodes.len())
            .field("s3_objects", &self.s3_objects.len())
            .field("now_ns", &self.now_ns)
            .field("num_tablets", &self.num_tablets)
            .field("use_mux_framing", &self.use_mux_framing)
            .finish()
    }
}

impl<A: PartitionedApp> SimAppCluster<A> {
    /// Creates an empty simulator (`num_tablets` virtual tablets).
    #[must_use]
    pub fn new(num_tablets: u32) -> Self {
        Self {
            nodes: BTreeMap::new(),
            s3_objects: BTreeMap::new(),
            now_ns: 1_000_000_000,
            num_tablets: num_tablets.max(1),
            use_mux_framing: false,
        }
    }

    /// Enables round-tripping every control packet through [`crate::wire::MuxFrameDecoder`]
    /// to verify 1-port multiplexed framing end-to-end inside deterministic simulations.
    #[must_use]
    pub const fn with_mux_framing(mut self, enabled: bool) -> Self {
        self.use_mux_framing = enabled;
        self
    }

    /// Boots a zero-config standalone single-node instance.
    #[must_use]
    pub fn single_node() -> Self {
        let mut sim = Self::new(16);
        let cfg = ClusterBootConfig {
            cluster_name: String::from("standalone"),
            num_tablets: sim.num_tablets,
            ..Default::default()
        };
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 42, 11));
        sim.add_node_with_config(cfg, ip, 1);
        for _ in 0..80 {
            sim.step(20);
            if sim.leader_id().is_some() {
                break;
            }
        }
        sim
    }

    /// Boots a 3-node IPv4 cluster with S3 enabled and steps until a Raft leader is elected.
    #[must_use]
    pub fn three_node() -> Self {
        let mut sim = Self::new(16);
        for id in 1..=3 {
            sim.add_node(id, 1, vec![1, 2, 3]);
        }
        for _ in 0..120 {
            sim.step(20);
            if sim.leader_id().is_some() {
                break;
            }
        }
        sim
    }

    /// Boots a 3-node cluster configured with a specific [`ClusterProfile`]
    /// (for example `ClusterProfile::AirGappedOnPrem` with P2P handoff and 1-port Mux,
    /// or `ClusterProfile::ApStateless` with GossipAp).
    #[must_use]
    pub fn three_node_with_profile(profile: ClusterProfile) -> Self {
        let policy = profile.into_policy();
        Self::three_node_with_policy(policy)
    }

    /// Boots a 3-node cluster configured with an explicit [`ClusterPolicy`].
    #[must_use]
    pub fn three_node_with_policy(policy: ClusterPolicy) -> Self {
        let use_mux = policy.transport.require_single_port;
        let mut sim = Self::new(16).with_mux_framing(use_mux);
        let port = if use_mux { 7948 } else { 7946 };
        let seeds: Vec<SeedPeer> = (1..=3u32)
            .map(|id| SeedPeer {
                node_id: id,
                swim_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 42, 10 + id as u8)), port),
            })
            .collect();
        for id in 1..=3u32 {
            let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 42, 10 + id as u8));
            let mut cfg = ClusterBootConfig {
                cluster_name: String::from("sim-policy-cluster"),
                node_id: Some(id),
                az: format!("sim-az-{}", ((id - 1) % 3) + 1),
                num_tablets: sim.num_tablets,
                swim_port: port,
                raft_port: if use_mux { port } else { 7947 },
                mux_port: use_mux.then_some(port),
                initial_voters: vec![1, 2, 3],
                quarantine_grace: Duration::from_millis(800),
                s3_checkpoint_interval: Duration::from_millis(400),
                admin: AdminConfig::dedicated(9644, "/_glommio"),
                seeds: seeds.clone(),
                ..Default::default()
            };
            cfg.policy = policy.clone();
            cfg.policy.topology.quarantine_grace = Duration::from_millis(800);
            sim.add_node_with_config(cfg, ip, 1);
        }
        for _ in 0..120 {
            sim.step(20);
            if sim.leader_id().is_some() {
                break;
            }
        }
        sim
    }

    /// Boots a 3-node IPv6 cluster (`fd00::11..13`) with simulated S3 enabled.
    #[must_use]
    pub fn three_node_ipv6() -> Self {
        let mut sim = Self::new(16);
        let seeds: Vec<SeedPeer> = (1..=3u32)
            .map(|id| SeedPeer {
                node_id: id,
                swim_addr: SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x10 + id as u16)),
                    7946,
                ),
            })
            .collect();
        for id in 1..=3u32 {
            let ip = IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x10 + id as u16));
            let cfg = ClusterBootConfig {
                cluster_name: String::from("sim-v6-cluster"),
                node_id: Some(id),
                az: format!("sim-v6-az-{}", ((id - 1) % 3) + 1),
                num_tablets: sim.num_tablets,
                initial_voters: vec![1, 2, 3],
                quarantine_grace: Duration::from_millis(800),
                s3_checkpoint_interval: Duration::from_millis(400),
                s3_endpoint: String::from("http://[::1]:9000"),
                s3_bucket: String::from("sim-bucket"),
                admin: AdminConfig::dedicated(9644, "/_glommio"),
                seeds: seeds.clone(),
                ..Default::default()
            };
            sim.add_node_with_config(cfg, ip, 1);
        }
        for _ in 0..120 {
            sim.step(20);
            if sim.leader_id().is_some() {
                break;
            }
        }
        sim
    }

    fn seed_peers() -> Vec<SeedPeer> {
        (1..=3u32)
            .map(|id| SeedPeer {
                node_id: id,
                swim_addr: SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(10, 0, 42, 10 + id as u8)),
                    7946,
                ),
            })
            .collect()
    }

    /// Boots a node with an explicit [`ClusterBootConfig`], local [`IpAddr`], and `epoch`.
    pub fn add_node_with_config(&mut self, cfg: ClusterBootConfig, local_ip: IpAddr, epoch: u64) {
        let swim_port = cfg.mux_port.unwrap_or(cfg.swim_port);
        let raft_port = cfg.mux_port.unwrap_or(cfg.raft_port);
        let engine = ClusterEngine::new(cfg, local_ip, epoch, None, self.now_ns);
        let node_id = engine.node_id();
        self.nodes.insert(
            node_id,
            SimNode {
                ip: local_ip,
                swim_port,
                raft_port,
                app: A::default(),
                engine,
            },
        );
    }

    /// Boots node `node_id` with `initial_voters`.
    pub fn add_node(&mut self, node_id: u32, epoch: u64, initial_voters: Vec<u32>) {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 42, 10 + node_id as u8));
        let cfg = ClusterBootConfig {
            cluster_name: String::from("sim-cluster"),
            node_id: Some(node_id),
            az: format!("sim-az-{}", ((node_id - 1) % 3) + 1),
            num_tablets: self.num_tablets,
            initial_voters,
            quarantine_grace: Duration::from_millis(800),
            s3_checkpoint_interval: Duration::from_millis(400),
            s3_endpoint: String::from("http://127.0.0.1:9000"),
            s3_bucket: String::from("sim-bucket"),
            admin: AdminConfig::dedicated(9644, "/_glommio"),
            seeds: Self::seed_peers(),
            ..Default::default()
        };
        self.add_node_with_config(cfg, ip, epoch);
    }

    /// Hard-kills `node_id`.
    pub fn kill_node(&mut self, node_id: u32) {
        self.nodes.remove(&node_id);
    }

    /// Borrows `node_id`'s [`ClusterEngine`] for assertions.
    #[must_use]
    pub fn engine(&self, node_id: u32) -> Option<&ClusterEngine<A::Partition>> {
        self.nodes.get(&node_id).map(|n| &n.engine)
    }

    /// Current known leader node ID, if any.
    #[must_use]
    pub fn leader_id(&self) -> Option<u32> {
        self.nodes
            .values()
            .find(|n| n.engine.is_leader())
            .map(|n| n.engine.node_id())
    }

    /// Number of S3 snapshot objects stored in the simulated bucket.
    #[must_use]
    pub fn s3_object_count(&self) -> usize {
        self.s3_objects.len()
    }

    /// Advances simulated time by `dt_ms` across all online nodes.
    pub fn step(&mut self, dt_ms: u64) {
        self.now_ns = self.now_ns.saturating_add(dt_ms * 1_000_000);
        let now_ms = self.now_ns / 1_000_000;
        let ids: Vec<u32> = self.nodes.keys().copied().collect();
        let mut queue: Vec<(u32, ClusterAction)> = Vec::new();
        for id in ids {
            if let Some(node) = self.nodes.get_mut(&id) {
                for act in node.engine.tick(self.now_ns) {
                    queue.push((id, act));
                }
                for act in node
                    .engine
                    .dispatch_app_tick(&mut node.app, now_ms, self.now_ns)
                {
                    queue.push((id, act));
                }
            }
        }
        self.drain_actions(queue);
    }

    /// Sends an HTTP request to `node_id`, transparently following [`AppOutcome::Forward`].
    pub fn http(&mut self, node_id: u32, method: &str, raw_path: &str, body: &[u8]) -> AppResponse {
        let path = raw_path.split('?').next().unwrap_or(raw_path);
        let req = AppRequest::new(method, path, raw_path, body);
        let (outcome, actions) = {
            let Some(node) = self.nodes.get_mut(&node_id) else {
                return AppResponse::service_unavailable("node offline");
            };
            node.engine.dispatch_http(&mut node.app, &req, self.now_ns)
        };
        if !actions.is_empty() {
            let queue = actions.into_iter().map(|a| (node_id, a)).collect();
            self.drain_actions(queue);
        }
        match outcome {
            AppOutcome::Respond(resp) => resp,
            AppOutcome::Forward { owner_node, .. } => {
                let mut fwd_req = AppRequest::new(method, path, raw_path, body);
                fwd_req.forwarded = true;
                let (fwd_out, fwd_acts) = {
                    let Some(owner) = self.nodes.get_mut(&owner_node) else {
                        return AppResponse::service_unavailable("owner offline");
                    };
                    owner
                        .engine
                        .dispatch_http(&mut owner.app, &fwd_req, self.now_ns)
                };
                if !fwd_acts.is_empty() {
                    let queue = fwd_acts.into_iter().map(|a| (owner_node, a)).collect();
                    self.drain_actions(queue);
                }
                match fwd_out {
                    AppOutcome::Respond(r) => r,
                    _ => AppResponse::service_unavailable("forward loop"),
                }
            }
            AppOutcome::ForwardLocalCore { .. } => {
                AppResponse::service_unavailable("unexpected multi-core forward in single-core sim")
            }
        }
    }

    fn drain_actions(&mut self, mut queue: Vec<(u32, ClusterAction)>) {
        let mut cursor = 0usize;
        while cursor < queue.len() && cursor < 20_000 {
            let (from_id, act) = queue[cursor].clone();
            cursor += 1;
            match act {
                ClusterAction::SendSwimUdp { to, payload } => {
                    self.deliver_packet(from_id, to, ControlChannel::Swim, payload, &mut queue);
                }
                ClusterAction::SendRaftUdp { to, payload } => {
                    self.deliver_packet(from_id, to, ControlChannel::Raft, payload, &mut queue);
                }
                ClusterAction::SendHandoff { to, payload } => {
                    self.deliver_packet(from_id, to, ControlChannel::Handoff, payload, &mut queue);
                }
                ClusterAction::S3PutTabletSnapshot {
                    tablet_id,
                    key,
                    bytes,
                    for_drain_epoch,
                    ..
                } => {
                    let len = bytes.len() as u64;
                    self.s3_objects.insert(key.clone(), bytes);
                    if let Some(node) = self.nodes.get_mut(&from_id) {
                        for next in node.engine.on_s3_put_complete(
                            tablet_id,
                            key,
                            Some(String::from("sim-etag")),
                            len,
                            1,
                            for_drain_epoch,
                            true,
                            None,
                            self.now_ns,
                        ) {
                            queue.push((from_id, next));
                        }
                    }
                }
                ClusterAction::S3HydrateTablet {
                    tablet_id, prefix, ..
                } => {
                    let latest = self
                        .s3_objects
                        .iter()
                        .filter(|(k, _)| k.starts_with(&prefix))
                        .max_by(|a, b| a.0.cmp(b.0))
                        .map(|(k, v)| (k.clone(), v.clone()));
                    let (key, bytes) = match latest {
                        Some((k, b)) => (Some(k), Some(b)),
                        None => (None, None),
                    };
                    if let Some(node) = self.nodes.get_mut(&from_id) {
                        for next in node.engine.on_s3_hydrate_complete(
                            tablet_id,
                            key,
                            Some(String::from("sim-etag")),
                            bytes,
                            1,
                            true,
                            None,
                            self.now_ns,
                        ) {
                            queue.push((from_id, next));
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn deliver_packet(
        &mut self,
        from_id: u32,
        to: SocketAddr,
        channel: ControlChannel,
        payload: Vec<u8>,
        queue: &mut Vec<(u32, ClusterAction)>,
    ) {
        let Some(src) = self.nodes.get(&from_id) else {
            return;
        };
        let src_port = match channel {
            ControlChannel::Swim | ControlChannel::Handoff => src.swim_port,
            _ => src.raft_port,
        };
        let from_addr = SocketAddr::new(src.ip, src_port);

        let (delivered_chan, delivered_payload) = if self.use_mux_framing {
            let wire = encode_mux_frame(channel, &payload, true);
            let mut dec = MuxFrameDecoder::new(4 * 1024 * 1024, true);
            dec.push_bytes(&wire);
            match dec.try_decode() {
                Ok(Some(frame)) => (frame.channel, frame.payload),
                _ => return,
            }
        } else {
            (channel, payload)
        };

        let target_id = self
            .nodes
            .iter()
            .find(|(_, n)| {
                n.ip == to.ip()
                    && (n.swim_port == to.port()
                        || n.raft_port == to.port()
                        || (n.engine.config().mux_port == Some(to.port())))
            })
            .map(|(&id, _)| id);

        if let Some(tid) = target_id
            && let Some(dst) = self.nodes.get_mut(&tid)
        {
            for next in
                dst.engine
                    .on_control_packet(from_addr, delivered_chan, &delivered_payload, self.now_ns)
            {
                queue.push((tid, next));
            }
        }
    }
}
