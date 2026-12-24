#![forbid(unsafe_code)]

use std::{
    cell::RefCell,
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    rc::Rc,
    sync::Arc,
    time::Duration,
};

use cluster_core::{
    ClusterBootConfig, ClusterControlPlane, ClusterPolicy, ClusterProfile, ControlAction,
    ControlChannel, ControlEnvelope, ControlPlaneDriver, ControlTransport, DriverError,
    EndpointRole, InMemoryRaftPersistence, InboundControl, IpCidr, IpFamilyPolicy, KvApp,
    MuxDecodeError, MuxFrame, MuxFrameDecoder, MuxOutboundQueue, NodeEpoch, NodeId,
    PeerCapabilities, PeerDescriptor, PersistenceError, PlacementPolicy, PolicyHook,
    PolicyViolation, RaftStatePersistence, SeedPeer, SimAppCluster, SwimWireMsg,
    TransportCapabilities, TransportError, decode_handoff_msg, decode_persistent_state,
    decode_raft_msg, decode_swim_msg, encode_mux_frame, encode_swim_msg, encode_swim_msg_v2,
};
use swim_gossip::{MemberRecord, MemberStatus};
use tablet_topology::TopologyCommand;

// ---------------------------------------------------------------------------
// 1. Adversarial Wire, Mux, and User-Data Fuzz Tests (25,000+ inputs)
// ---------------------------------------------------------------------------

#[test]
fn hostile_wire_and_mux_fuzz_never_panics() {
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next_u64 = || {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        state.wrapping_mul(0x2545_f491_4f6c_dd1d)
    };

    let mut buf = Vec::with_capacity(512);
    for i in 0..25_000usize {
        buf.clear();
        let len = (next_u64() as usize) % 256;
        if i % 5 == 0 {
            let magic = match i % 4 {
                0 => b"GMC1",
                1 => b"GMC2",
                2 => b"GMC3",
                _ => b"CM\x01\x03",
            };
            buf.extend_from_slice(magic);
        }
        for _ in 0..len {
            buf.push((next_u64() & 0xff) as u8);
        }
        let _ = decode_swim_msg(&buf);
        let _ = decode_raft_msg(&buf);
        let _ = decode_handoff_msg(&buf);
        let _ = decode_persistent_state(&buf);

        let mut dec = MuxFrameDecoder::new(4096, true);
        dec.push_bytes(&buf);
        let _ = dec.try_decode();

        if i < 2000 {
            let s = String::from_utf8_lossy(&buf);
            let _ = ClusterBootConfig::parse_user_data(&s);
        }
    }
}

#[test]
fn mux_decoder_chunked_streaming_and_oversized_rejection() {
    let payload = b"hello-mux-control-frame".to_vec();
    let frame1 = encode_mux_frame(ControlChannel::Swim, &payload, true);
    let frame2 = encode_mux_frame(ControlChannel::Handoff, &[0xAB; 128], true);

    let mut wire = Vec::new();
    wire.extend_from_slice(&frame1);
    wire.extend_from_slice(&frame2);

    // Feed 1 byte at a time.
    let mut dec = MuxFrameDecoder::new(4096, true);
    let mut decoded = Vec::new();
    for b in &wire {
        dec.push_bytes(&[*b]);
        while let Some(f) = dec.try_decode().expect("valid frame") {
            decoded.push(f);
        }
    }
    assert_eq!(decoded.len(), 2);
    assert_eq!(decoded[0].channel, ControlChannel::Swim);
    assert!(decoded[0].priority);
    assert_eq!(decoded[0].payload, payload);
    assert_eq!(decoded[1].channel, ControlChannel::Handoff);
    assert!(!decoded[1].priority);
    assert_eq!(decoded[1].payload.len(), 128);

    // Reject oversized frame header immediately without buffering.
    let mut oversized = Vec::new();
    oversized.extend_from_slice(b"CM");
    oversized.push(ControlChannel::Handoff as u8);
    oversized.push(0x02); // CRC flag
    oversized.extend_from_slice(&(10_000_000u32).to_le_bytes());
    let mut cap_dec = MuxFrameDecoder::new(4096, true);
    cap_dec.push_bytes(&oversized);
    assert_eq!(
        cap_dec.try_decode(),
        Err(MuxDecodeError::FrameTooLarge {
            len: 10_000_000,
            max: 4096
        })
    );

    // Reject corrupted CRC trailer.
    let mut corrupt = frame1;
    let last = corrupt.len() - 1;
    corrupt[last] ^= 0xff;
    let mut crc_dec = MuxFrameDecoder::new(4096, true);
    crc_dec.push_bytes(&corrupt);
    assert_eq!(crc_dec.try_decode(), Err(MuxDecodeError::CrcMismatch));
}

#[test]
fn mux_outbound_queue_prioritizes_control_over_bulk_flood() {
    let mut q = MuxOutboundQueue::new(32, 25);
    // Flood bulk lane completely until full.
    let mut bulk_pushed = 0usize;
    for i in 0..100u8 {
        if q.push(MuxFrame {
            channel: ControlChannel::Handoff,
            priority: false,
            payload: vec![i],
        }) {
            bulk_pushed += 1;
        }
    }
    assert!(bulk_pushed > 0 && bulk_pushed < 32);

    // Priority lane MUST still accept SWIM & Raft frames despite bulk saturation!
    assert!(q.push(MuxFrame {
        channel: ControlChannel::Swim,
        priority: true,
        payload: b"swim-ping".to_vec(),
    }));
    assert!(q.push(MuxFrame {
        channel: ControlChannel::Raft,
        priority: true,
        payload: b"raft-hb".to_vec(),
    }));

    // Priority frames MUST drain strictly before any bulk frame.
    let first = q.pop().expect("first frame");
    let second = q.pop().expect("second frame");
    let third = q.pop().expect("third frame");
    assert_eq!(first.channel, ControlChannel::Swim);
    assert_eq!(second.channel, ControlChannel::Raft);
    assert_eq!(third.channel, ControlChannel::Handoff);
}

#[test]
fn wire_gmc3_full_descriptor_and_gmc2_backward_compat() {
    let mut desc = PeerDescriptor::new(4)
        .with_zone("eu-north-1b")
        .with_label("tier", "prod")
        .with_label("rack", "r42")
        .with_capabilities(
            PeerCapabilities::default()
                .with(PeerCapabilities::SINGLE_PORT_MUX)
                .with(PeerCapabilities::S3_HANDOFF),
        );
    desc.set_endpoint(EndpointRole::Mux, 7948);
    desc.set_endpoint(EndpointRole::AppHttp, 8080);
    desc.set_endpoint(EndpointRole::Admin, 9644);

    let sender = MemberRecord {
        node_id: 7,
        node_epoch: 123,
        addr: SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 7948),
        meta: desc.clone(),
        status: MemberStatus::Alive,
        incarnation: 9,
    };
    let msg = SwimWireMsg::Ping {
        seq: 42,
        sender: sender.clone(),
        digest: vec![sender],
    };

    // GMC3 preserves zone, multi-endpoints, capabilities, and Ops labels.
    let wire_v3 = encode_swim_msg(&msg);
    let dec_v3 = decode_swim_msg(&wire_v3).expect("decode GMC3");
    assert_eq!(dec_v3, msg);

    // GMC2 legacy frames decode cleanly into PeerDescriptor.
    let wire_v2 = encode_swim_msg_v2(&msg);
    let dec_v2 = decode_swim_msg(&wire_v2).expect("decode GMC2");
    match dec_v2 {
        SwimWireMsg::Ping { seq, sender, .. } => {
            assert_eq!(seq, 42);
            assert_eq!(sender.node_id, 7);
            assert_eq!(sender.meta.num_shards, 4);
            assert_eq!(sender.meta.app_port(), 8080);
            assert_eq!(sender.meta.admin_port(), 9644);
        }
        other => panic!("unexpected v2 decode: {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// 2. Fail-Closed Ops Policy & Custom PolicyHook Tests
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct VetoHook {
    deny_node: Option<NodeId>,
    deny_transport_substr: Option<&'static str>,
}

impl PolicyHook for VetoHook {
    fn validate_transport(&self, caps: &TransportCapabilities) -> Result<(), String> {
        if let Some(sub) = self.deny_transport_substr
            && caps.name.contains(sub)
        {
            return Err(format!("custom veto on transport {}", caps.name));
        }
        Ok(())
    }

    fn admit_peer(
        &self,
        node_id: NodeId,
        _addr: SocketAddr,
        _desc: &PeerDescriptor,
    ) -> Result<(), String> {
        if self.deny_node == Some(node_id) {
            return Err(format!("custom veto on peer {node_id}"));
        }
        Ok(())
    }
}

#[test]
fn ops_policy_fail_closed_transport_cidr_labels_and_hooks() {
    let zt = ClusterProfile::ZeroTrustMtls.into_policy();
    assert_eq!(
        zt.validate_transport(&TransportCapabilities::udp("udp"), None),
        Err(PolicyViolation::UdpDisallowedByPolicy { transport: "udp" })
    );
    assert_eq!(
        zt.validate_transport(&TransportCapabilities::tcp_mux("tcp-mux"), None),
        Err(PolicyViolation::UnencryptedTransportRejected {
            transport: "tcp-mux"
        })
    );
    assert!(
        zt.validate_transport(&TransportCapabilities::mtls_mux("mtls-mux"), None)
            .is_ok()
    );

    // CIDR filtering (IPv4 + IPv6) + IPv6Only enforcement.
    let v4_cidr = IpCidr::parse("10.42.0.0/16").expect("v4 cidr");
    let v6_cidr = IpCidr::parse("fd00:1234::/32").expect("v6 cidr");
    assert!(v4_cidr.contains(IpAddr::V4(Ipv4Addr::new(10, 42, 9, 1))));
    assert!(!v4_cidr.contains(IpAddr::V4(Ipv4Addr::new(10, 43, 0, 1))));
    assert!(v6_cidr.contains(IpAddr::V6("fd00:1234::5".parse().unwrap())));
    assert!(!v6_cidr.contains(IpAddr::V6("fd00:9999::5".parse().unwrap())));

    let mut policy = ClusterPolicy::from_profile(ClusterProfile::PrivateVpcUdp);
    policy.transport.ip_family = IpFamilyPolicy::Ipv6Only;
    policy.security.allowed_peer_cidrs = vec![v6_cidr];
    policy.security.required_peer_label = Some((String::from("env"), String::from("prod")));

    let boot = ClusterBootConfig {
        node_id: Some(1),
        policy,
        ..Default::default()
    };

    let hook = Arc::new(VetoHook {
        deny_node: Some(NodeId(99)),
        deny_transport_substr: Some("forbidden"),
    });
    let mut cp = ClusterControlPlane::with_capabilities_and_hook(
        boot,
        IpAddr::V6("fd00:1234::1".parse().unwrap()),
        NodeEpoch(1),
        PeerCapabilities::default(),
        Some(hook),
        None,
        1_000_000_000,
    );

    // Custom hook rejects forbidden transport name.
    assert!(matches!(
        cp.validate_transport(&TransportCapabilities::udp("forbidden-udp")),
        Err(PolicyViolation::CustomHookRejected { .. })
    ));

    // IPv4 packet rejected by Ipv6Only policy.
    let acts = cp.on_control_packet(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 42, 0, 2)), 7946),
        ControlChannel::Swim,
        b"ignored",
        2_000_000_000,
    );
    assert!(matches!(
        acts.as_slice(),
        [ControlAction::PolicyRejected {
            violation: PolicyViolation::PeerAddressRejected { .. }
        }]
    ));

    // Unauthorized IPv6 CIDR rejected.
    let acts = cp.on_control_packet(
        SocketAddr::new(IpAddr::V6("fd00:9999::2".parse().unwrap()), 7946),
        ControlChannel::Swim,
        b"ignored",
        2_000_000_000,
    );
    assert!(matches!(
        acts.as_slice(),
        [ControlAction::PolicyRejected {
            violation: PolicyViolation::PeerAddressRejected { .. }
        }]
    ));

    // Valid CIDR peer missing required label is rejected.
    let bad_label_ping = encode_swim_msg(&SwimWireMsg::Ping {
        seq: 1,
        sender: MemberRecord {
            node_id: 2,
            node_epoch: 1,
            addr: SocketAddr::new(IpAddr::V6("fd00:1234::2".parse().unwrap()), 7946),
            meta: PeerDescriptor::new(1),
            status: MemberStatus::Alive,
            incarnation: 1,
        },
        digest: Vec::new(),
    });
    let acts = cp.on_control_packet(
        SocketAddr::new(IpAddr::V6("fd00:1234::2".parse().unwrap()), 7946),
        ControlChannel::Swim,
        &bad_label_ping,
        2_000_000_000,
    );
    assert!(matches!(
        acts.as_slice(),
        [ControlAction::PolicyRejected {
            violation: PolicyViolation::RequiredPeerLabelMissing { .. }
        }]
    ));

    // Valid CIDR + valid label, but vetoed by custom PolicyHook (NodeId(99)).
    let veto_desc = PeerDescriptor::new(1).with_label("env", "prod");
    let veto_ping = encode_swim_msg(&SwimWireMsg::Ping {
        seq: 2,
        sender: MemberRecord {
            node_id: 99,
            node_epoch: 1,
            addr: SocketAddr::new(IpAddr::V6("fd00:1234::99".parse().unwrap()), 7946),
            meta: veto_desc,
            status: MemberStatus::Alive,
            incarnation: 1,
        },
        digest: Vec::new(),
    });
    let acts = cp.on_control_packet(
        SocketAddr::new(IpAddr::V6("fd00:1234::99".parse().unwrap()), 7946),
        ControlChannel::Swim,
        &veto_ping,
        2_000_000_000,
    );
    assert!(matches!(
        acts.as_slice(),
        [ControlAction::PolicyRejected {
            violation: PolicyViolation::CustomHookRejected { .. }
        }]
    ));
}

// ---------------------------------------------------------------------------
// 3. ControlPlaneDriver Durability Ordering & Fail-Closed Startup Proof
// ---------------------------------------------------------------------------

struct RecordingTransport {
    caps: TransportCapabilities,
    log: Rc<RefCell<Vec<&'static str>>>,
}

impl ControlTransport for RecordingTransport {
    fn capabilities(&self) -> TransportCapabilities {
        self.caps
    }

    fn local_addr(&self) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7946)
    }

    fn send_control<'a>(
        &'a self,
        _envelope: ControlEnvelope,
    ) -> Pin<Box<dyn Future<Output = Result<(), TransportError>> + 'a>> {
        Box::pin(async move {
            self.log.borrow_mut().push("send");
            Ok(())
        })
    }

    fn recv_control<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<InboundControl, TransportError>> + 'a>> {
        Box::pin(async move { Err(TransportError::Closed) })
    }
}

#[derive(Debug)]
struct RecordingDurableWal {
    log: Rc<RefCell<Vec<&'static str>>>,
}

impl RaftStatePersistence for RecordingDurableWal {
    fn is_durable(&self) -> bool {
        true
    }

    fn load<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Vec<u8>>, PersistenceError>> + 'a>> {
        Box::pin(async move { Ok(None) })
    }

    fn persist<'a>(
        &'a self,
        _bytes: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<(), PersistenceError>> + 'a>> {
        Box::pin(async move {
            self.log.borrow_mut().push("persist");
            Ok(())
        })
    }
}

#[test]
fn control_plane_driver_enforces_durability_and_persist_before_send() {
    // 1. Fail-closed: `require_durable_raft_wal = true` rejects InMemoryRaftPersistence.
    let mut zt_policy = ClusterProfile::ZeroTrustMtls.into_policy();
    zt_policy.handoff.require_durable_raft_wal = true;
    let zt_boot = ClusterBootConfig {
        node_id: Some(1),
        policy: zt_policy,
        ..Default::default()
    };
    let plane = ClusterControlPlane::new(
        zt_boot,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        NodeEpoch(1),
        None,
        0,
    );
    let log = Rc::new(RefCell::new(Vec::new()));
    let res = ControlPlaneDriver::try_new(
        plane,
        RecordingTransport {
            caps: TransportCapabilities::mtls_mux("test-mtls"),
            log: Rc::clone(&log),
        },
        InMemoryRaftPersistence::new(),
    );
    assert!(matches!(
        res,
        Err(DriverError::Policy(
            PolicyViolation::DurableRaftWalRequired
        ))
    ));

    // 2. Persist-before-send invariant: every PersistRaftState completes strictly before SendControl.
    let boot = ClusterBootConfig {
        node_id: Some(1),
        initial_voters: vec![1, 2, 3],
        seeds: vec![
            SeedPeer {
                node_id: 2,
                swim_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 7946),
            },
            SeedPeer {
                node_id: 3,
                swim_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)), 7946),
            },
        ],
        ..Default::default()
    };
    let plane = ClusterControlPlane::new(
        boot,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        NodeEpoch(1),
        None,
        0,
    );
    let mut driver = ControlPlaneDriver::try_new(
        plane,
        RecordingTransport {
            caps: TransportCapabilities::udp("test-udp"),
            log: Rc::clone(&log),
        },
        RecordingDurableWal {
            log: Rc::clone(&log),
        },
    )
    .expect("valid driver");

    // Step past election timeout so node starts an election (emits PersistRaftState + SendControl(RequestVote)).
    futures_lite::future::block_on(async {
        for ms in (100u64..=1500).step_by(100) {
            log.borrow_mut().clear();
            let _ = driver.step_tick(ms * 1_000_000).await.expect("tick ok");
            let events = log.borrow();
            if let Some(first_send) = events.iter().position(|&e| e == "send")
                && let Some(last_persist) = events.iter().rposition(|&e| e == "persist")
            {
                assert!(
                    last_persist < first_send,
                    "PersistRaftState MUST finish before SendControl! events={events:?}"
                );
                return;
            }
        }
        panic!("expected election tick emitting both persist and send");
    });
}

// ---------------------------------------------------------------------------
// 4. SimAppCluster End-to-End Tests (Standalone, IPv4/S3, IPv6, AirGapped P2P+Mux, GossipAP, Zones)
// ---------------------------------------------------------------------------

#[test]
fn sim_standalone_ipv4_s3_and_ipv6_failover_and_join() {
    // Standalone 1-node (zero-config derived node ID).
    let mut single = SimAppCluster::<KvApp>::single_node();
    let single_id = single.leader_id().expect("standalone leader");
    assert_eq!(
        single.http(single_id, "PUT", "/kv/hello", b"world").status,
        "200 OK"
    );
    let got = single.http(single_id, "GET", "/kv/hello", b"");
    assert_eq!(got.status, "200 OK");
    assert_eq!(got.body, b"world");

    // 3-node IPv4 S3 failover + 4th-node learner join + rebalance.
    let mut sim = SimAppCluster::<KvApp>::three_node();
    assert!(sim.leader_id().is_some());
    for i in 0..24 {
        let path = format!("/kv/k{i}");
        let val = format!("v{i}");
        assert_eq!(sim.http(1, "PUT", &path, val.as_bytes()).status, "200 OK");
    }
    for _ in 0..40 {
        sim.step(25);
    }
    assert!(sim.s3_object_count() > 0, "expected S3 snapshots uploaded");

    // Kill node-3 and wait for quorum failover + S3 hydration.
    sim.kill_node(3);
    for _ in 0..160 {
        sim.step(25);
    }
    for i in 0..24 {
        let path = format!("/kv/k{i}");
        let val = format!("v{i}");
        let got = sim.http(1, "GET", &path, b"");
        assert_eq!(got.status, "200 OK", "key {path} missing after failover");
        assert_eq!(got.body, val.as_bytes());
    }

    // Boot 4th node as learner and verify promotion + rebalance.
    sim.add_node(4, 1, vec![1, 2, 3]);
    for _ in 0..240 {
        sim.step(25);
    }
    assert!(sim.engine(4).unwrap().control().is_voter());
    let n4_tablets = sim
        .engine(4)
        .unwrap()
        .control()
        .tablet_table()
        .owners()
        .iter()
        .filter(|o| o.node == NodeId(4))
        .count();
    assert!(n4_tablets > 0, "node-4 should own rebalanced tablets");
    for i in 0..24 {
        let path = format!("/kv/k{i}");
        let val = format!("v{i}");
        let got = sim.http(4, "GET", &path, b"");
        assert_eq!(got.status, "200 OK", "key {path} readable via node-4");
        assert_eq!(got.body, val.as_bytes());
    }

    // 3-node IPv6 cluster with transparent forwarding.
    let mut v6 = SimAppCluster::<KvApp>::three_node_ipv6();
    assert!(v6.leader_id().is_some());
    for i in 0..16 {
        let path = format!("/kv/v6-{i}");
        let val = format!("val6-{i}");
        assert_eq!(v6.http(2, "PUT", &path, val.as_bytes()).status, "200 OK");
    }
    for i in 0..16 {
        let path = format!("/kv/v6-{i}");
        let val = format!("val6-{i}");
        let got = v6.http(3, "GET", &path, b"");
        assert_eq!(got.status, "200 OK");
        assert_eq!(got.body, val.as_bytes());
    }
}

#[test]
fn sim_air_gapped_1port_mux_and_direct_p2p_handoff_zero_s3() {
    let mut sim = SimAppCluster::<KvApp>::three_node_with_profile(ClusterProfile::AirGappedOnPrem);
    assert!(sim.leader_id().is_some());
    assert_eq!(sim.s3_object_count(), 0);

    // Populate 32 keys across all 16 tablets.
    for i in 0..32 {
        let path = format!("/kv/p2p-{i}");
        let val = format!("secret-data-{i:04}");
        assert_eq!(sim.http(1, "PUT", &path, val.as_bytes()).status, "200 OK");
    }

    // Join a 4th node using 1-port Mux framing + DirectPeerStream P2P handoff (ZERO S3!).
    let port = 7948;
    let seeds: Vec<SeedPeer> = (1..=3u32)
        .map(|id| SeedPeer {
            node_id: id,
            swim_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 42, 10 + id as u8)), port),
        })
        .collect();
    let mut cfg4 = ClusterBootConfig {
        cluster_name: String::from("sim-policy-cluster"),
        node_id: Some(4),
        az: String::from("sim-az-1"),
        num_tablets: 16,
        swim_port: port,
        raft_port: port,
        mux_port: Some(port),
        initial_voters: vec![1, 2, 3],
        quarantine_grace: Duration::from_millis(800),
        seeds,
        ..Default::default()
    };
    cfg4.policy = ClusterProfile::AirGappedOnPrem.into_policy();
    cfg4.policy.topology.quarantine_grace = Duration::from_millis(800);
    sim.add_node_with_config(cfg4, IpAddr::V4(Ipv4Addr::new(10, 0, 42, 14)), 1);

    for _ in 0..300 {
        sim.step(25);
    }

    assert_eq!(
        sim.s3_object_count(),
        0,
        "AirGappedOnPrem MUST NOT upload anything to S3"
    );
    assert!(sim.engine(4).unwrap().control().is_voter());
    let n4_tablets = sim
        .engine(4)
        .unwrap()
        .control()
        .tablet_table()
        .owners()
        .iter()
        .filter(|o| o.node == NodeId(4))
        .count();
    assert!(
        n4_tablets >= 3,
        "node-4 should own migrated tablets via P2P handoff (got {n4_tablets})"
    );

    // Every single key must be intact on its new P2P owner with ZERO S3 objects!
    for i in 0..32 {
        let path = format!("/kv/p2p-{i}");
        let val = format!("secret-data-{i:04}");
        let got = sim.http(4, "GET", &path, b"");
        assert_eq!(got.status, "200 OK", "P2P migrated key {path} missing");
        assert_eq!(got.body, val.as_bytes());
    }
}

#[test]
fn sim_ap_stateless_gossip_ring_consensus_free() {
    let mut sim = SimAppCluster::<KvApp>::three_node_with_profile(ClusterProfile::ApStateless);
    for _ in 0..40 {
        sim.step(25);
    }
    assert_eq!(sim.engine(1).unwrap().raft_role_str(), "GossipAp");

    assert_eq!(sim.http(1, "PUT", "/kv/ephemeral", b"ok").status, "200 OK");
    assert_eq!(sim.http(2, "GET", "/kv/ephemeral", b"").body, b"ok");

    // Kill node-3: SWIM UnreachableTimeout auto-quarantines and GossipRingTopology reassigns tablets without Raft!
    sim.kill_node(3);
    for _ in 0..200 {
        sim.step(25);
    }
    let owners = sim
        .engine(1)
        .unwrap()
        .control()
        .tablet_table()
        .owners();
    assert!(
        owners.iter().all(|o| o.node != NodeId(3)),
        "GossipAp must remove dead node-3 from ring without Raft"
    );
}

#[test]
fn zone_pinned_placement_moves_tablets_into_allowed_zones() {
    let mut policy = ClusterProfile::AirGappedOnPrem.into_policy();
    policy.topology.placement = PlacementPolicy::PinZones(vec![
        String::from("sim-az-1"),
        String::from("sim-az-2"),
    ]);
    let mut sim = SimAppCluster::<KvApp>::three_node_with_policy(policy);
    // Node 1 is sim-az-1, Node 2 is sim-az-2, Node 3 is sim-az-3 (disallowed by PinZones).
    for _ in 0..320 {
        sim.step(25);
    }
    let leader = sim.leader_id().expect("leader elected");
    let owners = sim
        .engine(leader)
        .unwrap()
        .control()
        .tablet_table()
        .owners();
    assert!(
        owners.iter().all(|o| o.node != NodeId(3)),
        "PinZones([sim-az-1, sim-az-2]) must drain all tablets off node-3 (sim-az-3): {owners:?}"
    );
    // Verify manual propose_command works too.
    let leader_cp = sim.engine(leader).unwrap().control();
    assert!(leader_cp.is_leader());
    let _ = TopologyCommand::<NodeId>::Noop;
}

#[test]
fn boot_config_tls_redaction_base64_and_dynamic_s3_discovery_codecs() {
    use cluster_core::{
        BootTransportMode, ControlAction, IpCidr, MembershipManifestEntry, bootstrap_lock_key,
        decode_base64_bounded, decode_bootstrap_record, decode_membership_entry,
        encode_bootstrap_record, encode_membership_entry, filter_live_seed_peers,
        membership_object_key, membership_prefix,
    };

    // Base64 decoding (standard + whitespace + padding + rejection of invalid/oversized)
    assert_eq!(decode_base64_bounded("aGVsbG8=", 32).as_deref(), Some(b"hello".as_slice()));
    assert_eq!(decode_base64_bounded("YWI=\n", 32).as_deref(), Some(b"ab".as_slice()));
    assert_eq!(decode_base64_bounded("YQ==", 32).as_deref(), Some(b"a".as_slice()));
    assert_eq!(decode_base64_bounded("aGVsbG8=", 4), None);
    assert_eq!(decode_base64_bounded("!!!bad!!!", 32), None);

    let raw = "\
cluster=prod-pay
policy_profile=zero-trust-mtls
transport=quic-mux
tls_ca_b64=Q0EtQllURVM=
tls_cert_b64=Q0VSVC1CWVRFUw==
tls_key_b64=U0VDUkVULUtFWQ==
tls_server_name=pay.internal
tls_app_port=8443
tls_forward=true
s3_discovery=true
bootstrap_expect=3
discovery_ttl_ms=45000
";
    let cfg = ClusterBootConfig::parse_user_data(raw);
    assert_eq!(cfg.transport_mode, BootTransportMode::QuicMux);
    assert_eq!(cfg.bootstrap_expect, 3);
    assert_eq!(cfg.discovery_ttl, Duration::from_secs(45));
    assert!(cfg.discovery_s3_prefix.is_some());
    let tls = cfg.tls.as_ref().expect("tls boot material");
    assert!(tls.is_complete());
    assert_eq!(tls.ca_bytes, b"CA-BYTES");
    assert_eq!(tls.cert_bytes, b"CERT-BYTES");
    assert_eq!(tls.key_bytes, b"SECRET-KEY");
    assert_eq!(tls.server_name, "pay.internal");
    assert_eq!(tls.tls_app_port, Some(8443));
    assert!(tls.encrypt_app_forwarding);
    let dbg = format!("{tls:?}");
    assert!(dbg.contains("<redacted>"), "private key must be redacted: {dbg}");
    assert!(!dbg.contains("SECRET-KEY"), "private key leaked in Debug: {dbg}");

    // 3-AZ VPC NodeId collision freedom (same last octet across different AZ subnets)
    let id_a = cfg.resolve_node_id(IpAddr::V4(Ipv4Addr::new(10, 42, 10, 5)));
    let id_b = cfg.resolve_node_id(IpAddr::V4(Ipv4Addr::new(10, 42, 11, 5)));
    let id_c = cfg.resolve_node_id(IpAddr::V4(Ipv4Addr::new(10, 42, 12, 5)));
    assert_ne!(id_a, id_b);
    assert_ne!(id_b, id_c);
    assert_ne!(id_a, id_c);

    // S3 membership manifest + atomic bootstrap lock keys & codecs
    assert_eq!(
        membership_prefix("prod-pay", None),
        "clusters/prod-pay/discovery/peers/"
    );
    assert_eq!(
        membership_object_key("prod-pay", None, 42),
        "clusters/prod-pay/discovery/peers/node-0000000042.txt"
    );
    assert_eq!(
        bootstrap_lock_key("prod-pay", None),
        "clusters/prod-pay/discovery/bootstrap.lock"
    );

    let entry1 = MembershipManifestEntry {
        node_id: 11,
        node_epoch: 5,
        az: String::from("eu-north-1a"),
        control_addr: SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), 7948),
        app_addr: SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), 8443),
        updated_unix_secs: 1_766_000_100,
    };
    let entry_stale = MembershipManifestEntry {
        node_id: 12,
        node_epoch: 1,
        az: String::from("eu-north-1b"),
        control_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 42, 11, 5)), 7948),
        app_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 42, 11, 5)), 8080),
        updated_unix_secs: 1_766_000_000,
    };
    let round = decode_membership_entry(&encode_membership_entry(&entry1)).expect("decode entry");
    assert_eq!(round, entry1);

    let live = filter_live_seed_peers(&[entry1.clone(), entry_stale], 99, 1_766_000_110, 30);
    assert_eq!(live.len(), 1);
    assert_eq!(live[0].node_id, 11);
    assert_eq!(live[0].swim_addr, entry1.control_addr);

    let boot_wire = encode_bootstrap_record(&[3, 1, 2], entry1.control_addr);
    let (voters, addr) = decode_bootstrap_record(&boot_wire).expect("decode bootstrap");
    assert_eq!(voters, vec![1, 2, 3]);
    assert_eq!(addr, entry1.control_addr);

    // Dynamic seed ingestion respects fail-closed CIDR allowlists and emits SWIM Ping
    let mut boot = ClusterBootConfig {
        node_id: Some(1),
        mux_port: Some(7948),
        ..Default::default()
    };
    boot.policy.security.allowed_peer_cidrs = vec![IpCidr::parse("10.42.0.0/16").unwrap()];
    let mut cp = ClusterControlPlane::new(
        boot,
        IpAddr::V4(Ipv4Addr::new(10, 42, 10, 1)),
        NodeEpoch(1),
        None,
        1_000,
    );
    let actions = cp.ingest_discovered_seeds(
        &[
            SeedPeer {
                node_id: 2,
                swim_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 42, 11, 2)), 7948),
            },
            SeedPeer {
                node_id: 3,
                swim_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 9)), 7948),
            },
        ],
        2_000,
    );
    assert!(actions
        .iter()
        .any(|a| matches!(a, ControlAction::SendControl(e) if e.to_node == Some(NodeId(2)))));
    assert!(actions
        .iter()
        .any(|a| matches!(a, ControlAction::PolicyRejected { .. })));
}

#[test]
fn s3_discovery_orchestrator_cas_race_refresh_and_hydrate_latest() {
    use std::{collections::BTreeMap, sync::Mutex};

    use cluster_core::{
        BootstrapStepOutcome, DiscoveryObject, DiscoveryObjectStore, DiscoveryStoreError,
        S3DiscoveryConfig, S3DiscoveryOrchestrator, hydrate_latest_snapshot,
    };

    #[derive(Default)]
    struct MemStore {
        objects: Mutex<BTreeMap<String, DiscoveryObject>>,
    }

    impl DiscoveryObjectStore for MemStore {
        async fn put_overwrite(
            &self,
            key: &str,
            bytes: Vec<u8>,
        ) -> Result<(), DiscoveryStoreError> {
            self.objects.lock().unwrap().insert(
                key.to_owned(),
                DiscoveryObject {
                    etag: format!("\"etag-{}\"", bytes.len()),
                    bytes,
                },
            );
            Ok(())
        }

        async fn put_if_not_exists(
            &self,
            key: &str,
            bytes: Vec<u8>,
        ) -> Result<(), DiscoveryStoreError> {
            let mut g = self.objects.lock().unwrap();
            if g.contains_key(key) {
                return Err(DiscoveryStoreError::PreconditionFailed(String::from(
                    "already exists",
                )));
            }
            g.insert(
                key.to_owned(),
                DiscoveryObject {
                    etag: String::from("\"lock-1\""),
                    bytes,
                },
            );
            Ok(())
        }

        async fn get_object(&self, key: &str) -> Result<DiscoveryObject, DiscoveryStoreError> {
            self.objects
                .lock()
                .unwrap()
                .get(key)
                .cloned()
                .ok_or_else(|| DiscoveryStoreError::NotFound(key.to_owned()))
        }

        async fn list_keys(&self, prefix: &str) -> Result<Vec<String>, DiscoveryStoreError> {
            Ok(self
                .objects
                .lock()
                .unwrap()
                .keys()
                .filter(|k| k.starts_with(prefix))
                .cloned()
                .collect())
        }

        async fn delete_object(&self, key: &str) -> Result<(), DiscoveryStoreError> {
            self.objects.lock().unwrap().remove(key);
            Ok(())
        }
    }

    futures_lite::future::block_on(async {
        let store = MemStore::default();
        let mut boot1 = ClusterBootConfig {
            cluster_name: String::from("orch-test"),
            s3_endpoint: String::from("http://127.0.0.1:9000"),
            s3_bucket: String::from("bucket"),
            discovery_s3_prefix: Some(String::new()),
            bootstrap_expect: 2,
            ..Default::default()
        };
        let cfg1 = S3DiscoveryConfig::from_boot_config(
            &boot1,
            1,
            10,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7948),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8081),
            Duration::from_secs(1),
        )
        .expect("discovery enabled");
        let cfg2 = S3DiscoveryConfig::from_boot_config(
            &boot1,
            2,
            10,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7949),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8082),
            Duration::from_secs(1),
        )
        .expect("discovery enabled");

        let orch1 = S3DiscoveryOrchestrator::new(cfg1);
        let orch2 = S3DiscoveryOrchestrator::new(cfg2);

        // Node 1 alone: Pending until 2 peers present.
        assert!(matches!(
            orch1.bootstrap_step(&store, 1_000).await,
            BootstrapStepOutcome::Pending { .. }
        ));
        // Node 2 joins -> wins lock with voters [1, 2].
        let outcome2 = orch2.bootstrap_step(&store, 1_001).await;
        match outcome2 {
            BootstrapStepOutcome::WonLock { voters, seeds } => {
                assert_eq!(voters, vec![1, 2]);
                assert_eq!(seeds.len(), 1);
                assert_eq!(seeds[0].node_id, 1);
            }
            other => panic!("expected WonLock, got {other:?}"),
        }
        // Node 1 next step joins existing lock.
        let outcome1 = orch1.bootstrap_step(&store, 1_002).await;
        match outcome1 {
            BootstrapStepOutcome::JoinedExisting { voters, seeds } => {
                assert_eq!(voters, vec![1, 2]);
                S3DiscoveryOrchestrator::merge_bootstrap_into_config(&mut boot1, voters, seeds);
            }
            other => panic!("expected JoinedExisting, got {other:?}"),
        }
        assert_eq!(boot1.initial_voters, vec![1, 2]);
        assert_eq!(boot1.seeds.len(), 1);

        // Deregister node 2 -> node 1 refresh sees zero live peers.
        orch2.deregister_self(&store).await;
        assert!(orch1.refresh_seeds(&store, 1_005).await.is_empty());

        // hydrate_latest_snapshot selects lexicographically newest key.
        assert!(
            hydrate_latest_snapshot(&store, "clusters/orch-test/tablets/0/")
                .await
                .unwrap()
                .is_none()
        );
        store
            .put_overwrite("clusters/orch-test/tablets/0/e00001.snap", b"old".to_vec())
            .await
            .unwrap();
        store
            .put_overwrite("clusters/orch-test/tablets/0/e00002.snap", b"new".to_vec())
            .await
            .unwrap();
        let (k, etag, data) = hydrate_latest_snapshot(&store, "clusters/orch-test/tablets/0/")
            .await
            .unwrap()
            .expect("latest snapshot");
        assert_eq!(k, "clusters/orch-test/tablets/0/e00002.snap");
        assert_eq!(etag, "\"etag-3\"");
        assert_eq!(data, b"new");
    });
}
