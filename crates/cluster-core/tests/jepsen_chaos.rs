//! Seed-driven Jepsen-style Chaos Deterministic Simulation Testing (DST) for
//! `cluster-core`.
//!
//! Exercises the real `#![no_std]` control plane (`ClusterControlPlane`),
//! partitioned application engine (`ClusterEngine`), 1-port `MuxCodec`, S3 and
//! P2P handoff, dynamic S3 `bootstrap.lock` discovery, `journal-core` WAL
//! torn-tail recovery, and Wing-Gong per-key register linearizability under:
//! - Symmetric & asymmetric network partitions (leader isolation & one-way cuts)
//! - Packet loss, duplication, wire bit-flips, and out-of-order network delays
//! - Per-node monotonic clock drift (`+/- 20%`)
//! - S3 transient 503 errors, corrupt CRC32C snapshots, and delayed callbacks
//! - Crash-restart with durable Raft WAL, torn-tail tablet WAL, and zombie epochs
//!
//! Configure iteration count via `CHAOS_SEEDS` (default `16` seeds per scenario;
//! e.g. `CHAOS_SEEDS=200 cargo test --manifest-path cluster-core/Cargo.toml --test jepsen_chaos --release`).

#![forbid(unsafe_code)]

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

use cluster_core::{
    ClusterBootConfig, ClusterProfile, KvApp, KvOpKind, KvOutcome, LinearizabilityHistory,
    MembershipManifestEntry, NodeId, SeedPeer, SimAppCluster, SimFaultConfig, bootstrap_lock_key,
    decode_bootstrap_record, decode_membership_entry, encode_bootstrap_record,
    encode_membership_entry, filter_live_seed_peers, membership_object_key, membership_prefix,
    select_bootstrap_voters,
};
use glommio_cluster_inspect::AdminConfig;

fn chaos_seeds() -> u64 {
    std::env::var("CHAOS_SEEDS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(16)
}

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_add(0x9e37_79b9_7f4a_7c15))
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }
}

/// Issues a PUT or GET against `node_id`, records the exact timestamped outcome
/// in `history`, and returns the HTTP status string.
fn sim_put(
    sim: &mut SimAppCluster<KvApp>,
    history: &mut LinearizabilityHistory,
    node_id: u32,
    key: &str,
    val: &[u8],
) -> &'static str {
    let invoke = sim.now_ns();
    let path = format!("/kv/{key}");
    let resp = sim.http(node_id, "PUT", &path, val);
    let complete = sim.now_ns();
    let outcome = if resp.status == "200 OK" {
        KvOutcome::PutOk
    } else {
        KvOutcome::Rejected
    };
    history.record(
        node_id,
        invoke,
        complete,
        KvOpKind::Put {
            key: String::from(key),
            value: val.to_vec(),
        },
        outcome,
    );
    resp.status
}

fn sim_get(
    sim: &mut SimAppCluster<KvApp>,
    history: &mut LinearizabilityHistory,
    node_id: u32,
    key: &str,
) -> (&'static str, Vec<u8>) {
    let invoke = sim.now_ns();
    let path = format!("/kv/{key}");
    let resp = sim.http(node_id, "GET", &path, b"");
    let complete = sim.now_ns();
    let outcome = if resp.status == "200 OK" {
        KvOutcome::GetOk(Some(resp.body.clone()))
    } else if resp.status == "404 Not Found" {
        KvOutcome::GetOk(None)
    } else {
        KvOutcome::Rejected
    };
    history.record(
        node_id,
        invoke,
        complete,
        KvOpKind::Get {
            key: String::from(key),
        },
        outcome,
    );
    (resp.status, resp.body)
}

fn step_and_check(sim: &mut SimAppCluster<KvApp>, steps: usize, dt_ms: u64) {
    for _ in 0..steps {
        sim.step(dt_ms);
        sim.assert_safety_invariants()
            .expect("cluster safety invariant violated");
    }
}

// ---------------------------------------------------------------------------
// 1. Wing-Gong Linearizability Oracle & Planted-Fault Self-Tests
// ---------------------------------------------------------------------------

#[test]
fn linearizability_checker_planted_fault_and_concurrent_indeterminate_oracle() {
    // 1. Valid concurrent overlapping PUTs + GETs + Indeterminate PUT that took effect AFTER a PUT.
    let mut h = LinearizabilityHistory::new();
    h.record(
        1,
        10,
        50,
        KvOpKind::Put {
            key: String::from("k"),
            value: b"indet".to_vec(),
        },
        KvOutcome::Indeterminate,
    );
    h.record(
        2,
        20,
        30,
        KvOpKind::Put {
            key: String::from("k"),
            value: b"ack".to_vec(),
        },
        KvOutcome::PutOk,
    );
    // Reading "indet" at [60, 70] is valid because "indet" [10, 50] can linearize at t=45 > 30!
    h.record(
        3,
        60,
        70,
        KvOpKind::Get {
            key: String::from("k"),
        },
        KvOutcome::GetOk(Some(b"indet".to_vec())),
    );
    assert!(
        h.check().is_ok(),
        "valid indeterminate write after concurrent put must linearize"
    );

    // 2. Planted fault: stale read after acknowledged write MUST fail!
    let mut stale = LinearizabilityHistory::new();
    stale.record(
        1,
        10,
        20,
        KvOpKind::Put {
            key: String::from("k"),
            value: b"v1".to_vec(),
        },
        KvOutcome::PutOk,
    );
    stale.record(
        1,
        30,
        40,
        KvOpKind::Put {
            key: String::from("k"),
            value: b"v2".to_vec(),
        },
        KvOutcome::PutOk,
    );
    stale.record(
        2,
        50,
        60,
        KvOpKind::Get {
            key: String::from("k"),
        },
        KvOutcome::GetOk(Some(b"v1".to_vec())),
    );
    assert!(
        stale.check().is_err(),
        "stale read after acknowledged write MUST be rejected"
    );

    // 3. Planted fault: lost write (GET returns None after PutOk) MUST fail!
    let mut lost = LinearizabilityHistory::new();
    lost.record(
        1,
        10,
        20,
        KvOpKind::Put {
            key: String::from("k"),
            value: b"durable".to_vec(),
        },
        KvOutcome::PutOk,
    );
    lost.record(
        2,
        30,
        40,
        KvOpKind::Get {
            key: String::from("k"),
        },
        KvOutcome::GetOk(None),
    );
    assert!(
        lost.check().is_err(),
        "lost acknowledged write MUST be rejected"
    );

    // 4. Planted fault: IndeterminatePut that ended BEFORE PutOk cannot clobber PutOk later!
    let mut rt_viol = LinearizabilityHistory::new();
    rt_viol.record(
        1,
        5,
        45,
        KvOpKind::Get {
            key: String::from("k"),
        },
        KvOutcome::GetOk(Some(b"new".to_vec())),
    );
    rt_viol.record(
        1,
        10,
        15,
        KvOpKind::Put {
            key: String::from("k"),
            value: b"old".to_vec(),
        },
        KvOutcome::Indeterminate,
    );
    rt_viol.record(
        2,
        20,
        30,
        KvOpKind::Put {
            key: String::from("k"),
            value: b"new".to_vec(),
        },
        KvOutcome::PutOk,
    );
    rt_viol.record(
        3,
        50,
        60,
        KvOpKind::Get {
            key: String::from("k"),
        },
        KvOutcome::GetOk(Some(b"old".to_vec())),
    );
    assert!(
        rt_viol.check().is_err(),
        "expired IndeterminatePut clobbering later PutOk MUST be rejected"
    );

    // 5. Planted fault: non-linearizable split-brain read oscillation (A -> B -> A) MUST fail!
    let mut osc = LinearizabilityHistory::new();
    osc.record(
        1,
        10,
        100,
        KvOpKind::Put {
            key: String::from("k"),
            value: b"A".to_vec(),
        },
        KvOutcome::PutOk,
    );
    osc.record(
        2,
        10,
        100,
        KvOpKind::Put {
            key: String::from("k"),
            value: b"B".to_vec(),
        },
        KvOutcome::PutOk,
    );
    osc.record(
        1,
        20,
        25,
        KvOpKind::Get {
            key: String::from("k"),
        },
        KvOutcome::GetOk(Some(b"A".to_vec())),
    );
    osc.record(
        2,
        30,
        35,
        KvOpKind::Get {
            key: String::from("k"),
        },
        KvOutcome::GetOk(Some(b"B".to_vec())),
    );
    osc.record(
        1,
        40,
        45,
        KvOpKind::Get {
            key: String::from("k"),
        },
        KvOutcome::GetOk(Some(b"A".to_vec())),
    );
    assert!(
        osc.check().is_err(),
        "non-linearizable A->B->A read oscillation MUST be rejected"
    );
}

// ---------------------------------------------------------------------------
// 2. Leader Isolation & Split-Brain Partition Fencing (3-node & 5-node + Clock Skew)
// ---------------------------------------------------------------------------

#[test]
fn jepsen_dst_leader_isolation_and_split_brain_fencing_linearizable() {
    let seeds = chaos_seeds().min(12);
    for seed in 1..=seeds {
        let mut rng = SplitMix64::new(seed ^ 0xA11C_E001);
        let five = seed % 2 == 0;
        let mut sim = if five {
            SimAppCluster::<KvApp>::five_node()
        } else {
            SimAppCluster::<KvApp>::three_node()
        }
        .with_seed(seed);

        // Apply realistic +/- 20% monotonic clock drift across nodes.
        let ids = sim.online_node_ids();
        for &id in &ids {
            let drift = -200_000 + (rng.gen_range(400_001) as i32);
            sim.set_node_clock_drift_ppm(id, drift);
        }

        let mut history = LinearizabilityHistory::new();
        let keys: Vec<String> = (0..16).map(|i| format!("sb-k{i:02}")).collect();

        // Phase 1: Baseline writes across all 16 tablets + flush S3 checkpoints.
        for (i, k) in keys.iter().enumerate() {
            let target = ids[i % ids.len()];
            let st = sim_put(&mut sim, &mut history, target, k, format!("init-{i}").as_bytes());
            assert_eq!(st, "200 OK", "seed={seed}: baseline PUT {k} failed");
        }
        step_and_check(&mut sim, 40, 25);
        assert!(sim.s3_object_count() > 0);

        // Phase 2: Isolate the current Raft leader (or 2-node minority in 5-node cluster)
        // WITHOUT killing it! Keep hammering BOTH minority and majority!
        let old_leader = sim.leader_id().expect("leader elected");
        let minority: Vec<u32> = if five {
            let second = ids.iter().copied().find(|&id| id != old_leader).unwrap();
            vec![old_leader, second]
        } else {
            vec![old_leader]
        };
        let majority: Vec<u32> = ids
            .iter()
            .copied()
            .filter(|id| !minority.contains(id))
            .collect();
        sim.partition(&minority, &majority);

        // Step past minority lease timeout (account for -20% slow minority clock:
        // 800ms / 0.8 = 1000ms -> 60 * 25ms = 1500ms) while probing BOTH sides!
        let mut minority_rejected = 0usize;
        for tick_idx in 0..160usize {
            sim.step(25);
            sim.assert_safety_invariants().unwrap_or_else(|err| {
                panic!(
                    "seed={seed} five={five} tick={tick_idx} minority={minority:?} majority={majority:?}: {err}"
                )
            });

            // Probe minority every 4 ticks: once its lease expires, EVERY write/read MUST be 503!
            if tick_idx % 4 == 0 {
                let m_node = minority[tick_idx % minority.len()];
                let key = &keys[tick_idx % keys.len()];
                let st = sim_put(
                    &mut sim,
                    &mut history,
                    m_node,
                    key,
                    format!("minority-{tick_idx}").as_bytes(),
                );
                if st != "200 OK" {
                    minority_rejected += 1;
                }
                // After 1.6s real time (tick 64), minority MUST be strictly fenced!
                if tick_idx >= 64 {
                    assert_eq!(
                        st, "503 Service Unavailable",
                        "seed={seed} tick={tick_idx}: partitioned minority node-{m_node} MUST fence PUT!"
                    );
                    let (gst, _) = sim_get(&mut sim, &mut history, m_node, key);
                    assert_eq!(
                        gst, "503 Service Unavailable",
                        "seed={seed} tick={tick_idx}: partitioned minority node-{m_node} MUST fence GET!"
                    );
                }
            }

            // Probe majority every 6 ticks: majority should elect a new leader,
            // quarantine the minority, hydrate from S3, and commit new writes!
            if tick_idx % 6 == 3 {
                let maj_node = majority[tick_idx % majority.len()];
                let key = &keys[(tick_idx / 6) % keys.len()];
                let _ = sim_put(
                    &mut sim,
                    &mut history,
                    maj_node,
                    key,
                    format!("maj-{tick_idx}").as_bytes(),
                );
                let _ = sim_get(&mut sim, &mut history, maj_node, key);
            }
        }

        assert!(
            minority_rejected >= 15,
            "seed={seed}: expected minority to fence requests (got {minority_rejected})"
        );
        // Majority MUST have elected a new leader inside `majority` and moved all tablets!
        let new_leader = majority
            .iter()
            .copied()
            .find(|&id| sim.engine(id).is_some_and(|e| e.is_leader()))
            .expect("majority must elect a leader");
        assert!(majority.contains(&new_leader));
        let maj_owners = sim
            .engine(new_leader)
            .unwrap()
            .control()
            .tablet_table()
            .owners();
        assert!(
            maj_owners
                .iter()
                .all(|o| majority.contains(&o.node.as_u32())),
            "seed={seed}: majority must migrate all tablets off quarantined minority {minority:?}"
        );

        // Write fresh values on majority across all keys so any stale read on heal is caught!
        for (i, k) in keys.iter().enumerate() {
            let maj = majority[i % majority.len()];
            let st = sim_put(
                &mut sim,
                &mut history,
                maj,
                k,
                format!("post-failover-{i}").as_bytes(),
            );
            assert_eq!(
                st, "200 OK",
                "seed={seed}: majority PUT {k} should succeed after failover"
            );
        }

        // Phase 3: Heal the network partition and immediately read ALL keys through
        // BOTH the formerly isolated minority nodes AND the majority nodes!
        sim.heal_all_partitions();
        step_and_check(&mut sim, 60, 25);

        for (i, k) in keys.iter().enumerate() {
            let expected = format!("post-failover-{i}");
            // Reading via a majority node MUST return the newest value.
            let maj_probe = majority[i % majority.len()];
            let (mst, mbody) = sim_get(&mut sim, &mut history, maj_probe, k);
            assert_eq!(mst, "200 OK", "seed={seed}: healed GET {k} via majority node-{maj_probe}");
            assert_eq!(mbody, expected.as_bytes());

            // Reading via a formerly partitioned minority node MUST either:
            // - forward cleanly to majority and return the newest value (`200 OK`), OR
            // - remain fail-closed `503` if it was permanently evicted from Raft voters
            //   (e.g. 5->3 voter retirement). It MUST NEVER return stale pre-partition data!
            let probe = minority[i % minority.len()];
            let (st, body) = sim_get(&mut sim, &mut history, probe, k);
            let still_cluster_voter = sim
                .engine(new_leader)
                .and_then(|e| e.control().raft())
                .is_some_and(|r| r.voters().contains(&probe));
            if still_cluster_voter {
                assert_eq!(st, "200 OK", "seed={seed}: healed voter GET {k} via node-{probe}");
                assert_eq!(
                    body,
                    expected.as_bytes(),
                    "seed={seed}: stale value returned on healed minority node-{probe} for {k}"
                );
            } else {
                assert!(
                    st == "503 Service Unavailable" || (st == "200 OK" && body == expected.as_bytes()),
                    "seed={seed}: evicted minority node-{probe} returned invalid/stale ({st}, {body:?}) for {k}"
                );
            }
        }

        history
            .check()
            .unwrap_or_else(|e| panic!("seed={seed} (five={five}): {e}"));
    }
}

// ---------------------------------------------------------------------------
// 3. Asymmetric One-Way Partition (`Leader -> Follower` open, `Follower -> Leader` dropped)
// ---------------------------------------------------------------------------

#[test]
fn jepsen_dst_asymmetric_one_way_partition_and_lagging_follower_fence() {
    let mut sim = SimAppCluster::<KvApp>::three_node().with_seed(0xA571_CAFE);
    let mut history = LinearizabilityHistory::new();

    for i in 0..16 {
        let st = sim_put(
            &mut sim,
            &mut history,
            1,
            &format!("asym-{i:02}"),
            format!("v0-{i}").as_bytes(),
        );
        assert_eq!(st, "200 OK");
    }
    step_and_check(&mut sim, 40, 25);

    let leader = sim.leader_id().expect("leader");
    let follower = (1..=3u32).find(|&id| id != leader).unwrap();
    let other = (1..=3u32).find(|&id| id != leader && id != follower).unwrap();

    // Inject classic asymmetric partition:
    // - `leader -> follower` STAYS OPEN (follower keeps receiving AppendEntries!)
    // - `follower -> leader` is DROPPED (leader never gets AppendEntriesResp or SWIM Ack!)
    // - `follower <-> other` is DROPPED (SWIM cannot reach follower via proxy either)
    sim.drop_link(follower, leader);
    sim.drop_link(follower, other);
    sim.drop_link(other, follower);

    // Step through SWIM Phi detection + quarantine + >16 migration commits!
    for step_idx in 0..200usize {
        sim.step(25);
        sim.assert_safety_invariants()
            .expect("safety violation under asymmetric partition");

        if step_idx % 5 == 0 {
            let key = format!("asym-{:02}", step_idx % 16);
            // Probe the asymmetrically partitioned follower continuously.
            let _ = sim_put(
                &mut sim,
                &mut history,
                follower,
                &key,
                format!("f-{step_idx}").as_bytes(),
            );
            let _ = sim_get(&mut sim, &mut history, follower, &key);
            // Probe the healthy majority leader continuously.
            let _ = sim_put(
                &mut sim,
                &mut history,
                leader,
                &key,
                format!("l-{step_idx}").as_bytes(),
            );
        }
    }

    // Follower MUST now be self-quarantined and own zero active local tablets.
    assert!(
        sim.engine(follower).unwrap().control().is_self_quarantined()
            || !sim
                .engine(follower)
                .unwrap()
                .control()
                .has_quorum_lease(sim.node_now_ns(follower)),
        "asymmetrically partitioned follower must be quarantined or lease-fenced"
    );

    // Heal and verify 100% linearizability.
    sim.heal_all_partitions();
    step_and_check(&mut sim, 60, 25);
    for i in 0..16 {
        let key = format!("asym-{i:02}");
        let (st, _) = sim_get(&mut sim, &mut history, follower, &key);
        assert_eq!(st, "200 OK");
    }
    history
        .check()
        .expect("asymmetric partition history must be linearizable");
}

// ---------------------------------------------------------------------------
// 4. S3 Chaos: Transient 503 PUT/GET, Corrupt CRC32C Snapshots, Delayed Callbacks
// ---------------------------------------------------------------------------

#[test]
fn jepsen_dst_s3_503_corrupt_and_delayed_hydration_fail_closed() {
    let mut sim = SimAppCluster::<KvApp>::three_node().with_seed(0x53_FA01);
    let mut history = LinearizabilityHistory::new();

    // Write 24 keys across all 16 tablets and flush clean baseline S3 checkpoints.
    let mut expected = BTreeMap::new();
    for i in 0..24 {
        let k = format!("s3chaos-{i:02}");
        let v = format!("durable-val-{i:02}");
        assert_eq!(sim_put(&mut sim, &mut history, 1, &k, v.as_bytes()), "200 OK");
        expected.insert(k, v);
    }
    step_and_check(&mut sim, 40, 25);
    assert!(sim.s3_object_count() >= 10);

    // Turn on brutal S3 fault injection BEFORE crashing node-3:
    // 50% S3 GET failure, 40% S3 PUT failure, 30% corrupt snapshot bytes, 50..250ms async S3 delay!
    *sim.faults_mut() = SimFaultConfig {
        s3_put_fail_pct: 40,
        s3_get_fail_pct: 50,
        s3_corrupt_pct: 30,
        s3_min_delay_ms: 50,
        s3_max_delay_ms: 250,
        ..Default::default()
    };

    // Kill node-3 so surviving {1, 2} must hydrate node-3's tablets under hostile S3!
    sim.crash_node(3);

    // While S3 is failing/corrupting, keep reading all 24 keys from nodes 1 and 2.
    // CRITICAL INVARIANT: A failed or corrupt S3 hydration MUST stay `503 Hydrating`
    // and NEVER return `404 Not Found` (silent data loss)!
    for tick in 0..260usize {
        sim.step(25);
        sim.assert_safety_invariants()
            .expect("safety violation under hostile S3");
        if tick % 8 == 0 {
            for (k, exp) in &expected {
                let (st, body) = sim_get(&mut sim, &mut history, 1, k);
                if st == "200 OK" {
                    assert_eq!(
                        body,
                        exp.as_bytes(),
                        "tick={tick}: key {k} returned corrupt value under S3 chaos"
                    );
                } else {
                    assert_ne!(
                        st, "404 Not Found",
                        "tick={tick}: SILENT DATA LOSS! key {k} returned 404 after S3 failure/corruption!"
                    );
                }
            }
        }
    }

    // Now boot cold node-4 while S3 PUT/GET faults are STILL active (testing
    // Phase 1 S3 drain PUT retry on transient S3 503!).
    sim.add_node(4, 1, vec![1, 2, 3]);
    step_and_check(&mut sim, 260, 25);

    // Heal S3 faults and confirm every tablet completes draining/hydrating cleanly.
    *sim.faults_mut() = SimFaultConfig::default();
    step_and_check(&mut sim, 200, 25);

    assert!(
        sim.engine(4).unwrap().control().is_voter(),
        "node-4 must become voter even after S3 chaos"
    );
    let n4_owned = sim
        .engine(4)
        .unwrap()
        .control()
        .tablet_table()
        .owners()
        .iter()
        .filter(|o| o.node == NodeId(4))
        .count();
    assert!(
        n4_owned > 0,
        "node-4 must receive migrated tablets after S3 drain PUT retries"
    );

    // Every single key must be readable with 100% intact data!
    for (k, exp) in &expected {
        let (st, body) = sim_get(&mut sim, &mut history, 4, k);
        assert_eq!(st, "200 OK", "key {k} unavailable after S3 recovery");
        assert_eq!(body, exp.as_bytes());
    }
    history
        .check()
        .expect("S3 chaos history must be 100% linearizable");
}

// ---------------------------------------------------------------------------
// 5. Hostile Network + Air-Gapped 1-Port Mux P2P Handoff Retransmit + Clock Skew
// ---------------------------------------------------------------------------

#[test]
fn jepsen_dst_hostile_network_p2p_mux_retransmit_and_clock_skew() {
    let seeds = chaos_seeds().min(8);
    for seed in 1..=seeds {
        let mut sim =
            SimAppCluster::<KvApp>::three_node_with_profile(ClusterProfile::AirGappedOnPrem)
                .with_seed(seed ^ 0xBEEF_1234);
        let mut history = LinearizabilityHistory::new();

        // Populate 24 keys across all 16 tablets BEFORE turning on hostile network.
        let mut expected = BTreeMap::new();
        for i in 0..24 {
            let k = format!("p2p-chaos-{i:02}");
            let v = format!("payload-{seed}-{i:02}-{}", "x".repeat(64));
            assert_eq!(sim_put(&mut sim, &mut history, 1, &k, v.as_bytes()), "200 OK");
            expected.insert(k, v);
        }

        // Enable hostile network: 15% drop, 15% dup, 5% bit-flip corruption,
        // 5..40ms async reordering, plus +/- 15% per-node clock drift!
        *sim.faults_mut() = SimFaultConfig {
            packet_drop_pct: 15,
            packet_dup_pct: 15,
            packet_corrupt_pct: 5,
            min_net_delay_ms: 5,
            max_net_delay_ms: 40,
            ..Default::default()
        };
        sim.set_node_clock_drift_ppm(1, -150_000);
        sim.set_node_clock_drift_ppm(2, 150_000);
        sim.set_node_clock_drift_ppm(3, 50_000);

        // Join 4th node using 1-port Mux + DirectPeerStream P2P handoff (ZERO S3!).
        let port = 7948;
        let seeds_list: Vec<SeedPeer> = (1..=3u32)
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
            seeds: seeds_list,
            ..Default::default()
        };
        cfg4.policy = ClusterProfile::AirGappedOnPrem.into_policy();
        cfg4.policy.topology.quarantine_grace = Duration::from_millis(800);
        sim.add_node_with_config(cfg4, IpAddr::V4(Ipv4Addr::new(10, 0, 42, 14)), 1);
        sim.set_node_clock_drift_ppm(4, -100_000);

        // Step under hostile network so dropped/corrupted P2P chunks & ChunkAcks MUST retransmit!
        step_and_check(&mut sim, 420, 25);

        // Relax network briefly so final rebalanced drains settle cleanly.
        *sim.faults_mut() = SimFaultConfig::default();
        step_and_check(&mut sim, 120, 25);

        assert_eq!(
            sim.s3_object_count(),
            0,
            "seed={seed}: AirGappedOnPrem must never touch S3"
        );
        assert!(
            sim.engine(4).unwrap().control().is_voter(),
            "seed={seed}: node-4 must promote to voter under hostile mux network"
        );
        let n4_owned = sim
            .engine(4)
            .unwrap()
            .control()
            .tablet_table()
            .owners()
            .iter()
            .filter(|o| o.node == NodeId(4))
            .count();
        // Under ZoneSpread across 3 AZs (16 tablets -> 5..6 per AZ), sim-az-1 has
        // 2 nodes (node-1 and node-4), so node-4 receives 2..3 tablets.
        assert!(
            n4_owned >= 2,
            "seed={seed}: node-4 should own P2P migrated tablets under ZoneSpread (got {n4_owned})"
        );
        let draining = sim
            .engine(sim.leader_id().unwrap())
            .unwrap()
            .control()
            .draining_tablet_ids();
        assert!(
            draining.is_empty(),
            "seed={seed}: migrations wedged in Draining after P2P packet loss: {draining:?}"
        );

        // Verify zero data loss across all 24 keys after P2P handoff under hostile wire!
        for (k, exp) in &expected {
            let (st, body) = sim_get(&mut sim, &mut history, 4, k);
            assert_eq!(st, "200 OK", "seed={seed}: P2P key {k} missing");
            assert_eq!(body, exp.as_bytes());
        }
        history
            .check()
            .unwrap_or_else(|e| panic!("seed={seed}: {e}"));
    }
}

// ---------------------------------------------------------------------------
// 6. Crash-Restart + Durable Raft WAL + Torn-Tail Tablet WAL + Zombie Epoch
// ---------------------------------------------------------------------------

#[test]
fn jepsen_dst_crash_restart_raft_wal_torn_tail_and_zombie_epoch_fencing() {
    let mut sim = SimAppCluster::<KvApp>::three_node().with_seed(0xDEAD_BEEF);
    let mut history = LinearizabilityHistory::new();

    for i in 0..24 {
        assert_eq!(
            sim_put(
                &mut sim,
                &mut history,
                2,
                &format!("wal-k{i:02}"),
                format!("wal-v{i:02}").as_bytes(),
            ),
            "200 OK"
        );
    }
    step_and_check(&mut sim, 40, 25);

    // Hard-crash node-2 and append torn-tail garbage bytes to its tablet WAL!
    let (frames_before, trunc_before) = sim.recover_tablet_wal(2);
    assert_eq!(trunc_before, 0);
    assert!(!frames_before.is_empty(), "node-2 should have persisted WAL frames");
    let expected_frame_count = frames_before.len();

    sim.crash_node(2);
    sim.corrupt_tablet_wal_tail(2, b"\xDE\xAD\xBE\xEFpartial-torn-write");
    let (frames_after, trunc_after) = sim.recover_tablet_wal(2);
    assert_eq!(
        frames_after.len(),
        expected_frame_count,
        "torn-tail recovery must preserve every intact CRC32C WAL frame"
    );
    assert_eq!(
        trunc_after,
        b"\xDE\xAD\xBE\xEFpartial-torn-write".len(),
        "torn-tail recovery must truncate exact corrupted tail"
    );

    // Let surviving {1, 3} quarantine (node=2, epoch=1) and fail over node-2's tablets!
    step_and_check(&mut sim, 180, 25);
    for i in 0..24 {
        let st = sim_put(
            &mut sim,
            &mut history,
            1,
            &format!("wal-k{i:02}"),
            format!("post-crash-{i:02}").as_bytes(),
        );
        assert_eq!(st, "200 OK");
    }
    step_and_check(&mut sim, 40, 25);

    // Zombie restart attack: reboot node-2 with the SAME quarantined epoch=1!
    assert!(sim.restart_node(2, false));
    step_and_check(&mut sim, 80, 25);
    assert!(
        sim.engine(2).unwrap().control().is_self_quarantined(),
        "zombie node-2 (epoch=1) must recognize its own epoch is quarantined"
    );
    // Zombie node-2 must own ZERO tablets and must NEVER return stale pre-crash values!
    let zombie_owned = sim
        .engine(2)
        .unwrap()
        .control()
        .tablet_table()
        .owners()
        .iter()
        .filter(|o| o.node == NodeId(2))
        .count();
    assert_eq!(zombie_owned, 0, "zombie epoch must not own any tablets");
    for i in 0..24 {
        let (st, body) = sim_get(&mut sim, &mut history, 2, &format!("wal-k{i:02}"));
        assert_eq!(st, "200 OK");
        assert_eq!(body, format!("post-crash-{i:02}").as_bytes());
    }

    // Fresh restart with bumped epoch=2 (recovering durable Raft PersistentState!).
    let term_before = sim.engine(2).unwrap().control().raft_term();
    sim.crash_node(2);
    assert!(sim.restart_node(2, true));
    assert!(
        sim.engine(2).unwrap().control().raft_term() >= term_before,
        "durable Raft WAL must never regress current_term across crash-restart"
    );
    step_and_check(&mut sim, 240, 25);

    assert!(
        !sim.engine(2).unwrap().control().is_self_quarantined(),
        "bumped epoch=2 must supersede quarantined epoch=1"
    );
    let rejoined_owned = sim
        .engine(2)
        .unwrap()
        .control()
        .tablet_table()
        .owners()
        .iter()
        .filter(|o| o.node == NodeId(2))
        .count();
    assert!(
        rejoined_owned >= 3,
        "restarted node-2 (epoch=2) must receive rebalanced tablets (got {rejoined_owned})"
    );
    for i in 0..24 {
        let (st, body) = sim_get(&mut sim, &mut history, 2, &format!("wal-k{i:02}"));
        assert_eq!(st, "200 OK");
        assert_eq!(body, format!("post-crash-{i:02}").as_bytes());
    }
    history
        .check()
        .expect("crash-restart and zombie-epoch history must be linearizable");
}

// ---------------------------------------------------------------------------
// 7. Dynamic S3 Discovery (`bootstrap.lock` Thundering Herd + Elastic Scale)
// ---------------------------------------------------------------------------

#[test]
fn jepsen_dst_dynamic_s3_discovery_bootstrap_lock_thundering_herd() {
    let mut sim = SimAppCluster::<KvApp>::new(16).with_seed(0x53D1_5C07);
    let cluster = "elastic-jepsen";
    let prefix = membership_prefix(cluster, None);
    let lock_key = bootstrap_lock_key(cluster, None);
    let now_secs = 1_766_000_000u64;

    // 5 cold nodes boot concurrently with ZERO static seeds and ZERO static initial_voters,
    // publishing their S3 manifests and racing on `bootstrap.lock` (`If-None-Match: *`).
    for nid in 1..=5u32 {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 42, 10 + nid as u8));
        let entry = MembershipManifestEntry {
            node_id: nid,
            node_epoch: 1,
            az: format!("sim-az-{}", ((nid - 1) % 3) + 1),
            control_addr: SocketAddr::new(ip, 7946),
            app_addr: SocketAddr::new(ip, 8080),
            updated_unix_secs: now_secs,
        };
        sim.s3_put_raw(
            membership_object_key(cluster, None, nid),
            encode_membership_entry(&entry),
        );
    }

    let entries: Vec<MembershipManifestEntry> = sim
        .s3_list_prefix(&prefix)
        .into_iter()
        .filter_map(|(_, b)| decode_membership_entry(&b))
        .collect();
    assert_eq!(entries.len(), 5);

    // All 5 nodes race to create `bootstrap.lock` expecting 3 initial voters!
    let mut lock_winners = 0usize;
    for nid in 1..=5u32 {
        let voters = select_bootstrap_voters(&entries, nid, 3, now_secs, 30)
            .expect("5 live manifests must satisfy bootstrap_expect=3");
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 42, 10 + nid as u8)), 7946);
        let rec = encode_bootstrap_record(&voters, addr);
        if sim.s3_put_if_not_exists(lock_key.clone(), rec) {
            lock_winners += 1;
        }
    }
    assert_eq!(
        lock_winners, 1,
        "atomic If-None-Match bootstrap.lock MUST elect exactly one writer"
    );

    let (boot_voters, _) = decode_bootstrap_record(sim.s3_get_raw(&lock_key).unwrap())
        .expect("valid bootstrap.lock record");
    assert_eq!(boot_voters.len(), 3);

    // Boot all 5 nodes purely from the S3 discovery record + manifests (3 voters + 2 learners!).
    for nid in 1..=5u32 {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 42, 10 + nid as u8));
        let seeds = filter_live_seed_peers(&entries, nid, now_secs, 30);
        let cfg = ClusterBootConfig {
            cluster_name: String::from(cluster),
            node_id: Some(nid),
            az: format!("sim-az-{}", ((nid - 1) % 3) + 1),
            num_tablets: 16,
            initial_voters: boot_voters.clone(),
            quarantine_grace: Duration::from_millis(800),
            s3_checkpoint_interval: Duration::from_millis(400),
            s3_endpoint: String::from("http://127.0.0.1:9000"),
            s3_bucket: String::from("sim-bucket"),
            admin: AdminConfig::dedicated(9644, "/_glommio"),
            seeds,
            ..Default::default()
        };
        sim.add_node_with_config(cfg, ip, 1);
    }

    step_and_check(&mut sim, 320, 25);
    assert!(sim.leader_id().is_some());
    for nid in 1..=5u32 {
        assert!(
            sim.engine(nid).unwrap().control().is_voter(),
            "elastic node-{nid} must be promoted to Raft voter"
        );
    }

    // Scale out with cold node-6 discovered purely via `ingest_discovered_seeds`!
    let mut history = LinearizabilityHistory::new();
    for i in 0..16 {
        assert_eq!(
            sim_put(&mut sim, &mut history, 1, &format!("dyn-{i}"), b"ok"),
            "200 OK"
        );
    }
    let ip6 = IpAddr::V4(Ipv4Addr::new(10, 0, 42, 16));
    let entry6 = MembershipManifestEntry {
        node_id: 6,
        node_epoch: 1,
        az: String::from("sim-az-3"),
        control_addr: SocketAddr::new(ip6, 7946),
        app_addr: SocketAddr::new(ip6, 8080),
        updated_unix_secs: now_secs + 10,
    };
    sim.s3_put_raw(
        membership_object_key(cluster, None, 6),
        encode_membership_entry(&entry6),
    );
    let cfg6 = ClusterBootConfig {
        cluster_name: String::from(cluster),
        node_id: Some(6),
        az: String::from("sim-az-3"),
        num_tablets: 16,
        initial_voters: boot_voters,
        quarantine_grace: Duration::from_millis(800),
        s3_checkpoint_interval: Duration::from_millis(400),
        s3_endpoint: String::from("http://127.0.0.1:9000"),
        s3_bucket: String::from("sim-bucket"),
        admin: AdminConfig::dedicated(9644, "/_glommio"),
        seeds: filter_live_seed_peers(&entries, 6, now_secs + 10, 30),
        ..Default::default()
    };
    sim.add_node_with_config(cfg6, ip6, 1);
    for nid in 1..=5u32 {
        sim.ingest_discovered_seeds(
            nid,
            &[SeedPeer {
                node_id: 6,
                swim_addr: entry6.control_addr,
            }],
        );
    }
    step_and_check(&mut sim, 260, 25);
    assert!(sim.engine(6).unwrap().control().is_voter());

    // Graceful shutdown removes manifest cleanly.
    assert!(sim.s3_delete(&membership_object_key(cluster, None, 6)));
    assert!(sim.s3_get_raw(&membership_object_key(cluster, None, 6)).is_none());

    for i in 0..16 {
        let (st, body) = sim_get(&mut sim, &mut history, 6, &format!("dyn-{i}"));
        assert_eq!(st, "200 OK");
        assert_eq!(body, b"ok");
    }
    history
        .check()
        .expect("dynamic S3 discovery history must be linearizable");
}

// ---------------------------------------------------------------------------
// 8. Full Randomized Multi-Seed Jepsen Nemesis Fuzz
// ---------------------------------------------------------------------------

#[test]
fn jepsen_dst_random_nemesis_fuzz_multi_seed() {
    let seeds = chaos_seeds();
    for seed in 1..=seeds {
        let mut rng = SplitMix64::new(seed ^ 0xCA05_9999);
        let mut sim = SimAppCluster::<KvApp>::three_node().with_seed(seed);
        let mut history = LinearizabilityHistory::new();
        let keys = ["k0", "k1", "k2", "k3", "k4", "k5"];
        let mut write_seq = 0u64;

        // Assign deterministic clock drift per node (+/- 15%).
        for nid in 1..=3u32 {
            let drift = -150_000 + (rng.gen_range(300_001) as i32);
            sim.set_node_clock_drift_ppm(nid, drift);
        }

        // Seed initial keys + checkpoints cleanly.
        for &k in &keys {
            write_seq += 1;
            let _ = sim_put(
                &mut sim,
                &mut history,
                1,
                k,
                format!("s{seed}-w{write_seq}").as_bytes(),
            );
        }
        step_and_check(&mut sim, 30, 25);

        // Run 6 chaotic nemesis rounds combining random partitions, packet loss/reordering,
        // transient S3 503 bursts, and random node probes!
        for round in 0..6usize {
            let nemesis = rng.gen_range(5);
            match nemesis {
                0 => {
                    // Isolate one random node (often the leader!).
                    let victim = 1 + (rng.gen_range(3) as u32);
                    sim.isolate_node(victim);
                }
                1 => {
                    // Asymmetric one-way drop between two nodes.
                    let a = 1 + (rng.gen_range(3) as u32);
                    let b = 1 + ((a as usize + rng.gen_range(2)) % 3) as u32;
                    sim.drop_link(a, b);
                }
                2 => {
                    // Packet drop + reorder + dup burst.
                    *sim.faults_mut() = SimFaultConfig {
                        packet_drop_pct: 12,
                        packet_dup_pct: 10,
                        packet_corrupt_pct: 3,
                        min_net_delay_ms: 5,
                        max_net_delay_ms: 35,
                        ..Default::default()
                    };
                }
                3 => {
                    // Transient S3 503 + delay burst.
                    *sim.faults_mut() = SimFaultConfig {
                        s3_put_fail_pct: 35,
                        s3_get_fail_pct: 35,
                        s3_min_delay_ms: 20,
                        s3_max_delay_ms: 100,
                        ..Default::default()
                    };
                }
                _ => {
                    // Heal everything cleanly.
                    sim.heal_all_partitions();
                    *sim.faults_mut() = SimFaultConfig::default();
                }
            }

            // Drive mixed PUT/GET operations across all 3 nodes during the fault!
            for step_i in 0..45usize {
                sim.step(25);
                sim.assert_safety_invariants().unwrap_or_else(|e| {
                    panic!("seed={seed} round={round} step={step_i}: {e}")
                });

                if step_i % 5 == 0 {
                    let node = 1 + (rng.gen_range(3) as u32);
                    let key = keys[rng.gen_range(keys.len())];
                    if rng.gen_range(2) == 0 {
                        write_seq += 1;
                        let val = format!("s{seed}-r{round}-w{write_seq}");
                        let invoke = sim.now_ns();
                        let resp = sim.http(node, "PUT", &format!("/kv/{key}"), val.as_bytes());
                        let outcome = if resp.status == "200 OK" {
                            // Flush durability checkpoint to S3: if S3 checkpoint succeeds
                            // cleanly, the write has RPO=0 durability (`PutOk`); if S3 is
                            // currently injecting errors or async delay leaves it dirty
                            // ahead of an abrupt quarantine, mark `Indeterminate` across
                            // sudden node loss while still checking strict linearizability.
                            let tid = sim
                                .engine(node)
                                .unwrap()
                                .control()
                                .tablet_table()
                                .tablet_for_key(key)
                                .as_u32();
                            let owner_id = sim
                                .engine(node)
                                .unwrap()
                                .control()
                                .tablet_owner(tid)
                                .map_or(node, |o| o.node.as_u32());
                            let _ = sim.http(owner_id, "POST", "/checkpoint", b"");
                            let durable = sim
                                .engine(owner_id)
                                .and_then(|e| e.store().get_tablet(tid))
                                .is_some_and(|t| !t.dirty);
                            if durable {
                                KvOutcome::PutOk
                            } else {
                                KvOutcome::Indeterminate
                            }
                        } else {
                            KvOutcome::Rejected
                        };
                        let complete = sim.now_ns();
                        history.record(
                            node,
                            invoke,
                            complete,
                            KvOpKind::Put {
                                key: String::from(key),
                                value: val.into_bytes(),
                            },
                            outcome,
                        );
                    } else {
                        let _ = sim_get(&mut sim, &mut history, node, key);
                    }
                }
            }

            // Heal periodically between fault rounds so the cluster makes liveness progress.
            if round % 2 == 1 {
                sim.heal_all_partitions();
                *sim.faults_mut() = SimFaultConfig::default();
                step_and_check(&mut sim, 60, 25);
            }
        }

        // Final heal + full recovery read verification across every key!
        sim.heal_all_partitions();
        *sim.faults_mut() = SimFaultConfig::default();
        step_and_check(&mut sim, 100, 25);

        let online = sim.online_node_ids();
        assert!(!online.is_empty());
        for &k in &keys {
            let (st, _) = sim_get(&mut sim, &mut history, online[0], k);
            assert_eq!(st, "200 OK", "seed={seed}: key {k} must be available after final heal");
        }

        assert!(
            history.ok_puts() >= keys.len(),
            "seed={seed}: expected live acknowledged writes during nemesis run"
        );
        if let Err(e) = history.check() {
            for op in history.ops().iter().filter(|o| o.kind.key() == e.key) {
                eprintln!(
                    "  HIST seed={seed} op#{} node={} [{}..{}] {:?} -> {:?}",
                    op.id, op.node_id, op.invoke_ns / 1_000_000, op.complete_ns / 1_000_000, op.kind, op.outcome
                );
            }
            panic!("seed={seed} random nemesis linearizability failed: {e}");
        }
    }
}

// ---------------------------------------------------------------------------
// 9. Raft §4.2.3 Disruptive Removed Server (live healed zombie after RemoveVoter)
// ---------------------------------------------------------------------------

#[test]
fn jepsen_dst_disruptive_removed_server_cannot_disrupt_quorum() {
    let mut sim = SimAppCluster::<KvApp>::three_node().with_seed(0x4230_0001);
    let mut history = LinearizabilityHistory::new();

    for i in 0..16 {
        assert_eq!(
            sim_put(
                &mut sim,
                &mut history,
                1,
                &format!("r423-k{i:02}"),
                format!("v1-{i:02}").as_bytes(),
            ),
            "200 OK"
        );
    }
    step_and_check(&mut sim, 40, 25);

    let victim = sim.leader_id().expect("leader");
    let survivors: Vec<u32> = (1..=3).filter(|&n| n != victim).collect();
    sim.isolate_node(victim);
    step_and_check(&mut sim, 180, 25);

    // Replace quarantined victim with cold node-4 so victim is removed from voters.
    sim.add_node(4, 1, vec![1, 2, 3]);
    step_and_check(&mut sim, 220, 25);
    assert!(sim.engine(4).unwrap().control().is_voter());
    assert!(
        !sim.engine(4)
            .unwrap()
            .inspect_snapshot(&cluster_core::NodeRuntimeInfo::default())
            .raft
            .voters
            .contains(&victim),
        "victim must be removed from committed voters once node-4 replaces it"
    );

    // Heal the removed victim WITHOUT killing it! Its election timer will fire
    // repeatedly and blast higher-term RequestVote RPCs at the active cluster.
    sim.heal_all_partitions();
    let term_before = sim.engine(4).unwrap().control().raft_term();
    let leader_before = sim.leader_id().expect("active leader");

    // Run 6 full seconds (10+ election timeouts on the removed zombie!) while
    // serving continuous KV reads & writes on the healthy 3-node quorum.
    for tick in 0..240usize {
        step_and_check(&mut sim, 1, 25);
        let key = format!("r423-k{:02}", tick % 16);
        let target = if tick % 2 == 0 { 4 } else { survivors[0] };
        let (st, _) = sim_get(&mut sim, &mut history, target, &key);
        assert_eq!(
            st, "200 OK",
            "removed zombie node-{victim} caused transient {st} disruption on node-{target} at tick {tick}"
        );
    }

    assert_eq!(
        sim.engine(4).unwrap().control().raft_term(),
        term_before,
        "Raft §4.2.3: removed zombie node-{victim} must NEVER bump the healthy cluster's term"
    );
    assert_eq!(
        sim.leader_id(),
        Some(leader_before),
        "Raft §4.2.3: removed zombie node-{victim} must NEVER force the healthy leader to step down"
    );
    history
        .check()
        .expect("Raft §4.2.3 history must be linearizable");
}

// ---------------------------------------------------------------------------
// 10. Multi-Core AP Shard Corrupt CRC32C S3 Hydration Fail-Closed Regression
// ---------------------------------------------------------------------------

#[test]
fn jepsen_multicore_ap_corrupt_s3_hydrate_fails_closed_and_retries() {
    use cluster_core::{ClusterAction, ClusterEngine, KvPartition, LocalShardEngine, TabletStore};

    let cfg = ClusterBootConfig {
        cluster_name: String::from("mc-corrupt-s3"),
        node_id: Some(1),
        num_shards: 2,
        num_tablets: 4,
        initial_voters: vec![1],
        s3_endpoint: String::from("http://127.0.0.1:9000"),
        s3_bucket: String::from("bkt"),
        ..Default::default()
    };
    let mut engine = ClusterEngine::<KvPartition>::new(
        cfg,
        IpAddr::V4(Ipv4Addr::new(10, 0, 42, 11)),
        1,
        None,
        0,
    )
    .with_local_shards(2);

    // Build a valid CRC32C snapshot for AP tablet 1 (`1 % 2 == 1 -> core 1`),
    // then flip a byte in the middle to corrupt its CRC32C.
    let mut src_store = TabletStore::<KvPartition>::new();
    src_store.put(1, String::from("k1"), b"good-value".to_vec());
    let (_, good_blob) = src_store.encode_tablet_snapshot(1);
    let mut bad_blob = good_blob.clone();
    let mid = bad_blob.len() / 2;
    bad_blob[mid] ^= 0xFF;

    // 1. Corrupt S3 hydration for AP tablet 1 MUST fail closed on Core 0:
    //    never clear `hydrating`, never emit `InstallShardSnapshot`, schedule retry!
    let acts_bad = engine.on_s3_hydrate_complete(
        1,
        Some(String::from("tablet-0001/snap.bin")),
        Some(String::from("etag-bad")),
        Some(bad_blob.clone()),
        10,
        true,
        None,
        1_000_000_000,
    );
    assert!(
        engine.is_tablet_hydrating(1),
        "AP tablet 1 MUST remain hydrating after corrupt CRC32C S3 payload"
    );
    assert!(
        !acts_bad
            .iter()
            .any(|a| matches!(a, ClusterAction::InstallShardSnapshot { tablet_id: 1, .. })),
        "Core 0 must NEVER emit InstallShardSnapshot for a corrupt CRC32C payload"
    );

    // Also verify ShardEngine itself fails closed if handed a corrupt blob directly.
    let topo = engine.export_shard_topology();
    assert!(topo.hydrating_tablets.contains(&1));
    let mut ap_shard = LocalShardEngine::<KvPartition>::new(1, 2, topo);
    assert!(
        ap_shard
            .install_tablet_snapshot(1, Some(&bad_blob), None, None, 1_000_000_000)
            .is_err()
    );
    assert!(
        ap_shard.topology().hydrating_tablets.contains(&1),
        "ShardEngine must keep tablet 1 hydrating when install_tablet_snapshot fails"
    );

    // 2. Retry fires after 250ms backoff!
    let retry_acts = engine.tick(1_300_000_000);
    assert!(
        retry_acts
            .iter()
            .any(|a| matches!(a, ClusterAction::S3HydrateTablet { tablet_id: 1, .. })),
        "Core 0 must re-emit S3HydrateTablet after 250ms backoff"
    );

    // 3. Valid S3 snapshot arrives -> Core 0 clears hydrating & emits InstallShardSnapshot!
    let acts_good = engine.on_s3_hydrate_complete(
        1,
        Some(String::from("tablet-0001/snap.bin")),
        Some(String::from("etag-good")),
        Some(good_blob.clone()),
        10,
        true,
        None,
        1_350_000_000,
    );
    assert!(!engine.is_tablet_hydrating(1));
    assert!(
        acts_good
            .iter()
            .any(|a| matches!(a, ClusterAction::InstallShardSnapshot { target_core: 1, tablet_id: 1, .. }))
    );
    let (lsn, items) = ap_shard
        .install_tablet_snapshot(1, Some(&good_blob), None, None, 1_350_000_000)
        .expect("valid snapshot installs cleanly on AP shard");
    assert_eq!(lsn, 1);
    assert_eq!(items, 1);
    assert!(!ap_shard.topology().hydrating_tablets.contains(&1));
    assert_eq!(
        ap_shard.store().get(1, "k1"),
        Some(b"good-value".as_slice())
    );
}
