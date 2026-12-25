//! Round 2 Adversarial Jepsen Deterministic Simulation Test Suite (`jepsen_aphyr`).
//!
//! Inspired by published Jepsen analyses of Redpanda, Bufstream (S3-backed),
//! ScyllaDB, NATS 2.12.1, etcd 3.4.3, TiKV, and CockroachDB:
//! 1. Planted-bug oracle proofs for atomic CAS Wing-Gong linearizability and
//!    Set-Append monotonicity checkers.
//! 2. Bufstream / S3 delayed stale-epoch PUT resurrection attack (defeated by
//!    S3 Epoch-Fence-on-Hydration on both Core 0 and AP cores).
//! 3. Classic 5-node `bridge` and `majorities-ring` partitions under concurrent
//!    atomic CAS and Set-Append workloads.
//! 4. `SIGSTOP`/`SIGCONT` process pauses with buffered packet-burst delivery,
//!    `clock-strobe` jumps, and direct multi-core AP self-expiring lease proof.
//! 5. NATS / LazyFS disk `EIO` (`PersistRaftState` fail-closed suppression) and
//!    `bitflip-wal` CRC32C corruption detection.
//! 6. Simultaneous `kill-all` full-cluster cold reboot + 5-node rolling restart
//!    (verifying cold-boot S3 hydration prevents post-reboot `404` data loss).
//! 7. Multi-seed ScyllaDB/Redpanda kitchen-sink membership churn + nemesis fuzzer
//!    (scale with `CHAOS_SEEDS=500 cargo test --release --test jepsen_aphyr`).

use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

use cluster_core::{
    ClusterAction, ClusterBootConfig, ClusterEngine, KvApp, KvOpKind, KvOutcome,
    LinearizabilityHistory, LocalShardEngine, SeedPeer, SetHistory, SetOpKind, SetOutcome,
    SimAppCluster, SimFaultConfig, TabletStore, glommio_cluster_inspect::AdminConfig,
    parse_snapshot_key_epoch, tablet_snapshot_key,
};
use raft_fsm::{RaftSnapshot, StateMachine};
use tablet_topology::{NodeId, TabletId};

fn xorshift(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    x.wrapping_mul(0x2545_f491_4f6c_dd1d)
}

fn step_checked(sim: &mut SimAppCluster<KvApp>, ticks: usize, dt_ms: u64, ctx: &str) {
    for i in 0..ticks {
        sim.step(dt_ms);
        if let Err(v) = sim.assert_safety_invariants() {
            panic!("[{ctx}] tick {i} (now={}ms): {v}", sim.now_ns() / 1_000_000);
        }
    }
}

fn wait_for_leader(sim: &mut SimAppCluster<KvApp>, max_ticks: usize, ctx: &str) -> u32 {
    for _ in 0..max_ticks {
        step_checked(sim, 1, 20, ctx);
        if let Some(lid) = sim.leader_id()
            && let Some(eng) = sim.engine(lid)
            && eng.control().has_quorum_lease(sim.node_now_ns(lid))
        {
            return lid;
        }
    }
    panic!("[{ctx}] cluster failed to elect a quorum-backed leader within {max_ticks} ticks");
}

fn exec_cas(
    sim: &mut SimAppCluster<KvApp>,
    history: &mut LinearizabilityHistory,
    node_id: u32,
    key: &str,
    expected: Option<&[u8]>,
    new_val: &[u8],
) -> KvOutcome {
    let invoke_ns = sim.now_ns();
    let exp_param = match expected {
        Some(b) => core::str::from_utf8(b).expect("ascii cas value"),
        None => "__absent__",
    };
    let raw_path = format!("/kv/{key}?cas={exp_param}");
    let resp = sim.http(node_id, "PUT", &raw_path, new_val);
    let complete_ns = sim.now_ns();
    let outcome = match resp.status {
        "200 OK" => KvOutcome::CasOk,
        "412 Precondition Failed" => KvOutcome::CasFailed,
        "503 Service Unavailable" | "409 Conflict" => KvOutcome::Rejected,
        other => panic!("unexpected CAS HTTP status {other:?} body={:?}", String::from_utf8_lossy(&resp.body)),
    };
    history.record(
        node_id,
        invoke_ns,
        complete_ns,
        KvOpKind::Cas {
            key: String::from(key),
            expected: expected.map(|b| b.to_vec()),
            new_value: new_val.to_vec(),
        },
        outcome.clone(),
    );
    outcome
}

fn exec_put(
    sim: &mut SimAppCluster<KvApp>,
    history: &mut LinearizabilityHistory,
    node_id: u32,
    key: &str,
    val: &[u8],
) -> KvOutcome {
    let invoke_ns = sim.now_ns();
    let resp = sim.http(node_id, "PUT", &format!("/kv/{key}"), val);
    let complete_ns = sim.now_ns();
    let outcome = match resp.status {
        "200 OK" => KvOutcome::PutOk,
        "503 Service Unavailable" | "409 Conflict" => KvOutcome::Rejected,
        other => panic!("unexpected PUT status {other:?}"),
    };
    history.record(
        node_id,
        invoke_ns,
        complete_ns,
        KvOpKind::Put {
            key: String::from(key),
            value: val.to_vec(),
        },
        outcome.clone(),
    );
    outcome
}

fn exec_get(
    sim: &mut SimAppCluster<KvApp>,
    history: &mut LinearizabilityHistory,
    node_id: u32,
    key: &str,
) -> KvOutcome {
    let invoke_ns = sim.now_ns();
    let resp = sim.http(node_id, "GET", &format!("/kv/{key}"), b"");
    let complete_ns = sim.now_ns();
    let outcome = match resp.status {
        "200 OK" => KvOutcome::GetOk(Some(resp.body)),
        "404 Not Found" => KvOutcome::GetOk(None),
        "503 Service Unavailable" | "409 Conflict" => KvOutcome::Rejected,
        other => panic!("unexpected GET status {other:?}"),
    };
    history.record(
        node_id,
        invoke_ns,
        complete_ns,
        KvOpKind::Get {
            key: String::from(key),
        },
        outcome.clone(),
    );
    outcome
}

fn exec_append(
    sim: &mut SimAppCluster<KvApp>,
    set_hist: &mut SetHistory,
    node_id: u32,
    key: &str,
    elem: &str,
) -> SetOutcome {
    let invoke_ns = sim.now_ns();
    let resp = sim.http(node_id, "POST", &format!("/append/{key}"), elem.as_bytes());
    let complete_ns = sim.now_ns();
    let outcome = match resp.status {
        "200 OK" => SetOutcome::AppendOk,
        "503 Service Unavailable" | "409 Conflict" => SetOutcome::Rejected,
        other => panic!("unexpected APPEND status {other:?} body={:?}", String::from_utf8_lossy(&resp.body)),
    };
    set_hist.record(
        node_id,
        invoke_ns,
        complete_ns,
        SetOpKind::Append {
            key: String::from(key),
            element: String::from(elem),
        },
        outcome.clone(),
    );
    outcome
}

fn exec_set_read(
    sim: &mut SimAppCluster<KvApp>,
    set_hist: &mut SetHistory,
    node_id: u32,
    key: &str,
) -> SetOutcome {
    let invoke_ns = sim.now_ns();
    let resp = sim.http(node_id, "GET", &format!("/kv/{key}"), b"");
    let complete_ns = sim.now_ns();
    let outcome = match resp.status {
        "200 OK" => {
            let s = core::str::from_utf8(&resp.body).expect("utf8 set");
            let elems: Vec<String> = s
                .split(',')
                .filter(|x| !x.is_empty())
                .map(String::from)
                .collect();
            SetOutcome::ReadOk(elems)
        }
        "404 Not Found" => SetOutcome::ReadOk(Vec::new()),
        "503 Service Unavailable" | "409 Conflict" => SetOutcome::Rejected,
        other => panic!("unexpected SET READ status {other:?}"),
    };
    set_hist.record(
        node_id,
        invoke_ns,
        complete_ns,
        SetOpKind::Read {
            key: String::from(key),
        },
        outcome.clone(),
    );
    outcome
}

fn checkpoint_all_online(sim: &mut SimAppCluster<KvApp>) {
    let ids = sim.online_node_ids();
    for id in ids {
        if !sim.is_node_paused(id) {
            let _ = sim.http(id, "POST", "/checkpoint", b"");
        }
    }
}

fn wait_all_hydrated(sim: &mut SimAppCluster<KvApp>, max_ticks: usize, ctx: &str) {
    for _ in 0..max_ticks {
        step_checked(sim, 1, 20, ctx);
        let ids = sim.online_node_ids();
        let any_hydrating = ids.iter().any(|&id| {
            sim.engine(id).is_some_and(|e| {
                let n = e.control().tablet_table().num_tablets() as u32;
                (0..n).any(|tid| {
                    e.control()
                        .tablet_owner(tid)
                        .is_some_and(|o| o.node == NodeId(id))
                        && e.is_tablet_hydrating(tid)
                })
            })
        });
        if !any_hydrating && sim.leader_id().is_some() {
            return;
        }
    }
    panic!("[{ctx}] tablets remained hydrating after {max_ticks} ticks");
}

// ---------------------------------------------------------------------------
// 1. Planted-Bug Oracle Proofs (CAS Wing-Gong + Set-Append Monotonicity)
// ---------------------------------------------------------------------------

#[test]
fn aphyr_planted_oracle_proofs_cas_and_set_checkers() {
    // 1a. Dual concurrent CAS winners from the SAME expected state MUST fail!
    let mut dual_cas = LinearizabilityHistory::new();
    dual_cas.record(
        1,
        10,
        30,
        KvOpKind::Cas {
            key: String::from("lock"),
            expected: None,
            new_value: b"holder-a".to_vec(),
        },
        KvOutcome::CasOk,
    );
    dual_cas.record(
        2,
        15,
        35,
        KvOpKind::Cas {
            key: String::from("lock"),
            expected: None,
            new_value: b"holder-b".to_vec(),
        },
        KvOutcome::CasOk,
    );
    assert!(
        dual_cas.check().is_err(),
        "CAS oracle MUST catch split-brain dual CAS winners"
    );

    // 1b. Spurious CasFailed when register unambiguously matches expected MUST fail!
    let mut spurious_fail = LinearizabilityHistory::new();
    spurious_fail.record(
        1,
        10,
        20,
        KvOpKind::Put {
            key: String::from("k"),
            value: b"v1".to_vec(),
        },
        KvOutcome::PutOk,
    );
    spurious_fail.record(
        1,
        30,
        40,
        KvOpKind::Cas {
            key: String::from("k"),
            expected: Some(b"v1".to_vec()),
            new_value: b"v2".to_vec(),
        },
        KvOutcome::CasFailed,
    );
    assert!(
        spurious_fail.check().is_err(),
        "CAS oracle MUST catch spurious CasFailed"
    );

    // 1c. Valid concurrent CAS race + Indeterminate CAS that DID take effect passes!
    let mut valid_cas = LinearizabilityHistory::new();
    valid_cas.record(
        1,
        10,
        30,
        KvOpKind::Cas {
            key: String::from("lock"),
            expected: None,
            new_value: b"holder-a".to_vec(),
        },
        KvOutcome::CasOk,
    );
    valid_cas.record(
        2,
        15,
        35,
        KvOpKind::Cas {
            key: String::from("lock"),
            expected: None,
            new_value: b"holder-b".to_vec(),
        },
        KvOutcome::CasFailed,
    );
    valid_cas.record(
        1,
        40,
        60,
        KvOpKind::Cas {
            key: String::from("lock"),
            expected: Some(b"holder-a".to_vec()),
            new_value: b"holder-c".to_vec(),
        },
        KvOutcome::Indeterminate,
    );
    valid_cas.record(
        2,
        70,
        80,
        KvOpKind::Get {
            key: String::from("lock"),
        },
        KvOutcome::GetOk(Some(b"holder-c".to_vec())),
    );
    valid_cas
        .check()
        .expect("valid concurrent CAS + indeterminate CAS must linearize");

    // 1d. Set-Append checker MUST catch lost acknowledged append.
    let mut lost_append = SetHistory::new();
    lost_append.record(
        1,
        10,
        20,
        SetOpKind::Append {
            key: String::from("s"),
            element: String::from("e1"),
        },
        SetOutcome::AppendOk,
    );
    lost_append.record(
        1,
        30,
        40,
        SetOpKind::Append {
            key: String::from("s"),
            element: String::from("e2"),
        },
        SetOutcome::AppendOk,
    );
    lost_append.record(
        2,
        50,
        60,
        SetOpKind::Read {
            key: String::from("s"),
        },
        SetOutcome::ReadOk(vec![String::from("e1")]),
    );
    assert!(
        lost_append.check().is_err(),
        "SetHistory MUST catch lost acknowledged append"
    );

    // 1e. Set-Append checker MUST catch disappearing indeterminate element (rollback).
    let mut rollback = SetHistory::new();
    rollback.record(
        1,
        10,
        20,
        SetOpKind::Append {
            key: String::from("s"),
            element: String::from("e1"),
        },
        SetOutcome::Indeterminate,
    );
    rollback.record(
        2,
        30,
        40,
        SetOpKind::Read {
            key: String::from("s"),
        },
        SetOutcome::ReadOk(vec![String::from("e1")]),
    );
    rollback.record(
        3,
        50,
        60,
        SetOpKind::Read {
            key: String::from("s"),
        },
        SetOutcome::ReadOk(Vec::new()),
    );
    assert!(
        rollback.check().is_err(),
        "SetHistory MUST catch disappearing element rollback"
    );

    // 1f. Set-Append checker MUST catch phantom / rejected element resurrection.
    let mut phantom = SetHistory::new();
    phantom.record(
        1,
        10,
        20,
        SetOpKind::Append {
            key: String::from("s"),
            element: String::from("rejected-e"),
        },
        SetOutcome::Rejected,
    );
    phantom.record(
        1,
        30,
        40,
        SetOpKind::Read {
            key: String::from("s"),
        },
        SetOutcome::ReadOk(vec![String::from("rejected-e")]),
    );
    assert!(
        phantom.check().is_err(),
        "SetHistory MUST catch phantom/rejected element"
    );
}

// ---------------------------------------------------------------------------
// 2. Bufstream / S3 Delayed Stale-PUT Resurrection Defeated
// ---------------------------------------------------------------------------

#[test]
fn aphyr_bufstream_s3_delayed_stale_put_resurrection_defeated() {
    // Part A: Full 5-node cluster proof of both non-empty and empty-key delayed PUT attacks.
    let mut sim = SimAppCluster::<KvApp>::five_node().with_seed(0xB0F5_7001);
    wait_all_hydrated(&mut sim, 80, "bufstream-boot");
    let mut history = LinearizabilityHistory::new();

    // Find two keys mapping to the SAME tablet owned by node-1 at epoch=1.
    let tid = (0..16u32)
        .find(|&t| {
            sim.engine(1)
                .and_then(|e| e.control().tablet_owner(t))
                .is_some_and(|o| o.node == NodeId(1) && o.epoch.as_u64() == 1)
        })
        .expect("node-1 owns at least one tablet at epoch 1");
    let table = sim.engine(1).unwrap().control().tablet_table().clone();
    let mut keys_for_tid = Vec::new();
    for i in 0..500 {
        let k = format!("buf-k-{i}");
        if table.tablet_for_key(&k) == TabletId(tid) {
            keys_for_tid.push(k);
            if keys_for_tid.len() == 2 {
                break;
            }
        }
    }
    let k_nonempty = keys_for_tid[0].clone();
    let k_empty = keys_for_tid[1].clone();

    // Write k_nonempty = v1 at epoch=1 and checkpoint to S3 -> epoch-00000001-lsn-00000001.snap.
    assert_eq!(
        exec_put(&mut sim, &mut history, 1, &k_nonempty, b"v1"),
        KvOutcome::PutOk
    );
    checkpoint_all_online(&mut sim);
    step_checked(&mut sim, 10, 20, "bufstream-ckpt1");

    // Craft a delayed stale async PUT from node-1 at epoch=1, lsn=2 containing
    // BOTH an overwritten k_nonempty=v2_stale AND a newly written k_empty=ghost_v2!
    let mut stale_store = TabletStore::<cluster_core::KvPartition>::new();
    stale_store.put(tid, k_nonempty.clone(), b"v2_stale_resurrected".to_vec());
    stale_store.put(tid, k_empty.clone(), b"ghost_v2".to_vec());
    let (stale_lsn, stale_blob) = stale_store.encode_tablet_snapshot(tid);
    let stale_key = tablet_snapshot_key("sim-5node", tid, 1, stale_lsn);

    // Isolate node-1 -> surviving 4-of-5 quorum quarantines node-1 and moves `tid`
    // to a new owner `owner2` at epoch >= 2!
    sim.isolate_node(1);
    let mut owner2 = None;
    let mut epoch2 = 0u64;
    for _ in 0..250 {
        step_checked(&mut sim, 1, 20, "bufstream-failover1");
        if let Some(lid) = sim.leader_id()
            && lid != 1
            && let Some(o) = sim.engine(lid).and_then(|e| e.control().tablet_owner(tid))
            && o.node != NodeId(1)
            && o.epoch.as_u64() >= 2
            && sim.engine(o.node.as_u32()).is_some_and(|e| !e.is_tablet_hydrating(tid))
        {
            owner2 = Some(o.node.as_u32());
            epoch2 = o.epoch.as_u64();
            break;
        }
    }
    let owner2 = owner2.expect("tablet failed over to owner2 and completed epoch-fence hydration");

    // Confirm S3 Epoch-Fence-on-Hydration wrote an object at `epoch == epoch2`!
    let prefix = cluster_core::tablet_snapshot_prefix("sim-5node", tid);
    let objs_after_e2 = sim.s3_list_prefix(&prefix);
    assert!(
        objs_after_e2
            .iter()
            .any(|(k, _)| parse_snapshot_key_epoch(k) == Some(epoch2)),
        "owner2 MUST have written an epoch={epoch2} S3 fence object before activating! objs={:?}",
        objs_after_e2.iter().map(|(k, _)| k).collect::<Vec<_>>()
    );

    // Serve linearizable GETs on owner2 (NO new writes on owner2!):
    // k_nonempty -> v1, k_empty -> 404 None.
    step_checked(&mut sim, 1, 20, "bufstream-read-e2");
    assert_eq!(
        exec_get(&mut sim, &mut history, owner2, &k_nonempty),
        KvOutcome::GetOk(Some(b"v1".to_vec()))
    );
    assert_eq!(
        exec_get(&mut sim, &mut history, owner2, &k_empty),
        KvOutcome::GetOk(None)
    );

    // NOW the delayed stale epoch-1 PUT from isolated node-1 finally lands in S3!
    let land_at = sim.now_ns() + 20_000_000;
    sim.s3_put_delayed(1, tid, stale_key.clone(), stale_blob, land_at);
    step_checked(&mut sim, 5, 20, "bufstream-stale-put-lands");
    assert!(
        sim.s3_get_raw(&stale_key).is_some(),
        "delayed stale epoch-1 PUT must now be present in S3"
    );

    // Kill owner2 WITHOUT writing any new data -> surviving 3-of-5 quorum moves `tid` to `owner3` at epoch3 > epoch2!
    sim.kill_node(owner2);
    let mut owner3 = None;
    for _ in 0..250 {
        step_checked(&mut sim, 1, 20, "bufstream-failover2");
        if let Some(lid) = sim.leader_id()
            && lid != 1
            && lid != owner2
            && let Some(o) = sim.engine(lid).and_then(|e| e.control().tablet_owner(tid))
            && o.node != NodeId(1)
            && o.node != NodeId(owner2)
            && o.epoch.as_u64() > epoch2
            && sim.engine(o.node.as_u32()).is_some_and(|e| !e.is_tablet_hydrating(tid))
        {
            owner3 = Some(o.node.as_u32());
            break;
        }
    }
    let owner3 = owner3.expect("tablet failed over to owner3");

    // CRITICAL ASSERTION: owner3 MUST read v1 and None — NEVER the resurrected stale epoch-1 PUT!
    step_checked(&mut sim, 1, 20, "bufstream-read-e3");
    assert_eq!(
        exec_get(&mut sim, &mut history, owner3, &k_nonempty),
        KvOutcome::GetOk(Some(b"v1".to_vec())),
        "Bufstream anomaly: delayed stale epoch-1 PUT resurrected v2_stale_resurrected!"
    );
    assert_eq!(
        exec_get(&mut sim, &mut history, owner3, &k_empty),
        KvOutcome::GetOk(None),
        "Bufstream anomaly: delayed stale epoch-1 PUT resurrected ghost_v2 on empty key!"
    );
    history
        .check()
        .expect("Bufstream delayed stale-PUT history must be strictly linearizable");

    // Part B: Direct AP-Core (`LocalShardEngine`) S3 Epoch-Fence + 503 Retry Verification!
    let mut sim_ap = SimAppCluster::<KvApp>::three_node().with_seed(0xB0F5_7002);
    wait_all_hydrated(&mut sim_ap, 80, "bufstream-ap-boot");
    let ap_tid = 1u32; // 1 % 2 == 1 -> AP core 1
    let orig_owner = sim_ap
        .engine(1)
        .unwrap()
        .control()
        .tablet_owner(ap_tid)
        .unwrap()
        .node
        .as_u32();
    sim_ap.kill_node(orig_owner);
    let mut new_ap_owner = None;
    for _ in 0..250 {
        step_checked(&mut sim_ap, 1, 20, "bufstream-ap-failover");
        if let Some(lid) = sim_ap.leader_id()
            && let Some(o) = sim_ap.engine(lid).and_then(|e| e.control().tablet_owner(ap_tid))
            && o.node != NodeId(orig_owner)
            && o.epoch.as_u64() >= 2
        {
            new_ap_owner = Some((o.node.as_u32(), o.epoch.as_u64()));
            break;
        }
    }
    let (ap_node, ap_epoch) = new_ap_owner.expect("AP tablet failed over to epoch >= 2");
    // Build a 2-core ClusterEngine cloned from `ap_node`'s compacted Raft snapshot
    // so tablet 1 is owned by `ap_node` on core 1 at `ap_epoch >= 2` immediately on boot.
    let ap_raft = sim_ap.engine(ap_node).unwrap().control().raft().unwrap();
    let mut ap_persisted = ap_raft.persistent_state();
    ap_persisted.snapshot = Some(RaftSnapshot {
        last_included_index: ap_raft.last_applied(),
        last_included_term: ap_raft.current_term(),
        voters: ap_raft.voters().to_vec(),
        data: ap_raft.state_machine().snapshot(),
    });
    ap_persisted.log.clear();
    let encoded_raft = cluster_core::encode_persistent_state(&ap_persisted);
    let mut ap_cfg = sim_ap.engine(ap_node).unwrap().config().clone();
    ap_cfg.num_shards = 2;
    let ap_ip = sim_ap.engine(ap_node).unwrap().local_ip();
    let mut mc_eng = ClusterEngine::<cluster_core::KvPartition>::new(
        ap_cfg,
        ap_ip,
        2,
        Some(&encoded_raft),
        1_000_000_000,
    )
    .with_local_shards(2);
    assert!(mc_eng.is_tablet_hydrating(ap_tid));

    let mut snap_src = TabletStore::<cluster_core::KvPartition>::new();
    snap_src.put(ap_tid, String::from("ap-k"), b"ap-v1".to_vec());
    let (_, good_blob) = snap_src.encode_tablet_snapshot(ap_tid);
    let old_key = tablet_snapshot_key("sim-cluster", ap_tid, 1, 1);

    // Hydrate epoch-1 snapshot on an epoch >= 2 AP tablet -> MUST keep hydrating & emit epoch fence PUT!
    let acts = mc_eng.on_s3_hydrate_complete(
        ap_tid,
        Some(old_key),
        Some(String::from("etag-1")),
        Some(good_blob.clone()),
        5,
        true,
        None,
        1_050_000_000,
    );
    assert!(
        mc_eng.is_tablet_hydrating(ap_tid),
        "AP tablet MUST remain hydrating until epoch-fence PUT succeeds"
    );
    assert!(
        !acts
            .iter()
            .any(|a| matches!(a, ClusterAction::InstallShardSnapshot { tablet_id, .. } if *tablet_id == ap_tid)),
        "Core 0 must NOT install AP shard snapshot before epoch-fence PUT is durable in S3"
    );
    let fence_key = acts
        .iter()
        .find_map(|a| match a {
            ClusterAction::S3PutTabletSnapshot {
                tablet_id,
                epoch,
                key,
                ..
            } if *tablet_id == ap_tid && *epoch == ap_epoch => Some(key.clone()),
            _ => None,
        })
        .expect("AP tablet hydration MUST emit S3 epoch-fence PUT");

    // Inject S3 503 failure on the epoch-fence PUT -> MUST stay hydrating & retry after 250ms!
    let fail_acts = mc_eng.on_s3_put_complete(
        ap_tid,
        fence_key.clone(),
        None,
        0,
        5,
        None,
        false,
        Some(String::from("injected 503")),
        1_060_000_000,
    );
    assert!(mc_eng.is_tablet_hydrating(ap_tid));
    assert!(fail_acts.is_empty());

    let retry_acts = mc_eng.tick(1_350_000_000);
    assert!(
        retry_acts.iter().any(|a| matches!(
            a,
            ClusterAction::S3PutTabletSnapshot { tablet_id, key, .. }
                if *tablet_id == ap_tid && *key == fence_key
        )),
        "Core 0 MUST retry failed AP epoch-fence PUT after 250ms backoff"
    );

    // Epoch-fence PUT succeeds -> clears hydrating AND emits InstallShardSnapshot to AP core 1!
    let ok_acts = mc_eng.on_s3_put_complete(
        ap_tid,
        fence_key.clone(),
        Some(String::from("etag-fence")),
        good_blob.len() as u64,
        5,
        None,
        true,
        None,
        1_360_000_000,
    );
    assert!(!mc_eng.is_tablet_hydrating(ap_tid));
    assert!(
        ok_acts.iter().any(|a| matches!(
            a,
            ClusterAction::InstallShardSnapshot {
                target_core: 1,
                tablet_id,
                raw_snapshot: Some(_),
                ..
            } if *tablet_id == ap_tid
        )),
        "Core 0 MUST emit InstallShardSnapshot to AP core 1 once epoch-fence PUT completes"
    );
}

// ---------------------------------------------------------------------------
// 3. 5-Node `bridge` & `majorities-ring` Partitions with CAS + Set-Append
// ---------------------------------------------------------------------------

#[test]
fn aphyr_five_node_bridge_and_majorities_ring_with_cas_and_set() {
    let mut sim = SimAppCluster::<KvApp>::five_node()
        .with_seed(0xA941_0003)
        .with_faults(SimFaultConfig {
            packet_drop_pct: 4,
            min_net_delay_ms: 5,
            max_net_delay_ms: 35,
            s3_min_delay_ms: 5,
            s3_max_delay_ms: 25,
            ..Default::default()
        });
    wait_all_hydrated(&mut sim, 100, "bridge-ring-boot");

    let mut kv_hist = LinearizabilityHistory::new();
    let mut set_hist = SetHistory::new();
    let mut known_cas: BTreeMap<String, Option<String>> = BTreeMap::new();
    let cas_keys: Vec<String> = (0..6).map(|i| format!("cas-{i}")).collect();
    let set_keys: Vec<String> = (0..4).map(|i| format!("set-{i}")).collect();
    let mut rng = 0x51A7_C0DE_u64;
    let mut seq = 1u64;

    // Baseline CAS creation (`__absent__ -> init-<i?>`) and initial set appends.
    let lid = wait_for_leader(&mut sim, 100, "bridge-ring-init");
    for k in &cas_keys {
        let init_v = format!("v0-{k}");
        assert_eq!(
            exec_cas(&mut sim, &mut kv_hist, lid, k, None, init_v.as_bytes()),
            KvOutcome::CasOk
        );
        known_cas.insert(k.clone(), Some(init_v));
    }
    for sk in &set_keys {
        assert_eq!(
            exec_append(&mut sim, &mut set_hist, lid, sk, "e0"),
            SetOutcome::AppendOk
        );
    }
    checkpoint_all_online(&mut sim);
    step_checked(&mut sim, 20, 20, "bridge-ring-baseline");

    // Phase 1: Classic Jepsen `bridge` partition: {1, 2} <-> 3 <-> {4, 5}!
    sim.partition_bridge(&[1, 2], 3, &[4, 5]);
    for round in 0..80 {
        step_checked(&mut sim, 2, 20, "bridge-phase");
        let n1 = ((xorshift(&mut rng) % 5) + 1) as u32;
        let n2 = ((xorshift(&mut rng) % 5) + 1) as u32;
        let ck = &cas_keys[(round as usize) % cas_keys.len()];
        let exp = known_cas.get(ck).cloned().flatten();
        let next_a = format!("br-a-{seq}");
        let next_b = format!("br-b-{seq}");
        seq += 1;
        // Competing CAS from two different nodes using the SAME expected value!
        let r1 = exec_cas(
            &mut sim,
            &mut kv_hist,
            n1,
            ck,
            exp.as_deref().map(str::as_bytes),
            next_a.as_bytes(),
        );
        if r1 == KvOutcome::CasOk {
            known_cas.insert(ck.clone(), Some(next_a));
        }
        let r2 = exec_cas(
            &mut sim,
            &mut kv_hist,
            n2,
            ck,
            exp.as_deref().map(str::as_bytes),
            next_b.as_bytes(),
        );
        assert!(
            !(r1 == KvOutcome::CasOk && r2 == KvOutcome::CasOk),
            "dual CAS winners on {ck} during bridge partition!"
        );
        if r2 == KvOutcome::CasOk {
            known_cas.insert(ck.clone(), Some(next_b));
        }
        if round % 3 == 0 {
            let sk = &set_keys[(round as usize) % set_keys.len()];
            let elem = format!("br-{seq}");
            seq += 1;
            let _ = exec_append(&mut sim, &mut set_hist, n1, sk, &elem);
            step_checked(&mut sim, 1, 20, "bridge-set-read");
            let _ = exec_set_read(&mut sim, &mut set_hist, n2, sk);
        }
    }

    // Phase 2: Switch directly into Jepsen `majorities-ring` [1, 2, 3, 4, 5]!
    sim.partition_majorities_ring(&[1, 2, 3, 4, 5]);
    for round in 0..80 {
        step_checked(&mut sim, 2, 20, "ring-phase");
        let n1 = ((xorshift(&mut rng) % 5) + 1) as u32;
        let n2 = ((xorshift(&mut rng) % 5) + 1) as u32;
        let ck = &cas_keys[(round as usize) % cas_keys.len()];
        let exp = known_cas.get(ck).cloned().flatten();
        let next_a = format!("rg-a-{seq}");
        let next_b = format!("rg-b-{seq}");
        seq += 1;
        let r1 = exec_cas(
            &mut sim,
            &mut kv_hist,
            n1,
            ck,
            exp.as_deref().map(str::as_bytes),
            next_a.as_bytes(),
        );
        if r1 == KvOutcome::CasOk {
            known_cas.insert(ck.clone(), Some(next_a));
        }
        let r2 = exec_cas(
            &mut sim,
            &mut kv_hist,
            n2,
            ck,
            exp.as_deref().map(str::as_bytes),
            next_b.as_bytes(),
        );
        assert!(
            !(r1 == KvOutcome::CasOk && r2 == KvOutcome::CasOk),
            "dual CAS winners on {ck} during majorities-ring partition!"
        );
        if r2 == KvOutcome::CasOk {
            known_cas.insert(ck.clone(), Some(next_b));
        }
        if round % 3 == 0 {
            let sk = &set_keys[(round as usize) % set_keys.len()];
            let elem = format!("rg-{seq}");
            seq += 1;
            let _ = exec_append(&mut sim, &mut set_hist, n1, sk, &elem);
            step_checked(&mut sim, 1, 20, "ring-set-read");
            let _ = exec_set_read(&mut sim, &mut set_hist, n2, sk);
        }
    }

    // Phase 3: Heal all partitions and allow SWIM + Raft heartbeats + hydration to converge.
    sim.heal_all_partitions();
    sim.faults_mut().packet_drop_pct = 0;
    sim.faults_mut().max_net_delay_ms = 0;
    sim.faults_mut().s3_max_delay_ms = 0;
    step_checked(&mut sim, 60, 20, "bridge-ring-heal-converge");
    wait_all_hydrated(&mut sim, 200, "bridge-ring-heal");
    let final_lid = wait_for_leader(&mut sim, 120, "bridge-ring-final-leader");

    for k in &cas_keys {
        step_checked(&mut sim, 1, 20, "bridge-ring-final-kv");
        let got = exec_get(&mut sim, &mut kv_hist, final_lid, k);
        assert!(
            matches!(got, KvOutcome::GetOk(Some(_))),
            "expected readable CAS key {k} after heal, got {got:?}"
        );
    }
    for sk in &set_keys {
        step_checked(&mut sim, 1, 20, "bridge-ring-final-set");
        let got = exec_set_read(&mut sim, &mut set_hist, final_lid, sk);
        assert!(
            matches!(got, SetOutcome::ReadOk(ref v) if !v.is_empty()),
            "expected readable set {sk} after heal, got {got:?}"
        );
    }

    assert!(kv_hist.ok_cas() >= 10, "expected >=10 live CAS successes, got {}", kv_hist.ok_cas());
    assert!(set_hist.ok_appends() >= 6, "expected >=6 live set appends, got {}", set_hist.ok_appends());
    kv_hist
        .check()
        .expect("bridge + majorities-ring CAS history must be strictly linearizable");
    set_hist
        .check()
        .expect("bridge + majorities-ring Set-Append history must be monotonic with zero lost writes");
}

// ---------------------------------------------------------------------------
// 4. SIGSTOP/SIGCONT Pause, Clock-Strobe, and Multi-Core AP Lease Expiry
// ---------------------------------------------------------------------------

#[test]
fn aphyr_sigstop_pause_clock_strobe_and_multicore_ap_lease_expiry() {
    let mut sim = SimAppCluster::<KvApp>::five_node().with_seed(0x5165_7094);
    wait_all_hydrated(&mut sim, 100, "sigstop-boot");
    let mut kv_hist = LinearizabilityHistory::new();
    let mut set_hist = SetHistory::new();

    let orig_leader = wait_for_leader(&mut sim, 100, "sigstop-init-leader");
    // Find a key owned by `orig_leader`.
    let leader_tid = (0..16u32)
        .find(|&t| {
            sim.engine(orig_leader)
                .and_then(|e| e.control().tablet_owner(t))
                .is_some_and(|o| o.node == NodeId(orig_leader))
        })
        .expect("leader owns a tablet");
    let table = sim.engine(orig_leader).unwrap().control().tablet_table().clone();
    let key = (0..500)
        .map(|i| format!("pause-k-{i}"))
        .find(|k| table.tablet_for_key(k) == TabletId(leader_tid))
        .expect("found key on leader tablet");
    let set_key = (500..1000)
        .map(|i| format!("pause-s-{i}"))
        .find(|k| table.tablet_for_key(k) == TabletId(leader_tid))
        .expect("found set key on leader tablet");

    assert_eq!(
        exec_cas(&mut sim, &mut kv_hist, orig_leader, &key, None, b"before-pause"),
        KvOutcome::CasOk
    );
    assert_eq!(
        exec_append(&mut sim, &mut set_hist, orig_leader, &set_key, "p0"),
        SetOutcome::AppendOk
    );
    checkpoint_all_online(&mut sim);
    step_checked(&mut sim, 15, 20, "sigstop-ckpt");

    // SIGSTOP the active Raft leader while surviving 4 nodes fail over AND undergo clock-strobe!
    sim.pause_node(orig_leader);
    let survivors: Vec<u32> = (1..=5).filter(|&id| id != orig_leader).collect();
    for step_idx in 0..140 {
        if step_idx % 20 == 5 {
            let victim = survivors[(step_idx / 20) % survivors.len()];
            let delta = if (step_idx / 20) % 2 == 0 { 300 } else { -250 };
            sim.jump_node_clock_ms(victim, delta);
        }
        step_checked(&mut sim, 1, 20, "sigstop-during-freeze");
    }

    // Allow surviving 4 nodes to elect a quorum-backed leader after the strobe storm
    // while `orig_leader` remains SIGSTOPped!
    let new_leader = wait_for_leader(&mut sim, 100, "sigstop-new-leader");
    assert_ne!(new_leader, orig_leader);
    // Ensure `leader_tid` migrated away from paused `orig_leader` and finished hydration.
    for _ in 0..120 {
        step_checked(&mut sim, 1, 20, "sigstop-wait-migrate");
        if sim
            .engine(new_leader)
            .and_then(|e| e.control().tablet_owner(leader_tid))
            .is_some_and(|o| o.node != NodeId(orig_leader))
        {
            break;
        }
    }
    wait_all_hydrated(&mut sim, 100, "sigstop-post-failover-hydrate");

    // Mutate the migrated key via atomic CAS + Set-Append on the surviving majority!
    assert_eq!(
        exec_cas(
            &mut sim,
            &mut kv_hist,
            new_leader,
            &key,
            Some(b"before-pause"),
            b"after-failover"
        ),
        KvOutcome::CasOk
    );
    assert_eq!(
        exec_append(&mut sim, &mut set_hist, new_leader, &set_key, "p1"),
        SetOutcome::AppendOk
    );
    checkpoint_all_online(&mut sim);
    step_checked(&mut sim, 10, 20, "sigstop-pre-resume");

    // SIGCONT the frozen old leader (flushing buffered packets in a shockwave burst!).
    sim.resume_node(orig_leader);
    // Immediately probe the unfrozen ex-leader with a stale CAS expecting `before-pause`!
    // MUST NEVER succeed (`CasOk` would violate linearizability!).
    let stale_cas = exec_cas(
        &mut sim,
        &mut kv_hist,
        orig_leader,
        &key,
        Some(b"before-pause"),
        b"split-brain-stale",
    );
    assert_ne!(
        stale_cas,
        KvOutcome::CasOk,
        "SIGCONT unfrozen ex-leader MUST NEVER accept split-brain CAS!"
    );

    // Unfrozen ex-leader was quarantined during the 2.8s freeze: it MUST remain
    // fail-closed (`Rejected`) under its stale boot epoch while survivors serve `after-failover`!
    step_checked(&mut sim, 40, 20, "sigstop-post-resume");
    let quarantined_read = exec_get(&mut sim, &mut kv_hist, orig_leader, &key);
    assert!(
        sim.engine(orig_leader).unwrap().control().is_self_quarantined()
            && quarantined_read == KvOutcome::Rejected,
        "quarantined SIGCONT ex-leader must fail closed under stale epoch, got {quarantined_read:?}"
    );
    let got_kv = exec_get(&mut sim, &mut kv_hist, new_leader, &key);
    assert_eq!(
        got_kv,
        KvOutcome::GetOk(Some(b"after-failover".to_vec())),
        "surviving majority must serve after-failover"
    );
    let got_set = exec_set_read(&mut sim, &mut set_hist, new_leader, &set_key);
    assert_eq!(
        got_set,
        SetOutcome::ReadOk(vec![String::from("p0"), String::from("p1")])
    );

    kv_hist.check().expect("SIGSTOP + clock-strobe KV history must linearize");
    set_hist.check().expect("SIGSTOP + clock-strobe Set history must be monotonic");

    // Part B: Direct Multi-Core AP Core Self-Expiring Quorum Lease Proof!
    // Export a fresh `ShardTopologySnapshot` from a quorum-backed multi-voter node
    // (`new_leader`), install it on an AP `LocalShardEngine`, prove writes succeed
    // before `lease_expires_at_ns`, then FREEZE Core 0 (no updates!) and advance AP
    // core clock past `lease_expires_at_ns` -> AP core MUST auto-fence with 503!
    let mut topo = sim.engine(new_leader).unwrap().export_shard_topology();
    let deadline = topo
        .lease_expires_at_ns
        .expect("multi-voter RaftCp topology MUST publish a finite quorum lease deadline");
    assert!(
        !topo.quorum_lost && deadline > sim.node_now_ns(new_leader),
        "fresh lease deadline {deadline} must exceed current node clock {}",
        sim.node_now_ns(new_leader)
    );
    // Pick an odd tablet owned by `new_leader` so it maps to AP core 1 (`tid % 2 == 1`).
    let ap_tid = (0..16u32)
        .find(|&t| {
            t % 2 == 1
                && topo.owner(t).is_some_and(|o| o.node == NodeId(new_leader))
                && !topo.is_draining(t)
        })
        .expect("new_leader owns an odd tablet");
    topo.hydrating_tablets.remove(&ap_tid);
    let ap_key = (0..500)
        .map(|i| format!("ap-lease-{i}"))
        .find(|k| topo.table.tablet_for_key(k) == TabletId(ap_tid))
        .expect("found key for AP tablet");

    let mut ap_shard = LocalShardEngine::<cluster_core::KvPartition>::new(1, 2, topo);
    let mut app = KvApp;
    let put_path = format!("/kv/{ap_key}");
    let req_ok = cluster_core::AppRequest::new("PUT", &put_path, &put_path, b"live-before-stall");
    let (out_before, _) = ap_shard.dispatch_http(&mut app, &req_ok, deadline);
    let (staged_tid, staged_ep, staged_lsn) = match out_before {
        cluster_core::AppOutcome::PersistThenRespond {
            tablet_id,
            epoch,
            lsn,
            ref response,
        } if response.status == "200 OK" => (tablet_id, epoch, lsn),
        other => panic!("AP core write at t == deadline MUST stage 200 OK, got {other:?}"),
    };
    assert!(
        ap_shard
            .commit_staged_write(staged_tid, staged_ep, staged_lsn, deadline)
            .is_ok(),
        "AP core commit at t == deadline MUST succeed"
    );

    // Core 0 stalls (NO UpdateTopology arrives!), AP core clock crosses `deadline + 1`!
    let stalled_now = deadline.saturating_add(1);
    let req_stalled = cluster_core::AppRequest::new("PUT", &put_path, &put_path, b"split-brain-ap");
    let (out_after_put, _) = ap_shard.dispatch_http(&mut app, &req_stalled, stalled_now);
    assert!(
        matches!(out_after_put, cluster_core::AppOutcome::Respond(ref r) if r.status == "503 Service Unavailable"),
        "AP core MUST self-fence PUT with 503 quorum_lost once Core 0 stalls past lease deadline! got {out_after_put:?}"
    );
    let req_get = cluster_core::AppRequest::new("GET", &put_path, &put_path, b"");
    let (out_after_get, _) = ap_shard.dispatch_http(&mut app, &req_get, stalled_now);
    assert!(
        matches!(out_after_get, cluster_core::AppOutcome::Respond(ref r) if r.status == "503 Service Unavailable"),
        "AP core MUST self-fence GET with 503 quorum_lost once Core 0 stalls past lease deadline! got {out_after_get:?}"
    );
    let app_path = format!("/append/{ap_key}");
    let req_app = cluster_core::AppRequest::new("POST", &app_path, &app_path, b"x");
    let (out_after_append, _) = ap_shard.dispatch_http(&mut app, &req_app, stalled_now);
    assert!(
        matches!(out_after_append, cluster_core::AppOutcome::Respond(ref r) if r.status == "503 Service Unavailable"),
        "AP core MUST self-fence POST /append with 503 quorum_lost once Core 0 stalls past lease deadline!"
    );
}

// ---------------------------------------------------------------------------
// 5. NATS / LazyFS Disk Failure (`PersistRaftState` Suppression) & WAL Bitflip
// ---------------------------------------------------------------------------

#[test]
fn aphyr_nats_lazyfs_disk_fail_persist_suppression_and_wal_corruption() {
    let mut sim = SimAppCluster::<KvApp>::three_node().with_seed(0x4A75_E105);
    wait_all_hydrated(&mut sim, 100, "lazyfs-boot");
    let mut kv_hist = LinearizabilityHistory::new();

    let lid = wait_for_leader(&mut sim, 100, "lazyfs-leader");
    let follower = (1..=3).find(|&id| id != lid).unwrap();
    let other_follower = (1..=3).find(|&id| id != lid && id != follower).unwrap();

    assert_eq!(
        exec_cas(&mut sim, &mut kv_hist, lid, "disk-k", None, b"v1"),
        KvOutcome::CasOk
    );
    checkpoint_all_online(&mut sim);
    step_checked(&mut sim, 10, 20, "lazyfs-ckpt");

    // Inject persistent disk EIO on `follower` (LazyFS failure) while isolating `lid`
    // to force elections across multiple terms! Because `follower` cannot durably persist
    // its term/vote, outbound Raft RPCs from `follower` MUST be suppressed fail-closed!
    sim.set_disk_fail(follower, true);
    sim.isolate_node(lid);
    step_checked(&mut sim, 60, 20, "lazyfs-eio-elections");

    // Crash and restart `follower` from its OLD persisted disk state while `lid` heals!
    // If `follower` had emitted a vote without persisting it, restarting with old disk state
    // could double-vote in the same term and elect TWO leaders -> `election-safety` violation!
    sim.kill_node(follower);
    sim.set_disk_fail(follower, false);
    sim.heal_all_partitions();
    assert!(sim.restart_node(follower, true));
    step_checked(&mut sim, 120, 20, "lazyfs-post-restart");

    let new_lid = wait_for_leader(&mut sim, 120, "lazyfs-recovered-leader");
    wait_all_hydrated(&mut sim, 100, "lazyfs-recovered-hydrate");
    assert_eq!(
        exec_cas(&mut sim, &mut kv_hist, new_lid, "disk-k", Some(b"v1"), b"v2"),
        KvOutcome::CasOk
    );
    assert_eq!(
        exec_get(&mut sim, &mut kv_hist, other_follower, "disk-k"),
        KvOutcome::GetOk(Some(b"v2".to_vec()))
    );
    kv_hist.check().expect("LazyFS disk EIO history must linearize");

    // WAL Bitflip test (`bitflip-wal`): corrupt Raft persisted state on `follower`,
    // verify CRC32C check deterministically detects the corruption!
    assert_eq!(sim.persisted_raft_state_valid(follower), Some(true));
    assert!(sim.corrupt_raft_state(follower));
    assert_eq!(
        sim.persisted_raft_state_valid(follower),
        Some(false),
        "CRC32C Raft state decoder MUST detect bitflip corruption"
    );
}

// ---------------------------------------------------------------------------
// 6. Simultaneous `kill-all` Cold Reboot & 5-Node Rolling Restart
// ---------------------------------------------------------------------------

#[test]
fn aphyr_rolling_restart_and_simultaneous_kill_all_cold_reboot() {
    // Part A: Simultaneous `kill-all` full-cluster power outage + cold reboot!
    let mut sim = SimAppCluster::<KvApp>::three_node().with_seed(0xC01D_8007);
    wait_all_hydrated(&mut sim, 100, "killall-boot");
    let mut kv_hist = LinearizabilityHistory::new();
    let mut set_hist = SetHistory::new();
    let lid = wait_for_leader(&mut sim, 100, "killall-leader");

    let mut expected_kv = BTreeMap::new();
    for i in 0..16 {
        let k = format!("cold-k-{i}");
        let v = format!("cold-val-{i}");
        assert_eq!(
            exec_cas(&mut sim, &mut kv_hist, lid, &k, None, v.as_bytes()),
            KvOutcome::CasOk
        );
        expected_kv.insert(k, v);
    }
    for i in 0..8 {
        let sk = format!("cold-s-{i}");
        assert_eq!(
            exec_append(&mut sim, &mut set_hist, lid, &sk, &format!("a-{i}")),
            SetOutcome::AppendOk
        );
        assert_eq!(
            exec_append(&mut sim, &mut set_hist, lid, &sk, &format!("b-{i}")),
            SetOutcome::AppendOk
        );
    }
    checkpoint_all_online(&mut sim);
    step_checked(&mut sim, 20, 20, "killall-pre-outage-ckpt");

    // Kill ALL 3 nodes simultaneously (datacenter power loss)!
    sim.kill_node(1);
    sim.kill_node(2);
    sim.kill_node(3);
    sim.step(1_000);

    // Cold-reboot ALL 3 nodes simultaneously from durable Raft WAL + S3 bucket!
    assert!(sim.restart_node(1, true));
    assert!(sim.restart_node(2, true));
    assert!(sim.restart_node(3, true));
    let reboot_lid = wait_for_leader(&mut sim, 200, "killall-reboot-leader");
    wait_all_hydrated(&mut sim, 200, "killall-reboot-hydrate");

    // EVERY SINGLE checkpointed CAS key and Set key MUST survive!
    for (k, exp_v) in &expected_kv {
        step_checked(&mut sim, 1, 20, "killall-verify-kv");
        assert_eq!(
            exec_get(&mut sim, &mut kv_hist, reboot_lid, k),
            KvOutcome::GetOk(Some(exp_v.as_bytes().to_vec())),
            "kill-all cold reboot lost checkpointed key {k}!"
        );
    }
    for i in 0..8 {
        let sk = format!("cold-s-{i}");
        step_checked(&mut sim, 1, 20, "killall-verify-set");
        assert_eq!(
            exec_set_read(&mut sim, &mut set_hist, reboot_lid, &sk),
            SetOutcome::ReadOk(vec![format!("a-{i}"), format!("b-{i}")]),
            "kill-all cold reboot lost checkpointed set {sk}!"
        );
    }
    kv_hist.check().expect("kill-all cold reboot KV history must linearize");
    set_hist.check().expect("kill-all cold reboot Set history must be monotonic");

    // Part B: 5-node fast rolling restart (< quarantine_grace) with continuous live writes!
    let mut sim5 = SimAppCluster::<KvApp>::five_node().with_seed(0x8011_1465);
    wait_all_hydrated(&mut sim5, 100, "rolling-boot");
    let mut r_kv = LinearizabilityHistory::new();
    let mut r_set = SetHistory::new();
    let mut r_expected: BTreeMap<String, String> = BTreeMap::new();
    let lid5 = wait_for_leader(&mut sim5, 100, "rolling-init");
    for i in 0..8 {
        let k = format!("roll-k-{i}");
        let v = format!("v0-{i}");
        assert_eq!(
            exec_cas(&mut sim5, &mut r_kv, lid5, &k, None, v.as_bytes()),
            KvOutcome::CasOk
        );
        r_expected.insert(k, v);
    }
    assert_eq!(
        exec_append(&mut sim5, &mut r_set, lid5, "roll-set", "init"),
        SetOutcome::AppendOk
    );
    checkpoint_all_online(&mut sim5);
    step_checked(&mut sim5, 15, 20, "rolling-ckpt-init");

    for victim in 1..=5u32 {
        // Flush checkpoints cleanly (simulating graceful rolling restart / upgrade),
        // crash `victim`, wait 200ms (< 800ms quarantine_grace!), and restart `victim`.
        checkpoint_all_online(&mut sim5);
        step_checked(&mut sim5, 5, 20, "rolling-pre-kill");
        sim5.kill_node(victim);
        step_checked(&mut sim5, 10, 20, "rolling-down");
        assert!(sim5.restart_node(victim, true));
        wait_all_hydrated(&mut sim5, 120, "rolling-post-restart");

        // Immediately perform a live CAS and Set-Append routed through the just-restarted node!
        let k = format!("roll-k-{}", victim % 8);
        let prev = r_expected.get(&k).unwrap().clone();
        let next = format!("v-after-restart-{victim}");
        let res = exec_cas(&mut sim5, &mut r_kv, victim, &k, Some(prev.as_bytes()), next.as_bytes());
        if res == KvOutcome::CasOk {
            r_expected.insert(k, next);
        }
        let _ = exec_append(&mut sim5, &mut r_set, victim, "roll-set", &format!("r-{victim}"));
        step_checked(&mut sim5, 1, 20, "rolling-read-verify");
        let _ = exec_set_read(&mut sim5, &mut r_set, victim, "roll-set");
    }

    let final_lid5 = wait_for_leader(&mut sim5, 100, "rolling-final-leader");
    for (k, exp) in &r_expected {
        step_checked(&mut sim5, 1, 20, "rolling-final-kv");
        assert_eq!(
            exec_get(&mut sim5, &mut r_kv, final_lid5, k),
            KvOutcome::GetOk(Some(exp.as_bytes().to_vec()))
        );
    }
    step_checked(&mut sim5, 1, 20, "rolling-final-set");
    let final_set = exec_set_read(&mut sim5, &mut r_set, final_lid5, "roll-set");
    assert!(matches!(final_set, SetOutcome::ReadOk(ref v) if v.contains(&String::from("init"))));
    r_kv.check().expect("5-node rolling restart KV history must linearize");
    r_set.check().expect("5-node rolling restart Set history must be monotonic");
}

// ---------------------------------------------------------------------------
// 7. ScyllaDB / Redpanda Membership Churn + Kitchen-Sink Nemesis Fuzzer
// ---------------------------------------------------------------------------

#[test]
fn aphyr_scylladb_redpanda_membership_churn_kitchen_sink_fuzz() {
    let seeds: u64 = std::env::var("CHAOS_SEEDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(16);

    for seed in 1..=seeds {
        run_kitchen_sink_seed(seed);
    }
}

/// Regression proof for Seed 167 (hydrating-tablet empty-drain S3 wipeout) and
/// explicit empirical characterization of the async-S3 RPO window under abrupt `SIGKILL`.
#[test]
fn aphyr_hydrating_drain_regression_and_sigkill_async_rpo_boundary() {
    // 1. Seed 167 & Seed 693 exact deterministic regressions (fast, always run in CI).
    run_kitchen_sink_seed(120);
    run_kitchen_sink_seed(167);
    run_kitchen_sink_seed(693);

    // 2. Explicit honest verification of the async-S3 durability boundary:
    //    - A write flushed to S3 (`POST /checkpoint`) survives instant `SIGKILL` failover.
    //    - An uncheckpointed write acknowledged immediately prior to instant `SIGKILL`
    //      cannot exist on surviving nodes (RPO = `s3_checkpoint_interval` unless flushed).
    let mut sim = SimAppCluster::<KvApp>::three_node().with_seed(0x8900_B00D);
    wait_all_hydrated(&mut sim, 100, "rpo-boot");
    let mut kv_hist = LinearizabilityHistory::new();
    let lid = wait_for_leader(&mut sim, 100, "rpo-leader");
    let victim = (1..=3).find(|&id| id != lid).unwrap();
    let victim_tid = (0..16u32)
        .find(|&t| {
            sim.engine(lid)
                .and_then(|e| e.control().tablet_owner(t))
                .is_some_and(|o| o.node == NodeId(victim))
        })
        .expect("victim owns a tablet");
    let table = sim.engine(lid).unwrap().control().tablet_table().clone();
    let durable_k = (0..500)
        .map(|i| format!("rpo-dur-{i}"))
        .find(|k| table.tablet_for_key(k) == TabletId(victim_tid))
        .unwrap();
    let unckpt_k = (500..1000)
        .map(|i| format!("rpo-unckpt-{i}"))
        .find(|k| table.tablet_for_key(k) == TabletId(victim_tid))
        .unwrap();

    assert_eq!(
        exec_put(&mut sim, &mut kv_hist, victim, &durable_k, b"checkpointed-ok"),
        KvOutcome::PutOk
    );
    checkpoint_all_online(&mut sim);
    step_checked(&mut sim, 5, 20, "rpo-ckpt");

    // Write `unckpt_k` and immediately SIGKILL `victim` before periodic checkpoint!
    let resp = sim.http(victim, "PUT", &format!("/kv/{unckpt_k}"), b"volatile-before-sigkill");
    assert_eq!(resp.status, "200 OK");
    sim.kill_node(victim);

    // Wait for surviving majority to quarantine `victim` and hydrate `victim_tid`.
    let mut new_owner = None;
    for _ in 0..250 {
        step_checked(&mut sim, 1, 20, "rpo-failover");
        if let Some(l) = sim.leader_id()
            && let Some(o) = sim.engine(l).and_then(|e| e.control().tablet_owner(victim_tid))
            && o.node != NodeId(victim)
            && sim.engine(o.node.as_u32()).is_some_and(|e| !e.is_tablet_hydrating(victim_tid))
        {
            new_owner = Some(o.node.as_u32());
            break;
        }
    }
    let new_owner = new_owner.expect("tablet failed over after SIGKILL");
    assert_eq!(
        exec_get(&mut sim, &mut kv_hist, new_owner, &durable_k),
        KvOutcome::GetOk(Some(b"checkpointed-ok".to_vec())),
        "checkpointed write MUST survive instant SIGKILL"
    );
    kv_hist
        .check()
        .expect("checkpointed durability history must be strictly linearizable");
    // Uncheckpointed write prior to instant SIGKILL is honestly lost (RPO boundary).
    let volatile_read = sim.http(new_owner, "GET", &format!("/kv/{unckpt_k}"), b"");
    assert_eq!(
        volatile_read.status, "404 Not Found",
        "uncheckpointed write lost on instant SIGKILL confirms documented async-S3 RPO boundary"
    );
}

fn run_kitchen_sink_seed(seed: u64) {
    let mut rng = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xA941_BEEF;
    let mut sim = SimAppCluster::<KvApp>::three_node()
        .with_seed(seed ^ 0x55AA_1234)
        .with_faults(SimFaultConfig {
            packet_drop_pct: (xorshift(&mut rng) % 8) as u8,
            packet_dup_pct: (xorshift(&mut rng) % 5) as u8,
            packet_corrupt_pct: (xorshift(&mut rng) % 2) as u8,
            min_net_delay_ms: 0,
            max_net_delay_ms: 15 + (xorshift(&mut rng) % 30),
            s3_put_fail_pct: (xorshift(&mut rng) % 10) as u8,
            s3_get_fail_pct: (xorshift(&mut rng) % 10) as u8,
            s3_corrupt_pct: (xorshift(&mut rng) % 4) as u8,
            s3_min_delay_ms: 0,
            s3_max_delay_ms: 10 + (xorshift(&mut rng) % 25),
        });
    wait_all_hydrated(&mut sim, 120, &format!("seed-{seed}-boot"));

    let mut kv_hist = LinearizabilityHistory::new();
    let mut set_hist = SetHistory::new();
    let mut cas_state: BTreeMap<String, Option<String>> = BTreeMap::new();
    let cas_keys: Vec<String> = (0..4).map(|i| format!("ks-cas-{i}")).collect();
    let set_keys: Vec<String> = (0..2).map(|i| format!("ks-set-{i}")).collect();
    let mut op_seq = 1u64;

    // Seed initial values cleanly before launching nemeses + membership churn.
    let init_lid = wait_for_leader(&mut sim, 100, &format!("seed-{seed}-init-leader"));
    for k in &cas_keys {
        let v = format!("s{seed}-0");
        if exec_cas(&mut sim, &mut kv_hist, init_lid, k, None, v.as_bytes()) == KvOutcome::CasOk {
            cas_state.insert(k.clone(), Some(v));
        }
    }
    for sk in &set_keys {
        let _ = exec_append(&mut sim, &mut set_hist, init_lid, sk, &format!("init-{seed}"));
    }
    checkpoint_all_online(&mut sim);
    step_checked(&mut sim, 15, 20, &format!("seed-{seed}-pre-churn"));

    // Dynamic ScyllaDB/Redpanda membership expansion: join node-4 and node-5 as learners -> voters!
    let seeds_5: Vec<SeedPeer> = (1..=5u32)
        .map(|id| SeedPeer {
            node_id: id,
            swim_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 42, 10 + id as u8)), 7946),
        })
        .collect();
    for new_id in [4u32, 5u32] {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 42, 10 + new_id as u8));
        let cfg = ClusterBootConfig {
            cluster_name: String::from("sim-cluster"),
            node_id: Some(new_id),
            az: format!("sim-az-{}", ((new_id - 1) % 3) + 1),
            num_tablets: 16,
            initial_voters: vec![1, 2, 3],
            quarantine_grace: Duration::from_millis(800),
            s3_checkpoint_interval: Duration::from_millis(400),
            s3_endpoint: String::from("http://127.0.0.1:9000"),
            s3_bucket: String::from("sim-bucket"),
            admin: AdminConfig::dedicated(9644, "/_glommio"),
            seeds: seeds_5.clone(),
            ..Default::default()
        };
        sim.add_node_with_config(cfg, ip, 1);
    }

    // Apply mild per-node clock skew across all 5 nodes.
    for id in 1..=5u32 {
        let drift = ((xorshift(&mut rng) % 240_001) as i32) - 120_000;
        sim.set_node_clock_drift_ppm(id, drift);
    }

    let mut paused: BTreeSet<u32> = BTreeSet::new();
    let mut disk_failed: BTreeSet<u32> = BTreeSet::new();

    for round in 0..90u32 {
        // Every 15 rounds, fire a Kyle-Kingsbury nemesis event!
        if round % 15 == 5 {
            // Heal previous nemeses before picking the next one so the cluster stays lively.
            sim.heal_all_partitions();
            for p in core::mem::take(&mut paused) {
                sim.resume_node(p);
            }
            for d in core::mem::take(&mut disk_failed) {
                sim.set_disk_fail(d, false);
            }

            let online = sim.online_node_ids();
            if online.len() >= 3 {
                match xorshift(&mut rng) % 7 {
                    0 => {
                        // SIGSTOP pause a random node (frequently the leader!)
                        let victim = if xorshift(&mut rng).is_multiple_of(2) {
                            sim.leader_id().unwrap_or(online[0])
                        } else {
                            online[(xorshift(&mut rng) as usize) % online.len()]
                        };
                        sim.pause_node(victim);
                        paused.insert(victim);
                    }
                    1 => {
                        // 5-node bridge partition
                        if online.len() >= 5 {
                            sim.partition_bridge(&[online[0], online[1]], online[2], &[online[3], online[4]]);
                        } else {
                            sim.isolate_node(online[0]);
                        }
                    }
                    2 => {
                        // 5-node majorities-ring partition
                        if online.len() >= 5 {
                            sim.partition_majorities_ring(&online[..5]);
                        } else {
                            sim.drop_link(online[0], online[1]);
                        }
                    }
                    3 => {
                        // Clock strobe on two random nodes
                        let a = online[(xorshift(&mut rng) as usize) % online.len()];
                        let b = online[(xorshift(&mut rng) as usize) % online.len()];
                        sim.jump_node_clock_ms(a, 280);
                        sim.jump_node_clock_ms(b, -220);
                    }
                    4 => {
                        // Brief LazyFS disk failure on a non-leader node
                        let lid = sim.leader_id().unwrap_or(online[0]);
                        if let Some(&v) = online.iter().find(|&&id| id != lid) {
                            sim.set_disk_fail(v, true);
                            disk_failed.insert(v);
                        }
                    }
                    5 => {
                        // Isolate leader (classic split-brain test)
                        let lid = sim.leader_id().unwrap_or(online[0]);
                        sim.isolate_node(lid);
                    }
                    _ => {
                        // Asymmetric one-way blackhole between two random nodes
                        let a = online[(xorshift(&mut rng) as usize) % online.len()];
                        let b = online[(xorshift(&mut rng) as usize) % online.len()];
                        if a != b {
                            sim.drop_link(a, b);
                        }
                    }
                }
            }
        }

        step_checked(&mut sim, 2, 20, &format!("seed-{seed}-round-{round}"));

        // Execute mixed workload: atomic CAS, blind PUT, GET, Set-Append, Set-Read.
        let online = sim.online_node_ids();
        if online.is_empty() {
            continue;
        }
        let target = online[(xorshift(&mut rng) as usize) % online.len()];
        match xorshift(&mut rng) % 5 {
            0 | 1 => {
                let ck = &cas_keys[(xorshift(&mut rng) as usize) % cas_keys.len()];
                let exp = cas_state.get(ck).cloned().flatten();
                let next_v = format!("s{seed}-c{op_seq}");
                op_seq += 1;
                let res = exec_cas(
                    &mut sim,
                    &mut kv_hist,
                    target,
                    ck,
                    exp.as_deref().map(str::as_bytes),
                    next_v.as_bytes(),
                );
                if res == KvOutcome::CasOk {
                    cas_state.insert(ck.clone(), Some(next_v));
                }
            }
            2 => {
                let ck = &cas_keys[(xorshift(&mut rng) as usize) % cas_keys.len()];
                let got = exec_get(&mut sim, &mut kv_hist, target, ck);
                if let KvOutcome::GetOk(opt) = got {
                    cas_state.insert(
                        ck.clone(),
                        opt.map(|b| String::from_utf8_lossy(&b).into_owned()),
                    );
                }
            }
            3 => {
                let sk = &set_keys[(xorshift(&mut rng) as usize) % set_keys.len()];
                let elem = format!("s{seed}-e{op_seq}");
                op_seq += 1;
                let _ = exec_append(&mut sim, &mut set_hist, target, sk, &elem);
            }
            _ => {
                let sk = &set_keys[(xorshift(&mut rng) as usize) % set_keys.len()];
                let _ = exec_set_read(&mut sim, &mut set_hist, target, sk);
            }
        }
    }

    // Heal everything, turn off faults, converge, and verify total linearizability + set monotonicity!
    sim.heal_all_partitions();
    for p in paused {
        sim.resume_node(p);
    }
    for d in disk_failed {
        sim.set_disk_fail(d, false);
    }
    *sim.faults_mut() = SimFaultConfig::default();
    wait_all_hydrated(&mut sim, 250, &format!("seed-{seed}-final-hydrate"));
    let final_lid = wait_for_leader(&mut sim, 150, &format!("seed-{seed}-final-leader"));

    for k in &cas_keys {
        step_checked(&mut sim, 1, 20, &format!("seed-{seed}-final-kv"));
        let _ = exec_get(&mut sim, &mut kv_hist, final_lid, k);
    }
    for sk in &set_keys {
        step_checked(&mut sim, 1, 20, &format!("seed-{seed}-final-set"));
        let _ = exec_set_read(&mut sim, &mut set_hist, final_lid, sk);
    }

    if let Err(err) = kv_hist.check() {
        panic!("seed={seed} CAS/KV linearizability violation: {err}");
    }
    if let Err(err) = set_hist.check() {
        panic!("seed={seed} Set-Append monotonicity violation: {err}");
    }
}

// ---------------------------------------------------------------------------
// 8. Wave 7C.1: RPO = 0 WAL Replay, Fail-Closed EIO, ?durable=s3 & S3 GC
// ---------------------------------------------------------------------------

#[test]
fn rpo_zero_wal_replay_fail_closed_eio_durable_s3_and_bounded_gc() {
    use cluster_core::{
        KvPartition, LocalWalStore, PartitionState, decode_tablet_wal_body,
        select_obsolete_snapshot_keys, tablet_snapshot_prefix,
    };
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    // 1. Build a 3-node cluster with a long 60s S3 checkpoint interval so
    //    background S3 checkpoints NEVER fire during our crash-before-checkpoint test!
    let mut sim = SimAppCluster::<KvApp>::new(12).with_seed(0x7C01_9001);
    let voters = vec![1, 2, 3];
    let seeds: Vec<cluster_core::SeedPeer> = (1..=3u32)
        .map(|id| cluster_core::SeedPeer {
            node_id: id,
            swim_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 42, 10 + id as u8)), 7946),
        })
        .collect();
    for id in 1..=3u32 {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 42, 10 + id as u8));
        let cfg = cluster_core::ClusterBootConfig {
            cluster_name: String::from("rpo-zero-sim"),
            node_id: Some(id),
            az: format!("az-{id}"),
            num_tablets: 12,
            initial_voters: voters.clone(),
            quarantine_grace: Duration::from_millis(800),
            s3_checkpoint_interval: Duration::from_secs(60),
            s3_snapshot_retention: 2,
            s3_endpoint: String::from("http://127.0.0.1:9000"),
            s3_bucket: String::from("rpo-bkt"),
            admin: glommio_cluster_inspect::AdminConfig::dedicated(9644, "/_glommio"),
            seeds: seeds.clone(),
            ..Default::default()
        };
        sim.add_node_with_config(cfg, ip, 1);
    }
    let lid = wait_for_leader(&mut sim, 150, "rpo0-init-leader");
    wait_all_hydrated(&mut sim, 100, "rpo0-init-hydrate");

    let mut kv_hist = LinearizabilityHistory::new();
    let mut set_hist = SetHistory::new();

    // 2. Write 12 keys (including keys containing '=' and binary bytes!), a
    //    DELETE, and a Set-Append WITHOUT triggering any S3 checkpoint!
    let special_keys = [
        "k=with=equals",
        "rpo-k01",
        "rpo-k02",
        "rpo-k03",
        "rpo-k04",
        "rpo-k05",
        "rpo-k06",
        "rpo-k07",
        "rpo-k08",
        "rpo-k09",
        "rpo-k10",
        "rpo-deleted",
    ];
    for (i, k) in special_keys.iter().enumerate() {
        let val = format!("wal-only-val-{i}=payload");
        let out = exec_put(&mut sim, &mut kv_hist, lid, k, val.as_bytes());
        assert_eq!(out, KvOutcome::PutOk, "put failed for {k}");
    }
    let del_r = sim.http(lid, "DELETE", "/kv/rpo-deleted", &[]);
    assert_eq!(del_r.status, "200 OK");
    for e in ["e1", "e2", "e3", "e4"] {
        assert_eq!(
            exec_append(&mut sim, &mut set_hist, lid, "rpo-set", e),
            SetOutcome::AppendOk
        );
    }
    assert_eq!(
        sim.s3_object_count(),
        0,
        "S3 must have ZERO snapshots before crash so recovery proves pure tablet.wal RPO=0"
    );

    // Append torn-tail power-loss garbage to every node's tablet.wal, then hard-kill ALL 3 nodes!
    for id in 1..=3 {
        sim.corrupt_tablet_wal_tail(id, &[0xDE, 0xAD, 0xBE, 0xEF, 0x42, 0x99]);
        sim.crash_node(id);
    }
    for id in 1..=3 {
        assert!(sim.restart_node(id, true));
    }
    let lid2 = wait_for_leader(&mut sim, 180, "rpo0-post-kill-all-leader");
    wait_all_hydrated(&mut sim, 120, "rpo0-post-kill-all-hydrate");

    // Verify 100% of pre-crash uncheckpointed writes survived via tablet.wal replay!
    for (i, k) in special_keys.iter().enumerate() {
        if *k == "rpo-deleted" {
            let r = sim.http(lid2, "GET", "/kv/rpo-deleted", &[]);
            assert_eq!(r.status, "404 Not Found", "deleted key must stay deleted after WAL replay");
            continue;
        }
        let expected = format!("wal-only-val-{i}=payload").into_bytes();
        let got = exec_get(&mut sim, &mut kv_hist, lid2, k);
        assert_eq!(
            got,
            KvOutcome::GetOk(Some(expected)),
            "key '{k}' MUST survive kill-all crash before S3 checkpoint via tablet.wal replay"
        );
    }
    let set_got = exec_set_read(&mut sim, &mut set_hist, lid2, "rpo-set");
    assert_eq!(
        set_got,
        SetOutcome::ReadOk(vec![
            String::from("e1"),
            String::from("e2"),
            String::from("e3"),
            String::from("e4"),
        ])
    );

    // 3. Fail-closed LazyFS EIO: disk failure MUST return 503 AND NEVER poison RAM!
    let eio_key = "eio-fail-closed-key";
    let eio_tid = sim.engine(lid2).unwrap().control().tablet_table().tablet_for_key(eio_key).as_u32();
    let eio_owner = sim.engine(lid2).unwrap().control().tablet_owner(eio_tid).unwrap().node.as_u32();
    sim.set_disk_fail(eio_owner, true);
    let eio_resp = sim.http(eio_owner, "PUT", "/kv/eio-fail-closed-key", b"MUST_NOT_COMMIT");
    assert_eq!(
        eio_resp.status, "503 Service Unavailable",
        "WAL disk EIO MUST fail closed with 503, never 200 OK"
    );
    let dirty_probe = sim.http(eio_owner, "GET", "/kv/eio-fail-closed-key", &[]);
    assert_eq!(
        dirty_probe.status, "404 Not Found",
        "failed WAL write MUST NOT mutate in-memory TabletStore (zero dirty reads)"
    );
    sim.set_disk_fail(eio_owner, false);
    assert_eq!(
        exec_put(&mut sim, &mut kv_hist, eio_owner, eio_key, b"after-disk-heal"),
        KvOutcome::PutOk
    );
    assert_eq!(
        exec_get(&mut sim, &mut kv_hist, lid2, eio_key),
        KvOutcome::GetOk(Some(b"after-disk-heal".to_vec()))
    );

    // 4. Stale epoch-1 WAL MUST NOT resurrect after epoch-2 failover & epoch-3 return!
    let stale_key = "stale-epoch-guard";
    let stale_tid = sim
        .engine(lid2)
        .unwrap()
        .control()
        .tablet_table()
        .tablet_for_key(stale_key)
        .as_u32();
    let stale_owner = sim
        .engine(lid2)
        .unwrap()
        .control()
        .tablet_owner(stale_tid)
        .unwrap()
        .node
        .as_u32();
    // Write v1 to stale_owner's local WAL ONLY (no S3 checkpoint!).
    assert_eq!(
        exec_put(&mut sim, &mut kv_hist, stale_owner, stale_key, b"epoch1-stale"),
        KvOutcome::PutOk
    );
    // Crash stale_owner long enough for majority to quarantine it and move tablet to epoch+1!
    sim.crash_node(stale_owner);
    let survivor = (1..=3u32).find(|&n| n != stale_owner).unwrap();
    for _ in 0..160 {
        step_checked(&mut sim, 1, 25, "rpo0-stale-failover");
        if sim.engine(survivor).and_then(|e| e.control().tablet_owner(stale_tid)).is_some_and(|o| o.node.as_u32() != stale_owner)
            && !sim.engine(survivor).unwrap().is_tablet_hydrating(stale_tid)
        {
            break;
        }
    }
    wait_all_hydrated(&mut sim, 100, "rpo0-stale-hydrated");
    // Write authoritative v2 with ?durable=s3 on the new epoch owner!
    let dur_v2 = sim.http(
        survivor,
        "PUT",
        "/kv/stale-epoch-guard?durable=s3",
        b"epoch2-authoritative",
    );
    assert_eq!(dur_v2.status, "200 OK");
    // Restart old owner (which still has epoch-1 WAL on disk!) and let cluster settle.
    assert!(sim.restart_node(stale_owner, true));
    wait_all_hydrated(&mut sim, 160, "rpo0-stale-rejoined");
    let check_stale = sim.http(stale_owner, "GET", "/kv/stale-epoch-guard", &[]);
    assert_eq!(check_stale.status, "200 OK");
    assert_eq!(
        check_stale.body, b"epoch2-authoritative",
        "stale epoch-1 local WAL MUST NEVER resurrect over epoch-2 S3 state!"
    );

    // 5. Synchronous `?durable=s3` fails closed on S3 503 AND survives TOTAL NODE + DISK LOSS!
    let dur_key = "durable-s3-total-loss";
    let dur_tid = sim
        .engine(survivor)
        .unwrap()
        .control()
        .tablet_table()
        .tablet_for_key(dur_key)
        .as_u32();
    let dur_owner = sim
        .engine(survivor)
        .unwrap()
        .control()
        .tablet_owner(dur_tid)
        .unwrap()
        .node
        .as_u32();

    // 5a. S3 503 fails closed with ZERO dirty read!
    sim.faults_mut().s3_put_fail_pct = 100;
    let failed_s3 = sim.http(
        dur_owner,
        "PUT",
        "/kv/durable-s3-total-loss?durable=s3",
        b"MUST_NOT_COMMIT_S3",
    );
    assert_eq!(
        failed_s3.status, "503 Service Unavailable",
        "?durable=s3 MUST fail closed when S3 PUT fails"
    );
    assert_eq!(
        sim.http(dur_owner, "GET", "/kv/durable-s3-total-loss", &[]).status,
        "404 Not Found",
        "failed ?durable=s3 MUST NOT pollute RAM"
    );

    // 5b. Heal S3, write ?durable=s3, then PERMANENTLY DESTROY the owner node AND its WAL disk!
    sim.faults_mut().s3_put_fail_pct = 0;
    let ok_s3 = sim.http(
        dur_owner,
        "PUT",
        "/kv/durable-s3-total-loss?durable=s3",
        b"survived-nvme-destruction",
    );
    assert_eq!(ok_s3.status, "200 OK", "?durable=s3 must succeed once S3 heals");
    sim.kill_and_wipe_node(dur_owner);
    let survivor2 = (1..=3u32).find(|&n| n != dur_owner).unwrap();
    for _ in 0..180 {
        step_checked(&mut sim, 1, 25, "rpo0-wipe-failover");
        if let Some(eng) = sim.engine(survivor2)
            && eng.control().tablet_owner(dur_tid).is_some_and(|o| o.node.as_u32() != dur_owner)
            && !eng.is_tablet_hydrating(dur_tid)
        {
            break;
        }
    }
    wait_all_hydrated(&mut sim, 120, "rpo0-wipe-hydrated");
    let after_wipe = sim.http(survivor2, "GET", "/kv/durable-s3-total-loss", &[]);
    assert_eq!(after_wipe.status, "200 OK");
    assert_eq!(
        after_wipe.body, b"survived-nvme-destruction",
        "?durable=s3 write MUST achieve RPO=0 across total node + NVMe disk destruction!"
    );

    // 6. Bounded S3 Snapshot GC (`s3_snapshot_retention = 2`) & WAL Compaction:
    let gc_key = "gc-bounded-key";
    let gc_tid = sim
        .engine(survivor2)
        .unwrap()
        .control()
        .tablet_table()
        .tablet_for_key(gc_key)
        .as_u32();
    let gc_owner = sim
        .engine(survivor2)
        .unwrap()
        .control()
        .tablet_owner(gc_tid)
        .unwrap()
        .node
        .as_u32();
    let gc_prefix = tablet_snapshot_prefix("rpo-zero-sim", gc_tid);
    for step_idx in 0..16u32 {
        let payload = format!("gc-val-{step_idx:03}-{}", "x".repeat(256));
        let r = sim.http(
            gc_owner,
            "PUT",
            "/kv/gc-bounded-key?durable=s3",
            payload.as_bytes(),
        );
        assert_eq!(r.status, "200 OK");
    }
    let retained_objs = sim.s3_list_prefix(&gc_prefix);
    assert!(
        retained_objs.len() <= 2 && !retained_objs.is_empty(),
        "S3 snapshot GC with retention=2 must bound objects per tablet to <= 2, got {}",
        retained_objs.len()
    );
    assert!(
        sim.tablet_wal_bytes(gc_owner) < 4096,
        "compacted tablet.wal should stay compact after durable S3 checkpoints, got {} bytes",
        sim.tablet_wal_bytes(gc_owner)
    );

    // 7. LocalWalStore unit check: crash-atomic compaction + orphaned .tmp cleanup + fail-closed header.
    let tmp_dir = std::env::temp_dir().join(format!(
        "cluster-core-wal-compact-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    std::fs::write(tmp_dir.join("tablet.wal.tmp"), b"orphaned-tmp").unwrap();
    {
        let (mut wal, rec) = LocalWalStore::open_with_tablet_wal(&tmp_dir).unwrap();
        assert!(!tmp_dir.join("tablet.wal.tmp").exists());
        assert!(rec.tablet_records.is_empty());
        for lsn in 1..=80u64 {
            let p = KvPartition::encode_wal_put(&format!("k-{lsn}"), b"payload-bytes-1234567890");
            wal.append_tablet(3, 1, lsn, &p, lsn * 1_000).unwrap();
        }
        let before_len = wal.tablet_wal_len().unwrap();
        // Checkpoint through lsn=75 -> compaction must prune 1..=75 and retain 76..=80!
        assert!(wal.record_tablet_checkpoint(3, 1, 75).unwrap());
        let after_len = wal.tablet_wal_len().unwrap();
        assert!(
            after_len < before_len / 4,
            "WAL compaction must shrink file dramatically ({before_len} -> {after_len})"
        );
    }
    {
        let (_wal, rec) = LocalWalStore::open_with_tablet_wal(&tmp_dir).unwrap();
        let lsns: Vec<u64> = rec.tablet_records.iter().map(|r| r.lsn).collect();
        assert_eq!(lsns, vec![76, 77, 78, 79, 80]);
    }
    let _ = std::fs::remove_dir_all(&tmp_dir);

    // 8. Hostile 20,000-input fuzz on KvPartition::apply_wal_record, decode_tablet_wal_body,
    //    and select_obsolete_snapshot_keys (zero panics & never deletes >= confirmed_key!).
    let mut fuzz_rng = 0xD00D_F00D_7C01u64;
    let mut kv = KvPartition::default();
    for _ in 0..20_000 {
        let len = (xorshift(&mut fuzz_rng) as usize) % 96;
        let mut buf = Vec::with_capacity(len);
        for _ in 0..len {
            buf.push((xorshift(&mut fuzz_rng) & 0xFF) as u8);
        }
        let _ = kv.apply_wal_record(&buf);
        let _ = decode_tablet_wal_body(&buf);
    }
    let sample_keys = vec![
        String::from("p/epoch-00000001-lsn-00000001.snap"),
        String::from("p/epoch-00000001-lsn-00000002.snap"),
        String::from("p/epoch-00000001-lsn-00000003.snap"),
        String::from("p/epoch-00000001-lsn-00000004.snap"),
        String::from("p/epoch-00000002-lsn-00000001.snap"),
    ];
    let confirmed = "p/epoch-00000001-lsn-00000004.snap";
    let obsolete = select_obsolete_snapshot_keys(sample_keys, confirmed, 2);
    assert_eq!(
        obsolete,
        vec![
            String::from("p/epoch-00000001-lsn-00000001.snap"),
            String::from("p/epoch-00000001-lsn-00000002.snap"),
        ],
        "must preserve confirmed_key, 1 predecessor, AND higher epoch-2 key"
    );

    kv_hist.check().expect("RPO=0 KV history must linearize");
    set_hist.check().expect("RPO=0 Set history must be monotonic");
}
