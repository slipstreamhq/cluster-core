//! Live loopback Jepsen-style chaos & linearizability tests for `cluster-tokio`.
//!
//! Runs real multi-node Tokio clusters over loopback OS sockets with:
//! 1. Live Raft leader network isolation (without killing the leader process!),
//!    proving fail-closed `503 quorum_lost` fencing, majority failover, heal,
//!    and Wing-Gong per-key register linearizability.
//! 2. Real HTTP fault-injecting S3 server returning `503 SlowDown` and corrupt
//!    CRC32C snapshots during live failover hydration and Phase 1 drain PUTs,
//!    asserting the fault boundary was hit (`injected_* > 0`) with zero silent
//!    data loss (`0` bogus `404`s) and full recovery after S3 heals.
//! 3. Live 3->4 node IPv6 1-port QUIC v1 mTLS cluster with concurrent PUT/GET
//!    traffic during P2P handoff (zero S3) verified by the Wing-Gong oracle.

#![forbid(unsafe_code)]

use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use cluster_core::{
    ClusterBootConfig, ClusterProfile, KvApp, KvOpKind, KvOutcome, LinearizabilityHistory,
    PolicyHook, SeedPeer, SetHistory, SetOpKind, SetOutcome,
};
use cluster_tokio::{
    TokioHostConfig, TokioQuicConfig, TokioTlsConfig, TokioTransportKind, spawn_tokio_cluster_node,
};
use glommio_cluster_inspect::{AdminConfig, ClusterInspectSnapshot};
use http1_core::{
    Http1ResponseDecoder, ParsedUrl, encode_request_head, encode_response, find_header_end,
    parse_content_length, parse_request_head,
};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, SanType};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::Mutex,
    time,
};

async fn http_call_opt(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: &[u8],
) -> Option<(u16, Vec<u8>)> {
    let url = format!("http://{addr}{path}");
    let parsed = ParsedUrl::parse(&url).ok()?;
    let head = encode_request_head(method, &parsed, &[], body.len()).ok()?;
    let mut tcp = time::timeout(Duration::from_secs(2), TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;
    tcp.write_all(&head).await.ok()?;
    if !body.is_empty() {
        tcp.write_all(body).await.ok()?;
    }
    tcp.flush().await.ok()?;
    let mut dec = Http1ResponseDecoder::new(method, 1024 * 1024);
    let mut tmp = [0u8; 4096];
    let resp = time::timeout(Duration::from_secs(2), async {
        loop {
            let n = tcp.read(&mut tmp).await.ok()?;
            if n == 0 {
                return dec.finish_eof().ok();
            }
            if dec.feed(&tmp[..n]).ok()? {
                return dec.into_response().ok();
            }
        }
    })
    .await
    .ok()??;
    Some((resp.status, resp.body))
}

async fn fetch_inspect(admin_addr: SocketAddr) -> Option<ClusterInspectSnapshot> {
    let (status, body) = http_call_opt(admin_addr, "GET", "/_glommio/cluster", b"").await?;
    if status != 200 {
        return None;
    }
    serde_json::from_slice(&body).ok()
}

/// Live OS-socket partition nemesis backed by [`PolicyHook::admit_source_addr`].
/// Every packet still traverses real loopback UDP sockets; when `isolated_ports`
/// is populated, packets crossing the partition boundary are dropped before
/// reaching SWIM or Raft while HTTP remains reachable for Jepsen client probes!
#[derive(Debug, Default)]
struct LivePartitionTable {
    /// Set of `(receiver_node_id, blocked_source_port)` pairs.
    blocked: RwLock<BTreeSet<(u32, u16)>>,
}

impl LivePartitionTable {
    fn isolate(&self, victim_id: u32, victim_ports: &[u16], other_nodes: &[(u32, Vec<u16>)]) {
        let mut g = self.blocked.write().unwrap();
        for (other_id, other_ports) in other_nodes {
            for &op in other_ports {
                g.insert((victim_id, op));
            }
            for &vp in victim_ports {
                g.insert((*other_id, vp));
            }
        }
    }

    fn heal_all(&self) {
        self.blocked.write().unwrap().clear();
    }
}

#[derive(Debug)]
struct NodePartitionHook {
    node_id: u32,
    table: Arc<LivePartitionTable>,
}

impl PolicyHook for NodePartitionHook {
    fn admit_source_addr(&self, addr: SocketAddr) -> Result<(), String> {
        if self
            .table
            .blocked
            .read()
            .unwrap()
            .contains(&(self.node_id, addr.port()))
        {
            return Err(String::from("jepsen live partition drop"));
        }
        Ok(())
    }
}

#[derive(Default)]
struct FaultS3State {
    objects: Mutex<BTreeMap<String, Vec<u8>>>,
    fail_put: AtomicBool,
    fail_get: AtomicBool,
    corrupt_get: AtomicBool,
    injected_put_503s: AtomicUsize,
    injected_get_503s: AtomicUsize,
    injected_corrupts: AtomicUsize,
    deleted_objects: AtomicUsize,
}

async fn spawn_fault_s3(bind_ip: IpAddr) -> (SocketAddr, Arc<FaultS3State>) {
    let listener = TcpListener::bind(SocketAddr::new(bind_ip, 0))
        .await
        .expect("bind fault s3");
    let addr = listener.local_addr().expect("s3 addr");
    let state = Arc::new(FaultS3State::default());
    let bg = Arc::clone(&state);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let st = Arc::clone(&bg);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let hdr_end = loop {
                    if let Some(pos) = find_header_end(&buf) {
                        break pos;
                    }
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                };
                let Ok(head) = parse_request_head(&buf[..hdr_end]) else {
                    return;
                };
                let clen = parse_content_length(head.headers_raw)
                    .ok()
                    .flatten()
                    .unwrap_or(0);
                let method = head.method.to_owned();
                let path = head.path.to_owned();
                let raw_path = head.raw_path.to_owned();
                let mut body = buf.split_off(hdr_end + 4);
                while body.len() < clen {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    body.extend_from_slice(&tmp[..n]);
                }
                body.truncate(clen);

                let key = path.trim_start_matches('/').to_owned();
                let mut wire = Vec::new();
                if method == "PUT" {
                    if st.fail_put.load(Ordering::SeqCst) {
                        st.injected_put_503s.fetch_add(1, Ordering::SeqCst);
                        encode_response(
                            "503 Service Unavailable",
                            "application/xml",
                            b"<Error><Code>SlowDown</Code><Message>injected put 503</Message></Error>",
                            false,
                            None,
                            &mut wire,
                        );
                    } else {
                        st.objects.lock().await.insert(key, body);
                        wire.extend_from_slice(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nETag: \"fault-etag\"\r\nConnection: close\r\n\r\n",
                        );
                    }
                } else if method == "GET" && raw_path.contains("list-type=2") {
                    if st.fail_get.load(Ordering::SeqCst) {
                        st.injected_get_503s.fetch_add(1, Ordering::SeqCst);
                        encode_response(
                            "503 Service Unavailable",
                            "application/xml",
                            b"<Error><Code>SlowDown</Code><Message>injected list 503</Message></Error>",
                            false,
                            None,
                            &mut wire,
                        );
                    } else {
                        let prefix = raw_path
                            .split_once('?')
                            .and_then(|(_, q)| {
                                q.split('&')
                                    .find_map(|p| p.strip_prefix("prefix="))
                                    .map(|v| v.replace("%2F", "/").replace("%2f", "/"))
                            })
                            .unwrap_or_default();
                        let guard = st.objects.lock().await;
                        let bucket_prefix = format!("{}/", key.trim_end_matches('/'));
                        let mut xml = String::from(
                            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><IsTruncated>false</IsTruncated>",
                        );
                        for (k, v) in guard.iter() {
                            let rel = k.strip_prefix(&bucket_prefix).unwrap_or(k.as_str());
                            if rel.starts_with(&prefix) {
                                xml.push_str(&format!(
                                    "<Contents><Key>{rel}</Key><Size>{}</Size><ETag>\"fault-etag\"</ETag></Contents>",
                                    v.len()
                                ));
                            }
                        }
                        xml.push_str("</ListBucketResult>");
                        encode_response("200 OK", "application/xml", xml.as_bytes(), false, None, &mut wire);
                    }
                } else if method == "GET" {
                    if st.fail_get.load(Ordering::SeqCst) {
                        st.injected_get_503s.fetch_add(1, Ordering::SeqCst);
                        encode_response(
                            "503 Service Unavailable",
                            "application/xml",
                            b"<Error><Code>SlowDown</Code><Message>injected get 503</Message></Error>",
                            false,
                            None,
                            &mut wire,
                        );
                    } else if let Some(mut data) = st.objects.lock().await.get(&key).cloned() {
                        if st.corrupt_get.load(Ordering::SeqCst) && !data.is_empty() {
                            st.injected_corrupts.fetch_add(1, Ordering::SeqCst);
                            let mid = data.len() / 2;
                            data[mid] ^= 0xFF;
                        }
                        wire.extend_from_slice(
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nETag: \"fault-etag\"\r\nConnection: close\r\n\r\n",
                                data.len()
                            )
                            .as_bytes(),
                        );
                        wire.extend_from_slice(&data);
                    } else {
                        encode_response("404 Not Found", "text/plain", b"not found", false, None, &mut wire);
                    }
                } else if method == "DELETE" {
                    if st.objects.lock().await.remove(&key).is_some() {
                        st.deleted_objects.fetch_add(1, Ordering::SeqCst);
                    }
                    encode_response("204 No Content", "text/plain", b"", false, None, &mut wire);
                }
                let _ = stream.write_all(&wire).await;
                let _ = stream.flush().await;
            });
        }
    });
    (addr, state)
}

async fn reserve_udp_pair(ip: IpAddr) -> (u16, u16) {
    let a = UdpSocket::bind(SocketAddr::new(ip, 0)).await.unwrap();
    let b = UdpSocket::bind(SocketAddr::new(ip, 0)).await.unwrap();
    (a.local_addr().unwrap().port(), b.local_addr().unwrap().port())
}

async fn reserve_free_tcp_port(ip: IpAddr) -> u16 {
    let l = TcpListener::bind(SocketAddr::new(ip, 0)).await.unwrap();
    l.local_addr().unwrap().port()
}

fn generate_mtls_bundle(server_name: &str) -> TokioTlsConfig {
    let mut ca_params = CertificateParams::new(Vec::new()).expect("ca params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "cluster-core-jepsen-ca");
    let ca_key = KeyPair::generate().expect("ca key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");
    let issuer = Issuer::from_params(&ca_params, &ca_key);

    let mut leaf_params =
        CertificateParams::new(vec![server_name.to_owned()]).expect("leaf params");
    leaf_params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    leaf_params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let leaf_key = KeyPair::generate().expect("leaf key");
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).expect("leaf cert");

    TokioTlsConfig::from_pem_mtls(
        ca_cert.pem().as_bytes(),
        leaf_cert.pem().as_bytes(),
        leaf_key.serialize_pem().as_bytes(),
        server_name,
    )
    .expect("valid mtls config")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tokio_jepsen_live_leader_partition_fencing_failover_and_linearizability() {
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let (s3_addr, s3_state) = spawn_fault_s3(ip).await;
    let part_table = Arc::new(LivePartitionTable::default());

    let mut port_pairs = Vec::new();
    for _ in 0..3 {
        port_pairs.push(reserve_udp_pair(ip).await);
    }
    let seeds: Vec<SeedPeer> = port_pairs
        .iter()
        .enumerate()
        .map(|(i, &(sw, _))| SeedPeer {
            node_id: (i + 1) as u32,
            swim_addr: SocketAddr::new(ip, sw),
        })
        .collect();

    let mut handles = Vec::new();
    for (idx, &(sw, rf)) in port_pairs.iter().enumerate() {
        let nid = (idx + 1) as u32;
        let boot = ClusterBootConfig {
            cluster_name: String::from("tokio-jepsen-part"),
            node_id: Some(nid),
            az: format!("az-{nid}"),
            num_tablets: 12,
            swim_port: sw,
            raft_port: rf,
            app_port: 0,
            initial_voters: vec![1, 2, 3],
            quarantine_grace: Duration::from_millis(800),
            s3_checkpoint_interval: Duration::from_millis(200),
            s3_endpoint: format!("http://{s3_addr}"),
            s3_bucket: String::from("jepsen-bkt"),
            s3_path_style: true,
            admin: AdminConfig::dedicated(0, "/_glommio"),
            seeds: seeds.clone(),
            ..Default::default()
        };
        let hook = Arc::new(NodePartitionHook {
            node_id: nid,
            table: Arc::clone(&part_table),
        });
        let h = spawn_tokio_cluster_node(
            KvApp,
            TokioHostConfig::new(boot, ip)
                .with_transport(TokioTransportKind::Udp)
                .with_node_epoch(1)
                .with_policy_hook(hook),
        )
        .await
        .expect("spawn node");
        handles.push(h);
    }

    let t0 = Instant::now();
    let mut history = LinearizabilityHistory::new();

    // 1. Wait for 3-node Raft leader election + committed Noop across all 3 nodes.
    let mut leader_id = None;
    for _ in 0..80 {
        let mut ready = 0usize;
        let mut lid = None;
        for h in &handles {
            if let Some(snap) = fetch_inspect(h.admin_addr().unwrap()).await
                && snap.raft.leader_id.is_some()
                && snap.raft.last_applied >= 1
                && snap.members.iter().filter(|m| m.status == "Alive").count() == 3
            {
                ready += 1;
                lid = snap.raft.leader_id;
            }
        }
        if ready == 3 {
            leader_id = lid;
            break;
        }
        time::sleep(Duration::from_millis(100)).await;
    }
    let victim_id = leader_id.expect("leader elected");

    // 2. Write 12 baseline keys and trigger S3 checkpoints on all 3 nodes.
    let keys: Vec<String> = (0..12).map(|i| format!("live-k{i:02}")).collect();
    for (i, k) in keys.iter().enumerate() {
        let inv = t0.elapsed().as_nanos() as u64;
        let val = format!("baseline-{i}");
        let (st, _) = http_call_opt(handles[0].app_addr(), "PUT", &format!("/kv/{k}"), val.as_bytes())
            .await
            .expect("baseline put");
        let cmp = t0.elapsed().as_nanos() as u64;
        assert_eq!(st, 200);
        history.record(
            1,
            inv,
            cmp,
            KvOpKind::Put {
                key: k.clone(),
                value: val.into_bytes(),
            },
            KvOutcome::PutOk,
        );
    }
    for h in &handles {
        let _ = http_call_opt(h.app_addr(), "POST", "/checkpoint", b"").await;
    }
    for _ in 0..40 {
        if s3_state.objects.lock().await.len() >= 10 {
            break;
        }
        time::sleep(Duration::from_millis(100)).await;
    }

    // 3. Isolate the LIVE Raft leader WITHOUT killing it!
    let victim_idx = (victim_id - 1) as usize;
    let victim_ports = vec![
        handles[victim_idx].swim_addr().port(),
        handles[victim_idx].raft_addr().port(),
    ];
    let others: Vec<(u32, Vec<u16>)> = handles
        .iter()
        .filter(|h| h.node_id() != victim_id)
        .map(|h| {
            (
                h.node_id(),
                vec![h.swim_addr().port(), h.raft_addr().port()],
            )
        })
        .collect();
    let maj_idx = handles
        .iter()
        .position(|h| h.node_id() != victim_id)
        .unwrap();

    part_table.isolate(victim_id, &victim_ports, &others);

    // Wait for victim's quorum lease (~280ms) to expire and prove fail-closed 503 fencing!
    time::sleep(Duration::from_millis(600)).await;
    let mut fenced_puts = 0usize;
    for k in &keys {
        let inv = t0.elapsed().as_nanos() as u64;
        let (st, body) = http_call_opt(
            handles[victim_idx].app_addr(),
            "PUT",
            &format!("/kv/{k}"),
            b"STALE_MINORITY_WRITE",
        )
        .await
        .expect("victim http still reachable");
        let cmp = t0.elapsed().as_nanos() as u64;
        assert_eq!(
            st,
            503,
            "isolated live leader node-{victim_id} MUST fence PUT with 503, got {st}: {:?}",
            String::from_utf8_lossy(&body)
        );
        fenced_puts += 1;
        history.record(
            victim_id,
            inv,
            cmp,
            KvOpKind::Put {
                key: k.clone(),
                value: b"STALE_MINORITY_WRITE".to_vec(),
            },
            KvOutcome::Rejected,
        );
    }
    assert_eq!(fenced_puts, keys.len());

    // 4. Wait for surviving majority to elect a new leader, quarantine victim, and hydrate all 12 tablets.
    let mut failover_ok = false;
    for _ in 0..100 {
        if let Some(snap) = fetch_inspect(handles[maj_idx].admin_addr().unwrap()).await
            && snap.raft.leader_id.is_some_and(|l| l != victim_id)
            && snap
                .tablets
                .iter()
                .all(|t| t.owner_node != victim_id && t.state == "Active")
        {
            failover_ok = true;
            break;
        }
        time::sleep(Duration::from_millis(120)).await;
    }
    assert!(failover_ok, "surviving majority must fail over and hydrate all tablets");

    // 5. Verify all baseline keys survived failover, then overwrite them on majority!
    for (i, k) in keys.iter().enumerate() {
        let inv = t0.elapsed().as_nanos() as u64;
        let (st, body) = http_call_opt(handles[maj_idx].app_addr(), "GET", &format!("/kv/{k}"), b"")
            .await
            .expect("maj get");
        let cmp = t0.elapsed().as_nanos() as u64;
        assert_eq!(st, 200);
        assert_eq!(body, format!("baseline-{i}").as_bytes());
        history.record(
            handles[maj_idx].node_id(),
            inv,
            cmp,
            KvOpKind::Get { key: k.clone() },
            KvOutcome::GetOk(Some(body)),
        );

        let inv2 = t0.elapsed().as_nanos() as u64;
        let next_val = format!("after-partition-{i}");
        let (st2, _) = http_call_opt(
            handles[maj_idx].app_addr(),
            "PUT",
            &format!("/kv/{k}"),
            next_val.as_bytes(),
        )
        .await
        .expect("maj put");
        let cmp2 = t0.elapsed().as_nanos() as u64;
        assert_eq!(st2, 200);
        history.record(
            handles[maj_idx].node_id(),
            inv2,
            cmp2,
            KvOpKind::Put {
                key: k.clone(),
                value: next_val.into_bytes(),
            },
            KvOutcome::PutOk,
        );
    }

    // 6. Heal network partition! Formerly isolated node MUST forward to majority and return newest values!
    part_table.heal_all();
    time::sleep(Duration::from_millis(500)).await;
    for (i, k) in keys.iter().enumerate() {
        let inv = t0.elapsed().as_nanos() as u64;
        let (st, body) = http_call_opt(
            handles[victim_idx].app_addr(),
            "GET",
            &format!("/kv/{k}"),
            b"",
        )
        .await
        .expect("healed victim get");
        let cmp = t0.elapsed().as_nanos() as u64;
        assert_eq!(st, 200);
        assert_eq!(
            body,
            format!("after-partition-{i}").as_bytes(),
            "healed node-{victim_id} returned stale value for {k}"
        );
        history.record(
            victim_id,
            inv,
            cmp,
            KvOpKind::Get { key: k.clone() },
            KvOutcome::GetOk(Some(body)),
        );
    }

    history
        .check()
        .expect("live Tokio leader-partition history must be linearizable");

    for h in handles {
        h.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tokio_jepsen_live_s3_503_and_corrupt_hydration_fail_closed_plus_quic_p2p() {
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let (s3_addr, s3_state) = spawn_fault_s3(ip).await;

    let mut port_pairs = Vec::new();
    for _ in 0..4 {
        port_pairs.push(reserve_udp_pair(ip).await);
    }
    let seeds: Vec<SeedPeer> = port_pairs[..3]
        .iter()
        .enumerate()
        .map(|(i, &(sw, _))| SeedPeer {
            node_id: (i + 1) as u32,
            swim_addr: SocketAddr::new(ip, sw),
        })
        .collect();

    let mut handles = Vec::new();
    for (idx, &(sw, rf)) in port_pairs[..3].iter().enumerate() {
        let nid = (idx + 1) as u32;
        let boot = ClusterBootConfig {
            cluster_name: String::from("tokio-s3-chaos"),
            node_id: Some(nid),
            az: format!("az-{nid}"),
            num_tablets: 12,
            swim_port: sw,
            raft_port: rf,
            app_port: 0,
            initial_voters: vec![1, 2, 3],
            quarantine_grace: Duration::from_millis(800),
            s3_checkpoint_interval: Duration::from_millis(200),
            s3_endpoint: format!("http://{s3_addr}"),
            s3_bucket: String::from("s3-chaos-bkt"),
            s3_path_style: true,
            admin: AdminConfig::dedicated(0, "/_glommio"),
            seeds: seeds.clone(),
            ..Default::default()
        };
        let h = spawn_tokio_cluster_node(
            KvApp,
            TokioHostConfig::new(boot, ip)
                .with_transport(TokioTransportKind::Udp)
                .with_node_epoch(1),
        )
        .await
        .expect("spawn node");
        handles.push(h);
    }

    let t0 = Instant::now();
    let mut history = LinearizabilityHistory::new();

    let mut elected = false;
    for _ in 0..80 {
        let mut ready = 0usize;
        for h in &handles {
            if let Some(snap) = fetch_inspect(h.admin_addr().unwrap()).await
                && snap.raft.leader_id.is_some()
                && snap.raft.last_applied >= 1
                && snap.members.iter().filter(|m| m.status == "Alive").count() == 3
            {
                ready += 1;
            }
        }
        if ready == 3 {
            elected = true;
            break;
        }
        time::sleep(Duration::from_millis(100)).await;
    }
    assert!(elected);

    // Populate 16 keys across all 12 tablets and flush baseline S3 snapshots.
    let mut expected = BTreeMap::new();
    for i in 0..16 {
        let k = format!("s3live-{i:02}");
        let v = format!("s3val-{i:02}");
        let inv = t0.elapsed().as_nanos() as u64;
        let (st, _) = http_call_opt(handles[0].app_addr(), "PUT", &format!("/kv/{k}"), v.as_bytes())
            .await
            .expect("put");
        let cmp = t0.elapsed().as_nanos() as u64;
        assert_eq!(st, 200);
        history.record(
            1,
            inv,
            cmp,
            KvOpKind::Put {
                key: k.clone(),
                value: v.as_bytes().to_vec(),
            },
            KvOutcome::PutOk,
        );
        expected.insert(k, v);
    }
    for h in &handles {
        let _ = http_call_opt(h.app_addr(), "POST", "/checkpoint", b"").await;
    }
    for _ in 0..40 {
        if s3_state.objects.lock().await.len() >= 10 {
            break;
        }
        time::sleep(Duration::from_millis(100)).await;
    }

    // Turn ON real HTTP 503 on S3 GET/List BEFORE killing node-3!
    s3_state.fail_get.store(true, Ordering::SeqCst);
    let node3 = handles.pop().unwrap();
    node3.shutdown().await;

    // Wait until surviving {1, 2} actually hit our injected S3 503 hydration errors!
    for _ in 0..80 {
        if s3_state.injected_get_503s.load(Ordering::SeqCst) >= 2 {
            break;
        }
        time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        s3_state.injected_get_503s.load(Ordering::SeqCst) >= 1,
        "test must empirically hit injected S3 503 hydration errors"
    );

    // While S3 GET is returning 503, NO key may ever return 404 Not Found!
    for (k, exp) in &expected {
        if let Some((st, body)) =
            http_call_opt(handles[0].app_addr(), "GET", &format!("/kv/{k}"), b"").await
        {
            assert_ne!(
                st, 404,
                "SILENT DATA LOSS: {k} returned 404 while S3 hydration was returning 503!"
            );
            if st == 200 {
                assert_eq!(body, exp.as_bytes());
            }
        }
    }

    // Also test corrupt CRC32C S3 payload (fail_get = false, corrupt_get = true)!
    s3_state.corrupt_get.store(true, Ordering::SeqCst);
    s3_state.fail_get.store(false, Ordering::SeqCst);
    for _ in 0..30 {
        if s3_state.injected_corrupts.load(Ordering::SeqCst) >= 1 {
            break;
        }
        time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        s3_state.injected_corrupts.load(Ordering::SeqCst) >= 1,
        "test must empirically hit injected corrupt CRC32C S3 payloads"
    );
    for (k, exp) in &expected {
        if let Some((st, body)) =
            http_call_opt(handles[0].app_addr(), "GET", &format!("/kv/{k}"), b"").await
        {
            assert_ne!(
                st, 404,
                "SILENT DATA LOSS: {k} returned 404 after corrupt CRC32C S3 snapshot!"
            );
            if st == 200 {
                assert_eq!(body, exp.as_bytes());
            }
        }
    }

    // Heal S3 GETs -> every tablet must automatically retry and hydrate 100% intact!
    s3_state.corrupt_get.store(false, Ordering::SeqCst);
    let mut hydrated = false;
    for _ in 0..80 {
        if let Some(snap) = fetch_inspect(handles[0].admin_addr().unwrap()).await
            && snap
                .tablets
                .iter()
                .all(|t| t.owner_node != 3 && t.state == "Active")
        {
            hydrated = true;
            break;
        }
        time::sleep(Duration::from_millis(120)).await;
    }
    assert!(hydrated, "tablets must finish hydrating once S3 heals");

    for (k, exp) in &expected {
        let inv = t0.elapsed().as_nanos() as u64;
        let (st, body) = http_call_opt(handles[0].app_addr(), "GET", &format!("/kv/{k}"), b"")
            .await
            .expect("get after s3 heal");
        let cmp = t0.elapsed().as_nanos() as u64;
        assert_eq!(st, 200);
        assert_eq!(body, exp.as_bytes());
        history.record(
            1,
            inv,
            cmp,
            KvOpKind::Get { key: k.clone() },
            KvOutcome::GetOk(Some(body)),
        );
    }

    // Inject transient S3 PUT 503 during cold node-4 join + rebalance!
    s3_state.fail_put.store(true, Ordering::SeqCst);
    let (sw4, rf4) = port_pairs[3];
    let boot4 = ClusterBootConfig {
        cluster_name: String::from("tokio-s3-chaos"),
        node_id: Some(4),
        az: String::from("az-1"),
        num_tablets: 12,
        swim_port: sw4,
        raft_port: rf4,
        app_port: 0,
        initial_voters: vec![1, 2, 3],
        quarantine_grace: Duration::from_millis(800),
        s3_checkpoint_interval: Duration::from_millis(200),
        s3_endpoint: format!("http://{s3_addr}"),
        s3_bucket: String::from("s3-chaos-bkt"),
        s3_path_style: true,
        admin: AdminConfig::dedicated(0, "/_glommio"),
        seeds: seeds.clone(),
        ..Default::default()
    };
    let node4 = spawn_tokio_cluster_node(
        KvApp,
        TokioHostConfig::new(boot4, ip)
            .with_transport(TokioTransportKind::Udp)
            .with_node_epoch(1),
    )
    .await
    .expect("spawn node4");
    for _ in 0..80 {
        if s3_state.injected_put_503s.load(Ordering::SeqCst) >= 1 {
            break;
        }
        time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        s3_state.injected_put_503s.load(Ordering::SeqCst) >= 1,
        "test must empirically hit injected S3 PUT 503 during drain"
    );

    // Heal S3 PUT -> Phase 1 drain retries must complete cleanly and rebalance onto node-4!
    s3_state.fail_put.store(false, Ordering::SeqCst);
    let mut n4_ready = false;
    for _ in 0..100 {
        if let Some(snap) = fetch_inspect(node4.admin_addr().unwrap()).await
            && snap.raft.is_voter
            && snap.tablets.iter().all(|t| t.state == "Active")
            && snap.tablets.iter().any(|t| t.owner_node == 4)
        {
            n4_ready = true;
            break;
        }
        time::sleep(Duration::from_millis(120)).await;
    }
    assert!(n4_ready, "node-4 must complete S3 drain retry and own Active tablets");

    for (k, exp) in &expected {
        let inv = t0.elapsed().as_nanos() as u64;
        let (st, body) = http_call_opt(node4.app_addr(), "GET", &format!("/kv/{k}"), b"")
            .await
            .expect("get via node4");
        let cmp = t0.elapsed().as_nanos() as u64;
        assert_eq!(st, 200);
        assert_eq!(body, exp.as_bytes());
        history.record(
            4,
            inv,
            cmp,
            KvOpKind::Get { key: k.clone() },
            KvOutcome::GetOk(Some(body)),
        );
    }
    history
        .check()
        .expect("live Tokio S3 chaos history must be linearizable");

    node4.shutdown().await;
    for h in handles {
        h.shutdown().await;
    }

    // Part B: Live 3->4 node IPv6 1-port QUIC v1 mTLS cluster with concurrent PUT/GET during P2P rebalance!
    let ip6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let tls = generate_mtls_bundle("jepsen-quic.internal");
    let qcfg = TokioQuicConfig::from_tls_config(&tls).expect("quic cfg");
    let mut qports = Vec::new();
    for _ in 0..4 {
        qports.push(reserve_free_tcp_port(ip6).await);
    }
    let qseeds: Vec<SeedPeer> = qports[..3]
        .iter()
        .enumerate()
        .map(|(i, &p)| SeedPeer {
            node_id: (i + 1) as u32,
            swim_addr: SocketAddr::new(ip6, p),
        })
        .collect();

    let mut qhandles = Vec::new();
    for (idx, &p) in qports[..3].iter().enumerate() {
        let nid = (idx + 1) as u32;
        let mut policy = ClusterProfile::QuicMesh.into_policy();
        policy.topology.quarantine_grace = Duration::from_millis(800);
        let boot = ClusterBootConfig {
            cluster_name: String::from("jepsen-quic-v6"),
            node_id: Some(nid),
            az: format!("qaz-{nid}"),
            num_tablets: 12,
            swim_port: p,
            raft_port: p,
            mux_port: Some(p),
            app_port: 0,
            initial_voters: vec![1, 2, 3],
            quarantine_grace: Duration::from_millis(800),
            admin: AdminConfig::dedicated(0, "/_glommio"),
            seeds: qseeds.clone(),
            policy,
            ..Default::default()
        };
        let h = spawn_tokio_cluster_node(
            KvApp,
            TokioHostConfig::new(boot, ip6)
                .with_transport(TokioTransportKind::QuicMux(qcfg.clone()))
                .with_node_epoch(1),
        )
        .await
        .expect("spawn quic node");
        qhandles.push(h);
    }

    let mut q_elected = false;
    for _ in 0..80 {
        let mut ready = 0usize;
        for h in &qhandles {
            if let Some(snap) = fetch_inspect(h.admin_addr().unwrap()).await
                && snap.raft.leader_id.is_some()
                && snap.raft.last_applied >= 1
                && snap.members.iter().filter(|m| m.status == "Alive").count() == 3
            {
                ready += 1;
            }
        }
        if ready == 3 {
            q_elected = true;
            break;
        }
        time::sleep(Duration::from_millis(100)).await;
    }
    assert!(q_elected);

    let mut qhist = LinearizabilityHistory::new();
    let qt0 = Instant::now();
    for i in 0..12 {
        let k = format!("qk-{i:02}");
        let v = format!("qval-{i:02}");
        let inv = qt0.elapsed().as_nanos() as u64;
        let (st, _) = http_call_opt(qhandles[0].app_addr(), "PUT", &format!("/kv/{k}"), v.as_bytes())
            .await
            .expect("quic put");
        let cmp = qt0.elapsed().as_nanos() as u64;
        assert_eq!(st, 200);
        qhist.record(
            1,
            inv,
            cmp,
            KvOpKind::Put {
                key: k,
                value: v.into_bytes(),
            },
            KvOutcome::PutOk,
        );
    }

    let mut policy4 = ClusterProfile::QuicMesh.into_policy();
    policy4.topology.quarantine_grace = Duration::from_millis(800);
    let boot4 = ClusterBootConfig {
        cluster_name: String::from("jepsen-quic-v6"),
        node_id: Some(4),
        az: String::from("qaz-1"),
        num_tablets: 12,
        swim_port: qports[3],
        raft_port: qports[3],
        mux_port: Some(qports[3]),
        app_port: 0,
        initial_voters: vec![1, 2, 3],
        quarantine_grace: Duration::from_millis(800),
        admin: AdminConfig::dedicated(0, "/_glommio"),
        seeds: qseeds,
        policy: policy4,
        ..Default::default()
    };
    let qnode4 = spawn_tokio_cluster_node(
        KvApp,
        TokioHostConfig::new(boot4, ip6)
            .with_transport(TokioTransportKind::QuicMux(qcfg))
            .with_node_epoch(1),
    )
    .await
    .expect("spawn quic node4");

    // Continuously read/write during live QUIC P2P migration!
    let mut q4_ready = false;
    for step in 0..100usize {
        let k = format!("qk-{:02}", step % 12);
        let target_idx = step % 3;
        let inv = qt0.elapsed().as_nanos() as u64;
        if let Some((st, body)) =
            http_call_opt(qhandles[target_idx].app_addr(), "GET", &format!("/kv/{k}"), b"").await
        {
            let cmp = qt0.elapsed().as_nanos() as u64;
            let outcome = if st == 200 {
                KvOutcome::GetOk(Some(body))
            } else if st == 404 {
                KvOutcome::GetOk(None)
            } else {
                KvOutcome::Rejected
            };
            qhist.record(
                qhandles[target_idx].node_id(),
                inv,
                cmp,
                KvOpKind::Get { key: k },
                outcome,
            );
        }
        if let Some(snap) = fetch_inspect(qnode4.admin_addr().unwrap()).await
            && snap.raft.is_voter
            && snap.tablets.iter().all(|t| t.state == "Active")
            && snap.tablets.iter().any(|t| t.owner_node == 4)
        {
            q4_ready = true;
            break;
        }
        time::sleep(Duration::from_millis(100)).await;
    }
    assert!(q4_ready, "QUIC node-4 must promote and host P2P tablets");

    for i in 0..12 {
        let k = format!("qk-{i:02}");
        let inv = qt0.elapsed().as_nanos() as u64;
        let (st, body) = http_call_opt(qnode4.app_addr(), "GET", &format!("/kv/{k}"), b"")
            .await
            .expect("quic final get");
        let cmp = qt0.elapsed().as_nanos() as u64;
        assert_eq!(st, 200);
        assert_eq!(body, format!("qval-{i:02}").as_bytes());
        qhist.record(
            4,
            inv,
            cmp,
            KvOpKind::Get { key: k },
            KvOutcome::GetOk(Some(body)),
        );
    }
    qhist
        .check()
        .expect("live QUIC P2P migration history must be linearizable");

    qnode4.shutdown().await;
    for h in qhandles {
        h.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tokio_jepsen_wal_header_bitflip_fails_closed_and_kill_all_cas_set_recovery() {
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let (s3_addr, _s3_state) = spawn_fault_s3(ip).await;

    let base_dir = std::env::temp_dir().join(format!(
        "cluster-tokio-aphyr-wal-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base_dir);
    std::fs::create_dir_all(&base_dir).expect("create temp wal dir");

    let mut port_pairs = Vec::new();
    for _ in 0..3 {
        port_pairs.push(reserve_udp_pair(ip).await);
    }
    let seeds: Vec<SeedPeer> = port_pairs
        .iter()
        .enumerate()
        .map(|(i, &(sw, _))| SeedPeer {
            node_id: (i + 1) as u32,
            swim_addr: SocketAddr::new(ip, sw),
        })
        .collect();

    let make_boot = |nid: u32, sw: u16, rf: u16| ClusterBootConfig {
        cluster_name: String::from("tokio-aphyr-cold"),
        node_id: Some(nid),
        az: format!("az-{nid}"),
        num_tablets: 12,
        swim_port: sw,
        raft_port: rf,
        app_port: 0,
        initial_voters: vec![1, 2, 3],
        quarantine_grace: Duration::from_millis(800),
        s3_checkpoint_interval: Duration::from_millis(200),
        s3_endpoint: format!("http://{s3_addr}"),
        s3_bucket: String::from("jepsen-cold-bkt"),
        s3_path_style: true,
        admin: AdminConfig::dedicated(0, "/_glommio"),
        seeds: seeds.clone(),
        ..Default::default()
    };

    let mut handles = Vec::new();
    for (idx, &(sw, rf)) in port_pairs.iter().enumerate() {
        let nid = (idx + 1) as u32;
        let dir = base_dir.join(format!("node-{nid}"));
        let h = spawn_tokio_cluster_node(
            KvApp,
            TokioHostConfig::new(make_boot(nid, sw, rf), ip)
                .with_transport(TokioTransportKind::Udp)
                .with_node_epoch(1)
                .with_data_dir(dir),
        )
        .await
        .expect("spawn initial node");
        handles.push(h);
    }

    let t0 = Instant::now();
    let mut kv_hist = LinearizabilityHistory::new();
    let mut set_hist = SetHistory::new();

    // Wait for quorum + all 12 tablets active.
    let mut ready = false;
    for _ in 0..100 {
        let mut ok_nodes = 0usize;
        for h in &handles {
            if let Some(snap) = fetch_inspect(h.admin_addr().unwrap()).await
                && snap.raft.leader_id.is_some()
                && snap.raft.last_applied >= 1
                && snap.tablets.iter().all(|t| t.state == "Active")
            {
                ok_nodes += 1;
            }
        }
        if ok_nodes == 3 {
            ready = true;
            break;
        }
        time::sleep(Duration::from_millis(80)).await;
    }
    assert!(ready, "3-node WAL cluster must reach Active quorum");

    // 1. Live atomic CAS + Set-Append across all 3 nodes.
    for i in 0..6u32 {
        let k = format!("cold-cas-{i}");
        let v0 = format!("init-{i}");
        let v1 = format!("v1-{i}");
        let addr = handles[(i as usize) % 3].app_addr();
        let nid = handles[(i as usize) % 3].node_id();

        let inv = t0.elapsed().as_nanos() as u64;
        let (st0, _) = http_call_opt(addr, "PUT", &format!("/kv/{k}?cas=__absent__"), v0.as_bytes())
            .await
            .expect("cas init");
        let cmp = t0.elapsed().as_nanos() as u64;
        assert_eq!(st0, 200);
        kv_hist.record(
            nid,
            inv,
            cmp,
            KvOpKind::Cas {
                key: k.clone(),
                expected: None,
                new_value: v0.clone().into_bytes(),
            },
            KvOutcome::CasOk,
        );

        let inv = t0.elapsed().as_nanos() as u64;
        let (st1, _) = http_call_opt(addr, "PUT", &format!("/kv/{k}?cas={v0}"), v1.as_bytes())
            .await
            .expect("cas v1");
        let cmp = t0.elapsed().as_nanos() as u64;
        assert_eq!(st1, 200);
        kv_hist.record(
            nid,
            inv,
            cmp,
            KvOpKind::Cas {
                key: k.clone(),
                expected: Some(v0.clone().into_bytes()),
                new_value: v1.clone().into_bytes(),
            },
            KvOutcome::CasOk,
        );

        // Stale CAS with old expected value MUST fail with 412 Precondition Failed!
        let inv = t0.elapsed().as_nanos() as u64;
        let (st_stale, _) = http_call_opt(addr, "PUT", &format!("/kv/{k}?cas={v0}"), b"stale")
            .await
            .expect("cas stale");
        let cmp = t0.elapsed().as_nanos() as u64;
        assert_eq!(st_stale, 412);
        kv_hist.record(
            nid,
            inv,
            cmp,
            KvOpKind::Cas {
                key: k,
                expected: Some(v0.into_bytes()),
                new_value: b"stale".to_vec(),
            },
            KvOutcome::CasFailed,
        );
    }

    for i in 0..6u32 {
        let elem = format!("el-{i}");
        let addr = handles[(i as usize) % 3].app_addr();
        let nid = handles[(i as usize) % 3].node_id();
        let inv = t0.elapsed().as_nanos() as u64;
        let (st, _) = http_call_opt(addr, "POST", "/append/live-set", elem.as_bytes())
            .await
            .expect("append");
        let cmp = t0.elapsed().as_nanos() as u64;
        assert_eq!(st, 200);
        set_hist.record(
            nid,
            inv,
            cmp,
            SetOpKind::Append {
                key: String::from("live-set"),
                element: elem,
            },
            SetOutcome::AppendOk,
        );
    }

    // Flush checkpoints on all 3 nodes and wait briefly for S3 PUT completion.
    for h in &handles {
        let _ = http_call_opt(h.app_addr(), "POST", "/checkpoint", b"").await;
    }
    time::sleep(Duration::from_millis(350)).await;

    // 2. Simultaneous `kill-all` shutdown of ALL 3 nodes!
    for h in handles {
        h.shutdown().await;
    }
    time::sleep(Duration::from_millis(100)).await;

    // 3. `bitflip-wal` fail-closed test: corrupt header magic of node-3/raft.wal ->
    //    MUST refuse to boot with ErrorKind::InvalidData (NEVER wipe into Raft amnesia!).
    let wal3 = base_dir.join("node-3").join("raft.wal");
    let orig_wal3 = std::fs::read(&wal3).expect("read intact node-3 raft.wal");
    assert!(
        orig_wal3.len() >= journal_core::WAL_SEGMENT_HEADER_LEN,
        "node-3 raft.wal must be persisted on disk"
    );
    let mut corrupt_wal3 = orig_wal3.clone();
    corrupt_wal3[0] ^= 0xFF;
    std::fs::write(&wal3, &corrupt_wal3).expect("write corrupt header");

    let (sw3, rf3) = port_pairs[2];
    let err = spawn_tokio_cluster_node(
        KvApp,
        TokioHostConfig::new(make_boot(3, sw3, rf3), ip)
            .with_transport(TokioTransportKind::Udp)
            .with_node_epoch(2)
            .with_data_dir(base_dir.join("node-3")),
    )
    .await
    .expect_err("corrupt non-empty raft.wal header MUST fail closed");
    assert_eq!(
        err.kind(),
        std::io::ErrorKind::InvalidData,
        "expected InvalidData on corrupt raft.wal, got {err:?}"
    );
    // Verify the corrupt file was NOT wiped/truncated on disk!
    assert_eq!(
        std::fs::read(&wal3).expect("re-read corrupt wal"),
        corrupt_wal3,
        "fail-closed recovery must NOT overwrite or truncate corrupt raft.wal"
    );

    // 4. Restore intact node-3/raft.wal and cold-reboot ALL 3 nodes simultaneously!
    std::fs::write(&wal3, &orig_wal3).expect("restore intact wal");
    let mut rebooted = Vec::new();
    for (idx, &(sw, rf)) in port_pairs.iter().enumerate() {
        let nid = (idx + 1) as u32;
        let dir = base_dir.join(format!("node-{nid}"));
        let h = spawn_tokio_cluster_node(
            KvApp,
            TokioHostConfig::new(make_boot(nid, sw, rf), ip)
                .with_transport(TokioTransportKind::Udp)
                .with_node_epoch(2)
                .with_data_dir(dir),
        )
        .await
        .expect("cold-reboot node");
        rebooted.push(h);
    }

    let mut cold_ready = false;
    for _ in 0..120 {
        let mut ok_nodes = 0usize;
        for h in &rebooted {
            if let Some(snap) = fetch_inspect(h.admin_addr().unwrap()).await
                && snap.raft.leader_id.is_some()
                && snap.tablets.iter().all(|t| t.state == "Active")
            {
                ok_nodes += 1;
            }
        }
        if ok_nodes == 3 {
            cold_ready = true;
            break;
        }
        time::sleep(Duration::from_millis(80)).await;
    }
    assert!(cold_ready, "cold-rebooted 3-node cluster must re-form quorum and hydrate from S3");

    // 5. Verify 100% survival of ALL CAS keys and Set-Append elements after kill-all cold reboot!
    for i in 0..6u32 {
        let k = format!("cold-cas-{i}");
        let exp = format!("v1-{i}");
        let addr = rebooted[((i + 1) as usize) % 3].app_addr();
        let nid = rebooted[((i + 1) as usize) % 3].node_id();
        let inv = t0.elapsed().as_nanos() as u64;
        let (st, body) = http_call_opt(addr, "GET", &format!("/kv/{k}"), b"")
            .await
            .expect("get after kill-all");
        let cmp = t0.elapsed().as_nanos() as u64;
        assert_eq!(st, 200, "cold reboot lost key {k}!");
        assert_eq!(body, exp.as_bytes());
        kv_hist.record(
            nid,
            inv,
            cmp,
            KvOpKind::Get { key: k },
            KvOutcome::GetOk(Some(body)),
        );
    }

    // Live concurrent CAS contention race across 2 nodes on `cold-cas-0` (expecting `v1-0`):
    // strictly ONE winner (200 OK) and ONE loser (412 Precondition Failed)!
    let a0 = rebooted[0].app_addr();
    let a1 = rebooted[1].app_addr();
    let (r_a, r_b) = tokio::join!(
        async {
            let inv = t0.elapsed().as_nanos() as u64;
            let res = http_call_opt(a0, "PUT", "/kv/cold-cas-0?cas=v1-0", b"race-A").await;
            let cmp = t0.elapsed().as_nanos() as u64;
            (inv, cmp, res)
        },
        async {
            let inv = t0.elapsed().as_nanos() as u64;
            let res = http_call_opt(a1, "PUT", "/kv/cold-cas-0?cas=v1-0", b"race-B").await;
            let cmp = t0.elapsed().as_nanos() as u64;
            (inv, cmp, res)
        }
    );
    let (inv_a, cmp_a, res_a) = r_a;
    let (inv_b, cmp_b, res_b) = r_b;
    let st_a = res_a.expect("race A").0;
    let st_b = res_b.expect("race B").0;
    assert!(
        (st_a == 200 && st_b == 412) || (st_a == 412 && st_b == 200),
        "concurrent CAS race MUST have strictly one 200 winner and one 412 loser, got ({st_a}, {st_b})"
    );
    kv_hist.record(
        1,
        inv_a,
        cmp_a,
        KvOpKind::Cas {
            key: String::from("cold-cas-0"),
            expected: Some(b"v1-0".to_vec()),
            new_value: b"race-A".to_vec(),
        },
        if st_a == 200 { KvOutcome::CasOk } else { KvOutcome::CasFailed },
    );
    kv_hist.record(
        2,
        inv_b,
        cmp_b,
        KvOpKind::Cas {
            key: String::from("cold-cas-0"),
            expected: Some(b"v1-0".to_vec()),
            new_value: b"race-B".to_vec(),
        },
        if st_b == 200 { KvOutcome::CasOk } else { KvOutcome::CasFailed },
    );

    let inv = t0.elapsed().as_nanos() as u64;
    let (st_set, body_set) = http_call_opt(rebooted[2].app_addr(), "GET", "/kv/live-set", b"")
        .await
        .expect("get live-set after kill-all");
    let cmp = t0.elapsed().as_nanos() as u64;
    assert_eq!(st_set, 200);
    let elems: Vec<String> = core::str::from_utf8(&body_set)
        .unwrap()
        .split(',')
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    assert_eq!(elems.len(), 6, "all 6 set elements must survive kill-all: {elems:?}");
    set_hist.record(
        3,
        inv,
        cmp,
        SetOpKind::Read {
            key: String::from("live-set"),
        },
        SetOutcome::ReadOk(elems),
    );

    kv_hist
        .check()
        .expect("live Tokio kill-all + CAS contention history must linearize");
    set_hist
        .check()
        .expect("live Tokio kill-all Set-Append history must be monotonic with zero lost writes");

    for h in rebooted {
        h.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&base_dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tokio_jepsen_rpo_zero_wal_replay_compaction_durable_s3_and_gc() {
    use std::io::Write as _;

    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let (s3_addr, s3_state) = spawn_fault_s3(ip).await;
    let base_dir = std::env::temp_dir().join(format!(
        "tokio-jepsen-rpo0-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base_dir);
    let dirs: Vec<std::path::PathBuf> = (1..=3).map(|i| base_dir.join(format!("n{i}"))).collect();

    let mut port_pairs = Vec::new();
    for _ in 0..3 {
        port_pairs.push(reserve_udp_pair(ip).await);
    }
    let seeds: Vec<SeedPeer> = port_pairs
        .iter()
        .enumerate()
        .map(|(i, &(sw, _))| SeedPeer {
            node_id: (i + 1) as u32,
            swim_addr: SocketAddr::new(ip, sw),
        })
        .collect();

    let spawn_cluster = |epoch: u64| {
        let port_pairs = port_pairs.clone();
        let seeds = seeds.clone();
        let dirs = dirs.clone();
        async move {
            let mut hs = Vec::new();
            for (idx, &(sw, rf)) in port_pairs.iter().enumerate() {
                let nid = (idx + 1) as u32;
                let boot = ClusterBootConfig {
                    cluster_name: String::from("tokio-rpo0"),
                    node_id: Some(nid),
                    az: format!("az-{nid}"),
                    num_tablets: 12,
                    swim_port: sw,
                    raft_port: rf,
                    app_port: 0,
                    initial_voters: vec![1, 2, 3],
                    quarantine_grace: Duration::from_millis(800),
                    s3_checkpoint_interval: Duration::from_secs(60),
                    s3_snapshot_retention: 2,
                    s3_endpoint: format!("http://{s3_addr}"),
                    s3_bucket: String::from("rpo0-bkt"),
                    s3_path_style: true,
                    admin: AdminConfig::dedicated(0, "/_glommio"),
                    seeds: seeds.clone(),
                    ..Default::default()
                };
                let h = spawn_tokio_cluster_node(
                    KvApp,
                    TokioHostConfig::new(boot, ip)
                        .with_transport(TokioTransportKind::Udp)
                        .with_data_dir(dirs[idx].clone())
                        .with_node_epoch(epoch),
                )
                .await
                .expect("spawn rpo0 node");
                hs.push(h);
            }
            hs
        }
    };

    let handles = spawn_cluster(1).await;
    for _ in 0..80 {
        let mut ready = 0usize;
        for h in &handles {
            if let Some(snap) = fetch_inspect(h.admin_addr().unwrap()).await
                && snap.raft.leader_id.is_some()
                && snap.raft.last_applied >= 1
                && snap.tablets.iter().all(|t| t.state == "Active")
            {
                ready += 1;
            }
        }
        if ready == 3 {
            break;
        }
        time::sleep(Duration::from_millis(80)).await;
    }

    let t0 = Instant::now();
    let mut kv_hist = LinearizabilityHistory::new();

    // 1. Write 12 keys (including '=' in key + DELETE) WITHOUT S3 checkpointing!
    let keys: Vec<String> = (0..11)
        .map(|i| if i == 0 { String::from("a=b=c") } else { format!("rpo-k{i:02}") })
        .collect();
    for (i, k) in keys.iter().enumerate() {
        let inv = t0.elapsed().as_nanos() as u64;
        let val = format!("local-wal-val-{i}");
        let (st, _) =
            http_call_opt(handles[0].app_addr(), "PUT", &format!("/kv/{k}"), val.as_bytes())
                .await
                .expect("put before crash");
        let cmp = t0.elapsed().as_nanos() as u64;
        assert_eq!(st, 200);
        kv_hist.record(
            1,
            inv,
            cmp,
            KvOpKind::Put {
                key: k.clone(),
                value: val.into_bytes(),
            },
            KvOutcome::PutOk,
        );
    }
    let (st_del_put, _) =
        http_call_opt(handles[0].app_addr(), "PUT", "/kv/rpo-del", b"temp")
            .await
            .unwrap();
    assert_eq!(st_del_put, 200);
    let (st_del, _) = http_call_opt(handles[0].app_addr(), "DELETE", "/kv/rpo-del", b"")
        .await
        .unwrap();
    assert_eq!(st_del, 200);
    assert_eq!(
        s3_state.objects.lock().await.len(),
        0,
        "S3 must have 0 snapshots before kill-all so recovery comes strictly from tablet.wal"
    );

    // 2. Hard stop all 3 nodes, append torn-tail bytes to every tablet.wal, and reboot!
    for h in handles {
        h.shutdown().await;
    }
    for dir in &dirs {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(dir.join("tablet.wal"))
            .expect("open tablet.wal for torn tail");
        f.write_all(&[0xDE, 0xAD, 0xBE, 0xEF, 0x7C]).unwrap();
    }

    let mut rebooted = spawn_cluster(2).await;
    for _ in 0..80 {
        let mut ready = 0usize;
        for h in &rebooted {
            if let Some(snap) = fetch_inspect(h.admin_addr().unwrap()).await
                && snap.raft.leader_id.is_some()
                && snap.raft.last_applied >= 1
                && snap.tablets.iter().all(|t| t.state == "Active")
            {
                ready += 1;
            }
        }
        if ready == 3 {
            break;
        }
        time::sleep(Duration::from_millis(80)).await;
    }

    // Verify 100% RPO = 0 recovery from tablet.wal!
    for (i, k) in keys.iter().enumerate() {
        let inv = t0.elapsed().as_nanos() as u64;
        let (st, body) = http_call_opt(rebooted[1].app_addr(), "GET", &format!("/kv/{k}"), b"")
            .await
            .expect("get after reboot");
        let cmp = t0.elapsed().as_nanos() as u64;
        assert_eq!(st, 200, "key {k} must survive crash before S3 checkpoint");
        assert_eq!(body, format!("local-wal-val-{i}").as_bytes());
        kv_hist.record(
            2,
            inv,
            cmp,
            KvOpKind::Get { key: k.clone() },
            KvOutcome::GetOk(Some(body)),
        );
    }
    let (st_gone, _) = http_call_opt(rebooted[1].app_addr(), "GET", "/kv/rpo-del", b"")
        .await
        .unwrap();
    assert_eq!(st_gone, 404);

    // 3. Synchronous `?durable=s3`: fails closed on S3 503 with zero dirty reads,
    //    then succeeds and survives TOTAL NODE + DATA_DIR DESTRUCTION!
    s3_state.fail_put.store(true, Ordering::SeqCst);
    let (st_fail, _) = http_call_opt(
        rebooted[0].app_addr(),
        "PUT",
        "/kv/tokio-durable-s3?durable=s3",
        b"MUST_NOT_COMMIT",
    )
    .await
    .unwrap();
    assert_eq!(st_fail, 503, "?durable=s3 must fail closed on S3 503");
    let (st_dirty, _) = http_call_opt(rebooted[0].app_addr(), "GET", "/kv/tokio-durable-s3", b"")
        .await
        .unwrap();
    assert_eq!(st_dirty, 404, "failed ?durable=s3 must not pollute RAM");

    s3_state.fail_put.store(false, Ordering::SeqCst);
    let (st_ok, body_ok) = http_call_opt(
        rebooted[0].app_addr(),
        "PUT",
        "/kv/tokio-durable-s3?durable=s3",
        b"survived-tokio-disk-loss",
    )
    .await
    .unwrap();
    assert_eq!(st_ok, 200, "?durable=s3 must succeed once S3 heals");
    let put_meta: serde_json::Value = serde_json::from_slice(&body_ok).unwrap();
    let owner_node = put_meta["node"].as_u64().unwrap() as u32;
    let owner_idx = (owner_node - 1) as usize;
    let survivor_idx = (0..3).find(|&i| i != owner_idx).unwrap();

    // Permanently destroy the owner node AND wipe its local WAL directory!
    let doomed = rebooted.remove(owner_idx);
    doomed.shutdown().await;
    let _ = std::fs::remove_dir_all(&dirs[owner_idx]);
    let surv_handle_idx = if survivor_idx > owner_idx {
        survivor_idx - 1
    } else {
        survivor_idx
    };

    let mut recovered_after_wipe = false;
    for _ in 0..80 {
        if let Some((200, body)) = http_call_opt(
            rebooted[surv_handle_idx].app_addr(),
            "GET",
            "/kv/tokio-durable-s3",
            b"",
        )
        .await
        {
            assert_eq!(body, b"survived-tokio-disk-loss");
            recovered_after_wipe = true;
            break;
        }
        time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        recovered_after_wipe,
        "?durable=s3 write MUST survive permanent owner node + WAL directory destruction!"
    );

    // 4. Bounded S3 snapshot GC: 10 synchronous durable S3 writes to one key -> deleted_objects > 0!
    for round in 0..10u32 {
        let (st, _) = http_call_opt(
            rebooted[surv_handle_idx].app_addr(),
            "PUT",
            "/kv/tokio-gc-key?durable=s3",
            format!("gc-round-{round}").as_bytes(),
        )
        .await
        .unwrap();
        assert_eq!(st, 200);
    }
    for _ in 0..30 {
        if s3_state.deleted_objects.load(Ordering::SeqCst) > 0 {
            break;
        }
        time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        s3_state.deleted_objects.load(Ordering::SeqCst) >= 5,
        "S3 snapshot GC must prune obsolete snapshots (deleted={})",
        s3_state.deleted_objects.load(Ordering::SeqCst)
    );

    kv_hist
        .check()
        .expect("live Tokio RPO=0 history must linearize");

    for h in rebooted {
        h.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&base_dir);
}
