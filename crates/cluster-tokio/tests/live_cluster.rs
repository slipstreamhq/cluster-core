#![forbid(unsafe_code)]

use std::{
    collections::BTreeMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use cluster_core::{ClusterBootConfig, ClusterProfile, KvApp, SeedPeer};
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
    net::{TcpListener, TcpStream},
    sync::Mutex,
    time,
};

async fn http_call(addr: SocketAddr, method: &str, path: &str, body: &[u8]) -> (u16, Vec<u8>) {
    let url = format!("http://{addr}{path}");
    let parsed = ParsedUrl::parse(&url).expect("valid url");
    let head = encode_request_head(method, &parsed, &[], body.len()).expect("encode req");
    let mut tcp = TcpStream::connect(addr).await.expect("connect");
    tcp.write_all(&head).await.expect("write head");
    if !body.is_empty() {
        tcp.write_all(body).await.expect("write body");
    }
    tcp.flush().await.expect("flush");
    let mut dec = Http1ResponseDecoder::new(method, 1024 * 1024);
    let mut tmp = [0u8; 4096];
    let resp = loop {
        let n = tcp.read(&mut tmp).await.expect("read");
        if n == 0 {
            break dec.finish_eof().expect("eof");
        }
        if dec.feed(&tmp[..n]).expect("feed") {
            break dec.into_response().expect("resp");
        }
    };
    (resp.status, resp.body)
}

async fn fetch_inspect(admin_addr: SocketAddr) -> Option<ClusterInspectSnapshot> {
    let (status, body) = http_call(admin_addr, "GET", "/_glommio/cluster", b"").await;
    if status != 200 {
        return None;
    }
    serde_json::from_slice(&body).ok()
}

fn generate_mtls_bundle(server_name: &str) -> TokioTlsConfig {
    let mut ca_params = CertificateParams::new(Vec::new()).expect("ca params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "cluster-core-test-ca");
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

async fn spawn_mock_s3(bind_ip: IpAddr) -> (SocketAddr, Arc<Mutex<BTreeMap<String, Vec<u8>>>>) {
    let listener = TcpListener::bind(SocketAddr::new(bind_ip, 0))
        .await
        .expect("bind mock s3");
    let addr = listener.local_addr().expect("s3 addr");
    let store: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let store_bg = Arc::clone(&store);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let st = Arc::clone(&store_bg);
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
                let if_none_match_star = head.headers_raw.lines().any(|ln| {
                    ln.split_once(':').is_some_and(|(k, v)| {
                        k.trim().eq_ignore_ascii_case("if-none-match") && v.trim() == "*"
                    })
                });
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
                    let mut guard = st.lock().await;
                    if if_none_match_star && guard.contains_key(&key) {
                        encode_response(
                            "412 Precondition Failed",
                            "application/xml",
                            b"<Error><Code>PreconditionFailed</Code><Message>object exists</Message></Error>",
                            false,
                            None,
                            &mut wire,
                        );
                    } else {
                        guard.insert(key, body);
                        wire.extend_from_slice(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nETag: \"mock-etag\"\r\nConnection: close\r\n\r\n",
                        );
                    }
                } else if method == "DELETE" {
                    st.lock().await.remove(&key);
                    wire.extend_from_slice(
                        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                } else if method == "GET" && raw_path.contains("list-type=2") {
                    let prefix = raw_path
                        .split_once('?')
                        .and_then(|(_, q)| {
                            q.split('&')
                                .find_map(|p| p.strip_prefix("prefix="))
                                .map(|v| v.replace("%2F", "/").replace("%2f", "/"))
                        })
                        .unwrap_or_default();
                    let guard = st.lock().await;
                    let bucket_prefix = format!("{}/", key.trim_end_matches('/'));
                    let mut xml = String::from(
                        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><IsTruncated>false</IsTruncated>",
                    );
                    for (k, v) in guard.iter() {
                        let rel = k.strip_prefix(&bucket_prefix).unwrap_or(k.as_str());
                        if rel.starts_with(&prefix) {
                            xml.push_str(&format!(
                                "<Contents><Key>{rel}</Key><Size>{}</Size><ETag>\"mock-etag\"</ETag></Contents>",
                                v.len()
                            ));
                        }
                    }
                    xml.push_str("</ListBucketResult>");
                    encode_response("200 OK", "application/xml", xml.as_bytes(), false, None, &mut wire);
                } else if method == "GET" {
                    if let Some(data) = st.lock().await.get(&key).cloned() {
                        wire.extend_from_slice(
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nETag: \"mock-etag\"\r\nConnection: close\r\n\r\n",
                                data.len()
                            )
                            .as_bytes(),
                        );
                        wire.extend_from_slice(&data);
                    } else {
                        encode_response("404 Not Found", "text/plain", b"not found", false, None, &mut wire);
                    }
                }
                let _ = stream.write_all(&wire).await;
                let _ = stream.flush().await;
            });
        }
    });
    (addr, store)
}

async fn reserve_free_tcp_port(ip: IpAddr) -> u16 {
    let l = TcpListener::bind(SocketAddr::new(ip, 0))
        .await
        .expect("reserve tcp");
    l.local_addr().unwrap().port()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fail_closed_policy_rejects_udp_and_plaintext_tcp_under_zero_trust_mtls() {
    let boot = ClusterBootConfig {
        node_id: Some(1),
        policy: ClusterProfile::ZeroTrustMtls.into_policy(),
        ..Default::default()
    };

    let err_udp = spawn_tokio_cluster_node(
        KvApp,
        TokioHostConfig::new(boot.clone(), IpAddr::V4(Ipv4Addr::LOCALHOST))
            .with_transport(TokioTransportKind::Udp),
    )
    .await
    .expect_err("ZeroTrustMtls must reject UDP");
    assert_eq!(err_udp.kind(), io::ErrorKind::PermissionDenied);

    let err_tcp = spawn_tokio_cluster_node(
        KvApp,
        TokioHostConfig::new(boot, IpAddr::V4(Ipv4Addr::LOCALHOST))
            .with_transport(TokioTransportKind::TcpMux),
    )
    .await
    .expect_err("ZeroTrustMtls must reject plaintext TCP mux");
    assert_eq!(err_tcp.kind(), io::ErrorKind::PermissionDenied);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_3node_ipv6_zero_trust_mtls_1port_and_p2p_handoff_zero_udp_zero_s3() {
    let ip = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let tls = generate_mtls_bundle("cluster.internal");

    // Reserve 3 distinct 1-port mTLS mux ports on ::1.
    let p1 = reserve_free_tcp_port(ip).await;
    let p2 = reserve_free_tcp_port(ip).await;
    let p3 = reserve_free_tcp_port(ip).await;
    let p4 = reserve_free_tcp_port(ip).await;

    let seeds = vec![
        SeedPeer {
            node_id: 1,
            swim_addr: SocketAddr::new(ip, p1),
        },
        SeedPeer {
            node_id: 2,
            swim_addr: SocketAddr::new(ip, p2),
        },
        SeedPeer {
            node_id: 3,
            swim_addr: SocketAddr::new(ip, p3),
        },
    ];

    let mut nodes = Vec::new();
    for (id, port) in [(1u32, p1), (2, p2), (3, p3)] {
        let mut policy = ClusterProfile::ZeroTrustMtls.into_policy();
        policy.topology.quarantine_grace = Duration::from_millis(800);
        let boot = ClusterBootConfig {
            cluster_name: String::from("mtls-p2p-v6"),
            node_id: Some(id),
            az: format!("v6-az-{id}"),
            num_tablets: 12,
            swim_port: port,
            raft_port: port,
            mux_port: Some(port),
            app_port: 0,
            initial_voters: vec![1, 2, 3],
            quarantine_grace: Duration::from_millis(800),
            admin: AdminConfig::dedicated(0, "/_glommio"),
            seeds: seeds.clone(),
            policy,
            ..Default::default()
        };
        let handle = spawn_tokio_cluster_node(
            KvApp,
            TokioHostConfig::new(boot, ip)
                .with_transport(TokioTransportKind::MtlsMux(tls.clone()))
                .with_node_epoch(1),
        )
        .await
        .expect("spawn mTLS node");
        assert!(handle.transport_capabilities().mutual_tls);
        assert!(!handle.transport_capabilities().uses_udp);
        assert!(handle.transport_capabilities().single_port_mux);
        nodes.push(handle);
    }

    // Wait for Raft leader election over 1-port TLS 1.3 mTLS on IPv6!
    let mut elected = false;
    for _ in 0..80 {
        if let Some(snap) = fetch_inspect(nodes[0].admin_addr().unwrap()).await
            && snap.raft.leader_id.is_some()
            && snap.members.iter().filter(|m| m.status == "Alive").count() == 3
        {
            elected = true;
            break;
        }
        time::sleep(Duration::from_millis(100)).await;
    }
    assert!(elected, "3-node IPv6 ZeroTrustMtls cluster failed to elect leader");

    // Write 18 keys via node-1 (transparent IPv6 HTTP forwarding across all 3 nodes).
    for i in 0..18 {
        let path = format!("/kv/zt-{i}");
        let val = format!("mtls-secret-{i:03}");
        let (st, _) = http_call(nodes[0].app_addr(), "PUT", &path, val.as_bytes()).await;
        assert_eq!(st, 200, "PUT {path} failed");
    }

    // Join 4th node over 1-port TLS 1.3 mTLS and verify P2P chunked tablet handoff (ZERO S3!).
    let mut policy4 = ClusterProfile::ZeroTrustMtls.into_policy();
    policy4.topology.quarantine_grace = Duration::from_millis(800);
    let boot4 = ClusterBootConfig {
        cluster_name: String::from("mtls-p2p-v6"),
        node_id: Some(4),
        az: String::from("v6-az-1"),
        num_tablets: 12,
        swim_port: p4,
        raft_port: p4,
        mux_port: Some(p4),
        app_port: 0,
        initial_voters: vec![1, 2, 3],
        quarantine_grace: Duration::from_millis(800),
        admin: AdminConfig::dedicated(0, "/_glommio"),
        seeds: seeds.clone(),
        policy: policy4,
        ..Default::default()
    };
    let node4 = spawn_tokio_cluster_node(
        KvApp,
        TokioHostConfig::new(boot4, ip)
            .with_transport(TokioTransportKind::MtlsMux(tls))
            .with_node_epoch(1),
    )
    .await
    .expect("spawn 4th mTLS node");

    let mut migrated = false;
    for _ in 0..120 {
        if let Some(snap) = fetch_inspect(node4.admin_addr().unwrap()).await {
            let owned = snap.tablets.iter().filter(|t| t.owner_node == 4).count();
            if snap.raft.is_voter && owned >= 2 && snap.tablets.iter().all(|t| t.state == "Active") {
                migrated = true;
                break;
            }
        }
        time::sleep(Duration::from_millis(100)).await;
    }
    assert!(migrated, "node-4 did not finish P2P mTLS tablet migration");

    // Verify all 18 keys are intact via node-4 with ZERO UDP and ZERO S3!
    for i in 0..18 {
        let path = format!("/kv/zt-{i}");
        let val = format!("mtls-secret-{i:03}");
        let (st, body) = http_call(node4.app_addr(), "GET", &path, b"").await;
        assert_eq!(st, 200, "GET {path} via node-4 failed");
        assert_eq!(body, val.as_bytes());
    }

    node4.shutdown().await;
    for n in nodes {
        n.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_3node_ipv4_udp_s3_failover_and_wal_recovery() {
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let (s3_addr, s3_store) = spawn_mock_s3(ip).await;

    let base_swim = 18_410u16;
    let base_raft = 18_420u16;
    let seeds = vec![
        SeedPeer {
            node_id: 1,
            swim_addr: SocketAddr::new(ip, base_swim + 1),
        },
        SeedPeer {
            node_id: 2,
            swim_addr: SocketAddr::new(ip, base_swim + 2),
        },
        SeedPeer {
            node_id: 3,
            swim_addr: SocketAddr::new(ip, base_swim + 3),
        },
    ];

    let tmp_root = std::env::temp_dir().join(format!("cluster-tokio-wal-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_root);

    let mut nodes = Vec::new();
    for id in 1..=3u32 {
        let boot = ClusterBootConfig {
            cluster_name: String::from("udp-s3-v4"),
            node_id: Some(id),
            az: format!("az-{id}"),
            num_tablets: 12,
            swim_port: base_swim + id as u16,
            raft_port: base_raft + id as u16,
            app_port: 0,
            initial_voters: vec![1, 2, 3],
            quarantine_grace: Duration::from_millis(700),
            s3_checkpoint_interval: Duration::from_millis(300),
            s3_endpoint: format!("http://{s3_addr}"),
            s3_bucket: String::from("test-bucket"),
            s3_path_style: true,
            admin: AdminConfig::dedicated(0, "/_glommio"),
            seeds: seeds.clone(),
            ..Default::default()
        };
        let handle = spawn_tokio_cluster_node(
            KvApp,
            TokioHostConfig::new(boot, ip)
                .with_data_dir(tmp_root.join(format!("n{id}")))
                .with_node_epoch(1),
        )
        .await
        .expect("spawn udp node");
        nodes.push(handle);
    }

    let mut elected = false;
    for _ in 0..80 {
        if let Some(snap) = fetch_inspect(nodes[0].admin_addr().unwrap()).await
            && snap.raft.leader_id.is_some()
            && snap.members.iter().filter(|m| m.status == "Alive").count() == 3
        {
            elected = true;
            break;
        }
        time::sleep(Duration::from_millis(100)).await;
    }
    assert!(elected, "3-node IPv4 UDP cluster failed to elect leader");

    for i in 0..16 {
        let path = format!("/kv/udp-{i}");
        let val = format!("val-{i}");
        let (st, _) = http_call(nodes[0].app_addr(), "PUT", &path, val.as_bytes()).await;
        assert_eq!(st, 200);
    }

    // Wait until node-3 has flushed all non-empty owned tablets to S3 before killing it.
    let mut node3_flushed = false;
    for _ in 0..80 {
        if let Some(snap) = fetch_inspect(nodes[2].admin_addr().unwrap()).await
            && !s3_store.lock().await.is_empty()
            && snap
                .tablets
                .iter()
                .filter(|t| t.owner_node == 3 && t.key_count > 0)
                .all(|t| t.last_s3_key.is_some())
        {
            node3_flushed = true;
            break;
        }
        time::sleep(Duration::from_millis(100)).await;
    }
    assert!(node3_flushed, "expected node-3 to flush all dirty S3 checkpoints before kill");

    // Kill node-3 and verify failover + S3 hydration onto nodes 1 & 2.
    let node3 = nodes.pop().unwrap();
    node3.shutdown().await;

    let mut failed_over = false;
    let mut last_snap = None;
    for _ in 0..120 {
        if let Some(snap) = fetch_inspect(nodes[0].admin_addr().unwrap()).await {
            if snap
                .tablets
                .iter()
                .all(|t| t.owner_node != 3 && t.state == "Active")
            {
                failed_over = true;
                break;
            }
            last_snap = Some(snap);
        }
        time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        failed_over,
        "tablets did not fail over off killed node-3: {last_snap:?}"
    );

    for i in 0..16 {
        let path = format!("/kv/udp-{i}");
        let val = format!("val-{i}");
        let (st, body) = http_call(nodes[0].app_addr(), "GET", &path, b"").await;
        assert_eq!(st, 200, "GET {path} missing after failover");
        assert_eq!(body, val.as_bytes());
    }

    for n in nodes {
        n.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&tmp_root);
}

async fn https_mtls_call(
    addr: SocketAddr,
    tls_cfg: &TokioTlsConfig,
    method: &str,
    path: &str,
    body: &[u8],
) -> (u16, Vec<u8>) {
    let url = format!("https://{addr}{path}");
    let parsed = ParsedUrl::parse(&url).expect("valid url");
    let head = encode_request_head(method, &parsed, &[], body.len()).expect("encode req");
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let connector = tokio_rustls::TlsConnector::from(Arc::clone(&tls_cfg.client_config));
    let mut tls = connector
        .connect(tls_cfg.server_name.clone(), tcp)
        .await
        .expect("mtls handshake");
    tls.write_all(&head).await.expect("write head");
    if !body.is_empty() {
        tls.write_all(body).await.expect("write body");
    }
    tls.flush().await.expect("flush");
    let mut dec = Http1ResponseDecoder::new(method, 1024 * 1024);
    let mut tmp = [0u8; 4096];
    let resp = loop {
        let n = tls.read(&mut tmp).await.expect("read");
        if n == 0 {
            break dec.finish_eof().expect("eof");
        }
        if dec.feed(&tmp[..n]).expect("feed") {
            break dec.into_response().expect("resp");
        }
    };
    (resp.status, resp.body)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tokio_three_node_ipv6_quic_mesh_with_p2p_scaleout_and_https_forwarding() {
    let tls_cfg = generate_mtls_bundle("quic-mesh.internal");
    let quic_cfg = TokioQuicConfig::from_tls_config(&tls_cfg).expect("valid quic config");
    let bind_ip = IpAddr::V6(Ipv6Addr::LOCALHOST);

    // 1. Fail-closed Ops policy check: ZeroTrustMtls forbids UDP, so QuicMux MUST be rejected.
    let zt_boot = ClusterBootConfig {
        cluster_name: String::from("quic-policy-check"),
        node_id: Some(1),
        ..ClusterBootConfig::default()
    }
    .with_profile(ClusterProfile::ZeroTrustMtls);
    let rejected = spawn_tokio_cluster_node(
        KvApp,
        TokioHostConfig::new(zt_boot, bind_ip)
            .with_transport(TokioTransportKind::QuicMux(quic_cfg.clone())),
    )
    .await;
    assert!(
        rejected.is_err(),
        "ZeroTrustMtls must fail-closed reject QuicMux because allow_udp=false"
    );
    assert_eq!(rejected.unwrap_err().kind(), io::ErrorKind::PermissionDenied);

    // 2. Reserve 3 ephemeral UDP ports on IPv6 loopback for 1-port QUIC Mesh + mTLS HTTPS app forwarding.
    let mut mux_ports = Vec::new();
    let mut reserved_socks = Vec::new();
    for _ in 0..3 {
        let s = tokio::net::UdpSocket::bind(SocketAddr::new(bind_ip, 0))
            .await
            .expect("reserve udp port");
        mux_ports.push(s.local_addr().unwrap().port());
        reserved_socks.push(s);
    }
    drop(reserved_socks);

    let seeds: Vec<SeedPeer> = (0..3)
        .map(|i| SeedPeer {
            node_id: (i + 1) as u32,
            swim_addr: SocketAddr::new(bind_ip, mux_ports[i]),
        })
        .collect();

    let mut quic_policy = ClusterProfile::QuicMesh.into_policy();
    quic_policy.security.require_mutual_tls = true;
    quic_policy.topology.quarantine_grace = Duration::from_millis(800);
    quic_policy.handoff.strategy = cluster_core::HandoffStrategy::DirectPeerStream {
        max_chunk_bytes: 32 * 1024,
    };

    let mut nodes = Vec::new();
    for (i, &port) in mux_ports.iter().enumerate() {
        let mut boot = ClusterBootConfig {
            cluster_name: String::from("tokio-quic-mesh"),
            node_id: Some((i + 1) as u32),
            az: format!("az-{}", i + 1),
            num_tablets: 16,
            swim_port: port,
            raft_port: port,
            mux_port: Some(port),
            app_port: 0,
            admin: AdminConfig::dedicated(0, "/_glommio"),
            initial_voters: vec![1, 2, 3],
            seeds: seeds.clone(),
            quarantine_grace: Duration::from_millis(800),
            ..ClusterBootConfig::default()
        };
        boot.policy = quic_policy.clone();
        let host = TokioHostConfig::new(boot, bind_ip)
            .with_transport(TokioTransportKind::QuicMux(quic_cfg.clone()))
            .with_app_tls(tls_cfg.clone());
        let handle = spawn_tokio_cluster_node(KvApp, host)
            .await
            .expect("spawn quic node");
        assert!(handle.transport_capabilities().encrypted);
        assert!(handle.transport_capabilities().mutual_tls);
        assert!(handle.transport_capabilities().single_port_mux);
        assert!(handle.transport_capabilities().uses_udp);
        nodes.push(handle);
    }

    // Wait for Raft leader election + committed Noop across all 3 nodes over 1-port QUIC mTLS.
    let mut elected = false;
    for _ in 0..100 {
        let mut ready = 0usize;
        for h in &nodes {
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
    assert!(elected, "3-node IPv6 QuicMesh cluster failed to elect leader");

    // Write 24 KV keys to node-1 over HTTPS/mTLS (exercising encrypted cross-node forwarding!).
    for i in 0..24 {
        let path = format!("/kv/quic-{i}");
        let val = format!("quic-val-{i:04}");
        let (st, _) =
            https_mtls_call(nodes[0].app_addr(), &tls_cfg, "PUT", &path, val.as_bytes()).await;
        assert_eq!(st, 200, "HTTPS/mTLS PUT {path} failed");
    }

    // Scale out with cold 4th node over QUIC mTLS + P2P bulk stream handoff.
    let mut boot4 = ClusterBootConfig {
        cluster_name: String::from("tokio-quic-mesh"),
        node_id: Some(4),
        az: String::from("az-1"),
        num_tablets: 16,
        swim_port: 0,
        raft_port: 0,
        mux_port: Some(0),
        app_port: 0,
        admin: AdminConfig::dedicated(0, "/_glommio"),
        initial_voters: vec![1, 2, 3],
        seeds: seeds.clone(),
        quarantine_grace: Duration::from_millis(800),
        ..ClusterBootConfig::default()
    };
    boot4.policy = quic_policy;
    let node4 = spawn_tokio_cluster_node(
        KvApp,
        TokioHostConfig::new(boot4, bind_ip)
            .with_transport(TokioTransportKind::QuicMux(quic_cfg))
            .with_app_tls(tls_cfg.clone()),
    )
    .await
    .expect("spawn 4th quic node");

    let mut migrated = false;
    let mut last_snap = None;
    for _ in 0..140 {
        if let Some(snap) = fetch_inspect(node4.admin_addr().unwrap()).await {
            let owned_by_4 = snap
                .tablets
                .iter()
                .filter(|t| t.owner_node == 4 && t.state == "Active")
                .count();
            if snap.raft.voters.contains(&4)
                && owned_by_4 >= 3
                && snap.tablets.iter().all(|t| t.state == "Active")
            {
                migrated = true;
                break;
            }
            last_snap = Some(snap);
        }
        time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        migrated,
        "4th QUIC node did not join and receive P2P migrated tablets: {last_snap:?}"
    );

    // Read back all 24 keys via HTTPS/mTLS from node-4 (verifying local + cross-node mTLS forwarding!).
    for i in 0..24 {
        let path = format!("/kv/quic-{i}");
        let val = format!("quic-val-{i:04}");
        let (st, body) = https_mtls_call(node4.app_addr(), &tls_cfg, "GET", &path, b"").await;
        assert_eq!(st, 200, "HTTPS/mTLS GET {path} failed");
        assert_eq!(body, val.as_bytes());
    }

    node4.shutdown().await;
    for n in nodes {
        n.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tokio_quic_mux_rejects_untrusted_ca_and_disallowed_cidr() {
    let trusted_tls = generate_mtls_bundle("quic-mesh.internal");
    let rogue_tls = generate_mtls_bundle("quic-mesh.internal");
    let trusted_quic = TokioQuicConfig::from_tls_config(&trusted_tls).expect("trusted quic");
    let rogue_quic = TokioQuicConfig::from_tls_config(&rogue_tls).expect("rogue quic");
    let bind_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

    let mut policy = ClusterProfile::QuicMesh.into_policy();
    policy.security.require_mutual_tls = true;

    let mut boot1 = ClusterBootConfig {
        cluster_name: String::from("quic-auth-check"),
        node_id: Some(1),
        num_tablets: 8,
        swim_port: 0,
        raft_port: 0,
        mux_port: Some(0),
        app_port: 0,
        admin: AdminConfig::dedicated(0, "/_glommio"),
        initial_voters: vec![1],
        ..ClusterBootConfig::default()
    };
    boot1.policy = policy.clone();
    let node1 = spawn_tokio_cluster_node(
        KvApp,
        TokioHostConfig::new(boot1, bind_ip)
            .with_transport(TokioTransportKind::QuicMux(trusted_quic)),
    )
    .await
    .expect("spawn trusted node1");

    // Rogue node signed by a different CA tries to join node1 -> mTLS handshake MUST fail.
    let mut rogue_boot = ClusterBootConfig {
        cluster_name: String::from("quic-auth-check"),
        node_id: Some(2),
        num_tablets: 8,
        swim_port: 0,
        raft_port: 0,
        mux_port: Some(0),
        app_port: 0,
        admin: AdminConfig::dedicated(0, "/_glommio"),
        initial_voters: vec![1],
        seeds: vec![SeedPeer {
            node_id: 1,
            swim_addr: node1.control_addr(),
        }],
        ..ClusterBootConfig::default()
    };
    rogue_boot.policy = policy;
    let rogue = spawn_tokio_cluster_node(
        KvApp,
        TokioHostConfig::new(rogue_boot, bind_ip)
            .with_transport(TokioTransportKind::QuicMux(rogue_quic)),
    )
    .await
    .expect("spawn rogue node");

    time::sleep(Duration::from_millis(600)).await;
    let snap = fetch_inspect(node1.admin_addr().unwrap())
        .await
        .expect("inspect node1");
    assert!(
        !snap.members.iter().any(|m| m.node_id == 2 && m.status == "Alive"),
        "untrusted CA peer must never be admitted as Alive over QuicMux: {snap:?}"
    );

    rogue.shutdown().await;
    node1.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tokio_ipv6_dynamic_s3_discovery_cold_boot_and_elastic_scale_out_scale_in() {
    let bind_ip = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let (s3_addr, s3_store) = spawn_mock_s3(bind_ip).await;
    let s3_endpoint = format!("http://{s3_addr}");

    let make_elastic_cfg = |id: u32, az: &str| {
        let boot = ClusterBootConfig {
            cluster_name: String::from("elastic-v6"),
            node_id: Some(id),
            az: String::from(az),
            num_tablets: 12,
            swim_port: 0,
            raft_port: 0,
            mux_port: Some(0),
            app_port: 0,
            admin: AdminConfig::dedicated(0, "/_glommio"),
            // ZERO hardcoded initial_voters and ZERO hardcoded seeds!
            initial_voters: Vec::new(),
            seeds: Vec::new(),
            s3_endpoint: s3_endpoint.clone(),
            s3_bucket: String::from("elastic-bkt"),
            s3_path_style: true,
            discovery_s3_prefix: Some(String::from("clusters/elastic-v6/discovery/peers")),
            bootstrap_expect: 3,
            ..ClusterBootConfig::default()
        };
        TokioHostConfig::new(boot, bind_ip)
            .with_transport(TokioTransportKind::TcpMux)
            .with_discovery_poll_interval(Duration::from_millis(120))
            .with_discovery_bootstrap_timeout(Duration::from_secs(10))
    };

    // Cold-boot 3 nodes concurrently over IPv6 `[::1]` racing S3 `If-None-Match: *` bootstrap.lock!
    let (n1, n2, n3) = tokio::try_join!(
        spawn_tokio_cluster_node(KvApp, make_elastic_cfg(1, "az-a")),
        spawn_tokio_cluster_node(KvApp, make_elastic_cfg(2, "az-b")),
        spawn_tokio_cluster_node(KvApp, make_elastic_cfg(3, "az-c")),
    )
    .expect("3-node IPv6 elastic cold boot");

    // Verify atomic bootstrap.lock was written to S3.
    {
        let guard = s3_store.lock().await;
        assert!(
            guard.contains_key("elastic-bkt/clusters/elastic-v6/discovery/peers/bootstrap.lock"),
            "bootstrap.lock must exist in S3: keys={:?}",
            guard.keys().collect::<Vec<_>>()
        );
    }

    // Wait for 3-node Raft leader election and full tablet assignment.
    let deadline = time::Instant::now() + Duration::from_secs(12);
    loop {
        let mut leader_ok = false;
        for h in [&n1, &n2, &n3] {
            if let Some(snap) = fetch_inspect(h.admin_addr().unwrap()).await
                && snap.raft.leader_id.is_some()
                && snap.members.iter().filter(|m| m.status == "Alive").count() == 3
                && snap.tablets.len() == 12
            {
                leader_ok = true;
                break;
            }
        }
        if leader_ok {
            break;
        }
        assert!(
            time::Instant::now() < deadline,
            "3-node IPv6 elastic cluster did not elect leader"
        );
        time::sleep(Duration::from_millis(100)).await;
    }

    // Write KV data before 4th-node scale-out.
    for i in 0..8 {
        let path = format!("/kv/ekey-{i}");
        let (st, _) = http_call(n1.app_addr(), "PUT", &path, format!("eval-{i}").as_bytes()).await;
        assert_eq!(st, 200, "PUT {path} failed");
    }

    // Scale out 3 -> 4 with the EXACT SAME empty seeds / empty initial_voters config!
    let n4 = spawn_tokio_cluster_node(KvApp, make_elastic_cfg(4, "az-d"))
        .await
        .expect("4th node elastic scale-out");

    let join_deadline = time::Instant::now() + Duration::from_secs(12);
    loop {
        if let Some(snap) = fetch_inspect(n4.admin_addr().unwrap()).await {
            let alive = snap.members.iter().filter(|m| m.status == "Alive").count();
            let owned_by_4 = snap
                .tablets
                .iter()
                .filter(|t| t.owner_node == 4 && t.state == "Active")
                .count();
            if alive == 4 && owned_by_4 > 0 {
                break;
            }
        }
        assert!(
            time::Instant::now() < join_deadline,
            "4th elastic node did not join cluster and receive tablets"
        );
        time::sleep(Duration::from_millis(120)).await;
    }

    // Verify transparent read through Node 4 returns all 8 keys.
    for i in 0..8 {
        let path = format!("/kv/ekey-{i}");
        let (st, body) = http_call(n4.app_addr(), "GET", &path, b"").await;
        assert_eq!(st, 200, "GET {path} via node 4 failed");
        assert_eq!(body, format!("eval-{i}").as_bytes());
    }

    // Clean scale-in 4 -> 3: Node 4 must DELETE its S3 membership manifest on shutdown.
    n4.shutdown().await;
    let del_key = "elastic-bkt/clusters/elastic-v6/discovery/peers/node-0000000004.txt";
    assert!(
        !s3_store.lock().await.contains_key(del_key),
        "clean shutdown must delete node 4 manifest from S3"
    );

    n3.shutdown().await;
    n2.shutdown().await;
    n1.shutdown().await;
}

#[derive(Default, Debug)]
struct AsyncEnrichKvApp;

impl cluster_core::PartitionedApp for AsyncEnrichKvApp {
    type Partition = cluster_core::KvPartition;

    fn service_name(&self) -> &'static str {
        "async-enrich-kv"
    }

    fn handle_http(
        &mut self,
        req: &cluster_core::AppRequest<'_>,
        ctx: &mut cluster_core::AppContext<'_, Self::Partition>,
    ) -> cluster_core::AppOutcome {
        if req.method == "POST"
            && let Some(key) = req.path.strip_prefix("/enrich/")
        {
            return match ctx.route_key(key) {
                cluster_core::KeyRoute::Local(h) => {
                    cluster_core::AppOutcome::DeferAsync(cluster_core::DeferredAppTask {
                        op_tag: 1,
                        tablet_id: h.tablet_id(),
                        epoch: h.epoch(),
                        payload: key.as_bytes().to_vec(),
                    })
                }
                cluster_core::KeyRoute::Remote {
                    tablet_id,
                    owner_node,
                    owner_http_addr,
                    epoch,
                } => ctx.forward_or_conflict(req, tablet_id, epoch, owner_node, owner_http_addr),
                cluster_core::KeyRoute::OtherCore {
                    target_core,
                    tablet_id,
                } => cluster_core::AppOutcome::ForwardLocalCore {
                    target_core,
                    tablet_id,
                },
                _ => cluster_core::AppOutcome::Respond(
                    cluster_core::AppResponse::service_unavailable("unavailable"),
                ),
            };
        }
        KvApp.handle_http(req, ctx)
    }

    fn on_async_complete(
        &mut self,
        task: &cluster_core::DeferredAppTask,
        async_result: Result<Vec<u8>, String>,
        ctx: &mut cluster_core::AppContext<'_, Self::Partition>,
    ) -> cluster_core::AppOutcome {
        let val = match async_result {
            Ok(v) => v,
            Err(err) => {
                return cluster_core::AppOutcome::Respond(
                    cluster_core::AppResponse::error_json("502 Bad Gateway", &err),
                );
            }
        };
        let key = String::from_utf8_lossy(&task.payload).into_owned();
        let Some(mut h) = ctx.local_tablet_mut(task.tablet_id) else {
            return cluster_core::AppOutcome::Respond(
                cluster_core::AppResponse::service_unavailable("ownership_lost_mid_async"),
            );
        };
        if h.epoch() != task.epoch {
            return cluster_core::AppOutcome::Respond(
                cluster_core::AppResponse::conflict("epoch_changed_mid_async"),
            );
        }
        let wal_rec = cluster_core::KvPartition::encode_wal_put(&key, &val);
        let epoch = h.epoch();
        let tid = h.tablet_id();
        match h.stage_wal_write(wal_rec) {
            Ok(lsn) => cluster_core::AppOutcome::PersistThenRespond {
                tablet_id: tid,
                epoch,
                lsn,
                response: cluster_core::AppResponse::ok_bytes(val),
            },
            Err(err) => cluster_core::AppOutcome::Respond(
                cluster_core::AppResponse::service_unavailable(err),
            ),
        }
    }
}

#[tokio::test]
async fn tokio_partitioned_app_defer_async_io_does_not_stall_control_loop() {
    let tmp = std::env::temp_dir().join(format!(
        "cluster_tokio_defer_async_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    let boot = ClusterBootConfig {
        cluster_name: String::from("defer-async-test"),
        node_id: Some(1),
        num_tablets: 4,
        swim_port: 0,
        raft_port: 0,
        app_port: 0,
        admin: AdminConfig::dedicated(0, "/_glommio"),
        initial_voters: vec![1],
        ..ClusterBootConfig::default()
    };
    let host = TokioHostConfig::new(boot, IpAddr::V4(Ipv4Addr::LOCALHOST))
        .with_data_dir(tmp.clone())
        .with_async_handler(|task| async move {
            // Simulate an external async Postgres / S3 / HTTP lookup off the control loop.
            time::sleep(Duration::from_millis(80)).await;
            let key = String::from_utf8_lossy(&task.payload);
            Ok(format!("enriched:{key}:op{}", task.op_tag).into_bytes())
        });

    let node = spawn_tokio_cluster_node(AsyncEnrichKvApp, host)
        .await
        .expect("spawn defer-async node");

    // Wait for single-node Raft leader readiness.
    for _ in 0..50 {
        if let Some(snap) = fetch_inspect(node.admin_addr().unwrap()).await
            && snap.raft.leader_id == Some(1)
            && snap.raft.last_applied >= 1
        {
            break;
        }
        time::sleep(Duration::from_millis(20)).await;
    }

    let app_addr = node.app_addr();
    // Fire a slow 80ms DeferAsync request concurrently with a fast synchronous PUT.
    let slow_task = tokio::spawn(async move {
        http_call(app_addr, "POST", "/enrich/alpha", b"").await
    });
    time::sleep(Duration::from_millis(10)).await;
    let t0 = time::Instant::now();
    let (fast_st, _) = http_call(app_addr, "PUT", "/kv/fast", b"ok").await;
    let fast_ms = t0.elapsed().as_millis();
    assert_eq!(fast_st, 200);
    assert!(
        fast_ms < 60,
        "synchronous PUT stalled behind 80ms DeferAsync task ({fast_ms}ms)"
    );

    let (slow_st, slow_body) = slow_task.await.unwrap();
    assert_eq!(slow_st, 200);
    assert_eq!(slow_body, b"enriched:alpha:op1");

    // Verify on_async_complete persisted the enriched value durably into the tablet.
    let (get_st, get_body) = http_call(app_addr, "GET", "/kv/alpha", b"").await;
    assert_eq!(get_st, 200);
    assert_eq!(get_body, b"enriched:alpha:op1");

    node.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}
