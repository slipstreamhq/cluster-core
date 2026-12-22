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
    TokioHostConfig, TokioTlsConfig, TokioTransportKind, spawn_tokio_cluster_node,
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
                    st.lock().await.insert(key, body);
                    wire.extend_from_slice(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nETag: \"mock-etag\"\r\nConnection: close\r\n\r\n",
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

    // Wait for S3 snapshots to upload.
    for _ in 0..40 {
        if !s3_store.lock().await.is_empty() {
            break;
        }
        time::sleep(Duration::from_millis(100)).await;
    }
    assert!(!s3_store.lock().await.is_empty(), "expected S3 checkpoints");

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
