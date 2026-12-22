# cluster-core

Pure-Rust `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` composable cluster control plane, declarative Ops Policy framework, 1-port priority mux wire framing, pluggable state handoff, and optional actor-free partitioned application engine (`partitioned`), paired with a multi-transport Tokio host (`cluster-tokio`).

## Architecture

- **`cluster-core` (`#![no_std]`, MSRV `1.92`, zero runtime deps):**
  - `ClusterControlPlane`: unified sans-IO SWIM + Raft CP / Gossip AP / Static Standalone + Split-Brain Resolver (`SbrPolicy`) + zone-aware placement (`Balanced`, `ZoneSpread`, `PinZones`) + learner join/promotion + two-phase lease-fenced tablet migrations + direct peer-to-peer chunked CRC32C handoff + `glommio-cluster-inspect` telemetry.
  - `ClusterPolicy`, `ClusterProfile` (`Standalone`, `PrivateVpcUdp`, `ZeroTrustMtls`, `QuicMesh`, `AirGappedOnPrem`, `ApStateless`), and extensible `PolicyHook`: fail-closed validation of transport encryption, mTLS, UDP bans, single-port muxing, IPv4/IPv6 family, peer CIDRs, peer labels, Raft WAL durability, and admin mutation controls.
  - `ControlTransport`, `MuxFrameDecoder`, `MuxOutboundQueue`: priority control lanes (SWIM/Raft) strictly prioritized over bulk handoff/data frames over any single-port or split-port transport.
  - `partitioned` feature (opt-in): `ClusterEngine<P>`, `PartitionedApp` (`MetalApp` alias), `LocalShardEngine<P>`, `TabletStore<P>`, `KvApp`, and deterministic `SimAppCluster<A>`.
- **`cluster-tokio` (Tokio host adapter, MSRV `1.92`):**
  - `TokioTransportKind::Udp`, `TokioTransportKind::TcpMux` (1-port TCP, zero UDP), and `TokioTransportKind::MtlsMux` (1-port TLS 1.3 mutual-TLS, zero UDP, passes `ZeroTrustMtls`).
  - Durable CRC32C `journal-core` WAL, direct P2P handoff, optional `s3-tokio` checkpoints/hydration, and transparent IPv4/IPv6 HTTP/1.1 forwarding.

## License

Dual-licensed under `Apache-2.0 OR MIT`.
