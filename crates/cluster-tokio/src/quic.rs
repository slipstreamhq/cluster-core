//! Single-port QUIC v1 encrypted priority mux (`TokioTransportKind::QuicMux`)
//! built directly on [`cluster_core::QuicMuxEngine`] and [`tokio::net::UdpSocket`].
//!
//! Uses **two independent unidirectional QUIC streams per peer** so high-priority
//! `SWIM` and `Raft` control frames never experience head-of-line blocking behind
//! bulk `Handoff` / `AppData` tablet transfers, while enforcing pre-handshake
//! IP/CIDR admission and strict TLS 1.3 (and optional mTLS) authentication.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

pub use cluster_core::ClusterQuicConfig as TokioQuicConfig;
use cluster_core::{ControlEnvelope, InboundControl, PeerAddrFilter, QuicMuxEngine};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, watch},
    time,
};

const MAX_UDP_PACKET_BYTES: usize = 65_535;

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_quic_mux_driver(
    socket: Arc<UdpSocket>,
    quic_cfg: TokioQuicConfig,
    mut outbound_rx: mpsc::UnboundedReceiver<ControlEnvelope>,
    inbound_tx: mpsc::UnboundedSender<InboundControl>,
    mut shutdown: watch::Receiver<bool>,
    filter: PeerAddrFilter,
    max_frame_bytes: usize,
    priority_reserved_pct: u8,
    with_crc: bool,
) {
    let mut engine = QuicMuxEngine::new(
        quic_cfg,
        filter,
        max_frame_bytes,
        priority_reserved_pct,
        with_crc,
    );
    let mut rx_buf = vec![0u8; MAX_UDP_PACKET_BYTES];

    loop {
        engine.drive(Instant::now(), |msg| {
            let _ = inbound_tx.send(msg);
        });
        while let Some((dest, bytes)) = engine.pop_tx_datagram() {
            let _ = socket.send_to(&bytes, dest).await;
        }

        let next_deadline = engine.next_timeout().map(time::Instant::from_std);
        let sleep_fut = async {
            match next_deadline {
                Some(dl) => time::sleep_until(dl).await,
                None => time::sleep(Duration::from_secs(60)).await,
            }
        };

        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    engine.close_all(Instant::now());
                    while let Some((dest, bytes)) = engine.pop_tx_datagram() {
                        let _ = socket.send_to(&bytes, dest).await;
                    }
                    break;
                }
            }
            res = socket.recv_from(&mut rx_buf) => {
                if let Ok((n, from)) = res {
                    engine.handle_inbound_datagram(Instant::now(), from, &rx_buf[..n]);
                }
            }
            maybe_env = outbound_rx.recv() => {
                let Some(env) = maybe_env else {
                    break;
                };
                let now = Instant::now();
                engine.enqueue_outbound(now, env);
                while let Ok(more) = outbound_rx.try_recv() {
                    engine.enqueue_outbound(now, more);
                }
            }
            _ = sleep_fut => {
                engine.handle_timeouts(Instant::now());
            }
        }
    }
}
