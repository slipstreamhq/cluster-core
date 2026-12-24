//! Shared strict TLS 1.3 mutual-TLS (`mTLS`) configuration and PEM/DER loaders
//! (`feature = "tls"`).
//!
//! Consumed identically by `cluster-tokio` (`TokioTlsConfig`) and
//! `glommio-cluster-glommio` (`GlommioTlsConfig`) for 1-port mTLS mux links,
//! QUIC v1 mTLS endpoints, and encrypted HTTPS/mTLS cross-node forwarding.

use std::{fmt, io, sync::Arc};

use rustls::{
    ClientConfig, RootCertStore, ServerConfig, server::WebPkiClientVerifier, version::TLS13,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};

use crate::discovery::TlsBootMaterial;

/// Default ALPN protocol identifier negotiated by 1-port cluster mTLS and QUIC mux links.
pub const DEFAULT_CLUSTER_MUX_ALPN: &[u8] = b"cluster-core-mux/1";

/// Strict TLS 1.3 mutual-TLS configuration shared across cluster host drivers.
#[derive(Clone)]
pub struct ClusterTlsConfig {
    /// Server-side [`rustls::ServerConfig`] requiring client certificate verification.
    pub server_config: Arc<ServerConfig>,
    /// Client-side [`rustls::ClientConfig`] presenting this node's client certificate.
    pub client_config: Arc<ClientConfig>,
    /// Verified server DNS or IP [`ServerName`] for outbound dials.
    pub server_name: ServerName<'static>,
}

impl fmt::Debug for ClusterTlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClusterTlsConfig")
            .field("server_name", &self.server_name)
            .finish()
    }
}

impl ClusterTlsConfig {
    /// Wraps pre-built [`ServerConfig`], [`ClientConfig`], and [`ServerName`].
    #[must_use]
    pub fn new(
        server_config: Arc<ServerConfig>,
        client_config: Arc<ClientConfig>,
        server_name: ServerName<'static>,
    ) -> Self {
        Self {
            server_config,
            client_config,
            server_name,
        }
    }

    /// Builds a strict TLS 1.3 mutual-TLS configuration from PEM CA, node
    /// certificate chain, and private key material using [`DEFAULT_CLUSTER_MUX_ALPN`].
    pub fn from_pem_mtls(
        ca_pem: &[u8],
        cert_pem: &[u8],
        key_pem: &[u8],
        server_name: impl AsRef<str>,
    ) -> io::Result<Self> {
        Self::from_pem_mtls_with_alpn(
            ca_pem,
            cert_pem,
            key_pem,
            server_name,
            vec![DEFAULT_CLUSTER_MUX_ALPN.to_vec()],
        )
    }

    /// Builds a strict TLS 1.3 mutual-TLS configuration from PEM material with
    /// explicit ALPN protocols.
    pub fn from_pem_mtls_with_alpn(
        ca_pem: &[u8],
        cert_pem: &[u8],
        key_pem: &[u8],
        server_name: impl AsRef<str>,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> io::Result<Self> {
        let ca_certs = parse_pem_certs(ca_pem)?;
        let node_certs = parse_pem_certs(cert_pem)?;
        let key = PrivateKeyDer::from_pem_slice(key_pem)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("key pem: {e}")))?;
        Self::from_der_mtls_with_alpn(ca_certs, node_certs, key, server_name, alpn_protocols)
    }

    /// Builds a strict TLS 1.3 mutual-TLS configuration from declarative
    /// [`TlsBootMaterial`] (PEM or DER encoded).
    pub fn from_boot_material(mat: &TlsBootMaterial) -> io::Result<Self> {
        if !mat.is_complete() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "incomplete TLS boot material (missing CA, cert, or key)",
            ));
        }
        let ca_certs = parse_pem_or_der_certs(&mat.ca_bytes)?;
        let node_certs = parse_pem_or_der_certs(&mat.cert_bytes)?;
        let key = parse_pem_or_der_key(&mat.key_bytes)?;
        Self::from_der_mtls(ca_certs, node_certs, key, &mat.server_name)
    }

    /// Builds a strict TLS 1.3 mutual-TLS configuration from DER CA, node
    /// certificate chain, and private key material using [`DEFAULT_CLUSTER_MUX_ALPN`].
    pub fn from_der_mtls(
        ca_certs: Vec<CertificateDer<'static>>,
        cert_chain: Vec<CertificateDer<'static>>,
        private_key: PrivateKeyDer<'static>,
        server_name: impl AsRef<str>,
    ) -> io::Result<Self> {
        Self::from_der_mtls_with_alpn(
            ca_certs,
            cert_chain,
            private_key,
            server_name,
            vec![DEFAULT_CLUSTER_MUX_ALPN.to_vec()],
        )
    }

    /// Builds a strict TLS 1.3 mutual-TLS configuration from DER material with
    /// explicit ALPN protocols.
    pub fn from_der_mtls_with_alpn(
        ca_certs: Vec<CertificateDer<'static>>,
        cert_chain: Vec<CertificateDer<'static>>,
        private_key: PrivateKeyDer<'static>,
        server_name: impl AsRef<str>,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> io::Result<Self> {
        let sni = ServerName::try_from(server_name.as_ref().to_owned()).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("server name: {e}"))
        })?;
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut root_store = RootCertStore::empty();
        for cert in ca_certs {
            root_store.add(cert).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidInput, format!("add ca cert: {e}"))
            })?;
        }
        let root_arc = Arc::new(root_store);
        let client_verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::clone(&root_arc),
            Arc::clone(&provider),
        )
        .build()
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("client verifier: {e}"),
            )
        })?;

        let mut server_cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&TLS13])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("tls13: {e}")))?
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(cert_chain.clone(), private_key.clone_key())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("server cert: {e}")))?;
        server_cfg.alpn_protocols = alpn_protocols.clone();
        server_cfg.max_early_data_size = 0;

        let mut client_cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("tls13: {e}")))?
            .with_root_certificates(root_arc)
            .with_client_auth_cert(cert_chain, private_key)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("client cert: {e}")))?;
        client_cfg.alpn_protocols = alpn_protocols;

        Ok(Self::new(Arc::new(server_cfg), Arc::new(client_cfg), sni))
    }

    /// Builds a TLS 1.3 client-only [`ClientConfig`] trusting PEM CA certificates
    /// (for outbound HTTPS clients such as S3 endpoints with custom CAs).
    pub fn client_only_from_pem_ca(ca_pem: &[u8]) -> io::Result<Arc<ClientConfig>> {
        let ca_certs = parse_pem_certs(ca_pem)?;
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut root_store = RootCertStore::empty();
        for cert in ca_certs {
            root_store.add(cert).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidInput, format!("add ca cert: {e}"))
            })?;
        }
        let cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("tls13: {e}")))?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        Ok(Arc::new(cfg))
    }
}

/// Parses one or more X.509 certificates from a PEM byte slice.
pub fn parse_pem_certs(pem: &[u8]) -> io::Result<Vec<CertificateDer<'static>>> {
    let mut out = Vec::new();
    for item in CertificateDer::pem_slice_iter(pem) {
        let cert = item
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("cert pem: {e}")))?;
        out.push(cert);
    }
    if out.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "PEM contained zero certificates",
        ));
    }
    Ok(out)
}

fn parse_pem_or_der_certs(raw: &[u8]) -> io::Result<Vec<CertificateDer<'static>>> {
    if raw.windows(11).any(|w| w == b"-----BEGIN ") {
        parse_pem_certs(raw)
    } else if raw.is_empty() {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty certificate bytes",
        ))
    } else {
        Ok(vec![CertificateDer::from(raw.to_vec())])
    }
}

fn parse_pem_or_der_key(raw: &[u8]) -> io::Result<PrivateKeyDer<'static>> {
    if raw.windows(11).any(|w| w == b"-----BEGIN ") {
        PrivateKeyDer::from_pem_slice(raw)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("key pem: {e}")))
    } else {
        PrivateKeyDer::try_from(raw.to_vec())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("key der: {e}")))
    }
}
