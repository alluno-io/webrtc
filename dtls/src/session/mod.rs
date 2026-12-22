use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use util::{Conn, KeyingMaterialExporter, KeyingMaterialExporterError};

use crate::config::Config;
use crate::conn::DTLSConn;
use crate::error::*;
use crate::extension::extension_use_srtp::SrtpProtectionProfile;

mod engine;
mod first_flight;
mod replay;
#[cfg(test)]
mod session_test;

pub use engine::EngineConn;
use first_flight::FirstFlight;
use replay::Replay;

type UtilResult<T> = std::result::Result<T, util::Error>;

const SRTP_LABEL: &str = "EXTRACTOR-dtls_srtp";

/// A DTLS connection: DTLS 1.3 with keys from X25519MLKEM768 when this side allows it and the client
/// opens with them, and DTLS 1.2 with every other peer.
pub enum Session {
    Classic(Box<DTLSConn>),
    Engine(EngineConn),
}

impl Session {
    pub async fn new(
        conn: Arc<dyn Conn + Send + Sync>,
        config: Config,
        is_client: bool,
        post_quantum: bool,
    ) -> Result<Self> {
        if !post_quantum || !EngineConn::can_use(&config) {
            return Self::classic(conn, config, is_client).await;
        }
        if is_client {
            return EngineConn::connect(conn, &config).await.map(Self::Engine);
        }
        let flight = FirstFlight::read(&conn).await?;
        let offer = flight.offer().unwrap_or_default();
        log::debug!("the client's hello: {offer:?}");
        if offer.has_post_quantum_keys() {
            return EngineConn::accept(conn, &config, flight.datagrams)
                .await
                .map(Self::Engine);
        }
        Self::classic(Arc::new(Replay::new(conn, flight.datagrams)), config, false).await
    }

    async fn classic(
        conn: Arc<dyn Conn + Send + Sync>,
        config: Config,
        is_client: bool,
    ) -> Result<Self> {
        DTLSConn::new(conn, config, is_client, None)
            .await
            .map(|conn| Self::Classic(Box::new(conn)))
    }

    /// Whether the keys come from a post-quantum key exchange.
    pub fn is_post_quantum(&self) -> bool {
        matches!(self, Self::Engine(conn) if conn.post_quantum)
    }

    pub fn selected_srtpprotection_profile(&self) -> SrtpProtectionProfile {
        match self {
            Self::Classic(conn) => conn.selected_srtpprotection_profile(),
            Self::Engine(conn) => conn.srtp_protection_profile,
        }
    }

    /// The certificates the peer showed, its own first.
    pub async fn peer_certificates(&self) -> Vec<Vec<u8>> {
        match self {
            Self::Classic(conn) => conn.connection_state().await.peer_certificates,
            Self::Engine(conn) => conn.peer_certificates.clone(),
        }
    }

    pub async fn close(&self) -> Result<()> {
        match self {
            Self::Classic(conn) => conn.close().await,
            Self::Engine(conn) => conn.close().await,
        }
    }
}

#[async_trait]
impl KeyingMaterialExporter for &Session {
    async fn export_keying_material(
        &self,
        label: &str,
        context: &[u8],
        length: usize,
    ) -> std::result::Result<Vec<u8>, KeyingMaterialExporterError> {
        let conn = match self {
            Session::Classic(conn) => {
                let state = conn.connection_state().await;
                return state.export_keying_material(label, context, length).await;
            }
            Session::Engine(conn) => conn,
        };
        if !context.is_empty() {
            return Err(KeyingMaterialExporterError::ContextUnsupported);
        }
        if label != SRTP_LABEL || length != conn.srtp_keying_material.len() {
            return Err(KeyingMaterialExporterError::ReservedExportKeyingMaterial);
        }
        Ok(conn.srtp_keying_material.clone())
    }
}

#[async_trait]
impl Conn for Session {
    async fn connect(&self, _addr: SocketAddr) -> UtilResult<()> {
        Err(util::Error::Other("Not applicable".to_owned()))
    }

    async fn recv(&self, buf: &mut [u8]) -> UtilResult<usize> {
        match self {
            Self::Classic(conn) => conn.recv(buf).await,
            Self::Engine(conn) => conn.read(buf).await.map_err(util::Error::from_std),
        }
    }

    async fn recv_from(&self, buf: &mut [u8]) -> UtilResult<(usize, SocketAddr)> {
        let from = self.remote_addr().ok_or_else(|| {
            util::Error::Other("No remote address is provided by underlying Conn".to_owned())
        })?;
        Ok((self.recv(buf).await?, from))
    }

    async fn send(&self, buf: &[u8]) -> UtilResult<usize> {
        match self {
            Self::Classic(conn) => conn.send(buf).await,
            Self::Engine(conn) => conn.write(buf).await.map_err(util::Error::from_std),
        }
    }

    async fn send_to(&self, _buf: &[u8], _target: SocketAddr) -> UtilResult<usize> {
        Err(util::Error::Other("Not applicable".to_owned()))
    }

    fn local_addr(&self) -> UtilResult<SocketAddr> {
        match self {
            Self::Classic(conn) => conn.local_addr(),
            Self::Engine(conn) => conn.next().local_addr(),
        }
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::Classic(conn) => conn.remote_addr(),
            Self::Engine(conn) => conn.next().remote_addr(),
        }
    }

    async fn close(&self) -> UtilResult<()> {
        self.close().await.map_err(util::Error::from_std)
    }

    fn as_any(&self) -> &(dyn std::any::Any + Send + Sync) {
        self
    }
}
