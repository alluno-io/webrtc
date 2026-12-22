use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use util::Conn;

type UtilResult<T> = std::result::Result<T, util::Error>;

/// A connection whose first datagrams were read already, and are read again before the rest.
pub(crate) struct Replay {
    next: Arc<dyn Conn + Send + Sync>,
    datagrams: Mutex<VecDeque<Vec<u8>>>,
}

impl Replay {
    pub(crate) fn new(next: Arc<dyn Conn + Send + Sync>, datagrams: Vec<Vec<u8>>) -> Self {
        Self {
            next,
            datagrams: Mutex::new(datagrams.into()),
        }
    }

    fn read_again(&self, buf: &mut [u8]) -> Option<UtilResult<usize>> {
        let datagram = self
            .datagrams
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop_front()?;
        Some(match buf.get_mut(..datagram.len()) {
            Some(slot) => {
                slot.copy_from_slice(&datagram);
                Ok(datagram.len())
            }
            None => Err(util::Error::ErrBufferShort),
        })
    }
}

#[async_trait]
impl Conn for Replay {
    async fn connect(&self, addr: SocketAddr) -> UtilResult<()> {
        self.next.connect(addr).await
    }

    async fn recv(&self, buf: &mut [u8]) -> UtilResult<usize> {
        match self.read_again(buf) {
            Some(read) => read,
            None => self.next.recv(buf).await,
        }
    }

    async fn recv_from(&self, buf: &mut [u8]) -> UtilResult<(usize, SocketAddr)> {
        self.next.recv_from(buf).await
    }

    async fn send(&self, buf: &[u8]) -> UtilResult<usize> {
        self.next.send(buf).await
    }

    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> UtilResult<usize> {
        self.next.send_to(buf, target).await
    }

    fn local_addr(&self) -> UtilResult<SocketAddr> {
        self.next.local_addr()
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        self.next.remote_addr()
    }

    async fn close(&self) -> UtilResult<()> {
        self.next.close().await
    }

    fn as_any(&self) -> &(dyn std::any::Any + Send + Sync) {
        self
    }
}
