use std::sync::Arc;

use util::Conn;

use crate::conn::INBOUND_BUFFER_SIZE;
use crate::error::*;

const MAX_DATAGRAMS: usize = 32;
const MAX_HELLO: usize = 16 * 1024;

const RECORD_HEADER: usize = 13;
const RECORD_HANDSHAKE: u8 = 22;
const HANDSHAKE_CLIENT_HELLO: u8 = 1;

const EXTENSION_SUPPORTED_VERSIONS: u16 = 43;
const EXTENSION_KEY_SHARE: u16 = 51;
const DTLS_1_3: u16 = 0xfefc;
const X25519_ML_KEM_768: u16 = 4588;
const X25519_ML_KEM_768_SHARE: usize = 1216;

/// The datagrams a client opens with, up to the last piece of its first ClientHello.
#[derive(Default)]
pub(crate) struct FirstFlight {
    pub(crate) datagrams: Vec<Vec<u8>>,
    hello: Vec<Option<u8>>,
}

impl FirstFlight {
    /// Reads until the ClientHello is whole, or until there is no sense in waiting for the rest.
    pub(crate) async fn read(conn: &Arc<dyn Conn + Send + Sync>) -> Result<Self> {
        let mut flight = Self::default();
        let mut buf = vec![0u8; INBOUND_BUFFER_SIZE];
        while !flight.is_whole() && flight.datagrams.len() < MAX_DATAGRAMS {
            let n = conn.recv(&mut buf).await?;
            flight.push(&buf[..n]);
        }
        Ok(flight)
    }

    pub(crate) fn push(&mut self, datagram: &[u8]) {
        self.datagrams.push(datagram.to_vec());
        let mut rest = Reader(datagram);
        while let Some((kind, body)) = rest.record() {
            if kind != RECORD_HANDSHAKE {
                continue;
            }
            let mut body = Reader(body);
            while let Some(fragment) = body.client_hello_fragment() {
                self.keep(fragment);
            }
        }
    }

    pub(crate) fn is_whole(&self) -> bool {
        !self.hello.is_empty() && self.hello.iter().all(Option::is_some)
    }

    /// What the ClientHello offers, once it is whole.
    pub(crate) fn offer(&self) -> Option<Offer> {
        let hello = self.hello.iter().copied().collect::<Option<Vec<u8>>>()?;
        let mut extensions = Reader(&hello).extensions()?;
        let mut offer = Offer::default();
        while let Some((kind, body)) = extensions.extension() {
            let mut body = Reader(body);
            match kind {
                EXTENSION_SUPPORTED_VERSIONS => offer.versions = body.list(1)?.u16s(),
                EXTENSION_KEY_SHARE => {
                    let mut shares = body.list(2)?;
                    while let Some((group, key)) = shares.extension() {
                        offer.shares.push((group, key.len()));
                    }
                }
                _ => {}
            }
        }
        Some(offer)
    }

    fn keep(&mut self, fragment: Fragment<'_>) {
        if self.hello.is_empty() && (1..=MAX_HELLO).contains(&fragment.total) {
            self.hello = vec![None; fragment.total];
        }
        if fragment.total != self.hello.len() {
            return;
        }
        let end = fragment.offset + fragment.bytes.len();
        if let Some(slots) = self.hello.get_mut(fragment.offset..end) {
            for (slot, byte) in slots.iter_mut().zip(fragment.bytes) {
                *slot = Some(*byte);
            }
        }
    }
}

/// The versions and the key shares, with their lengths, that a client opens with.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Offer {
    versions: Vec<u16>,
    shares: Vec<(u16, usize)>,
}

impl Offer {
    /// Whether the client opened with DTLS 1.3 and a key for X25519MLKEM768. One that only lists the
    /// group is not asked for a key: browsers that hold it back do so because their hello would no
    /// longer fit through some networks.
    pub(crate) fn has_post_quantum_keys(&self) -> bool {
        self.versions.contains(&DTLS_1_3)
            && self
                .shares
                .contains(&(X25519_ML_KEM_768, X25519_ML_KEM_768_SHARE))
    }
}

struct Fragment<'a> {
    total: usize,
    offset: usize,
    bytes: &'a [u8],
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(head)
    }

    fn number(&mut self, bytes: usize) -> Option<usize> {
        Some(
            self.take(bytes)?
                .iter()
                .fold(0, |n, byte| (n << 8) | usize::from(*byte)),
        )
    }

    fn u16(&mut self) -> Option<u16> {
        self.number(2).map(|n| n as u16)
    }

    /// A list behind its own length of `bytes` bytes.
    fn list(&mut self, bytes: usize) -> Option<Reader<'a>> {
        let n = self.number(bytes)?;
        self.take(n).map(Reader)
    }

    fn u16s(mut self) -> Vec<u16> {
        std::iter::from_fn(|| self.u16()).collect()
    }

    fn record(&mut self) -> Option<(u8, &'a [u8])> {
        let kind = *self.0.first()?;
        self.take(RECORD_HEADER - 2)?;
        Some((kind, self.list(2)?.0))
    }

    /// The next handshake fragment, which ends the reading when it is not a ClientHello's.
    fn client_hello_fragment(&mut self) -> Option<Fragment<'a>> {
        let kind = *self.take(1)?.first()?;
        let total = self.number(3)?;
        let _message_sequence = self.take(2)?;
        let offset = self.number(3)?;
        let bytes = self.list(3)?.0;
        (kind == HANDSHAKE_CLIENT_HELLO).then_some(Fragment {
            total,
            offset,
            bytes,
        })
    }

    fn extensions(&mut self) -> Option<Reader<'a>> {
        let _version_and_random = self.take(2 + 32)?;
        let _session_id = self.list(1)?;
        let _cookie = self.list(1)?;
        let _cipher_suites = self.list(2)?;
        let _compression_methods = self.list(1)?;
        self.list(2)
    }

    fn extension(&mut self) -> Option<(u16, &'a [u8])> {
        Some((self.u16()?, self.list(2)?.0))
    }
}
