use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use dimpl::{ConfigBuilder, Dtls, DtlsCertificate, NamedGroup, Output, SrtpProfile};
use tokio::sync::{mpsc, Mutex, Notify};
use util::Conn;

use crate::config::{Config, DEFAULT_MTU};
use crate::conn::INBOUND_BUFFER_SIZE;
use crate::crypto::CryptoPrivateKeyKind;
use crate::error::*;
use crate::extension::extension_use_srtp::SrtpProtectionProfile;

const DATA_QUEUE: usize = 64;

/// How long an unanswered flight waits before it is sent again. The wait doubles every time, so the
/// handshake ends at the engine's own limit of 40 s before the resends are used up.
const RESEND_AFTER: Duration = Duration::from_millis(100);
const RESENDS: usize = 9;

/// A connection the DTLS 1.3 engine runs, with keys from X25519MLKEM768 if both sides can. A client's
/// is DTLS 1.2 when the server knows nothing newer.
pub struct EngineConn {
    link: Arc<Link>,
    incoming: Mutex<mpsc::Receiver<Vec<u8>>>,
    reading: Mutex<Option<mpsc::Sender<()>>>,
    pub(crate) post_quantum: bool,
    pub(crate) srtp_protection_profile: SrtpProtectionProfile,
    pub(crate) srtp_keying_material: Vec<u8>,
    pub(crate) peer_certificates: Vec<Vec<u8>>,
}

impl EngineConn {
    /// Whether the engine can sign a handshake with this side's certificate.
    pub(crate) fn can_use(config: &Config) -> bool {
        config.certificates.first().is_some_and(|certificate| {
            matches!(
                certificate.private_key.kind,
                CryptoPrivateKeyKind::Ecdsa256(_)
            )
        })
    }

    /// Opens the handshake with keys from X25519MLKEM768, ready for less.
    pub(crate) async fn connect(
        next: Arc<dyn Conn + Send + Sync>,
        config: &Config,
    ) -> Result<Self> {
        Self::shake_hands(next, client(config)?, config, vec![]).await
    }

    /// Runs the handshake with a client whose first datagrams were read already.
    pub(crate) async fn accept(
        next: Arc<dyn Conn + Send + Sync>,
        config: &Config,
        datagrams: Vec<Vec<u8>>,
    ) -> Result<Self> {
        Self::shake_hands(next, server(config)?, config, datagrams).await
    }

    pub(crate) async fn shake_hands(
        next: Arc<dyn Conn + Send + Sync>,
        dtls: Dtls,
        config: &Config,
        datagrams: Vec<Vec<u8>>,
    ) -> Result<Self> {
        let link = Arc::new(Link::new(next, dtls));
        let mut datagrams = VecDeque::from(datagrams);
        let mut seen = Events::default();
        let mut buf = vec![0u8; INBOUND_BUFFER_SIZE];
        while !seen.connected {
            let events = match datagrams.pop_front() {
                Some(datagram) => link.step(|dtls| dtls.handle_packet(&datagram)).await?,
                None => link.next_events(&mut buf).await?,
            };
            if events.closed {
                return Err(Error::ErrAlertFatalOrClose);
            }
            seen.add(events);
        }

        let (srtp_protection_profile, srtp_keying_material) =
            seen.srtp.ok_or(Error::ErrServerNoMatchingSrtpProfile)?;
        if !config
            .srtp_protection_profiles
            .contains(&srtp_protection_profile)
        {
            return Err(Error::ErrServerNoMatchingSrtpProfile);
        }

        let group = link.engine().dtls.key_exchange_group();
        let (data_tx, data_rx) = mpsc::channel(DATA_QUEUE);
        let (reading_tx, reading_rx) = mpsc::channel(1);
        tokio::spawn(read(link.clone(), seen.data, data_tx, reading_rx));
        Ok(Self {
            link,
            incoming: Mutex::new(data_rx),
            reading: Mutex::new(Some(reading_tx)),
            post_quantum: group == Some(NamedGroup::X25519MlKem768),
            srtp_protection_profile,
            srtp_keying_material,
            peer_certificates: seen.peer_certificate.into_iter().collect(),
        })
    }

    pub(crate) fn next(&self) -> &Arc<dyn Conn + Send + Sync> {
        &self.link.next
    }

    /// Reads the next message the peer sent.
    pub async fn read(&self, p: &mut [u8]) -> Result<usize> {
        let data = self
            .incoming
            .lock()
            .await
            .recv()
            .await
            .ok_or(Error::ErrAlertFatalOrClose)?;
        p.get_mut(..data.len())
            .ok_or(Error::ErrBufferTooSmall)?
            .copy_from_slice(&data);
        Ok(data.len())
    }

    /// Sends one message, always in one record.
    pub async fn write(&self, p: &[u8]) -> Result<usize> {
        if self.link.closed.load(Ordering::SeqCst) {
            return Err(Error::ErrConnClosed);
        }
        let events = self
            .link
            .step(|dtls| dtls.send_application_data(p).map(drop))
            .await?;
        match events.unsent {
            Some(err) => Err(err.into()),
            None => Ok(p.len()),
        }
    }

    /// Tells the peer and closes the connection. Closing twice is fine.
    pub async fn close(&self) -> Result<()> {
        if self.link.closed.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let told = self.link.step(Dtls::close).await;
        self.reading.lock().await.take();
        self.link.next.close().await?;
        told.map(drop)
    }
}

fn server(config: &Config) -> Result<Dtls> {
    static MADE: OnceLock<Arc<dimpl::Config>> = OnceLock::new();
    let settings = settings(&MADE, config.mtu, |builder| {
        builder
            .use_server_cookie(false)
            .dtls12_cipher_suites(&[])
            .kx_groups(&[NamedGroup::X25519MlKem768])
    })?;
    Ok(Dtls::new_13(settings, certificate(config)?, Instant::now()))
}

fn client(config: &Config) -> Result<Dtls> {
    static MADE: OnceLock<Arc<dimpl::Config>> = OnceLock::new();
    let settings = settings(&MADE, config.mtu, |builder| {
        builder.kx_groups(&[
            NamedGroup::X25519MlKem768,
            NamedGroup::X25519,
            NamedGroup::Secp256r1,
        ])
    })?;
    let mut dtls = Dtls::new_auto(settings, certificate(config)?, Instant::now());
    dtls.set_active(true);
    Ok(dtls)
}

fn certificate(config: &Config) -> Result<DtlsCertificate> {
    let own = config
        .certificates
        .first()
        .ok_or(Error::ErrServerMustHaveCertificate)?;
    Ok(DtlsCertificate {
        certificate: own
            .certificate
            .first()
            .ok_or(Error::ErrServerMustHaveCertificate)?
            .to_vec(),
        private_key: own.private_key.serialized_der.clone(),
    })
}

/// Making settings runs the engine's own crypto checks, so the ones nearly every connection uses
/// are made once and kept in `made`.
fn settings(
    made: &OnceLock<Arc<dimpl::Config>>,
    mtu: usize,
    side: impl Fn(ConfigBuilder) -> ConfigBuilder,
) -> Result<Arc<dimpl::Config>> {
    let make = |mtu| {
        let shared = dimpl::Config::builder()
            .mtu(mtu)
            .require_client_certificate(true)
            .flight_start_rto(RESEND_AFTER)
            .flight_retries(RESENDS);
        side(shared).build().map(Arc::new).map_err(engine_error)
    };
    if mtu != 0 && mtu != DEFAULT_MTU {
        return make(mtu);
    }
    if let Some(made) = made.get() {
        return Ok(made.clone());
    }
    let fresh = make(DEFAULT_MTU)?;
    Ok(made.get_or_init(|| fresh).clone())
}

fn engine_error(err: dimpl::Error) -> Error {
    Error::Other(format!("dtls 1.3: {err}"))
}

async fn read(
    link: Arc<Link>,
    early: Vec<Vec<u8>>,
    incoming: mpsc::Sender<Vec<u8>>,
    mut reading: mpsc::Receiver<()>,
) {
    let mut buf = vec![0u8; INBOUND_BUFFER_SIZE];
    let mut events = Events {
        data: early,
        ..Default::default()
    };
    loop {
        for data in events.data {
            tokio::select! {
                _ = reading.recv() => return,
                sent = incoming.send(data) => if sent.is_err() { return },
            }
        }
        if events.closed {
            link.closed.store(true, Ordering::SeqCst);
            return;
        }
        events = tokio::select! {
            _ = reading.recv() => return,
            next = link.next_events(&mut buf) => match next {
                Ok(events) => events,
                Err(err) => {
                    log::debug!("dtls 1.3 connection ended: {err}");
                    link.closed.store(true, Ordering::SeqCst);
                    return;
                }
            },
        };
    }
}

/// The engine and the connection under it.
struct Link {
    next: Arc<dyn Conn + Send + Sync>,
    engine: std::sync::Mutex<Engine>,
    sending: Mutex<()>,
    sooner: Notify,
    closed: AtomicBool,
}

struct Engine {
    dtls: Dtls,
    wake_at: Instant,
    buf: Vec<u8>,
}

impl Link {
    fn new(next: Arc<dyn Conn + Send + Sync>, dtls: Dtls) -> Self {
        Self {
            next,
            engine: std::sync::Mutex::new(Engine {
                dtls,
                wake_at: Instant::now(),
                buf: vec![0u8; 2048],
            }),
            sending: Mutex::new(()),
            sooner: Notify::new(),
            closed: AtomicBool::new(false),
        }
    }

    fn engine(&self) -> MutexGuard<'_, Engine> {
        self.engine.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Lets the engine act, then sends what it wrote in the order it wrote it. A packet that cannot
    /// be sent is a lost one to the engine, which repeats its own messages.
    async fn step(
        &self,
        act: impl FnOnce(&mut Dtls) -> std::result::Result<(), dimpl::Error>,
    ) -> Result<Events> {
        let _in_order = self.sending.lock().await;
        let mut events = {
            let mut engine = self.engine();
            let before = engine.wake_at;
            let events = engine.run(act)?;
            if engine.wake_at < before {
                self.sooner.notify_one();
            }
            events
        };
        for packet in &events.packets {
            if let Err(err) = self.next.send(packet).await {
                log::debug!("dtls 1.3 packet not sent: {err}");
                events.unsent = Some(err);
            }
        }
        Ok(events)
    }

    /// Waits for a datagram or for the engine's own timer, whichever comes first.
    async fn next_events(&self, buf: &mut [u8]) -> Result<Events> {
        loop {
            let wake_at = self.engine().wake_at;
            tokio::select! {
                n = self.next.recv(buf) => {
                    let n = n?;
                    return self.step(|dtls| dtls.handle_packet(&buf[..n])).await;
                }
                _ = tokio::time::sleep_until(wake_at.into()) => {
                    return self.step(|_| Ok(())).await;
                }
                _ = self.sooner.notified() => {}
            }
        }
    }
}

impl Engine {
    fn run(
        &mut self,
        act: impl FnOnce(&mut Dtls) -> std::result::Result<(), dimpl::Error>,
    ) -> Result<Events> {
        let mut events = Events::default();
        self.dtls
            .handle_timeout(Instant::now())
            .map_err(engine_error)?;
        self.poll(&mut events);
        act(&mut self.dtls).map_err(engine_error)?;
        self.poll(&mut events);
        Ok(events)
    }

    fn poll(&mut self, events: &mut Events) {
        loop {
            match self.dtls.poll_output(&mut self.buf) {
                Output::Packet(packet) => events.packets.push(packet.to_vec()),
                Output::ApplicationData(data) => events.data.push(data.to_vec()),
                Output::PeerCert(der) => events.peer_certificate = Some(der.to_vec()),
                Output::KeyingMaterial(material, profile) => {
                    events.srtp = Some((srtp_profile(profile), material.to_vec()));
                }
                Output::Connected => events.connected = true,
                Output::CloseNotify => events.closed = true,
                Output::BufferTooSmall { needed } => self.buf.resize(needed, 0),
                Output::Timeout(at) => {
                    self.wake_at = at;
                    return;
                }
                _ => {}
            }
        }
    }
}

fn srtp_profile(profile: SrtpProfile) -> SrtpProtectionProfile {
    match profile {
        SrtpProfile::AES128_CM_SHA1_80 => SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_80,
        SrtpProfile::AEAD_AES_128_GCM => SrtpProtectionProfile::Srtp_Aead_Aes_128_Gcm,
        SrtpProfile::AEAD_AES_256_GCM => SrtpProtectionProfile::Srtp_Aead_Aes_256_Gcm,
        _ => SrtpProtectionProfile::Unsupported,
    }
}

/// What came out of one step of the engine.
#[derive(Default)]
struct Events {
    packets: Vec<Vec<u8>>,
    data: Vec<Vec<u8>>,
    connected: bool,
    closed: bool,
    peer_certificate: Option<Vec<u8>>,
    srtp: Option<(SrtpProtectionProfile, Vec<u8>)>,
    unsent: Option<util::Error>,
}

impl Events {
    fn add(&mut self, later: Events) {
        self.data.extend(later.data);
        self.connected |= later.connected;
        self.peer_certificate = later.peer_certificate.or(self.peer_certificate.take());
        self.srtp = later.srtp.or(self.srtp.take());
    }
}
