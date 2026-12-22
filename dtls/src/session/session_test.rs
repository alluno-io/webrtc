use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use dimpl::{Dtls, DtlsCertificate, NamedGroup};
use tokio::time::timeout;
use util::conn::conn_pipe::pipe;

use super::*;
use crate::config::ClientAuthType;
use crate::crypto::Certificate;

type Wire = Arc<dyn Conn + Send + Sync>;

const PATIENCE: Duration = Duration::from_secs(20);

fn certificate() -> Certificate {
    Certificate::generate_self_signed(vec!["localhost".to_owned()]).unwrap()
}

fn config(certificate: Certificate) -> Config {
    Config {
        certificates: vec![certificate],
        srtp_protection_profiles: vec![
            SrtpProtectionProfile::Srtp_Aead_Aes_128_Gcm,
            SrtpProtectionProfile::Srtp_Aead_Aes_256_Gcm,
            SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_80,
        ],
        client_auth: ClientAuthType::RequireAnyClientCert,
        insecure_skip_verify: true,
        ..Default::default()
    }
}

/// A client on the DTLS 1.3 engine: `only_1_3` offers nothing older, `groups` are its key shares.
fn modern_client(certificate: &Certificate, groups: &[NamedGroup], only_1_3: bool) -> Dtls {
    let mut settings = dimpl::Config::builder().mtu(1200).kx_groups(groups);
    if only_1_3 {
        settings = settings.dtls12_cipher_suites(&[]);
    }
    let settings = Arc::new(settings.build().unwrap());
    let certificate = DtlsCertificate {
        certificate: certificate.certificate[0].to_vec(),
        private_key: certificate.private_key.serialized_der.clone(),
    };
    let mut client = if only_1_3 {
        Dtls::new_13(settings, certificate, Instant::now())
    } else {
        Dtls::new_auto(settings, certificate, Instant::now())
    };
    client.set_active(true);
    client
}

async fn meet(client: Dtls, post_quantum: bool, a: Wire, b: Wire) -> (EngineConn, Session) {
    let (ours, theirs) = (config(certificate()), config(certificate()));
    let (client, server) = timeout(PATIENCE, async {
        tokio::join!(
            EngineConn::shake_hands(a, client, &theirs, vec![]),
            Session::new(b, ours, false, post_quantum)
        )
    })
    .await
    .expect("the handshake ends");
    (client.unwrap(), server.unwrap())
}

fn wires() -> (Wire, Wire) {
    let (a, b) = pipe();
    (Arc::new(a), Arc::new(b))
}

async fn say(from: &(dyn Conn + Send + Sync), to: &(dyn Conn + Send + Sync), message: &[u8]) {
    from.send(message).await.unwrap();
    let mut buf = vec![0u8; 8192];
    let n = timeout(PATIENCE, to.recv(&mut buf)).await.unwrap().unwrap();
    assert_eq!(&buf[..n], message);
}

#[tokio::test]
async fn a_client_that_offers_it_gets_post_quantum_keys() {
    let own = certificate();
    let (a, b) = wires();
    let client = modern_client(&own, &[NamedGroup::X25519MlKem768], true);
    let (client, server) = meet(client, true, a, b).await;

    assert!(server.is_post_quantum());
    assert_eq!(
        server.selected_srtpprotection_profile(),
        client.srtp_protection_profile
    );
    assert_eq!(
        server.peer_certificates().await,
        [own.certificate[0].to_vec()]
    );
    let length = client.srtp_keying_material.len();
    let keys = (&server)
        .export_keying_material(SRTP_LABEL, &[], length)
        .await
        .unwrap();
    assert_eq!(keys, client.srtp_keying_material);

    let client = Session::Engine(client);
    for length in [1, 1228, 8000] {
        say(&client, &server, &vec![7u8; length]).await;
        say(&server, &client, &vec![9u8; length]).await;
    }
}

#[tokio::test]
async fn both_sides_allowing_it_agree_on_post_quantum_keys() {
    for (client_allows, server_allows) in [(true, true), (true, false), (false, true)] {
        let (a, b) = wires();
        let (client, server) = tokio::join!(
            Session::new(a, config(certificate()), true, client_allows),
            Session::new(b, config(certificate()), false, server_allows)
        );
        let (client, server) = (client.unwrap(), server.unwrap());
        assert_eq!(client.is_post_quantum(), client_allows && server_allows);
        assert_eq!(server.is_post_quantum(), client_allows && server_allows);
        let profile = client.selected_srtpprotection_profile();
        assert_eq!(profile, server.selected_srtpprotection_profile());
        assert_eq!(client.peer_certificates().await.len(), 1);
        say(&client, &server, b"to the server").await;
        say(&server, &client, b"to the client").await;
    }
}

#[test]
fn a_client_that_only_lists_the_group_is_not_asked_for_a_key() {
    let groups = [NamedGroup::X25519, NamedGroup::X25519MlKem768];
    let offer = flight(&hello_datagrams(&groups)).offer().unwrap();
    assert!(!offer.has_post_quantum_keys());
}

#[tokio::test]
async fn the_srtp_keys_are_all_it_exports() {
    let (a, b) = wires();
    let client = modern_client(&certificate(), &[NamedGroup::X25519MlKem768], true);
    let (client, server) = meet(client, true, a, b).await;
    let length = client.srtp_keying_material.len();
    for (label, context, length) in [
        ("another label", &[][..], length),
        (SRTP_LABEL, &[1][..], length),
        (SRTP_LABEL, &[][..], length + 1),
    ] {
        assert!((&server)
            .export_keying_material(label, context, length)
            .await
            .is_err());
    }
}

#[tokio::test]
async fn regression_a_dtls_1_2_client_connects_as_before() {
    let (a, b) = wires();
    let (client, server) = tokio::join!(
        Session::new(a, config(certificate()), true, false),
        Session::new(b, config(certificate()), false, true)
    );
    let (client, server) = (client.unwrap(), server.unwrap());
    assert!(!client.is_post_quantum() && !server.is_post_quantum());
    say(&client, &server, b"to the server").await;
    say(&server, &client, b"to the client").await;
    server.close().await.unwrap();
    assert!(client.recv(&mut [0u8; 64]).await.is_err());
}

async fn assert_falls_back(groups: &[NamedGroup], post_quantum: bool) {
    let (a, b) = wires();
    let client = modern_client(&certificate(), groups, false);
    let (client, server) = meet(client, post_quantum, a, b).await;
    assert!(!server.is_post_quantum());
    let client = Session::Engine(client);
    say(&client, &server, b"to the server").await;
    say(&server, &client, b"to the client").await;
}

#[tokio::test]
async fn a_dtls_1_3_client_without_post_quantum_keys_meets_at_1_2() {
    assert_falls_back(&[NamedGroup::X25519], true).await;
}

#[tokio::test]
async fn switched_off_nobody_gets_it() {
    assert_falls_back(&[NamedGroup::X25519, NamedGroup::X25519MlKem768], false).await;
}

#[tokio::test]
async fn either_side_closing_ends_both() {
    for server_first in [true, false] {
        let (a, b) = wires();
        let client = modern_client(&certificate(), &[NamedGroup::X25519MlKem768], true);
        let (client, server) = meet(client, true, a, b).await;
        let client = Session::Engine(client);
        let (first, second) = if server_first {
            (server, client)
        } else {
            (client, server)
        };
        first.close().await.unwrap();
        first.close().await.unwrap();
        assert!(first.send(b"late").await.is_err());
        let read = timeout(PATIENCE, second.recv(&mut [0u8; 64])).await;
        assert!(read.expect("the other side notices").is_err());
        assert!(second.send(b"late").await.is_err());
    }
}

#[tokio::test]
async fn a_dropped_session_lets_go_of_its_connection() {
    let (a, b) = wires();
    let held = b.clone();
    let client = modern_client(&certificate(), &[NamedGroup::X25519MlKem768], true);
    let (_client, server) = meet(client, true, a, b).await;
    drop(server);
    timeout(PATIENCE, async {
        while Arc::strong_count(&held) > 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("nothing holds the connection any more");
}

#[tokio::test]
async fn a_connection_that_ends_before_the_hello_is_an_error() {
    let (a, b) = pipe();
    drop(a);
    let ended = Session::new(Arc::new(b), config(certificate()), false, true);
    assert!(timeout(PATIENCE, ended).await.unwrap().is_err());
}

/// Loses the datagram numbered `lost` and all of them while `broken`, silently or with an error,
/// counting the ones sent.
struct Lossy {
    next: Wire,
    sent: AtomicUsize,
    lost: Option<usize>,
    silent: bool,
    broken: AtomicBool,
}

impl Lossy {
    fn new(next: Wire, lost: Option<usize>, silent: bool) -> Arc<Self> {
        Arc::new(Self {
            next,
            sent: AtomicUsize::new(0),
            lost,
            silent,
            broken: AtomicBool::new(false),
        })
    }
}

#[async_trait]
impl Conn for Lossy {
    async fn connect(&self, addr: SocketAddr) -> UtilResult<()> {
        self.next.connect(addr).await
    }
    async fn recv(&self, buf: &mut [u8]) -> UtilResult<usize> {
        self.next.recv(buf).await
    }
    async fn recv_from(&self, buf: &mut [u8]) -> UtilResult<(usize, SocketAddr)> {
        self.next.recv_from(buf).await
    }
    async fn send(&self, buf: &[u8]) -> UtilResult<usize> {
        let number = self.sent.fetch_add(1, Ordering::SeqCst);
        if Some(number) == self.lost || self.broken.load(Ordering::SeqCst) {
            return match self.silent {
                true => Ok(buf.len()),
                false => Err(util::Error::Other("no way out".to_owned())),
            };
        }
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

async fn connects_over(
    to_server: Option<usize>,
    to_client: Option<usize>,
    silent: bool,
) -> (usize, usize) {
    let (a, b) = wires();
    let (a, b) = (
        Lossy::new(a, to_server, silent),
        Lossy::new(b, to_client, silent),
    );
    let client = modern_client(&certificate(), &[NamedGroup::X25519MlKem768], true);
    let (client, server) = meet(client, true, a.clone(), b.clone()).await;
    assert!(server.is_post_quantum());
    let sent = (a.sent.load(Ordering::SeqCst), b.sent.load(Ordering::SeqCst));
    say(&Session::Engine(client), &server, b"still here").await;
    sent
}

async fn any_one_may_be_lost(silent: bool) {
    let (to_server, to_client) = connects_over(None, None, silent).await;
    assert!(to_server >= 3 && to_client >= 2);
    let mut runs = tokio::task::JoinSet::new();
    for lost in 0..to_server {
        runs.spawn(connects_over(Some(lost), None, silent));
    }
    for lost in 0..to_client {
        runs.spawn(connects_over(None, Some(lost), silent));
    }
    while let Some(run) = runs.join_next().await {
        run.unwrap();
    }
}

#[tokio::test]
async fn any_one_lost_datagram_only_delays_the_handshake() {
    any_one_may_be_lost(true).await;
}

#[tokio::test]
async fn a_datagram_that_cannot_be_sent_is_only_a_lost_one() {
    any_one_may_be_lost(false).await;
}

#[tokio::test]
async fn data_that_cannot_be_sent_is_an_error_and_no_more_than_that() {
    let (a, b) = wires();
    let b = Lossy::new(b, None, false);
    let client = modern_client(&certificate(), &[NamedGroup::X25519MlKem768], true);
    let (client, server) = meet(client, true, a, b.clone()).await;
    b.broken.store(true, Ordering::SeqCst);
    assert!(server.send(b"lost").await.is_err());
    b.broken.store(false, Ordering::SeqCst);
    say(&server, &Session::Engine(client), b"still here").await;
}

fn hello_datagrams(groups: &[NamedGroup]) -> Vec<Vec<u8>> {
    let mut client = modern_client(&certificate(), groups, true);
    client.handle_timeout(Instant::now()).unwrap();
    let mut datagrams = Vec::new();
    let mut buf = vec![0u8; 2048];
    loop {
        match client.poll_output(&mut buf) {
            dimpl::Output::Packet(packet) => datagrams.push(packet.to_vec()),
            dimpl::Output::Timeout(_) => return datagrams,
            _ => {}
        }
    }
}

fn flight<'a>(datagrams: impl IntoIterator<Item = &'a Vec<u8>>) -> FirstFlight {
    let mut flight = FirstFlight::default();
    for datagram in datagrams {
        flight.push(datagram);
    }
    flight
}

#[test]
fn a_hello_is_read_whatever_order_its_pieces_come_in() {
    let pieces = hello_datagrams(&[NamedGroup::X25519MlKem768]);
    assert!(pieces.len() > 1);
    assert!(!flight(&pieces[..1]).is_whole());
    assert_eq!(flight(&pieces[..1]).offer(), None);
    for order in [
        pieces.iter().collect::<Vec<_>>(),
        pieces.iter().rev().collect(),
        pieces[1..].iter().chain(&pieces).collect(),
    ] {
        let flight = flight(order);
        assert!(flight.is_whole() && flight.offer().unwrap().has_post_quantum_keys());
    }
}

#[test]
fn a_hello_without_post_quantum_keys_is_told_apart() {
    let flight = flight(&hello_datagrams(&[NamedGroup::X25519]));
    assert!(flight.is_whole() && !flight.offer().unwrap().has_post_quantum_keys());
}

#[test]
fn a_damaged_hello_offers_nothing_and_never_panics() {
    let pieces = hello_datagrams(&[NamedGroup::X25519MlKem768]);
    for (at, piece) in pieces.iter().enumerate() {
        for cut in 0..piece.len() {
            let mut short = pieces.clone();
            short[at].truncate(cut);
            assert_eq!(flight(&short).offer(), None, "piece {at} cut at {cut}");
        }
    }
    for at in 0..120 {
        for value in [0x00, 0x7f, 0xff] {
            let mut changed = pieces.clone();
            changed[0][at] = value;
            let _ = flight(&changed).offer();
        }
    }
    assert!(!flight(&vec![vec![0xff; 1500]; 3]).is_whole());
}
