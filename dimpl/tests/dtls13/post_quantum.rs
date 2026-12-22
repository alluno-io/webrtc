//! DTLS 1.3 over X25519MLKEM768.

use std::sync::Arc;
use std::time::{Duration, Instant};

use dimpl::certificate::generate_self_signed_certificate;
use dimpl::{Config, Dtls, NamedGroup};

use crate::common::*;

const MTU: usize = 1150;

fn config(groups: Option<&[NamedGroup]>) -> Arc<Config> {
    let mut builder = Config::builder()
        .mtu(MTU)
        .use_server_cookie(false)
        .dtls12_cipher_suites(&[]);
    if let Some(groups) = groups {
        builder = builder.kx_groups(groups);
    }
    Arc::new(builder.build().expect("build config"))
}

fn pair(client: Arc<Config>, server: Arc<Config>, now: Instant) -> (Dtls, Dtls) {
    let cert = || generate_self_signed_certificate().expect("gen cert");
    let mut client = Dtls::new_13(client, cert(), now);
    client.set_active(true);
    let mut server = Dtls::new_13(server, cert(), now);
    server.set_active(false);
    (client, server)
}

struct Finished {
    client: DrainedOutputs,
    server: DrainedOutputs,
    datagrams: Vec<usize>,
}

/// Runs the handshake, losing the datagram numbered `lost` on its first way.
fn shake(client: &mut Dtls, server: &mut Dtls, mut now: Instant, lost: Option<usize>) -> Finished {
    let mut done = Finished {
        client: DrainedOutputs::default(),
        server: DrainedOutputs::default(),
        datagrams: Vec::new(),
    };
    for _ in 0..80 {
        client.handle_timeout(now).expect("client timeout");
        server.handle_timeout(now).expect("server timeout");
        for to_server in [true, false] {
            let out = drain_outputs(if to_server { client } else { server });
            for packet in &out.packets {
                done.datagrams.push(packet.len());
                if Some(done.datagrams.len() - 1) == lost {
                    continue;
                }
                let peer = if to_server {
                    &mut *server
                } else {
                    &mut *client
                };
                peer.handle_packet(packet).expect("handle packet");
            }
            let kept = if to_server {
                &mut done.client
            } else {
                &mut done.server
            };
            kept.connected |= out.connected;
            kept.keying_material = kept.keying_material.take().or(out.keying_material);
            kept.peer_cert = kept.peer_cert.take().or(out.peer_cert);
        }
        if done.client.connected && done.server.connected {
            break;
        }
        now += Duration::from_millis(100);
    }
    done
}

fn assert_connected(done: &Finished) {
    assert!(done.client.connected && done.server.connected);
    assert!(done.client.keying_material.is_some());
    assert_eq!(done.client.keying_material, done.server.keying_material);
    assert!(done.client.peer_cert.is_some() && done.server.peer_cert.is_some());
}

#[test]
fn a_post_quantum_handshake_connects() {
    let now = Instant::now();
    let only = config(Some(&[NamedGroup::X25519MlKem768]));
    let (mut client, mut server) = pair(only.clone(), only, now);
    let done = shake(&mut client, &mut server, now, None);
    assert_connected(&done);
    assert!(done.datagrams.iter().all(|len| *len <= MTU));
    assert!(
        done.datagrams[0] + done.datagrams[1] > MTU,
        "the hello spans two datagrams"
    );

    for side in [&client, &server] {
        let agreed = side.key_exchange_group();
        assert_eq!(agreed, Some(NamedGroup::X25519MlKem768));
    }

    client.send_application_data(b"from the client").unwrap();
    deliver_packets(&collect_packets(&mut client), &mut server);
    assert_eq!(drain_outputs(&mut server).app_data, [b"from the client"]);
    server.send_application_data(b"from the server").unwrap();
    deliver_packets(&collect_packets(&mut server), &mut client);
    assert_eq!(drain_outputs(&mut client).app_data, [b"from the server"]);
}

#[test]
fn any_one_lost_datagram_is_made_up_for() {
    let now = Instant::now();
    let only = config(Some(&[NamedGroup::X25519MlKem768]));
    let (mut client, mut server) = pair(only.clone(), only.clone(), now);
    let total = shake(&mut client, &mut server, now, None).datagrams.len();
    assert!(total > 4);
    for lost in 0..total {
        let (mut client, mut server) = pair(only.clone(), only.clone(), now);
        assert_connected(&shake(&mut client, &mut server, now, Some(lost)));
    }
}

#[test]
fn a_server_that_wants_post_quantum_asks_for_it() {
    let now = Instant::now();
    let (mut client, mut server) = pair(
        config(None),
        config(Some(&[NamedGroup::X25519MlKem768])),
        now,
    );
    assert_connected(&shake(&mut client, &mut server, now, None));
}

#[test]
fn the_first_group_listed_is_the_one_a_client_opens_with() {
    let now = Instant::now();
    for groups in [
        [NamedGroup::X25519MlKem768, NamedGroup::X25519],
        [NamedGroup::X25519, NamedGroup::X25519MlKem768],
    ] {
        let (mut client, mut server) = pair(config(Some(&groups)), config(None), now);
        assert_connected(&shake(&mut client, &mut server, now, None));
        assert_eq!(server.key_exchange_group(), Some(groups[0]));
    }
}

#[test]
fn a_client_without_it_is_turned_away() {
    let now = Instant::now();
    let (mut client, mut server) = pair(
        config(Some(&[NamedGroup::X25519])),
        config(Some(&[NamedGroup::X25519MlKem768])),
        now,
    );
    client.handle_timeout(now).unwrap();
    server.handle_timeout(now).unwrap();
    let refused = collect_packets(&mut client)
        .iter()
        .any(|packet| server.handle_packet(packet).is_err());
    assert!(refused);
}
