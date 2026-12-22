//! A relay answers for every new address only after a round trip to it. A direct route must not wait
//! for that, and a relay far away must still get its permissions.

use util::vnet::nat;
use util::vnet::net::Net;

use super::agent_selector::direct_lead;
use super::agent_vnet_test::*;
use super::*;
use crate::candidate::candidate_base::*;
use crate::candidate::candidate_server_reflexive::*;

const ROUTE_WAIT: Duration = Duration::from_millis(200);

async fn agent_on(net: &Arc<Net>, candidate_types: Vec<CandidateType>) -> Result<Arc<Agent>> {
    let agent = Agent::new(AgentConfig {
        urls: vec![Url {
            scheme: SchemeType::Turn,
            host: VNET_STUN_SERVER_IP.to_owned(),
            port: VNET_STUN_SERVER_PORT,
            username: "user".to_owned(),
            password: "pass".to_owned(),
            proto: ProtoType::Udp,
        }],
        network_types: vec![NetworkType::Udp4],
        multicast_dns_mode: MulticastDnsMode::Disabled,
        candidate_types,
        host_acceptance_min_wait: Some(ROUTE_WAIT),
        relay_acceptance_min_wait: Some(ROUTE_WAIT),
        net: Some(Arc::clone(net)),
        ..Default::default()
    })
    .await?;
    Ok(Arc::new(agent))
}

/// An address of the peer that no route leads to.
fn unreachable(n: u8) -> Result<Arc<dyn Candidate + Send + Sync>> {
    let candidate = CandidateServerReflexiveConfig {
        base_config: CandidateBaseConfig {
            network: "udp".to_owned(),
            address: format!("203.0.113.{n}"),
            port: 5000,
            component: 1,
            ..Default::default()
        },
        rel_addr: "192.168.0.99".to_owned(),
        rel_port: 5000,
    }
    .new_candidate_server_reflexive()?;
    Ok(Arc::new(candidate))
}

/// How long `agent` takes from its first check to its route.
fn time_to_route(agent: &Agent) -> mpsc::Receiver<Duration> {
    let (tx, rx) = mpsc::channel(1);
    let started = Arc::new(Mutex::new(None));
    agent.on_connection_state_change(Box::new(move |state: ConnectionState| {
        let (tx, started) = (tx.clone(), Arc::clone(&started));
        Box::pin(async move {
            let mut started = started.lock().await;
            match state {
                ConnectionState::Checking => *started = Some(Instant::now()),
                ConnectionState::Connected => {
                    if let Some(started) = started.take() {
                        let _ = tx.send(started.elapsed()).await;
                    }
                }
                _ => {}
            }
        })
    }));
    rx
}

#[tokio::test]
async fn regression_a_direct_route_is_chosen_while_a_relay_is_still_asked() -> Result<()> {
    let nat = nat::NatType::default();
    let v = build_simple_vnet_with_delay(nat, nat, Duration::from_millis(40)).await?;
    let types = vec![CandidateType::Host, CandidateType::Relay];
    let viewer = agent_on(&v.net0, types.clone()).await?;
    let host = agent_on(&v.net1, types).await?;
    let mut took = time_to_route(&host);
    for n in 1..=40 {
        host.add_remote_candidate(&unreachable(n)?)?;
    }

    let connected =
        tokio::time::timeout(Duration::from_secs(20), connect_with_vnet(&viewer, &host)).await;

    assert!(connected.is_ok_and(|both| both.is_ok()), "never connected");
    let took = took.recv().await.expect("the host has a route");
    assert!(took < Duration::from_millis(1200), "took {took:?}");
    let route = host.get_selected_candidate_pair().expect("a route");
    assert_eq!(route.local.candidate_type(), CandidateType::Host);

    viewer.close().await?;
    host.close().await?;
    v.close().await?;
    Ok(())
}

#[tokio::test]
async fn regression_a_relay_farther_away_than_one_send_may_take_still_becomes_the_route(
) -> Result<()> {
    let nat = nat::NatType::default();
    let v = build_simple_vnet_with_delay(nat, nat, STUN_SEND_TIMEOUT).await?;
    let viewer = agent_on(&v.net0, vec![CandidateType::Relay]).await?;
    let host = agent_on(&v.net1, vec![CandidateType::Relay]).await?;

    let connected =
        tokio::time::timeout(Duration::from_secs(15), connect_with_vnet(&viewer, &host)).await;

    assert!(connected.is_ok_and(|both| both.is_ok()), "never connected");

    viewer.close().await?;
    host.close().await?;
    v.close().await?;
    Ok(())
}

/// Gathers the addresses of `agent` and keeps them to itself.
async fn gather(agent: &Agent) -> Result<()> {
    let (done, mut gathered) = mpsc::channel(1);
    agent.on_candidate(Box::new(move |candidate| {
        let done = done.clone();
        Box::pin(async move {
            if candidate.is_none() {
                let _ = done.send(()).await;
            }
        })
    }));
    agent.gather_candidates()?;
    gathered.recv().await;
    Ok(())
}

/// Tells `to` the addresses of `from` that are of type `wanted`.
async fn hand_over(from: &Agent, to: &Agent, wanted: CandidateType) -> Result<()> {
    for candidate in from.get_local_candidates().await? {
        if candidate.candidate_type() == wanted {
            let candidate: Arc<dyn Candidate + Send + Sync> =
                Arc::new(unmarshal_candidate(candidate.marshal().as_str())?);
            to.add_remote_candidate(&candidate)?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn regression_a_relay_leaves_a_direct_route_the_time_to_answer() -> Result<()> {
    let nat = nat::NatType::default();
    let v = build_simple_vnet_with_delay(nat, nat, Duration::from_millis(100)).await?;
    let types = vec![CandidateType::Host, CandidateType::Relay];
    let viewer = agent_on(&v.net0, types.clone()).await?;
    let host = agent_on(&v.net1, types).await?;
    gather(&viewer).await?;
    gather(&host).await?;
    hand_over(&viewer, &host, CandidateType::Relay).await?;
    hand_over(&host, &viewer, CandidateType::Relay).await?;

    let (viewer_ufrag, viewer_pwd) = viewer.get_local_user_credentials().await;
    let (host_ufrag, host_pwd) = host.get_local_user_credentials().await;
    let (_viewer_cancel, cancelled) = mpsc::channel(1);
    let accepting = Arc::clone(&viewer);
    tokio::spawn(async move {
        let _conn = accepting.accept(cancelled, host_ufrag, host_pwd).await;
    });
    let (_host_cancel, cancelled) = mpsc::channel(1);
    let dialing = Arc::clone(&host);
    let connected = tokio::spawn(async move {
        dialing
            .dial(cancelled, viewer_ufrag, viewer_pwd)
            .await
            .map(|_| ())
    });

    tokio::time::sleep(Duration::from_millis(900)).await;
    hand_over(&viewer, &host, CandidateType::Host).await?;
    hand_over(&host, &viewer, CandidateType::Host).await?;

    let connected = tokio::time::timeout(Duration::from_secs(15), connected).await;
    assert!(
        connected.is_ok_and(|dialed| dialed.is_ok_and(|conn| conn.is_ok())),
        "never connected"
    );
    let route = host.get_selected_candidate_pair().expect("a route");
    assert!(!route.is_relayed(), "{route}");

    viewer.close().await?;
    host.close().await?;
    v.close().await?;
    Ok(())
}

#[test]
fn a_relay_waits_longer_the_farther_away_the_peer_is_and_never_forever() {
    let wait = Duration::from_millis(500);
    for (round_trip, lead) in [(0, 500), (15, 530), (250, 1000), (500, 1500), (4000, 1500)] {
        assert_eq!(
            direct_lead(wait, Duration::from_millis(round_trip)),
            Duration::from_millis(lead),
            "{round_trip} ms"
        );
    }
}
