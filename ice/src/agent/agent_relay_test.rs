//! A relay answers for every new address only after a round trip to it. A direct route must not wait
//! for that, and a relay far away must still get its permissions.

use util::vnet::nat;
use util::vnet::net::Net;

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
