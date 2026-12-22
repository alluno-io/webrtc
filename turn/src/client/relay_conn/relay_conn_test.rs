use std::net::Ipv4Addr;

use super::*;
use crate::error::Result;

struct DummyRelayConnObserver {
    turn_server_addr: String,
    username: Username,
    realm: Realm,
}

#[async_trait]
impl RelayConnObserver for DummyRelayConnObserver {
    fn turn_server_addr(&self) -> String {
        self.turn_server_addr.clone()
    }

    fn username(&self) -> Username {
        self.username.clone()
    }

    fn realm(&self) -> Realm {
        self.realm.clone()
    }

    async fn write_to(&self, _data: &[u8], _to: &str) -> std::result::Result<usize, util::Error> {
        Ok(0)
    }

    async fn perform_transaction(
        &mut self,
        _msg: &Message,
        _to: &str,
        _dont_wait: bool,
    ) -> Result<TransactionResult> {
        Err(Error::ErrFakeErr)
    }
}

/// A relay that takes `answers_after` over every request.
struct SlowRelay {
    answers_after: Duration,
}

#[async_trait]
impl RelayConnObserver for SlowRelay {
    fn turn_server_addr(&self) -> String {
        String::new()
    }

    fn username(&self) -> Username {
        Username::new(ATTR_USERNAME, "username".to_owned())
    }

    fn realm(&self) -> Realm {
        Realm::new(ATTR_REALM, "realm".to_owned())
    }

    async fn write_to(&self, data: &[u8], _to: &str) -> std::result::Result<usize, util::Error> {
        Ok(data.len())
    }

    async fn perform_transaction(
        &mut self,
        _msg: &Message,
        _to: &str,
        ignore_result: bool,
    ) -> Result<TransactionResult> {
        if !ignore_result {
            tokio::time::sleep(self.answers_after).await;
        }
        Ok(TransactionResult::default())
    }
}

/// A connection over a [`SlowRelay`] on which one send was given up after a tenth of a second.
async fn after_a_send_that_gave_up(answers_after: Duration) -> (RelayConn<SlowRelay>, SocketAddr) {
    let (_read_ch_tx, read_ch_rx) = mpsc::channel(1);
    let config = RelayConnConfig {
        relayed_addr: SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0),
        integrity: MessageIntegrity::default(),
        nonce: Nonce::new(ATTR_NONCE, "nonce".to_owned()),
        lifetime: Duration::from_secs(600),
        binding_mgr: Arc::new(Mutex::new(BindingManager::new())),
        read_ch_rx: Arc::new(Mutex::new(read_ch_rx)),
    };
    let relay = Arc::new(Mutex::new(SlowRelay { answers_after }));
    let conn = RelayConn::new(relay, config).await;
    let peer = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 1234);

    let sent = tokio::time::timeout(Duration::from_millis(100), conn.send_to(b"check", peer)).await;
    assert!(sent.is_err(), "the relay answered too early");
    (conn, peer)
}

#[tokio::test(start_paused = true)]
async fn regression_a_permission_outlives_the_send_that_asked_for_it() {
    let (conn, peer) = after_a_send_that_gave_up(Duration::from_millis(250)).await;

    tokio::time::sleep(Duration::from_millis(200)).await;

    assert!(conn.relay_conn.lock().await.is_permitted(&peer));
}

#[tokio::test(start_paused = true)]
async fn regression_closing_does_not_wait_for_a_permission() {
    let (conn, _) = after_a_send_that_gave_up(Duration::from_secs(60)).await;

    let closed = tokio::time::timeout(Duration::from_secs(1), conn.close()).await;

    assert!(closed.is_ok_and(|closed| closed.is_ok()));
}

#[tokio::test]
async fn test_relay_conn() -> Result<()> {
    let obs = DummyRelayConnObserver {
        turn_server_addr: String::new(),
        username: Username::new(ATTR_USERNAME, "username".to_owned()),
        realm: Realm::new(ATTR_REALM, "realm".to_owned()),
    };

    let (_read_ch_tx, read_ch_rx) = mpsc::channel(100);

    let config = RelayConnConfig {
        relayed_addr: SocketAddr::new(Ipv4Addr::new(0, 0, 0, 0).into(), 0),
        integrity: MessageIntegrity::default(),
        nonce: Nonce::new(ATTR_NONCE, "nonce".to_owned()),
        lifetime: Duration::from_secs(0),
        binding_mgr: Arc::new(Mutex::new(BindingManager::new())),
        read_ch_rx: Arc::new(Mutex::new(read_ch_rx)),
    };

    let rc = RelayConn::new(Arc::new(Mutex::new(obs)), config).await;

    let rci = rc.relay_conn.lock().await;
    let (bind_addr, bind_number) = {
        let mut bm = rci.binding_mgr.lock().await;
        let b = bm
            .create(SocketAddr::new(Ipv4Addr::new(127, 0, 0, 1).into(), 1234))
            .unwrap();
        (b.addr, b.number)
    };

    //let binding_mgr = Arc::clone(&rci.binding_mgr);
    let rc_obs = Arc::clone(&rci.obs);
    let nonce = rci.nonce.clone();
    let integrity = rci.integrity.clone();

    if let Err(err) =
        RelayConnInternal::bind(rc_obs, bind_addr, bind_number, nonce, integrity).await
    {
        assert!(Error::ErrUnexpectedResponse != err);
    } else {
        panic!("should fail");
    }

    Ok(())
}
