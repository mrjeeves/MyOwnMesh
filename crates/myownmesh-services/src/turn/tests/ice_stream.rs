use super::{loopback_config, TurnServer};
use myownmesh_core::config::TurnServer as Relay;
use myownmesh_core::transport::{
    classify_candidate_sdp, IceCandidateKind, Role, Transport, TransportEvent,
};
use std::time::Duration;

#[tokio::test]
async fn stream_turn_gathers_a_relay_without_advertising_a_tcp_mapping_as_udp() {
    let mut cfg = loopback_config();
    cfg.tcp_enabled = true;
    let server = TurnServer::start(&cfg).await.unwrap();
    let transport = Transport::new().unwrap();
    let relay = Relay {
        urls: vec![format!("turn:{}?transport=tcp", server.local_addr())],
        username: Some("alice".into()),
        credential: Some("s3cret".into()),
    };
    let (session, mut events) = transport
        .open_peer(Role::Offerer, &[], &[relay])
        .await
        .unwrap();
    session.create_offer().await.unwrap();
    let candidates = tokio::time::timeout(Duration::from_secs(10), async {
        let mut candidates = Vec::new();
        loop {
            match events.recv().await.expect("gather stopped") {
                TransportEvent::LocalIceCandidate(Some(c)) => {
                    candidates.push(classify_candidate_sdp(&c.candidate));
                }
                TransportEvent::LocalIceCandidate(None) => return candidates,
                _ => {}
            }
        }
    })
    .await
    .expect("TURN gather timed out");
    session.close().await.unwrap();
    server.stop().await.unwrap();
    assert!(
        candidates.contains(&IceCandidateKind::Relay),
        "{candidates:?}"
    );
    assert!(
        !candidates.contains(&IceCandidateKind::ServerReflexive),
        "{candidates:?}"
    );
}

#[tokio::test]
async fn ice_teardown_releases_the_udp_socket_without_waiting_for_retransmissions() {
    use std::sync::Arc;
    use tokio::net::UdpSocket;
    use turn::client::{Client, ClientConfig};
    use webrtc_util::Conn;

    let server = TurnServer::start(&loopback_config()).await.unwrap();
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let weak = Arc::downgrade(&socket);
    let client = Client::new(ClientConfig {
        stun_serv_addr: String::new(),
        turn_serv_addr: server.local_addr().to_string(),
        username: "alice".into(),
        password: "s3cret".into(),
        realm: "myownmesh".into(),
        software: String::new(),
        rto_in_ms: 0,
        conn: socket,
        vnet: None,
    })
    .await
    .unwrap();
    client.listen().await.unwrap();
    let relay = tokio::time::timeout(Duration::from_secs(4), client.allocate())
        .await
        .unwrap()
        .unwrap();
    // webrtc-ice closes the client (reader) before the allocation.
    client.close().await.unwrap();
    relay.close().await.unwrap();
    drop(relay);
    drop(client);
    tokio::time::timeout(Duration::from_secs(2), async {
        while weak.upgrade().is_some() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("a closed TURN allocation retained its UDP socket");
    server.stop().await.unwrap();
}
