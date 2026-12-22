//! End-to-end engine integration test: two peers handshake
//! through an in-process LocalBroker, exchange a channel
//! message, and shut down cleanly.

use std::sync::Arc;
use std::time::Duration;

use myownmesh_core::config::{NetworkConfig, SignalingConfig, TopologyMode};
use myownmesh_core::engine::{attach_local, spawn_network};
use myownmesh_core::identity::Identity;
use myownmesh_core::transport::Transport;
use myownmesh_core::{Channel, DataProtection, MeshEvent, PeerEvent};
use myownmesh_signaling::local::LocalBroker;
use tokio::time::Instant;

fn fresh_network(id: &str) -> NetworkConfig {
    NetworkConfig {
        id: id.to_string(),
        network_id: format!("two-peer-test-{id}"),
        label: id.to_string(),
        kind: Default::default(),
        topology: TopologyMode::FullMesh,
        signaling: SignalingConfig::default(),
        stun_servers: Vec::new(),
        turn_servers: Vec::new(),
        roster_path: None,
        pinned_peers: Vec::new(),
        auto_approve: true,
        require_hybrid: false,
    }
}

#[tokio::test]
async fn two_peers_handshake_and_exchange_channel_message() {
    // Each test gets its own MYOWNMESH_HOME so the roster /
    // identity anchor never collides with another test or with a
    // developer's real config.
    let tmp = tempfile::tempdir().expect("tempdir");
    // SAFETY: tests run with single-threaded MYOWNMESH_HOME
    // mutation, but this is set process-wide. Different tests
    // should not run in parallel against the same env var.
    std::env::set_var("MYOWNMESH_HOME", tmp.path());

    // Same wire-level network id, same broker — but two distinct
    // identities and two engines.
    let broker = LocalBroker::new();
    let transport = Transport::new().expect("transport");

    let alice_id = Arc::new(Identity::ephemeral());
    let bob_id = Arc::new(Identity::ephemeral());

    let mut alice_cfg = fresh_network("alice");
    let mut bob_cfg = fresh_network("bob");
    // Both peers join the same wire-level network.
    alice_cfg.network_id = "two-peer-handshake".into();
    alice_cfg.require_hybrid = true;
    bob_cfg.network_id = "two-peer-handshake".into();

    let (alice_state, _alice_driver) =
        spawn_network(alice_cfg, alice_id.clone(), transport.clone())
            .await
            .expect("alice engine");
    let (bob_state, _bob_driver) = spawn_network(bob_cfg, bob_id.clone(), transport.clone())
        .await
        .expect("bob engine");

    let mut alice_events = alice_state.events_tx.subscribe();
    let mut bob_events = bob_state.events_tx.subscribe();

    attach_local(&alice_state, &broker);
    attach_local(&bob_state, &broker);

    // Wait until both peers see PeerApproved for each other.
    wait_for_approval(&mut alice_events, bob_id.public_id()).await;
    wait_for_approval(&mut bob_events, alice_id.public_id()).await;
    assert_eq!(
        alice_state
            .peer_info(bob_id.public_id())
            .unwrap()
            .data_protection,
        Some(DataProtection::HybridTls),
    );
    assert_eq!(
        bob_state
            .peer_info(alice_id.public_id())
            .unwrap()
            .data_protection,
        Some(DataProtection::HybridTls),
    );

    // Type-safe channel send.
    let alice_chan: Channel<String> = Channel::new("greetings".into(), alice_state.clone());
    let bob_chan: Channel<String> = Channel::new("greetings".into(), bob_state.clone());
    let mut bob_sub = bob_chan.subscribe();

    alice_chan
        .send_to(bob_id.public_id(), &"hello from alice".to_string())
        .await
        .expect("alice send");

    let deadline = Instant::now() + Duration::from_secs(10);
    let msg = loop {
        if Instant::now() > deadline {
            panic!("bob did not receive the channel message");
        }
        if let Ok(Some(Ok(msg))) =
            tokio::time::timeout(Duration::from_millis(100), bob_sub.recv()).await
        {
            break msg;
        }
    };
    assert_eq!(msg.from, alice_id.public_id());
    assert_eq!(msg.body, "hello from alice");

    // File metadata, arbitrary binary bytes and EOF use the same stream in
    // both directions. A typed subscriber still sees the legacy JSON body.
    let a = Channel::<serde_json::Value>::new("bulk".into(), alice_state.clone());
    let b = Channel::<serde_json::Value>::new("bulk".into(), bob_state.clone());
    for (tx, rx, id) in [(&a, &b, bob_id.public_id()), (&b, &a, alice_id.public_id())] {
        let mut raw = rx.subscribe();
        let mut typed = rx.subscribe();
        let data: Vec<u8> = (0..=255).cycle().take(40 * 1024).collect();
        tx.send_to(id, &serde_json::json!({"seq":0})).await.unwrap();
        tx.send_bytes(id, serde_json::json!({"seq":1,"data":""}), data.clone())
            .await
            .unwrap();
        tx.send_to(id, &serde_json::json!({"seq":2})).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            for i in 0..3 {
                let msg = raw.recv_raw().await.unwrap();
                let legacy = typed.recv().await.unwrap().unwrap();
                assert_eq!(msg.payload["seq"], i);
                assert_eq!(legacy.body["seq"], i);
                if i == 1 {
                    assert_eq!(msg.data.unwrap().as_slice(), data);
                    assert_eq!(legacy.body["data"], data_encoding::BASE64.encode(&data));
                } else {
                    assert!(msg.data.is_none());
                }
            }
        })
        .await
        .unwrap();
    }

    // Exercise the SCTP limit on the real ordered channel. A legal mesh
    // frame can span many RTC messages, including the length and TLS overhead.
    for bytes in [40 * 1024, 65_535, 65_536, 256 * 1024] {
        let payload = "a".repeat(bytes);
        alice_chan
            .send_to(bob_id.public_id(), &payload)
            .await
            .unwrap();
        let received = tokio::time::timeout(Duration::from_secs(10), bob_sub.recv())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(received.body.len(), payload.len());
        assert!(received.body == payload);
    }

    let oversized = "x".repeat(16 * 1024 * 1024);
    assert!(alice_chan
        .send_to(bob_id.public_id(), &oversized)
        .await
        .is_err());
    assert!(alice_chan
        .send_to_acked(bob_id.public_id(), &oversized, None)
        .await
        .is_err());
    alice_chan
        .send_to_acked(bob_id.public_id(), &"still open".into(), None)
        .await
        .unwrap();
    let after = tokio::time::timeout(Duration::from_secs(5), bob_sub.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(after.body, "still open");

    // Reverse direction.
    let mut alice_sub = alice_chan.subscribe();
    bob_chan
        .send_to(alice_id.public_id(), &"hi back".to_string())
        .await
        .expect("bob send");
    let deadline = Instant::now() + Duration::from_secs(10);
    let msg = loop {
        if Instant::now() > deadline {
            panic!("alice did not receive the reply");
        }
        if let Ok(Some(Ok(msg))) =
            tokio::time::timeout(Duration::from_millis(100), alice_sub.recv()).await
        {
            break msg;
        }
    };
    assert_eq!(msg.from, bob_id.public_id());
    assert_eq!(msg.body, "hi back");
}

async fn wait_for_approval(rx: &mut tokio::sync::broadcast::Receiver<MeshEvent>, peer_id: &str) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if Instant::now() > deadline {
            panic!("never saw PeerApproved for {peer_id}");
        }
        let next = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await;
        match next {
            Ok(Ok(MeshEvent::Peer(PeerEvent::Approved { device_id, .. })))
                if device_id == peer_id =>
            {
                return;
            }
            _ => continue,
        }
    }
}
