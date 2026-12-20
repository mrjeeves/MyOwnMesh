//! One-sided Support pins over real WebRTC, with only the local signaling broker.
use std::sync::Arc;
use std::time::Duration;

use myownmesh_core::config::{NetworkConfig, SignalingConfig, TopologyMode};
use myownmesh_core::engine::{attach_local, spawn_network};
use myownmesh_core::engine::{
    connection::PeerStatus,
    state::{NetworkCmd, NetworkState},
};
use myownmesh_core::events::DropReason;
use myownmesh_core::identity::Identity;
use myownmesh_core::transport::Transport;
use myownmesh_core::NetworkKind;
use myownmesh_signaling::local::LocalBroker;

fn silent_network(id: &str) -> NetworkConfig {
    NetworkConfig {
        id: id.to_string(),
        network_id: "pinned-support".into(),
        label: id.to_string(),
        kind: NetworkKind::Silent,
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

async fn active_after(state: &NetworkState, peer: &str, old_epoch: Option<u64>) -> u64 {
    loop {
        if let Some(p) = state.peers.get(peer) {
            if Some(p.epoch) != old_epoch && p.state.read().status == PeerStatus::Active {
                return p.epoch;
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn support_pin_recovers_in_both_id_orders_without_another_user_dial() {
    let tmp = tempfile::tempdir().unwrap();
    std::env::set_var("MYOWNMESH_HOME", tmp.path());
    for pin_is_higher in [true, false] {
        let broker = LocalBroker::new();
        let transport = Transport::new().unwrap();
        let mut a = Arc::new(Identity::ephemeral());
        let mut b = Arc::new(Identity::ephemeral());
        if (a.public_id() > b.public_id()) != pin_is_higher {
            std::mem::swap(&mut a, &mut b);
        }
        let from = a.public_id().to_owned();
        let to = b.public_id().to_owned();
        let (support, driver_a) = spawn_network(silent_network("operator"), a, transport.clone())
            .await
            .unwrap();
        let (client, driver_b) = spawn_network(silent_network("client"), b, transport)
            .await
            .unwrap();
        attach_local(&support, &broker);
        attach_local(&client, &broker);
        tokio::time::timeout(Duration::from_secs(45), async {
            support
                .connect_peer_wait(&to, true)
                .await
                .expect("initial pinned dial");
            let (a_epoch, b_epoch) = tokio::join!(
                active_after(&support, &to, None),
                active_after(&client, &from, None)
            );
            assert!(support.is_sticky(&to));
            assert!(!client.is_sticky(&from));
            support
                .cmd_tx
                .send(NetworkCmd::DropPeer {
                    device_id: to.clone(),
                    reason: DropReason::IceFailed,
                })
                .unwrap();
            tokio::join!(
                active_after(&support, &to, Some(a_epoch)),
                active_after(&client, &from, Some(b_epoch))
            );
            assert_eq!(
                support.config.read().pinned_peers.as_slice(),
                std::slice::from_ref(&to)
            );
            assert!(!support.has_reconnect_intent(&to));
            let stats = support.traffic_snapshot().recovery;
            assert_eq!(stats.initial_offers, 1);
            assert_eq!(stats.recovery_offers, 1);
            assert_eq!(stats.activations, 2);
            assert_eq!(client.traffic_snapshot().recovery.recovery_offers, 0);
        })
        .await
        .unwrap_or_else(|_| {
            panic!("Support reconnect timed out (higher ID pinned: {pin_is_higher})")
        });
        support.cmd_tx.send(NetworkCmd::Shutdown).unwrap();
        client.cmd_tx.send(NetworkCmd::Shutdown).unwrap();
        driver_a.await.unwrap();
        driver_b.await.unwrap();
    }
}
