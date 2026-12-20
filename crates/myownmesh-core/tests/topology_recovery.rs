//! Local WebRTC test for a lost hub and its return. Run explicitly because
//! this exercises the real channel watchdog and healthy-path hold time.

use myownmesh_core::config::{NetworkConfig, SignalingConfig, TopologyMode};
use myownmesh_core::engine::state::NetworkState;
use myownmesh_core::engine::{attach_local, spawn_network};
use myownmesh_core::identity::Identity;
use myownmesh_core::transport::Transport;
use myownmesh_signaling::local::LocalBroker;
use std::sync::Arc;
use std::time::Duration;

fn connected(s: &NetworkState, id: &str) -> bool {
    s.peers
        .get(id)
        .is_some_and(|p| p.state.read().is_admitted())
}

async fn until(check: impl Fn() -> bool, seconds: u64, step: &str) {
    tokio::time::timeout(Duration::from_secs(seconds), async {
        while !check() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{step} timed out"));
}

async fn deliver(from: &NetworkState, to: &NetworkState, dst: &str, value: &str) {
    let mut received = to.subscribe_channel("recovery");
    let data = serde_json::json!({"value": value});
    from.send_channel_frame(dst, "recovery", data.clone())
        .await
        .unwrap();
    let frame = tokio::time::timeout(Duration::from_secs(5), received.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(frame.payload, data);
}

fn cfg(id: &str, network: &str, shape: &TopologyMode) -> NetworkConfig {
    NetworkConfig {
        id: id.into(),
        network_id: network.into(),
        label: id.into(),
        kind: Default::default(),
        topology: shape.clone(),
        signaling: SignalingConfig::default(),
        stun_servers: Vec::new(),
        turn_servers: Vec::new(),
        roster_path: None,
        pinned_peers: Vec::new(),
        auto_approve: true,
        require_hybrid: false,
    }
}

fn shared_home() {
    static HOME: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
    HOME.get_or_init(|| {
        let home = tempfile::tempdir().unwrap();
        std::env::set_var("MYOWNMESH_HOME", home.path());
        home
    });
}

#[tokio::test]
#[ignore = "real WebRTC and 30-second recovery timeout"]
async fn direct_during_outage_then_route_through_returning_hub() {
    shared_home();
    let broker = LocalBroker::new();
    let transport = Transport::new().unwrap();
    let a = Arc::new(Identity::ephemeral());
    let b = Arc::new(Identity::ephemeral());
    let hub = Arc::new(Identity::ephemeral());
    let shape = TopologyMode::Hubs {
        hubs: vec![hub.public_id().to_string()],
        spoke_redundancy: Some(1),
    };
    let cfg = |id: &str| cfg(id, "recovery-test", &shape);
    let (left, _l) = spawn_network(cfg("left"), a.clone(), transport.clone())
        .await
        .unwrap();
    let (right, _r) = spawn_network(cfg("right"), b.clone(), transport.clone())
        .await
        .unwrap();
    attach_local(&left, &broker);
    attach_local(&right, &broker);
    until(
        || left.peers.contains_key(b.public_id()) && right.peers.contains_key(a.public_id()),
        15,
        "sighting",
    )
    .await;
    assert!(!connected(&left, b.public_id()));
    until(
        || connected(&left, b.public_id()) && connected(&right, a.public_id()),
        65,
        "direct recovery",
    )
    .await;
    deliver(&left, &right, b.public_id(), "direct").await;
    let (center, _c) = spawn_network(cfg("center"), hub.clone(), transport)
        .await
        .unwrap();
    attach_local(&center, &broker);
    until(
        || connected(&center, b.public_id()) && connected(&center, a.public_id()),
        35,
        "hub admission",
    )
    .await;
    until(
        || !connected(&left, b.public_id()) && !connected(&right, a.public_id()),
        35,
        "pruning",
    )
    .await;
    assert_eq!(*left.topology.read(), shape);
    assert_eq!(*right.topology.read(), shape);
    deliver(&right, &left, a.public_id(), "via hub").await;
}

#[tokio::test]
#[ignore = "real WebRTC with five peers"]
async fn five_member_ring_routes_in_both_directions_after_pruning() {
    shared_home();
    let broker = LocalBroker::new();
    let transport = Transport::new().unwrap();
    let mut peers = Vec::new();
    for i in 0..5 {
        let identity = Arc::new(Identity::ephemeral());
        let name = format!("ring-{i}");
        let shape = TopologyMode::Ring {
            n_preferred: Some(2),
        };
        let (state, driver) = spawn_network(
            cfg(&name, "ring-routing-test", &shape),
            identity.clone(),
            transport.clone(),
        )
        .await
        .unwrap();
        attach_local(&state, &broker);
        peers.push((identity.public_id().to_string(), state, driver));
    }
    peers.sort_by(|a, b| a.0.cmp(&b.0));
    until(
        || {
            peers.iter().enumerate().all(|(i, (_, state, _))| {
                peers.iter().enumerate().all(|(j, (id, _, _))| {
                    i == j || connected(state, id) == (i.abs_diff(j) == 1 || i.abs_diff(j) == 4)
                })
            })
        },
        60,
        "ring formation",
    )
    .await;
    for (i, (_, from, _)) in peers.iter().enumerate() {
        for (j, (id, to, _)) in peers.iter().enumerate() {
            if i != j {
                deliver(from, to, id, &format!("{i} to {j}")).await;
            }
        }
    }
}
