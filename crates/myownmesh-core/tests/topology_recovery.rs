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
#[ignore = "real WebRTC on a hosted runner"]
async fn private_channels_cross_a_hub_without_entering_its_app() {
    use myownmesh_core::channels::Channel;
    shared_home();
    let broker = LocalBroker::new();
    let transport = Transport::new().unwrap();
    let ids: Vec<_> = (0..3).map(|_| Arc::new(Identity::ephemeral())).collect();
    let hub = ids[0].public_id();
    let a = ids[1].public_id();
    let b = ids[2].public_id();
    let shape = TopologyMode::Hubs {
        hubs: vec![hub.into()],
        spoke_redundancy: Some(1),
    };
    let mut nodes = Vec::new();
    for (index, id) in ids.iter().enumerate() {
        let (s, driver) = spawn_network(
            cfg(&format!("private-{index}"), "private-routing-test", &shape),
            id.clone(),
            transport.clone(),
        )
        .await
        .unwrap();
        for other in &ids {
            if other.public_id() != id.public_id() {
                myownmesh_core::roster::add_peer_in(
                    &mut s.roster.write(),
                    other.public_id(),
                    "peer",
                );
            }
        }
        attach_local(&s, &broker);
        nodes.push((s, driver));
    }
    let center = &nodes[0].0;
    let left = &nodes[1].0;
    let right = &nodes[2].0;
    until(
        || {
            connected(center, a)
                && connected(center, b)
                && connected(left, hub)
                && connected(right, hub)
                && !connected(left, b)
                && !connected(right, a)
        },
        40,
        "hub only",
    )
    .await;
    let source = Channel::<String>::private("notes", left.clone());
    let target = Channel::<String>::private("notes", right.clone());
    let mut snoop = center.subscribe_channel(source.name());
    let mut inbound = right.subscribe_channel(target.name());
    let mut back = left.subscribe_channel(source.name());
    let mut plain = right.subscribe_channel("notes");
    tokio::time::timeout(Duration::from_secs(20), async {
        for message in ["first", "reuse"] {
            let body = message.to_owned();
            let (fwd, rev) = tokio::join!(source.send_to(b, &body), target.send_to(a, &body));
            fwd.unwrap();
            rev.unwrap();
            let one = inbound.recv().await.unwrap();
            let two = back.recv().await.unwrap();
            assert_eq!(
                (one.from.as_str(), one.payload),
                (a, serde_json::json!(message))
            );
            assert_eq!(
                (two.from.as_str(), two.payload),
                (b, serde_json::json!(message))
            );
        }
    })
    .await
    .expect("private round trip");
    assert!(!connected(left, b) && !connected(right, a));
    assert!(snoop.try_recv().is_err());
    assert!(plain.try_recv().is_err());
    assert!(source.broadcast(&String::new()).await.is_err());
    deliver(left, right, b, "compatible ordinary channel").await;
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
