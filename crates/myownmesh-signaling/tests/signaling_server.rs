//! Integration tests for the self-hosted signaling relay.
//!
//! Two levels of proof:
//!  1. Raw NIP-01 over the wire — a subscriber receives an event a
//!     publisher posts to the same room, plus `EOSE`.
//!  2. The headline feature — two real [`nostr`](myownmesh_signaling::nostr)
//!     drivers, pointed only at a self-hosted relay (no public Nostr),
//!     discover each other. This is the "use it in place of Nostr" claim
//!     under test.

use std::time::Duration;

use futures_util::{SinkExt, Stream, StreamExt};
use serde_json::{json, Value};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::{
    client::IntoClientRequest, http::HeaderValue, Error as WsError, Message,
};

use myownmesh_signaling::server::{Limits, SignalingServer};

/// Read frames until a text frame arrives (skipping pings/pongs),
/// failing the test on timeout or close.
async fn next_text(ws: &mut (impl Stream<Item = Result<Message, WsError>> + Unpin)) -> String {
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("ws read timed out")
            .expect("ws closed unexpectedly")
            .expect("ws error");
        if let Message::Text(t) = msg {
            return t;
        }
    }
}

fn parse(frame: &str) -> Vec<Value> {
    serde_json::from_str(frame).expect("relay frame is a JSON array")
}

/// Build a properly signed NIP-01 event JSON. The relay now verifies the id +
/// BIP-340 signature, so tests post real events (forged ones are rejected).
fn signed_event(kind: u16, room: &str, content: &str, created_at: u64) -> Value {
    use myownmesh_signaling::nostr::event::{make_event, NostrIdentity};
    let id = NostrIdentity::generate();
    let ev = make_event(
        &id,
        kind,
        vec![vec!["r".into(), room.into()]],
        content.into(),
        created_at,
    );
    serde_json::to_value(&ev).expect("event serializes")
}

async fn connect_forwarded(
    url: &str,
    client_ip: &'static str,
) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>> {
    let mut request = url.into_client_request().unwrap();
    request
        .headers_mut()
        .insert("x-forwarded-for", HeaderValue::from_static(client_ip));
    connect_async(request).await.unwrap().0
}

#[tokio::test]
async fn browser_venue_discovers_nearby_first_and_signs_public_routes_for_remote_peers() {
    use myownmesh_protocol::{event::NostrEvent, signaling::SignalingMessage::*, venue::Venue};
    use myownmesh_signaling::nostr::event::now_secs;
    let relay = SignalingServer::start("127.0.0.1", 0, Limits::default())
        .await
        .unwrap();
    let url = format!("ws://{}", relay.local_addr());
    let now = now_secs();
    let mut viewer = Venue::new("studio", "viewer".into());
    let mut web = connect_forwarded(&url, "203.0.113.42").await;
    let mut members = vec![];
    for (room, peer, ip) in [
        ("studio", "far", "198.51.100.2"),
        ("other", "hidden", "203.0.113.42"),
        ("studio", "near", "203.0.113.42"),
    ] {
        let venue = Venue::new(room, peer.into());
        let mut ws = connect_forwarded(&url, ip).await;
        let raw = venue
            .publish(
                None,
                Announce {
                    peer_id: peer.into(),
                    caps: vec![],
                },
                now,
            )
            .unwrap();
        ws.send(Message::Text(raw)).await.unwrap();
        assert_eq!(parse(&next_text(&mut ws).await)[2], true);
        members.push((venue, ws));
    }
    for sub in viewer.subscriptions(now, false) {
        web.send(Message::Text(sub)).await.unwrap();
    }
    for (peer, scope) in [("near", "nearby"), ("far", "remote")] {
        let frame = next_text(&mut web).await;
        assert_eq!(parse(&frame)[2]["mom_scope"], scope);
        assert!(!frame.contains("203.0.113.") && !frame.contains("198.51.100."));
        assert_eq!(viewer.receive(&frame, now).unwrap().from, peer);
    }
    for _ in 0..2 {
        assert_eq!(parse(&next_text(&mut web).await)[0], "EOSE");
    }

    let lan = "candidate:1 1 udp 20 192.168.7.8 5555 typ host";
    let candidate = || Candidate {
        peer_id: "viewer".into(),
        candidate: lan.into(),
        sdp_mid: None,
        sdp_mline_index: None,
        username_fragment: None,
    };
    assert!(viewer
        .publish(Some("far".into()), candidate(), now)
        .is_none());
    assert!(viewer
        .publish(Some("near".into()), candidate(), now)
        .is_some());
    // An unmodified Nostr relay supplies no hint. Preserve ordinary ICE.
    let legacy = Venue::new("studio", "viewer".into());
    assert!(legacy
        .publish(Some("far".into()), candidate(), now)
        .is_some());
    let public = "candidate:2 1 udp 10 192.0.2.6 6000 typ relay";
    for (peer, include_lan) in [("near", true), ("far", false)] {
        let raw = viewer
            .publish(
                Some(peer.into()),
                Offer {
                    peer_id: "viewer".into(),
                    offer_id: "same-offer".into(),
                    sdp: format!("v=0\r\na={lan}\r\na={public}\r\n"),
                },
                now,
            )
            .unwrap();
        assert_eq!(raw.contains(lan), include_lan);
        assert!(raw.contains(public));
        let ev: NostrEvent = serde_json::from_value(parse(&raw)[1].clone()).unwrap();
        assert!(ev.verify());
    }
    // Exercise live delivery (including an early/legacy private candidate).
    // The browser listens only for negotiation, with no local announcement.
    for (index, peer) in [(0, "far"), (2, "near")] {
        let (venue, socket) = &mut members[index];
        let raw = venue
            .publish(
                Some("viewer".into()),
                Candidate {
                    peer_id: peer.into(),
                    candidate: lan.into(),
                    sdp_mid: None,
                    sdp_mline_index: None,
                    username_fragment: None,
                },
                now,
            )
            .unwrap();
        let mut frame = parse(&raw);
        frame[1]["mom_scope"] = json!("remote");
        socket
            .send(Message::Text(json!(frame).to_string()))
            .await
            .unwrap();
        assert_eq!(parse(&next_text(socket).await)[2], true);
    }
    let raw = next_text(&mut web).await;
    assert_eq!(parse(&raw)[2]["mom_scope"], "nearby");
    assert_eq!(viewer.receive(&raw, now).unwrap().from, "near");
}

#[tokio::test]
async fn loopback_proxy_limit_counts_forwarded_clients_independently() {
    let limits = Limits {
        max_connections_per_ip: 1,
        ..Limits::default()
    };
    let server = SignalingServer::start("127.0.0.1", 0, limits)
        .await
        .unwrap();
    let url = format!("ws://127.0.0.1:{}", server.local_addr().port());

    let mut client_a = connect_forwarded(&url, "198.51.100.10").await;
    let mut client_b = connect_forwarded(&url, "198.51.100.11").await;
    for (client, sub) in [(&mut client_a, "a"), (&mut client_b, "b")] {
        client
            .send(Message::Text(json!(["REQ", sub, {}]).to_string()))
            .await
            .unwrap();
        let eose = parse(&next_text(client).await);
        assert_eq!(eose[0], "EOSE", "separate forwarded clients are admitted");
    }

    let mut second_a = connect_forwarded(&url, "198.51.100.10").await;
    let notice = parse(&next_text(&mut second_a).await);
    assert_eq!(notice[0], "NOTICE");
    assert_eq!(notice[1], "too many connections from your address");

    server.stop();
}

#[tokio::test]
async fn counts_accepted_publications_once_across_replay_fanout_and_departure() {
    use myownmesh_signaling::server::RelayEventCounts;
    let server = SignalingServer::start("127.0.0.1", 0, Limits::default())
        .await
        .unwrap();
    let url = format!("ws://127.0.0.1:{}", server.local_addr().port());
    let (mut publisher, _) = connect_async(&url).await.unwrap();
    let (mut watcher, _) = connect_async(&url).await.unwrap();
    let subscribe = json!(["REQ", "watch", {"#r":["room"]}]).to_string();
    watcher
        .send(Message::Text(subscribe.clone()))
        .await
        .unwrap();
    assert_eq!(parse(&next_text(&mut watcher).await)[0], "EOSE");
    for (kind, message) in [
        (1077, "announce"),
        (21077, "offer"),
        (21077, "answer"),
        (21077, "candidate"),
        (21077, "leave"),
        (21077, "future"),
        (1, "offer"),
    ] {
        let body = json!({"from":"peer","peer_id":"peer","kind":message}).to_string();
        let event = signed_event(kind, "room", &body, 100);
        publisher
            .send(Message::Text(json!(["EVENT", event]).to_string()))
            .await
            .unwrap();
        assert_eq!(parse(&next_text(&mut publisher).await)[2], true);
        assert_eq!(parse(&next_text(&mut watcher).await)[0], "EVENT");
    }
    let mut rejected = signed_event(21077, "room", "{}", 200);
    rejected["content"] = json!("changed");
    publisher
        .send(Message::Text(json!(["EVENT", rejected]).to_string()))
        .await
        .unwrap();
    assert_eq!(parse(&next_text(&mut publisher).await)[2], false);
    watcher.send(Message::Text(subscribe)).await.unwrap();
    // Both the presence and the generic kind 1 are stored and replayed.
    for _ in 0..2 {
        assert_eq!(parse(&next_text(&mut watcher).await)[0], "EVENT");
    }
    assert_eq!(parse(&next_text(&mut watcher).await)[0], "EOSE");
    publisher.close(None).await.unwrap();
    assert_eq!(parse(&next_text(&mut watcher).await)[0], "EVENT"); // synthetic leave
    let stats = server.stats();
    assert_eq!(stats.events_relayed, 7);
    assert_eq!(stats.offer_counts.unidentified, 1);
    assert_eq!(
        stats.event_counts,
        RelayEventCounts {
            announces: 1,
            offers: 1,
            answers: 1,
            candidates: 1,
            leaves: 1,
            other: 2,
        }
    );
}

#[tokio::test]
async fn repeated_offers_are_counted_and_still_delivered() {
    use myownmesh_signaling::nostr::event::{make_event, NostrIdentity};
    let server = SignalingServer::start("127.0.0.1", 0, Limits::default())
        .await
        .unwrap();
    let url = format!("ws://127.0.0.1:{}", server.local_addr().port());
    let (mut publisher, _) = connect_async(&url).await.unwrap();
    let (mut watcher, _) = connect_async(&url).await.unwrap();
    watcher
        .send(Message::Text(
            json!(["REQ", "s", {"#r":["room"]}]).to_string(),
        ))
        .await
        .unwrap();
    assert_eq!(parse(&next_text(&mut watcher).await)[0], "EOSE");
    let key = NostrIdentity::generate();
    for (time, sdp) in [(100, "initial"), (108, "with candidates")] {
        let body = json!({"kind":"offer","to":"b","offer_id":"same","sdp":sdp});
        let ev = make_event(
            &key,
            21077,
            vec![vec!["r".into(), "room".into()]],
            body.to_string(),
            time,
        );
        publisher
            .send(Message::Text(json!(["EVENT", ev]).to_string()))
            .await
            .unwrap();
        assert_eq!(parse(&next_text(&mut publisher).await)[2], true);
        assert_eq!(parse(&next_text(&mut watcher).await)[2]["id"], ev.id);
    }
    let stats = server.stats();
    assert_eq!(stats.event_counts.offers, 2);
    assert_eq!(stats.offer_counts.first_seen, 1);
    assert_eq!(stats.offer_counts.repeats, 1);
    assert_eq!(stats.offer_counts.unidentified, 0);
    server.stop();
}

#[tokio::test]
async fn relay_forwards_event_to_matching_subscriber() {
    let server = SignalingServer::start("127.0.0.1", 0, Limits::default())
        .await
        .unwrap();
    let url = format!("ws://127.0.0.1:{}", server.local_addr().port());

    let (mut sub, _) = connect_async(&url).await.unwrap();
    let (mut pubr, _) = connect_async(&url).await.unwrap();

    // Subscriber asks for room1 / kind 1077.
    sub.send(Message::Text(
        json!(["REQ", "sub1", {"kinds": [1077], "#r": ["room1"]}]).to_string(),
    ))
    .await
    .unwrap();

    // Nothing stored yet → immediate EOSE.
    let eose = parse(&next_text(&mut sub).await);
    assert_eq!(eose[0], "EOSE");
    assert_eq!(eose[1], "sub1");

    // Publisher posts a matching event.
    let event = signed_event(1077, "room1", "hello", 1000);
    pubr.send(Message::Text(json!(["EVENT", event]).to_string()))
        .await
        .unwrap();

    // Publisher gets an OK; subscriber gets the event.
    let ok = parse(&next_text(&mut pubr).await);
    assert_eq!(ok[0], "OK");
    assert_eq!(ok[2], true);

    let delivered = parse(&next_text(&mut sub).await);
    assert_eq!(delivered[0], "EVENT");
    assert_eq!(delivered[1], "sub1");
    assert_eq!(delivered[2]["content"], "hello");

    server.stop();
}

#[tokio::test]
async fn relay_replays_stored_presence_to_late_subscriber() {
    let server = SignalingServer::start("127.0.0.1", 0, Limits::default())
        .await
        .unwrap();
    let url = format!("ws://127.0.0.1:{}", server.local_addr().port());

    // Publisher posts presence BEFORE anyone subscribes.
    let (mut pubr, _) = connect_async(&url).await.unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let event = signed_event(1077, "roomX", "present", now);
    pubr.send(Message::Text(json!(["EVENT", event]).to_string()))
        .await
        .unwrap();
    let _ok = next_text(&mut pubr).await;

    // A subscriber joining afterwards still discovers the presence via
    // stored-event replay (kind 1077 is retained).
    let (mut sub, _) = connect_async(&url).await.unwrap();
    sub.send(Message::Text(
        json!(["REQ", "late", {"kinds": [1077], "#r": ["roomX"], "since": now - 60}]).to_string(),
    ))
    .await
    .unwrap();

    let replayed = parse(&next_text(&mut sub).await);
    assert_eq!(replayed[0], "EVENT");
    assert_eq!(replayed[2]["content"], "present");
    let eose = parse(&next_text(&mut sub).await);
    assert_eq!(eose[0], "EOSE");

    server.stop();
}

#[tokio::test]
async fn ephemeral_events_are_not_stored() {
    let server = SignalingServer::start("127.0.0.1", 0, Limits::default())
        .await
        .unwrap();
    let url = format!("ws://127.0.0.1:{}", server.local_addr().port());

    let (mut pubr, _) = connect_async(&url).await.unwrap();
    // Ephemeral kind 21077 (mesh negotiation) — forwarded live, never
    // retained for replay.
    let event = signed_event(21077, "roomE", "offer", 1000);
    pubr.send(Message::Text(json!(["EVENT", event]).to_string()))
        .await
        .unwrap();
    let _ok = next_text(&mut pubr).await;

    // A later subscriber sees only EOSE — the ephemeral event wasn't
    // stored, so there's nothing to replay.
    let (mut sub, _) = connect_async(&url).await.unwrap();
    sub.send(Message::Text(
        json!(["REQ", "s", {"kinds": [21077], "#r": ["roomE"]}]).to_string(),
    ))
    .await
    .unwrap();
    let first = parse(&next_text(&mut sub).await);
    assert_eq!(first[0], "EOSE", "ephemeral event must not be replayed");

    server.stop();
}

// The headline test: two real Nostr drivers, pointed ONLY at a
// self-hosted relay, discover each other — proving the relay works "in
// place of Nostr" with zero driver changes.
#[tokio::test]
async fn two_drivers_discover_via_self_hosted_relay() {
    use myownmesh_signaling::nostr::driver::{
        start, NostrDriverConfig, NostrInbound, NostrOutbound,
    };
    use tokio::sync::mpsc;

    let server = SignalingServer::start("127.0.0.1", 0, Limits::default())
        .await
        .unwrap();
    let url = format!("ws://127.0.0.1:{}", server.local_addr().port());

    let mk = |device: &str| NostrDriverConfig {
        app_id: "myownmesh-test".into(),
        network_id: "isolated-net".into(),
        device_id: device.into(),
        servers: vec![url.clone()],
        denylist: vec![],
        redundancy: 1,
        // No public fallback in tests — keep the driver strictly on the
        // local test relay so it never reaches for real public relays.
        public_fallback: false,
        announce: true,
    };

    // Keep the outbound senders and driver handles bound for the whole
    // test — dropping either tears the driver down.
    let (out_tx_a, out_rx_a) = mpsc::unbounded_channel::<NostrOutbound>();
    let (in_tx_a, _in_rx_a) = mpsc::unbounded_channel::<NostrInbound>();
    let _driver_a = start(mk("device-aaa"), out_rx_a, in_tx_a);

    let (out_tx_b, out_rx_b) = mpsc::unbounded_channel::<NostrOutbound>();
    let (in_tx_b, mut in_rx_b) = mpsc::unbounded_channel::<NostrInbound>();
    let _driver_b = start(mk("device-bbb"), out_rx_b, in_tx_b);

    // Drivers auto-announce on start; B should learn about A through the
    // self-hosted relay (live forward or stored replay).
    let found = tokio::time::timeout(Duration::from_secs(20), async {
        while let Some(ev) = in_rx_b.recv().await {
            if let NostrInbound::PeerAnnounced { device_id } = ev {
                if device_id == "device-aaa" {
                    return true;
                }
            }
        }
        false
    })
    .await
    .expect("timed out before discovering peer via self-hosted relay");
    assert!(found, "driver B never saw driver A's announce");

    // Hold the senders/handles until here.
    drop(out_tx_a);
    drop(out_tx_b);
    server.stop();
}

// End-to-end: a driver that makes a *deliberate* exit announces its own
// `leave`, and a peer surfaces it as `NostrInbound::PeerLeft` — no
// intelligent relay required. This is the path that makes the app's
// "reconnect" (leave-then-rejoin) come back promptly on the default public
// relays, which never synthesise a leave for us.
#[tokio::test]
async fn driver_self_announced_leave_reaches_peer() {
    use myownmesh_signaling::nostr::driver::{
        start, NostrDriverConfig, NostrInbound, NostrOutbound,
    };
    use tokio::sync::mpsc;

    let server = SignalingServer::start("127.0.0.1", 0, Limits::default())
        .await
        .unwrap();
    let url = format!("ws://127.0.0.1:{}", server.local_addr().port());

    let mk = |device: &str| NostrDriverConfig {
        app_id: "myownmesh-test".into(),
        network_id: "self-leave-net".into(),
        device_id: device.into(),
        servers: vec![url.clone()],
        denylist: vec![],
        redundancy: 1,
        public_fallback: false,
        announce: true,
    };

    let (out_tx_a, out_rx_a) = mpsc::unbounded_channel::<NostrOutbound>();
    let (in_tx_a, _in_rx_a) = mpsc::unbounded_channel::<NostrInbound>();
    let _driver_a = start(mk("device-aaa"), out_rx_a, in_tx_a);

    let (out_tx_b, out_rx_b) = mpsc::unbounded_channel::<NostrOutbound>();
    let (in_tx_b, mut in_rx_b) = mpsc::unbounded_channel::<NostrInbound>();
    let _driver_b = start(mk("device-bbb"), out_rx_b, in_tx_b);

    // B discovers A first.
    tokio::time::timeout(Duration::from_secs(20), async {
        while let Some(ev) = in_rx_b.recv().await {
            if matches!(ev, NostrInbound::PeerAnnounced { device_id } if device_id == "device-aaa")
            {
                return;
            }
        }
        panic!("B never discovered A");
    })
    .await
    .expect("discovery timed out");

    // A announces a graceful departure while still connected. The driver
    // stays alive (we don't drop it) — the leave rides the relay like any
    // other publish, and B surfaces it as PeerLeft.
    out_tx_a
        .send(NostrOutbound::Leave)
        .expect("queue A's leave");

    let saw_leave = tokio::time::timeout(Duration::from_secs(20), async {
        while let Some(ev) = in_rx_b.recv().await {
            if matches!(ev, NostrInbound::PeerLeft { device_id } if device_id == "device-aaa") {
                return true;
            }
        }
        false
    })
    .await
    .expect("timed out waiting for self-announced PeerLeft");
    assert!(saw_leave, "B never saw A's self-announced leave");

    drop(out_tx_a);
    drop(out_tx_b);
    server.stop();
}

// Intelligent-relay behaviour: when a member's socket drops, the relay
// emits a `leave` to the room so others tear down promptly.
#[tokio::test]
async fn relay_emits_leave_when_member_disconnects() {
    let server = SignalingServer::start("127.0.0.1", 0, Limits::default())
        .await
        .unwrap();
    let url = format!("ws://127.0.0.1:{}", server.local_addr().port());

    // Subscriber watches the room for presence + departures.
    let (mut sub, _) = connect_async(&url).await.unwrap();
    sub.send(Message::Text(
        json!(["REQ", "s", {"kinds": [1077, 21077], "#r": ["leaveroom"]}]).to_string(),
    ))
    .await
    .unwrap();
    assert_eq!(parse(&next_text(&mut sub).await)[0], "EOSE");

    // A member announces with a real mesh envelope, so the relay tracks
    // its presence against this connection.
    let (mut member, _) = connect_async(&url).await.unwrap();
    let envelope = json!({ "from": "devA", "kind": "announce", "peer_id": "devA" }).to_string();
    let announce = signed_event(1077, "leaveroom", &envelope, 1000);
    member
        .send(Message::Text(json!(["EVENT", announce]).to_string()))
        .await
        .unwrap();
    // Drain the member's OK so we know the relay has recorded presence.
    assert_eq!(parse(&next_text(&mut member).await)[0], "OK");
    // Subscriber sees the announce.
    assert_eq!(parse(&next_text(&mut sub).await)[0], "EVENT");

    // Member drops — the relay should synthesize a leave to the room.
    drop(member);

    let leave = parse(&next_text(&mut sub).await);
    assert_eq!(leave[0], "EVENT");
    let content: Value =
        serde_json::from_str(leave[2]["content"].as_str().expect("content is a string")).unwrap();
    assert_eq!(content["kind"], "leave");
    assert_eq!(content["peer_id"], "devA");

    server.stop();
}

// End-to-end: a driver learns a peer left soon after the relay sees the
// peer's socket drop. Proves the smart-relay departure path lights up
// `NostrInbound::PeerLeft` through the real driver, staying plain NIP-01.
//
// This relies on a *dropped* driver closing its relay socket promptly.
// The driver's read loop now wakes every `RELAY_CANCEL_POLL_MS` (≈250 ms)
// to re-check its cancel flag and sends a clean Close on teardown, so the
// socket closes within a fraction of a second of the handle dropping —
// well inside this test's window on every platform. (Before that fix the
// loop could stay parked in `read.next()` on an idle socket, which made
// this flaky on the macOS / Windows CI runners.)
#[tokio::test]
async fn driver_gets_peer_left_when_peer_disconnects() {
    use myownmesh_signaling::nostr::driver::{
        start, NostrDriverConfig, NostrInbound, NostrOutbound,
    };
    use tokio::sync::mpsc;

    let server = SignalingServer::start("127.0.0.1", 0, Limits::default())
        .await
        .unwrap();
    let url = format!("ws://127.0.0.1:{}", server.local_addr().port());

    let mk = |device: &str| NostrDriverConfig {
        app_id: "myownmesh-test".into(),
        network_id: "leave-net".into(),
        device_id: device.into(),
        servers: vec![url.clone()],
        denylist: vec![],
        redundancy: 1,
        public_fallback: false,
        announce: true,
    };

    let (out_tx_a, out_rx_a) = mpsc::unbounded_channel::<NostrOutbound>();
    let (in_tx_a, _in_rx_a) = mpsc::unbounded_channel::<NostrInbound>();
    let driver_a = start(mk("device-aaa"), out_rx_a, in_tx_a);

    let (out_tx_b, out_rx_b) = mpsc::unbounded_channel::<NostrOutbound>();
    let (in_tx_b, mut in_rx_b) = mpsc::unbounded_channel::<NostrInbound>();
    let _driver_b = start(mk("device-bbb"), out_rx_b, in_tx_b);

    // First B discovers A.
    tokio::time::timeout(Duration::from_secs(20), async {
        while let Some(ev) = in_rx_b.recv().await {
            if matches!(ev, NostrInbound::PeerAnnounced { device_id } if device_id == "device-aaa")
            {
                return;
            }
        }
        panic!("B never discovered A");
    })
    .await
    .expect("discovery timed out");

    // Now A leaves. Dropping the handle + outbound sender closes A's
    // relay socket; the relay emits a leave; B's driver surfaces PeerLeft.
    drop(driver_a);
    drop(out_tx_a);

    let saw_leave = tokio::time::timeout(Duration::from_secs(20), async {
        while let Some(ev) = in_rx_b.recv().await {
            if matches!(ev, NostrInbound::PeerLeft { device_id } if device_id == "device-aaa") {
                return true;
            }
        }
        false
    })
    .await
    .expect("timed out waiting for PeerLeft");
    assert!(saw_leave, "B never saw A's departure");

    drop(out_tx_b);
    server.stop();
}

// Real WebSockets, signed traffic, independent device identities, two meshes.
// A scoped departure must not tear down the other room or leak presence.
#[tokio::test]
async fn multiplexed_rooms_depart_and_rejoin_independently() {
    use myownmesh_signaling::nostr::driver::{
        start, NostrDriverConfig, NostrInbound, NostrOutbound,
    };
    use tokio::sync::mpsc;
    let server = SignalingServer::start("127.0.0.1", 0, Limits::default())
        .await
        .unwrap();
    let open = |network: &str, device: &str| {
        let (to, rx) = mpsc::unbounded_channel::<NostrOutbound>();
        let (tx, from) = mpsc::unbounded_channel::<NostrInbound>();
        let handle = start(
            NostrDriverConfig {
                app_id: "pool-test".into(),
                network_id: network.into(),
                device_id: device.into(),
                servers: vec![format!("ws://{}", server.local_addr())],
                denylist: vec![],
                redundancy: 1,
                public_fallback: false,
                announce: true,
            },
            rx,
            tx,
        );
        (handle, to, from)
    };
    let a = open("first", "common");
    let b = open("second", "common");
    let mut observer = open("first", "watcher");
    let mut other = open("second", "different");
    tokio::time::timeout(Duration::from_secs(10), async {
        for stream in [&mut observer.2, &mut other.2] {
            loop {
                if let NostrInbound::PeerAnnounced { device_id } = stream.recv().await.unwrap() {
                    assert_eq!(device_id, "common");
                    break;
                }
            }
        }
        assert_eq!(server.stats().connections, 3);
        assert_eq!(server.stats().rooms, 2);
        drop(a);
        loop {
            if let NostrInbound::PeerLeft { device_id } = observer.2.recv().await.unwrap() {
                assert_eq!(device_id, "common");
                break;
            }
        }
        assert_eq!(server.stats().connections, 3);
        assert_eq!(server.stats().connections_total, 3);
        let _a = open("first", "common");
        loop {
            if let NostrInbound::PeerAnnounced { device_id } = observer.2.recv().await.unwrap() {
                assert_eq!(device_id, "common");
                break;
            }
        }
        assert_eq!(server.stats().connections_total, 3);
        drop(b);
        loop {
            if let NostrInbound::PeerLeft { device_id } = other.2.recv().await.unwrap() {
                assert_eq!(device_id, "common");
                break;
            }
        }
        assert_eq!(server.stats().connections, 3);
    })
    .await
    .expect("shared connection lifecycle");
}

#[tokio::test]
async fn legacy_relay_without_scoped_close_keeps_one_socket_per_room() {
    use myownmesh_signaling::nostr::driver::{start, NostrDriverConfig};
    use tokio::sync::mpsc;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut handles = Vec::new();
    for room in ["one", "two"] {
        let (to, rx) = mpsc::unbounded_channel();
        let (tx, from) = mpsc::unbounded_channel();
        handles.push((
            start(
                NostrDriverConfig {
                    app_id: "legacy".into(),
                    network_id: room.into(),
                    device_id: "one-device".into(),
                    servers: vec![format!("ws://{addr}")],
                    denylist: vec![],
                    redundancy: 1,
                    public_fallback: false,
                    announce: true,
                },
                rx,
                tx,
            ),
            to,
            from,
        ));
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut sockets = vec![];
        for _ in 0..2 {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let req = parse(ws.next().await.unwrap().unwrap().to_text().unwrap());
            assert_eq!(req[0], "REQ");
            ws.send(Message::Text(json!(["EOSE", req[1]]).to_string()))
                .await
                .unwrap();
            sockets.push(ws);
        }
        for (h, _, _) in &handles {
            let mut signal = h.connected_signal().subscribe();
            signal.wait_for(|g| *g > 0).await.unwrap();
        }
    })
    .await
    .expect("an older NIP-01 relay remains usable");
}
