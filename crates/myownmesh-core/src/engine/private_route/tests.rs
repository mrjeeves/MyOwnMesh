use super::*;
use serde_json::json;

const NAME: &str = "__mom.private.v1/test";
fn pair(tag: &str) -> (Arc<NetworkState>, Arc<NetworkState>) {
    let a = crate::engine::build_test_state(tag);
    let b = crate::engine::build_test_state(tag);
    for (x, y) in [(&a, &b), (&b, &a)] {
        crate::roster::add_peer_in(&mut x.roster.write(), y.identity.public_id(), "test");
    }
    (a, b)
}

type Pending = oneshot::Receiver<Result<()>>;
fn queue(a: &NetworkState, b: &NetworkState, doc: &str) -> (Option<Packet>, Pending) {
    let (tx, rx) = oneshot::channel();
    let data = serde_json::to_vec(&(NAME, doc)).unwrap();
    (
        a.private_routes
            .lock()
            .start(a, b.identity.public_id(), data, tx)
            .unwrap(),
        rx,
    )
}

fn open(a: &NetworkState, b: &NetworkState, doc: &str) -> (Packet, Pending) {
    let (hello, rx) = queue(a, b, doc);
    let reply = b
        .private_routes
        .lock()
        .accept(b, a.identity.public_id(), &hello.unwrap())
        .unwrap()
        .unwrap();
    let data = a
        .private_routes
        .lock()
        .response(b.identity.public_id(), &reply)
        .unwrap()
        .unwrap();
    (data, rx)
}

#[tokio::test]
async fn private_delivery_round_trip_queue_reuse_and_bidirectional() {
    let (a, b) = pair("private-queue");
    let mut inbox = b.subscribe_channel(NAME);
    let mut reverse = a.subscribe_channel(NAME);
    let (data, mut receipt) = open(&a, &b, "hidden text");
    assert!(!data
        .decode()
        .unwrap()
        .windows(11)
        .any(|w| w == b"hidden text"));
    assert!(receipt.try_recv().is_err());
    let (second, r2) = queue(&a, &b, "next");
    assert!(second.is_none());
    let (opposite, back) = open(&b, &a, "reverse");
    let aid = a.identity.public_id();
    let bid = b.identity.public_id();
    let ack = b
        .private_routes
        .lock()
        .accept(&b, aid, &data)
        .unwrap()
        .unwrap();
    let next = a
        .private_routes
        .lock()
        .response(bid, &ack)
        .unwrap()
        .unwrap();
    assert_eq!(next.session, data.session);
    assert!(receipt.try_recv().unwrap().is_ok());
    let first = inbox.try_recv().unwrap();
    assert_eq!(first.from, aid);
    assert_eq!(first.payload, json!("hidden text"));
    let ack = a
        .private_routes
        .lock()
        .accept(&a, bid, &opposite)
        .unwrap()
        .unwrap();
    b.private_routes.lock().response(aid, &ack).unwrap();
    assert!(back.await.unwrap().is_ok());
    assert_eq!(reverse.try_recv().unwrap().payload, json!("reverse"));
    let ack = b
        .private_routes
        .lock()
        .accept(&b, aid, &next)
        .unwrap()
        .unwrap();
    a.private_routes.lock().response(bid, &ack).unwrap();
    assert!(r2.await.unwrap().is_ok());
    assert_eq!(inbox.try_recv().unwrap().payload, json!("next"));
    assert!(b.private_routes.lock().accept(&b, aid, &next).is_err());
    assert!(inbox.try_recv().is_err());
}

#[tokio::test]
async fn corruption_and_wrong_room_never_dispatch() {
    let (a, b) = pair("private-binding");
    let mut inbox = b.subscribe_channel(NAME);
    let (mut msg, _rx) = open(&a, &b, "hello");
    let mut bytes = msg.decode().unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    msg.bytes = BASE64.encode(&bytes);
    assert!(b
        .private_routes
        .lock()
        .accept(&b, a.identity.public_id(), &msg)
        .is_err());
    assert!(inbox.try_recv().is_err());
    let other = crate::engine::build_test_state("other-room");
    let (hello, _rx) = queue(&other, &b, "hello");
    assert!(b
        .private_routes
        .lock()
        .accept(&b, other.identity.public_id(), &hello.unwrap())
        .is_err());
}

#[tokio::test]
async fn old_destination_or_lost_flight_expires_and_next_send_renegotiates() {
    let (a, b) = pair("private-expired");
    let (old, mut receipt) = queue(&a, &b, "hello");
    let bid = b.identity.public_id();
    a.private_routes
        .lock()
        .outgoing
        .get_mut(bid)
        .unwrap()
        .endpoint
        .touched -= TIMEOUT;
    reap(&a);
    assert!(receipt.try_recv().unwrap().is_err());
    let (new, _rx) = open(&a, &b, "retry");
    assert_ne!(old.unwrap().session, new.session);
    crate::roster::remove_peer_in(&mut a.roster.write(), bid);
    reap(&a);
    assert!(a.private_routes.lock().outgoing.is_empty());
}

#[tokio::test]
async fn withdrawn_membership_and_plain_relay_never_enter_private_channel() {
    let (a, b) = pair("private-revoke");
    let mut inbox = b.subscribe_channel(NAME);
    let (msg, _rx) = open(&a, &b, "hello");
    let aid = a.identity.public_id();
    let fake = json!({"src":aid,"dst":b.identity.public_id(),"payload":{"__channel":NAME,"__body":"test","__ttl":1,"__id":1}});
    assert!(routing::on_relay_frame(&b, aid, &fake).await);
    crate::roster::remove_peer_in(&mut b.roster.write(), aid);
    receive(&b, aid, serde_json::to_value(msg).unwrap()).await;
    assert!(inbox.try_recv().is_err());
    reap(&b);
    assert!(b.private_routes.lock().incoming.is_empty());
    assert!(b.private_routes.lock().negotiating.is_empty());
}

#[tokio::test]
async fn a_delayed_open_cannot_replace_an_authenticated_stream() {
    let (a, b) = pair("private-handoff");
    let sender = a.identity.public_id();
    let (msg, _receipt) = open(&a, &b, "first");
    let mut receiver = b.private_routes.lock();
    let ack = receiver.accept(&b, sender, &msg).unwrap().unwrap();
    a.private_routes
        .lock()
        .response(b.identity.public_id(), &ack)
        .unwrap();
    let mut candidate = Endpoint::new(
        &a,
        b.identity.public_id(),
        msg.session.wrapping_add(1),
        true,
    )
    .unwrap();
    let request = Packet::new(
        candidate.session,
        Flight::Open,
        &candidate.tls.flush().unwrap().unwrap(),
    );
    assert!(receiver.accept(&b, sender, &request).unwrap().is_some());
    assert!(receiver.accept(&b, sender, &request).unwrap().is_none());
    let (next, _receipt) = queue(&a, &b, "second");
    assert!(receiver
        .accept(&b, sender, &next.unwrap())
        .unwrap()
        .is_some());
    assert_eq!(receiver.incoming[sender].session, msg.session);
}

#[tokio::test]
async fn a_response_from_another_endpoint_cannot_release_the_body() {
    let (a, b) = pair("private-wrong-recipient");
    let other = crate::engine::build_test_state("private-wrong-recipient");
    let (hello, _) = queue(&a, &b, "only b");
    let reply = other
        .private_routes
        .lock()
        .accept(&other, a.identity.public_id(), &hello.unwrap())
        .unwrap()
        .unwrap();
    assert!(a
        .private_routes
        .lock()
        .response(b.identity.public_id(), &reply)
        .is_err());
}

#[tokio::test]
async fn closed_routes_follow_the_signed_projection_even_with_a_saved_roster() {
    use crate::network_state::{NetworkKind, Role};
    let (a, b) = pair("private-closed");
    let peer = b.identity.public_id();
    {
        let mut s = a.governance_state.write();
        s.kind = NetworkKind::Closed;
        s.roles.insert(a.identity.public_id().into(), Role::Owner);
    }
    assert!(!eligible(&a, peer));
    a.governance_state
        .write()
        .roles
        .insert(peer.into(), Role::Limited);
    assert!(eligible(&a, peer));
    assert!(!a
        .governance_state
        .read()
        .access_for(peer)
        .inherits_fleet_access());
    let (_, mut result) = queue(&a, &b, "private reply");
    a.governance_state.write().roles.remove(peer);
    reap(&a);
    assert!(result.try_recv().unwrap().is_err());
    assert!(!eligible(&a, peer));
}

#[tokio::test]
async fn bounds_and_backpressure_fail_without_downgrade() {
    let (a, b) = pair("private-bounds");
    let mut pending = Vec::new();
    for _ in 0..MAX_QUEUE {
        pending.push(queue(&a, &b, "data").1);
    }
    assert!(queue(&a, &b, "busy").1.try_recv().unwrap().is_err());
    let (tx, mut rx) = oneshot::channel();
    send(
        &a,
        b.identity.public_id(),
        NAME,
        json!("x".repeat(MAX_BODY)),
        tx,
    )
    .await;
    assert!(rx.try_recv().unwrap().is_err());
    assert_eq!(
        super::super::broadcast_channel_frame(&a, NAME, Value::Null).await,
        0
    );
}
