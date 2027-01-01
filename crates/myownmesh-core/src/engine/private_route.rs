//! Directed endpoint TLS over ordinary routed envelopes. Each direction has its
//! own bounded stream, so simultaneous first sends need no leader election.
//! Only the outer routing header and the flight type are visible in transit.
//! The driver never waits on a peer. Its existing reliable ticker reaps failed
//! exchanges, and a subsequent send negotiates fresh keys.

use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
    time::{Duration, Instant},
};

use data_encoding::BASE64;
use myownmesh_protocol::hybrid::{HybridChannel, PREFIX as TLS_PREFIX};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::oneshot;

use super::{routing, scheduler::HANDSHAKE_TIMEOUT_MS, state::NetworkState};
use crate::error::{Error, Result};

pub(crate) const PREFIX: &str = "__mom.private.v1/";
#[cfg(test)]
mod tests;

pub(super) const WIRE: &str = "__mom.route-tls.v1";
pub(super) type Reply = oneshot::Sender<Result<()>>;
// Leave room for base64, handshake completion and routing metadata even
// when an intermediate peer uses classical SCTP framing.
const MAX_BODY: usize = 40 * 1024;
const MAX_WIRE: usize = 46 * 1024;
const MAX_PEERS: usize = 32;
const MAX_QUEUE: usize = 8;
const TIMEOUT: Duration = Duration::from_millis(HANDSHAKE_TIMEOUT_MS);
const IDLE: Duration = Duration::from_secs(300);

pub(crate) fn is_private(channel: &str) -> bool {
    channel.starts_with(PREFIX)
}

fn denied(msg: &str) -> Error {
    Error::Network(format!("private route: {msg}"))
}

fn eligible(state: &NetworkState, peer: &str) -> bool {
    if peer == state.identity.public_id() {
        return false;
    }
    let gov = state.governance_state.read();
    if gov.kind == crate::network_state::NetworkKind::Closed {
        return gov.access_for(peer).is_member()
            && gov.access_for(state.identity.public_id()).is_member();
    }
    drop(gov);
    state.is_rostered(peer)
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Debug)]
#[serde(rename_all = "snake_case")]
enum Flight {
    Open,
    Data,
    Response,
}

#[derive(Serialize, Deserialize, Debug)]
struct Packet {
    session: u64,
    flight: Flight,
    bytes: String,
}

impl Packet {
    fn new(session: u64, flight: Flight, wire: &[u8]) -> Self {
        Self {
            session,
            flight,
            bytes: BASE64.encode(&wire[TLS_PREFIX.len()..]),
        }
    }
    fn decode(&self) -> Result<Vec<u8>> {
        if self.bytes.len() > BASE64.encode_len(MAX_WIRE) {
            return Err(denied("flight too large"));
        }
        BASE64
            .decode(self.bytes.as_bytes())
            .map_err(|_| denied("invalid flight"))
    }
}

struct Endpoint {
    session: u64,
    tls: HybridChannel,
    touched: Instant,
}

impl Endpoint {
    fn new(state: &NetworkState, peer: &str, session: u64, initiator: bool) -> Result<Self> {
        let tls = HybridChannel::routed(
            state.identity.signing_key(),
            peer,
            initiator,
            &super::signaling_bridge::resolve_app_id(),
            &state.network_id,
        )?;
        Ok(Self {
            session,
            tls,
            touched: Instant::now(),
        })
    }
}

#[derive(Default)]
struct RoutesOut {
    waiting: VecDeque<(Vec<u8>, Reply)>,
    in_flight: Option<Reply>,
}

struct Sender {
    endpoint: Endpoint,
    queue: RoutesOut,
}

impl Sender {
    // One in-flight record per direction. An authenticated receipt drives the
    // next send. Missing or reordered records never cause plaintext retries.
    fn advance(&mut self, finish: Option<bytes::Bytes>) -> Result<Option<Packet>> {
        if self.endpoint.tls.is_handshaking() || self.queue.in_flight.is_some() {
            return Ok(None);
        }
        while let Some((payload, reply)) = self.queue.waiting.pop_front() {
            if reply.is_closed() {
                continue;
            }
            self.queue.in_flight = Some(reply);
            let data = self.endpoint.tls.seal(&payload)?;
            let mut wire = finish
                .as_ref()
                .map_or_else(|| TLS_PREFIX.to_vec(), |b| b.to_vec());
            wire.extend_from_slice(&data[TLS_PREFIX.len()..]);
            self.endpoint.touched = Instant::now();
            return Ok(Some(Packet::new(
                self.endpoint.session,
                Flight::Data,
                &wire,
            )));
        }
        if finish.is_some() {
            return Err(denied("request cancelled"));
        }
        Ok(None)
    }

    fn fail(self, reason: &str) {
        for reply in self
            .queue
            .in_flight
            .into_iter()
            .chain(self.queue.waiting.into_iter().map(|(_, r)| r))
        {
            let _ = reply.send(Err(denied(reason)));
        }
    }
}

#[derive(Default)]
pub(super) struct Routes {
    outgoing: HashMap<String, Sender>,
    // A new hello is not yet proof of identity. Preserve an authenticated
    // stream until its replacement has completed mutual authentication.
    negotiating: HashMap<String, Endpoint>,
    incoming: HashMap<String, Endpoint>,
}

impl Routes {
    fn start(
        &mut self,
        state: &NetworkState,
        peer: &str,
        body: Vec<u8>,
        reply: Reply,
    ) -> Result<Option<Packet>> {
        let mut packet = None;
        if !self.outgoing.contains_key(peer) {
            if self.outgoing.len() >= MAX_PEERS {
                let _ = reply.send(Err(denied("route limit reached")));
                return Ok(None);
            }
            let mut endpoint = Endpoint::new(state, peer, rand::random(), true)?;
            let hello = endpoint
                .tls
                .flush()?
                .ok_or_else(|| denied("missing handshake"))?;
            packet = Some(Packet::new(endpoint.session, Flight::Open, &hello));
            self.outgoing.insert(
                peer.to_owned(),
                Sender {
                    endpoint,
                    queue: RoutesOut::default(),
                },
            );
        }
        let stream = self.outgoing.get_mut(peer).expect("inserted route");
        if stream.queue.waiting.len() >= MAX_QUEUE {
            let _ = reply.send(Err(denied("route busy")));
            return Ok(None);
        }
        stream.queue.waiting.push_back((body, reply));
        if packet.is_some() {
            return Ok(packet);
        }
        stream.advance(None)
    }

    fn response(&mut self, peer: &str, packet: &Packet) -> Result<Option<Packet>> {
        let Some(stream) = self
            .outgoing
            .get_mut(peer)
            .filter(|s| s.endpoint.session == packet.session)
        else {
            return Ok(None);
        };
        let result = stream.endpoint.tls.receive(&packet.decode()?)?;
        if result.completed && result.payload.is_none() && result.reply.is_some() {
            return stream.advance(result.reply);
        }
        if result.payload.as_deref() != Some(b"ok") || result.reply.is_some() {
            return Err(denied("expected receipt"));
        }
        let reply = stream
            .queue
            .in_flight
            .take()
            .ok_or_else(|| denied("unexpected receipt"))?;
        let _ = reply.send(Ok(()));
        stream.endpoint.touched = Instant::now();
        stream.advance(None)
    }

    fn accept(
        &mut self,
        state: &NetworkState,
        peer: &str,
        packet: &Packet,
    ) -> Result<Option<Packet>> {
        let session = packet.session;
        if packet.flight == Flight::Open {
            if self
                .incoming
                .get(peer)
                .is_some_and(|e| e.session == session)
                || self
                    .negotiating
                    .get(peer)
                    .is_some_and(|e| e.session == session)
            {
                return Ok(None);
            }
            if self.incoming.len() + self.negotiating.len() >= MAX_PEERS
                && !self.negotiating.contains_key(peer)
            {
                return Err(denied("route limit reached"));
            }
            let hello = packet.decode()?;
            let mut endpoint = Endpoint::new(state, peer, session, false)?;
            let received = endpoint.tls.receive(&hello)?;
            let bytes = received.reply.ok_or_else(|| denied("missing handshake"))?;
            self.negotiating.insert(peer.into(), endpoint);
            return Ok(Some(Packet::new(session, Flight::Response, &bytes)));
        }
        let pool = if self
            .negotiating
            .get(peer)
            .is_some_and(|e| e.session == session)
        {
            &mut self.negotiating
        } else {
            &mut self.incoming
        };
        if pool.get(peer).is_none_or(|e| e.session != session) {
            return Ok(None);
        }
        let mut endpoint = pool.remove(peer).expect("session checked");
        let result = endpoint.tls.receive(&packet.decode()?)?;
        let body = result
            .payload
            .filter(|b| b.len() <= MAX_BODY && !endpoint.tls.is_handshaking())
            .ok_or_else(|| denied("incomplete delivery"))?;
        let (channel, payload): (String, Value) = serde_json::from_slice(&body)?;
        if !is_private(&channel) {
            return Err(denied("invalid channel"));
        }
        let receipt = endpoint.tls.seal(b"ok")?;
        let mut wire = result
            .reply
            .map_or_else(|| TLS_PREFIX.to_vec(), |b| b.to_vec());
        wire.extend_from_slice(&receipt[TLS_PREFIX.len()..]);
        endpoint.touched = Instant::now();
        self.incoming.insert(peer.into(), endpoint);
        state.dispatch_channel_frame(&channel, peer, payload);
        Ok(Some(Packet::new(session, Flight::Response, &wire)))
    }

    fn cancel(&mut self, peer: &str, reason: &str) {
        if let Some(stream) = self.outgoing.remove(peer) {
            stream.fail(reason);
        }
    }
}

async fn forward(state: &Arc<NetworkState>, peer: &str, packet: Packet) {
    let direction = packet.flight;
    let session = packet.session;
    let Ok(body) = serde_json::to_value(packet) else {
        return;
    };
    if routing::send_routed(state, peer, WIRE, &body)
        .await
        .is_err()
    {
        let mut routes = state.private_routes.lock();
        if direction == Flight::Response {
            if routes
                .negotiating
                .get(peer)
                .is_some_and(|e| e.session == session)
            {
                routes.negotiating.remove(peer);
            } else if routes
                .incoming
                .get(peer)
                .is_some_and(|e| e.session == session)
            {
                routes.incoming.remove(peer);
            }
        } else {
            routes.cancel(peer, "no route");
        }
    }
}

pub(super) async fn send(
    state: &Arc<NetworkState>,
    peer: &str,
    channel: &str,
    payload: Value,
    reply: Reply,
) {
    let Ok(id) = crate::identity::normalize_device_id(peer) else {
        let _ = reply.send(Err(denied("invalid destination")));
        return;
    };
    if !eligible(state, &id) {
        let _ = reply.send(Err(denied("unknown endpoint")));
        return;
    }
    let Ok(body) = serde_json::to_vec(&(channel, payload)) else {
        let _ = reply.send(Err(denied("invalid body")));
        return;
    };
    if body.len() > MAX_BODY {
        let _ = reply.send(Err(denied("payload exceeds 40 KiB")));
        return;
    }
    let packet = state.private_routes.lock().start(state, &id, body, reply);
    match packet {
        Ok(Some(packet)) => forward(state, &id, packet).await,
        Err(_) => state.private_routes.lock().cancel(&id, "handshake failed"),
        Ok(None) => {}
    }
}

pub(super) async fn receive(state: &Arc<NetworkState>, peer: &str, body: Value) {
    if !eligible(state, peer) {
        return;
    }
    let Ok(packet) = serde_json::from_value::<Packet>(body) else {
        return;
    };
    let next = {
        let mut routes = state.private_routes.lock();
        if packet.flight == Flight::Response {
            match routes.response(peer, &packet) {
                Ok(next) => next,
                Err(_) => {
                    routes.cancel(peer, "invalid response");
                    None
                }
            }
        } else {
            routes.accept(state, peer, &packet).ok().flatten()
        }
    };
    if let Some(next) = next {
        forward(state, peer, next).await;
    }
}

pub(super) fn reap(state: &NetworkState) {
    let mut routes = state.private_routes.lock();
    routes
        .negotiating
        .retain(|peer, ep| ep.touched.elapsed() < TIMEOUT && eligible(state, peer));
    routes
        .incoming
        .retain(|peer, ep| ep.touched.elapsed() < IDLE && eligible(state, peer));
    let dead: Vec<_> = routes
        .outgoing
        .iter()
        .filter_map(|(peer, s)| {
            let pending = s.endpoint.tls.is_handshaking() || s.queue.in_flight.is_some();
            let ttl = if pending { TIMEOUT } else { IDLE };
            (s.endpoint.touched.elapsed() >= ttl || !eligible(state, peer)).then(|| peer.clone())
        })
        .collect();
    for peer in dead {
        routes.cancel(&peer, "expired or no longer authorized");
    }
}
