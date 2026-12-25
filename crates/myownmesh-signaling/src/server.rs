//! Self-hosted signaling relay — a Nostr relay (NIP-01 over WebSocket)
//! that mesh peers point their `signaling.servers` at to run a network
//! with no dependency on the public Nostr relay pool.
//!
//! It speaks plain NIP-01, so the [`crate::nostr`] driver and even public
//! relays interoperate unchanged. On top of that baseline it adds
//! **stateful coordination** — the "intelligent relay" behaviour — all as
//! optional accelerators that degrade gracefully to plain NIP-01:
//!
//! - **Live presence.** The relay learns `(connection → device, room)`
//!   from the announces a peer publishes, so it tracks who is actually
//!   connected right now. A peer subscribing gets the *live* member set
//!   replayed instantly, not just the time-windowed store — near-instant
//!   discovery even if a member's last announce is old.
//! - **Instant departure.** When a member's socket closes, the relay
//!   emits a `leave` ([`SignalingMessage::Leave`](crate::SignalingMessage))
//!   to the room so peers tear the connection down promptly instead of
//!   waiting out a heartbeat timeout. Public relays never send this;
//!   peers that don't get it fall back to timeout detection.
//! - **Flood limits.** Per-connection token buckets, per-IP connection
//!   caps, subscription / filter / message-size caps, and strike-based
//!   disconnection — so the relay is safe to stand up publicly.
//!
//! ## What it deliberately skips
//!
//! Signature verification. The relay is a forwarder; the mesh runs its
//! own ed25519 mutual authentication over the resulting WebRTC channel,
//! so a forged Nostr event only buys a failed handshake. (It does hold a
//! Nostr keypair, but only to *sign its own* synthesized `leave` events
//! so they're well-formed for any peer that does verify.)
//!
//! Event kinds follow NIP-01: ephemeral events (`20000..=29999`, e.g. the
//! mesh's `21077` negotiation + `leave` traffic) are forwarded but never
//! stored; everything else (e.g. `1077` presence) is retained for
//! late-joiner replay.

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::BuildHasher;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use myownmesh_protocol::locality::{compare_sources, private_candidate, Scope};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::{
    handshake::server::{Request as WsRequest, Response as WsResponse},
    http::HeaderMap,
    Message as WsMessage,
};
use tracing::{debug, info, trace, warn};

use crate::nostr::event::{
    make_event, now_secs, NostrEvent, NostrIdentity, SIGNALING_EPHEMERAL_KIND, SIGNALING_EVENT_KIND,
};
use crate::{Error, Result};

/// Max stored (replayable) events retained across all rooms. Presence is
/// low-volume; this is a generous ceiling that still bounds memory.
const MAX_STORED_EVENTS: usize = 8192;

/// How long a stored event stays replayable. The mesh driver only asks
/// for the last 5 minutes (`since = now - 300`), so 15 minutes covers it
/// with headroom while keeping the buffer fresh.
const STORED_RETENTION: Duration = Duration::from_secs(15 * 60);

/// Hard cap on how many events a single `REQ` can replay, so a broad
/// filter can't dump the whole buffer onto a new subscriber.
const MAX_REPLAY_PER_REQ: usize = 500;

/// How many rate-limit violations a connection may rack up before the
/// relay closes it. Generous enough to ride out a legitimate burst,
/// tight enough to evict a persistent abuser.
const STRIKE_LIMIT: u32 = 50;

/// Flood-protection limits for the signaling relay. Tunable so a busy
/// public deployment can loosen them and a locked-down private one can
/// tighten them. `0` means "no limit" for every field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Limits {
    /// Max `EVENT` publishes per second per connection (token bucket,
    /// up to four seconds of credit for simultaneous ICE gathering).
    pub max_event_rate: u32,
    /// Max `REQ` subscriptions per second per connection.
    pub max_req_rate: u32,
    /// Max concurrent subscriptions a single connection may hold.
    pub max_subscriptions: u32,
    /// Max filters in a single `REQ` (extra filters are dropped).
    pub max_filters_per_req: u32,
    /// Max size of a single client frame in bytes.
    pub max_message_bytes: u32,
    /// Max concurrent connections from one IP address.
    pub max_connections_per_ip: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_event_rate: 50,
            max_req_rate: 20,
            max_subscriptions: 64,
            max_filters_per_req: 16,
            max_message_bytes: 65_536,
            max_connections_per_ip: 64,
        }
    }
}

/// Live activity snapshot for the relay — surfaced in the periodic log
/// heartbeat and via `ctl services status` so an operator can tell at a
/// glance whether peers are actually reaching the relay. A public
/// deployment behind a misconfigured proxy / wrong DNS shows
/// `connections: 0` here, which says "traffic isn't arriving" rather than
/// "the relay is broken".
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayStatsSnapshot {
    /// Connections open right now.
    pub connections: u64,
    /// Connections accepted since startup.
    pub connections_total: u64,
    /// Rooms with at least one live member.
    pub rooms: u64,
    /// `EVENT`s the relay has accepted and fanned out since startup.
    pub events_relayed: u64,
    /// One bucket per accepted publication. Older relays report only the total.
    #[serde(default)]
    pub event_counts: RelayEventCounts,
    /// Breakdown of event_counts.offers only. Never add these to events_relayed.
    #[serde(default)]
    pub offer_counts: RelayOfferCounts,
    /// Connections denied at the per-address limit since startup.
    #[serde(default)]
    pub admissions_refused: u64,
    /// EVENT frames over the configured rate since startup.
    #[serde(default)]
    pub events_throttled: u64,
    /// Sockets closed after repeated quota violations since startup.
    #[serde(default)]
    pub limit_disconnects: u64,
}

/// Aggregate sender-declared message types. No device, room or payload data.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayEventCounts {
    pub announces: u64,
    pub offers: u64,
    pub answers: u64,
    pub candidates: u64,
    pub leaves: u64,
    pub other: u64,
}

/// Aggregate observations, not a measure of successful connections.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayOfferCounts {
    pub first_seen: u64,
    pub repeats: u64,
    pub unidentified: u64,
}

/// Recent distinct offers across all rooms. Only keyed, process-local
/// fingerprints are retained. No SDP, identifiers or per-peer counters.
/// A miss after eviction counts as first seen. Never used for delivery.
#[derive(Default)]
struct RecentOffers {
    seen: HashSet<u64>,
    order: VecDeque<u64>,
}

impl RecentOffers {
    const CAPACITY: usize = 4096;

    fn observe(&mut self, event: &NostrEvent, counts: &mut RelayOfferCounts) {
        #[derive(Deserialize)]
        struct Route<'a> {
            to: &'a str,
            offer_id: &'a str,
        }
        let room = event.tags.iter().find(|t| t.len() >= 2 && t[0] == "r");
        let route = serde_json::from_str::<Route>(&event.content)
            .ok()
            .filter(|r| !r.offer_id.is_empty() && !r.to.is_empty());
        let bucket = if let (Some(room), Some(route)) = (room, route) {
            let key =
                self.seen
                    .hasher()
                    .hash_one((&event.pubkey, &room[1], route.to, route.offer_id));
            if self.seen.insert(key) {
                if self.order.len() == Self::CAPACITY {
                    if let Some(old) = self.order.pop_front() {
                        self.seen.remove(&old);
                    }
                }
                self.order.push_back(key);
                &mut counts.first_seen
            } else {
                &mut counts.repeats
            }
        } else {
            &mut counts.unidentified
        };
        *bucket = bucket.saturating_add(1);
    }
}

impl RelayStatsSnapshot {
    fn record_publication(
        &mut self,
        event: &NostrEvent,
        presence: bool,
        recent: &mut RecentOffers,
    ) {
        // The relay already checked presence. For ephemeral events, borrow
        // just the discriminator and skip SDP and candidate bodies entirely.
        #[derive(Deserialize)]
        struct Header<'a> {
            kind: &'a str,
        }
        let counts = &mut self.event_counts;
        let bucket = if presence {
            &mut counts.announces
        } else if event.kind == SIGNALING_EPHEMERAL_KIND {
            match serde_json::from_str::<Header>(&event.content).map(|header| header.kind) {
                Ok("offer") => {
                    recent.observe(event, &mut self.offer_counts);
                    &mut counts.offers
                }
                Ok("answer") => &mut counts.answers,
                Ok("candidate") => &mut counts.candidates,
                Ok("leave") => &mut counts.leaves,
                _ => &mut counts.other,
            }
        } else {
            &mut counts.other
        };
        *bucket = bucket.saturating_add(1);
        self.events_relayed = self.events_relayed.saturating_add(1);
    }
}

/// A running signaling relay. Constructed via [`SignalingServer::start`].
pub struct SignalingServer;

/// Handle to a running signaling relay. Drop it (or call
/// [`SignalingServerHandle::stop`]) to shut the listener down.
pub struct SignalingServerHandle {
    task: JoinHandle<()>,
    heartbeat: JoinHandle<()>,
    local_addr: SocketAddr,
    hub: Hub,
}

impl SignalingServerHandle {
    /// The address the relay actually bound (resolves an ephemeral port
    /// to the real one — used in tests).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Live activity snapshot — connections, rooms, events relayed.
    pub fn stats(&self) -> RelayStatsSnapshot {
        self.hub.snapshot()
    }

    /// Stop the relay, aborting its accept loop and connection tasks.
    pub fn stop(self) {
        self.task.abort();
        self.heartbeat.abort();
    }
}

impl Drop for SignalingServerHandle {
    fn drop(&mut self) {
        self.task.abort();
        self.heartbeat.abort();
    }
}

impl SignalingServer {
    /// Bind a TCP listener and start accepting WebSocket signaling
    /// connections. Returns once the socket is bound; the accept loop
    /// runs in a spawned task.
    pub async fn start(bind: &str, port: u16, limits: Limits) -> Result<SignalingServerHandle> {
        let addr = format!("{bind}:{port}");
        let listener = TcpListener::bind(&addr)
            .await
            .map_err(|e| Error::Bind(addr.clone(), e))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| Error::Bind(addr.clone(), e))?;
        info!(%local_addr, "signaling relay listening (NIP-01 over WebSocket)");
        let hub = Hub::new(limits);
        let task = tokio::spawn(accept_loop(listener, hub.clone()));
        let heartbeat = tokio::spawn(stats_heartbeat(hub.clone()));
        Ok(SignalingServerHandle {
            task,
            heartbeat,
            local_addr,
            hub,
        })
    }
}

/// Periodic activity log so an operator watching the daemon can see the
/// relay is alive and whether anyone is connected. `connections: 0` every
/// interval is the tell that traffic isn't reaching the relay (DNS / TLS /
/// firewall) rather than the relay itself being broken.
async fn stats_heartbeat(hub: Hub) {
    let mut tick = tokio::time::interval(Duration::from_secs(300));
    tick.tick().await; // consume the immediate first tick
    loop {
        tick.tick().await;
        let s = hub.snapshot();
        info!(
            connections = s.connections,
            rooms = s.rooms,
            events_relayed = s.events_relayed,
            admissions_refused = s.admissions_refused,
            events_throttled = s.events_throttled,
            limit_disconnects = s.limit_disconnects,
            announces = s.event_counts.announces,
            offers = s.event_counts.offers,
            answers = s.event_counts.answers,
            candidates = s.event_counts.candidates,
            leaves = s.event_counts.leaves,
            other_events = s.event_counts.other,
            offers_first_seen = s.offer_counts.first_seen,
            offers_repeated = s.offer_counts.repeats,
            offers_unidentified = s.offer_counts.unidentified,
            "signaling: relay activity"
        );
    }
}

async fn accept_loop(listener: TcpListener, hub: Hub) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let hub = hub.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_conn(stream, peer, hub).await {
                        trace!(%peer, "signaling conn ended: {e}");
                    }
                });
            }
            Err(e) => warn!("signaling accept error: {e}"),
        }
    }
}

async fn handle_conn(stream: TcpStream, peer: SocketAddr, hub: Hub) -> Result<()> {
    // Caddy's supported deployment terminates TLS and reverse-proxies the
    // WebSocket over loopback. Admission control must count the original
    // client, not the local proxy, or `max_connections_per_ip` silently
    // becomes a global connection ceiling. Only trust forwarded identity
    // from a loopback TCP peer; a direct internet client must never be able
    // to evade the cap by supplying its own X-Forwarded-For header.
    let mut forwarded_ip = None;
    let ws = match accept_hdr_async(stream, |request: &WsRequest, response: WsResponse| {
        forwarded_ip = forwarded_client_ip(peer.ip(), request.headers());
        Ok(response)
    })
    .await
    {
        Ok(ws) => ws,
        Err(e) => {
            // A failed handshake means something reached us on the TCP
            // port but didn't complete a WebSocket upgrade. The most
            // common cause in a public deployment is a `wss://` (TLS)
            // client hitting this *plain-ws* listener with no TLS proxy
            // in front — the TLS ClientHello isn't valid HTTP, so the
            // upgrade fails here. (An HTTP health probe looks the same.)
            // Log it at `warn` so an operator debugging "peers never
            // connect" can see that traffic IS arriving but the handshake
            // is wrong, rather than staring at silence.
            warn!(%peer, "signaling: websocket handshake failed — a wss:// client on a plain-ws relay (no TLS proxy)?: {e}");
            return Ok(());
        }
    };
    let (mut write, mut read) = ws.split();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<WsMessage>();
    let client_ip = forwarded_ip.unwrap_or_else(|| peer.ip());

    // Per-IP admission control happens at register time.
    let Some(conn_id) = hub.register(out_tx.clone(), client_ip) else {
        let _ = write
            .send(WsMessage::Text(
                json!(["NOTICE", "too many connections from your address"]).to_string(),
            ))
            .await;
        let _ = write.close().await;
        return Ok(());
    };

    // Writer task: drains the per-connection outbound queue to the
    // socket. The hub pushes frames onto `out_tx` from any thread.
    let mut writer = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            if write.send(msg).await.is_err() {
                break;
            }
        }
    });

    while let Some(frame) = read.next().await {
        match frame {
            // `on_client_message` returns false when the connection has
            // earned a disconnect (sustained rate-limit abuse).
            Ok(WsMessage::Text(txt)) => {
                if !hub.on_client_message(conn_id, &txt) {
                    break;
                }
            }
            // Keep long-lived idle connections alive — split streams
            // don't auto-pong, so we answer pings ourselves.
            Ok(WsMessage::Ping(p)) => {
                let _ = out_tx.send(WsMessage::Pong(p));
            }
            Ok(WsMessage::Close(_)) => break,
            Ok(_) => {}
            Err(_) => break,
        }
    }

    hub.unregister(conn_id);
    // A final NOTICE must not be lost to an immediate writer abort.
    drop(out_tx);
    if tokio::time::timeout(std::time::Duration::from_secs(1), &mut writer)
        .await
        .is_err()
    {
        writer.abort();
    }
    Ok(())
}

/// Resolve the original client behind the supported loopback reverse proxy.
///
/// Caddy writes `X-Forwarded-For` on proxied requests. The right-most valid
/// address is the hop Caddy received directly, which remains correct if an
/// upstream supplied a pre-existing chain. Forwarded headers from non-local
/// TCP peers are deliberately ignored as untrusted input.
fn forwarded_client_ip(peer_ip: IpAddr, headers: &HeaderMap) -> Option<IpAddr> {
    if !peer_ip.is_loopback() {
        return None;
    }
    headers
        .get_all("x-forwarded-for")
        .iter()
        .rev()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.rsplit(','))
        .find_map(|value| value.trim().parse().ok())
}

/// Shared relay state. Cheap to clone — wraps an `Arc<Mutex<…>>`. All the
/// real logic lives on [`HubInner`] so it runs under a single lock with
/// no re-entrancy.
#[derive(Clone)]
struct Hub {
    inner: Arc<Mutex<HubInner>>,
}

struct HubInner {
    next_id: u64,
    conns: HashMap<u64, ConnEntry>,
    stored: VecDeque<StoredEvent>,
    /// room → device → live presence. The relay's view of who is
    /// connected right now, drives instant discovery + departure.
    presence: HashMap<String, HashMap<String, Presence>>,
    /// Concurrent connection count per source IP, for admission control.
    ip_counts: HashMap<IpAddr, u32>,
    limits: Limits,
    /// Keypair used only to sign the relay's own synthesized `leave`
    /// events so they're well-formed for verifying peers.
    identity: NostrIdentity,
    /// Activity counters surfaced via [`Hub::snapshot`] (live connection
    /// count + room count are read directly from the maps).
    totals: RelayStatsSnapshot,
    recent_offers: RecentOffers,
}

struct ConnEntry {
    out: mpsc::UnboundedSender<WsMessage>,
    /// subscription id → its filter set (OR semantics across filters).
    subs: HashMap<String, Vec<Value>>,
    ip: IpAddr,
    /// `(room, device)` pairs this connection is the live presence owner
    /// of — used to emit departures when it closes.
    present: Vec<(String, String)>,
    event_bucket: TokenBucket,
    req_bucket: TokenBucket,
    strikes: u32,
}

struct StoredEvent {
    received_at: Instant,
    event: NostrEvent,
}

/// One live member, as the relay sees it: which connection owns it and
/// its latest announce (replayed verbatim for instant discovery).
struct Presence {
    conn_id: u64,
    announce: NostrEvent,
}

impl Hub {
    fn new(limits: Limits) -> Self {
        Self {
            inner: Arc::new(Mutex::new(HubInner {
                next_id: 1,
                conns: HashMap::new(),
                stored: VecDeque::new(),
                presence: HashMap::new(),
                ip_counts: HashMap::new(),
                limits,
                identity: NostrIdentity::generate(),
                totals: RelayStatsSnapshot::default(),
                recent_offers: RecentOffers::default(),
            })),
        }
    }

    fn register(&self, out: mpsc::UnboundedSender<WsMessage>, ip: IpAddr) -> Option<u64> {
        self.inner.lock().register(out, ip)
    }

    fn unregister(&self, id: u64) {
        self.inner.lock().unregister(id);
    }

    fn on_client_message(&self, id: u64, txt: &str) -> bool {
        self.inner.lock().on_client_message(id, txt)
    }

    fn snapshot(&self) -> RelayStatsSnapshot {
        let g = self.inner.lock();
        RelayStatsSnapshot {
            connections: g.conns.len() as u64,
            rooms: g.presence.len() as u64,
            ..g.totals
        }
    }
}

impl HubInner {
    fn register(&mut self, out: mpsc::UnboundedSender<WsMessage>, ip: IpAddr) -> Option<u64> {
        if self.limits.max_connections_per_ip > 0 {
            let n = self.ip_counts.get(&ip).copied().unwrap_or(0);
            if n >= self.limits.max_connections_per_ip {
                self.totals.admissions_refused += 1;
                return None;
            }
        }
        *self.ip_counts.entry(ip).or_insert(0) += 1;
        let id = self.next_id;
        self.next_id += 1;
        self.conns.insert(
            id,
            ConnEntry {
                out,
                subs: HashMap::new(),
                ip,
                present: Vec::new(),
                event_bucket: TokenBucket::events(self.limits.max_event_rate),
                req_bucket: TokenBucket::new(self.limits.max_req_rate),
                strikes: 0,
            },
        );
        self.totals.connections_total += 1;
        // Per-connection churn, not a daemon event: on a relay holding 20+
        // clients this fires constantly, and every reconnect writes a pair of
        // lines forever. The running total is what a healthy log wants, and
        // that's on the periodic summary — this stays available at debug.
        debug!(%ip, active = self.conns.len(), "signaling: client connected");
        Some(id)
    }

    fn unregister(&mut self, id: u64) {
        let Some(entry) = self.conns.remove(&id) else {
            return;
        };
        if let Some(c) = self.ip_counts.get_mut(&entry.ip) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                self.ip_counts.remove(&entry.ip);
            }
        }
        debug!(ip = %entry.ip, active = self.conns.len(), "signaling: client disconnected");
        // Emit a departure for each device this connection was the live
        // owner of (skip any that a newer connection has since taken
        // over — presence holds only the latest owner per device).
        for (room, device) in entry.present {
            self.depart(id, &room, &device);
        }
    }

    fn depart(&mut self, id: u64, room: &str, device: &str) {
        let is_owner = self
            .presence
            .get(room)
            .and_then(|m| m.get(device))
            .map(|p| p.conn_id == id)
            .unwrap_or(false);
        if !is_owner {
            return;
        }
        if let Some(m) = self.presence.get_mut(room) {
            m.remove(device);
            if m.is_empty() {
                self.presence.remove(room);
            }
        }
        // Drop the departed peer's stored announces so a new
        // subscriber doesn't discover a ghost.
        self.stored.retain(|s| {
            presence_of(&s.event)
                .map(|(r, d)| !(r == room && d == device))
                .unwrap_or(true)
        });
        let leave = build_leave_event(&self.identity, room, device);
        let leave_value = serde_json::to_value(&leave).unwrap_or(Value::Null);
        fanout(&self.conns, &leave_value, &leave, None);
        trace!(%device, %room, "signaling: emitted leave");
    }

    /// Returns false when the connection should be dropped.
    fn on_client_message(&mut self, conn_id: u64, txt: &str) -> bool {
        if self.limits.max_message_bytes > 0 && txt.len() as u32 > self.limits.max_message_bytes {
            return self.strike(conn_id);
        }
        let arr: Vec<Value> = match serde_json::from_str(txt) {
            Ok(a) => a,
            Err(e) => {
                trace!("signaling: undecodable client frame: {e}");
                return true;
            }
        };
        let Some(verb) = arr.first().and_then(|v| v.as_str()) else {
            return true;
        };
        match verb {
            "REQ" => {
                if !self.take_token(conn_id, true) {
                    return self.strike(conn_id);
                }
                self.handle_req(conn_id, &arr);
                true
            }
            "EVENT" => {
                if !self.take_token(conn_id, false) {
                    self.totals.events_throttled += 1;
                    return self.strike(conn_id);
                }
                self.handle_event(conn_id, &arr);
                true
            }
            "CLOSE" => {
                self.handle_close(conn_id, &arr);
                true
            }
            other => {
                trace!("signaling: ignoring verb {other}");
                true
            }
        }
    }

    fn take_token(&mut self, conn_id: u64, is_req: bool) -> bool {
        match self.conns.get_mut(&conn_id) {
            Some(conn) => {
                let bucket = if is_req {
                    &mut conn.req_bucket
                } else {
                    &mut conn.event_bucket
                };
                bucket.allow()
            }
            None => false,
        }
    }

    fn strike(&mut self, conn_id: u64) -> bool {
        if let Some(conn) = self.conns.get_mut(&conn_id) {
            conn.strikes += 1;
            if conn.strikes > STRIKE_LIMIT {
                self.totals.limit_disconnects += 1;
                let _ = conn.out.send(WsMessage::Text(
                    json!(["NOTICE", "rate limit exceeded — closing"]).to_string(),
                ));
                return false;
            }
        }
        true
    }

    /// `["REQ", subid, filter, …]` — register the subscription, then
    /// replay matching stored events *and* the live presence set
    /// (deduped), then `EOSE`.
    fn handle_req(&mut self, conn_id: u64, arr: &[Value]) {
        let Some(subid) = arr.get(1).and_then(|v| v.as_str()) else {
            return;
        };
        let subid = subid.to_string();
        let mut filters: Vec<Value> = arr.get(2..).map(|s| s.to_vec()).unwrap_or_default();
        if self.limits.max_filters_per_req > 0 {
            filters.truncate(self.limits.max_filters_per_req as usize);
        }

        // Enforce the per-connection subscription ceiling for new ids.
        if self.limits.max_subscriptions > 0 {
            if let Some(conn) = self.conns.get(&conn_id) {
                if !conn.subs.contains_key(&subid)
                    && conn.subs.len() >= self.limits.max_subscriptions as usize
                {
                    if let Some(conn) = self.conns.get(&conn_id) {
                        let _ = conn.out.send(WsMessage::Text(
                            json!(["CLOSED", subid, "rate-limited: too many subscriptions"])
                                .to_string(),
                        ));
                    }
                    return;
                }
            }
        }

        // Candidate replay set: stored matches ∪ live-presence announces,
        // deduped by event id. Presence catches members whose announce
        // aged out of the store — that's the "instant discovery" win.
        let Some(viewer) = self.conns.get(&conn_id) else {
            return;
        };
        let mut nearby = Vec::new();
        let mut replay = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        // Only current presence owners have an observed path. Old stored
        // events may have come from another network or a disconnected peer.
        for (handle, room) in &self.presence {
            for p in room.values() {
                if matches_any(&filters, &p.announce) && seen.insert(p.announce.id.clone()) {
                    let scope = self
                        .conns
                        .get(&p.conn_id)
                        .filter(|_| room_subscription(&filters, handle, &p.announce, None))
                        .and_then(|owner| compare_sources(owner.ip, viewer.ip));
                    if scope == Some(Scope::Nearby) {
                        nearby.push((&p.announce, scope));
                    } else {
                        replay.push((&p.announce, scope));
                    }
                }
            }
        }
        // Fill remaining space with recent history. Never let a room's old
        // announcements crowd out a live peer under the replay limit.
        let mut history = Vec::new();
        for s in self.stored.iter().rev() {
            if nearby.len() + replay.len() + history.len() >= MAX_REPLAY_PER_REQ {
                break;
            }
            if matches_any(&filters, &s.event) && seen.insert(s.event.id.clone()) {
                history.push((&s.event, None));
            }
        }

        let Some(conn) = self.conns.get_mut(&conn_id) else {
            return;
        };
        conn.subs.insert(subid.clone(), filters);
        let out = conn.out.clone();
        let replayed = (nearby.len() + replay.len() + history.len()).min(MAX_REPLAY_PER_REQ);
        for (ev, scope) in nearby
            .into_iter()
            .chain(replay)
            .chain(history.into_iter().rev())
            .take(MAX_REPLAY_PER_REQ)
        {
            let ev_value = serde_json::to_value(ev).unwrap_or(Value::Null);
            deliver(&out, &subid, &ev_value, scope);
        }
        // Only new clients request scoped CLOSE. Keep legacy EOSE frames exact.
        // A socket carries at most eight rooms (two subscriptions per web room).
        let pooled = subid.starts_with("mom/")
            && (self.limits.max_subscriptions == 0 || self.limits.max_subscriptions >= 16)
            && (self.limits.max_req_rate == 0 || self.limits.max_req_rate >= 16);
        let eose = if pooled {
            json!(["EOSE", subid, "mom-room-v1"])
        } else {
            json!(["EOSE", subid])
        };
        let _ = out.send(WsMessage::Text(eose.to_string()));
        trace!(%subid, replayed, "signaling REQ");
    }

    /// `["EVENT", event]` — track presence, store if replayable, fan out
    /// to matching subscriptions, and `OK` the publisher.
    fn handle_event(&mut self, conn_id: u64, arr: &[Value]) {
        let Some(ev_val) = arr.get(1) else {
            return;
        };
        let event: NostrEvent = match serde_json::from_value(ev_val.clone()) {
            Ok(e) => e,
            Err(e) => {
                trace!("signaling: bad EVENT: {e}");
                return;
            }
        };

        // Authenticity: never store or fan out a forged event. The id must bind
        // the event's fields and the BIP-340 signature must be the pubkey's, so
        // a peer can't spoof another's presence (or a `leave`) through us. The
        // mesh's own ed25519 handshake remains the real peer auth on the
        // resulting WebRTC channel; this stops the relay being a
        // discovery-injection vector. Every legitimate client event is built by
        // `make_event`, so this only rejects malformed or forged traffic.
        if !event.verify() {
            trace!("signaling: dropping EVENT with bad id/signature");
            if let Some(conn) = self.conns.get(&conn_id) {
                let _ = conn.out.send(WsMessage::Text(
                    json!(["OK", event.id, false, "invalid: bad signature"]).to_string(),
                ));
            }
            return;
        }
        // Live presence: an announce makes this connection the owner of
        // (room, device). Best-effort — only well-formed mesh announces
        // parse; generic NIP-01 traffic is ignored here.
        let presence = presence_of(&event);
        self.totals
            .record_publication(&event, presence.is_some(), &mut self.recent_offers);
        if let Some((room, device)) = presence {
            self.presence.entry(room.clone()).or_default().insert(
                device.clone(),
                Presence {
                    conn_id,
                    announce: event.clone(),
                },
            );
            if let Some(conn) = self.conns.get_mut(&conn_id) {
                if !conn.present.iter().any(|(r, d)| r == &room && d == &device) {
                    conn.present.push((room, device));
                }
            }
        }

        if is_stored_kind(event.kind) {
            self.stored.push_back(StoredEvent {
                received_at: Instant::now(),
                event: event.clone(),
            });
            prune(&mut self.stored);
        }

        // Never propagate a sender-supplied locality annotation. Like the
        // subscription ID, this optional metadata belongs to the delivery.
        let clean = serde_json::to_value(&event).expect("Nostr event");
        let delivered = fanout(&self.conns, &clean, &event, Some(conn_id));
        if let Some(conn) = self.conns.get(&conn_id) {
            let _ = conn.out.send(WsMessage::Text(
                json!(["OK", event.id, true, ""]).to_string(),
            ));
        }
        trace!(kind = event.kind, delivered, "signaling EVENT");
    }

    /// `["CLOSE", subid]` — drop the subscription.
    fn handle_close(&mut self, conn_id: u64, arr: &[Value]) {
        let Some(subid) = arr.get(1).and_then(|v| v.as_str()) else {
            return;
        };
        let Some(conn) = self.conns.get_mut(&conn_id) else {
            return;
        };
        let Some(filters) = conn.subs.remove(subid) else {
            return;
        };
        if !subid.starts_with("mom/") {
            return;
        }

        // A pooled connection outlives its rooms. Only retire a room on
        // its last subscription, and only this socket's own presence.
        let covers = |filters: &[Value], room: &str| {
            filters.iter().any(|f| {
                f.get("#r")
                    .and_then(Value::as_array)
                    .is_some_and(|tags| tags.iter().any(|tag| tag == room))
            })
        };
        let mut departed = Vec::new();
        conn.present.retain(|(room, device)| {
            if covers(&filters, room) && !conn.subs.values().any(|f| covers(f, room)) {
                departed.push((room.clone(), device.clone()));
                false
            } else {
                true
            }
        });
        for (room, device) in departed {
            self.depart(conn_id, &room, &device);
        }
    }
}

/// Return the number of frames delivered. Source addresses stay on the relay.
fn fanout(
    conns: &HashMap<u64, ConnEntry>,
    ev_value: &Value,
    ev: &NostrEvent,
    sender: Option<u64>,
) -> usize {
    let mut delivered = 0usize;
    let source = sender.and_then(|id| conns.get(&id));
    let tag = |name: &str| {
        ev.tags
            .iter()
            .find(|t| t.first().is_some_and(|key| key == name))
            .and_then(|t| t.get(1))
            .map(String::as_str)
    };
    let room = tag("r");
    let lan_target = tag("p").filter(|_| {
        if ev.kind != SIGNALING_EPHEMERAL_KIND {
            return false;
        }
        matches!(serde_json::from_str(&ev.content),
            Ok(crate::SignalingMessage::Candidate { candidate, .. }) if private_candidate(&candidate))
    });
    for conn in conns.values() {
        let scope = source.and_then(|s| compare_sources(s.ip, conn.ip));
        for (subid, filters) in &conn.subs {
            if !matches_any(filters, ev) {
                continue;
            }
            // A trickled host address can race the first presence hint.
            // Older clients may have only a room filter plus live presence.
            let recipient = lan_target.filter(|target| {
                !conn
                    .present
                    .iter()
                    .any(|(r, d)| Some(r.as_str()) == room && d == target)
            });
            let scoped = room.is_some_and(|r| room_subscription(filters, r, ev, recipient));
            if lan_target.is_some() && (!scoped || scope == Some(Scope::Remote)) {
                continue;
            }
            if deliver(&conn.out, subid, ev_value, scope.filter(|_| scoped)) {
                delivered += 1;
            }
        }
    }
    delivered
}

fn room_subscription(
    filters: &[Value],
    room: &str,
    ev: &NostrEvent,
    recipient: Option<&str>,
) -> bool {
    matches!(ev.kind, SIGNALING_EVENT_KIND | SIGNALING_EPHEMERAL_KIND)
        && filters.iter().any(|f| {
            f.get("#r").is_some_and(|r| str_list_contains(r, room))
                && recipient
                    .is_none_or(|target| f.get("#p").is_some_and(|p| str_list_contains(p, target)))
                && filter_matches(f, ev)
        })
}

fn deliver(
    out: &mpsc::UnboundedSender<WsMessage>,
    subid: &str,
    event: &Value,
    scope: Option<Scope>,
) -> bool {
    let mut frame = json!(["EVENT", subid, event]);
    if let Some(scope) = scope {
        frame[2]["mom_scope"] = json!(scope);
    }
    out.send(WsMessage::Text(frame.to_string())).is_ok()
}

/// Extract `(room, device)` from an event if it's a well-formed mesh
/// presence announce: kind 1077, an `r` tag, and a content envelope
/// whose `kind` is `announce` carrying `from`. Returns `None` for
/// anything else (generic NIP-01 traffic, negotiation frames, etc.).
fn presence_of(ev: &NostrEvent) -> Option<(String, String)> {
    if ev.kind != SIGNALING_EVENT_KIND {
        return None;
    }
    let room = ev
        .tags
        .iter()
        .find(|t| t.len() >= 2 && t[0] == "r")
        .map(|t| t[1].clone())?;
    let content: Value = serde_json::from_str(&ev.content).ok()?;
    if content.get("kind").and_then(|k| k.as_str()) != Some("announce") {
        return None;
    }
    let from = content.get("from")?.as_str()?.to_string();
    Some((room, from))
}

/// Build a signed `leave` event for a departed device in a room. Mirrors
/// the envelope shape the driver expects: `{from, kind:"leave", peer_id}`
/// on the ephemeral kind. Tagged `["p", room]` — broadcast ephemerals are
/// "addressed to the room" — so drivers whose subscription has narrowed
/// to recipient-tagged events (see the driver's `desired_filters`) still
/// hear the departure.
fn build_leave_event(identity: &NostrIdentity, room: &str, device: &str) -> NostrEvent {
    let envelope = json!({ "from": device, "kind": "leave", "peer_id": device });
    make_event(
        identity,
        SIGNALING_EPHEMERAL_KIND,
        vec![
            vec!["r".to_string(), room.to_string()],
            vec!["p".to_string(), room.to_string()],
        ],
        envelope.to_string(),
        now_secs(),
    )
}

/// Token bucket for per-connection rate limiting. A `rate` of 0 disables
/// the limit (always allows).
struct TokenBucket {
    tokens: f64,
    capacity: f64,
    refill_per_sec: f64,
    last: Instant,
}

impl TokenBucket {
    fn new(rate: u32) -> Self {
        let capacity = rate.max(1) as f64;
        Self {
            tokens: capacity,
            capacity,
            refill_per_sec: rate as f64,
            last: Instant::now(),
        }
    }

    // A join can gather dozens of candidates per peer at once. Permit a
    // bounded startup burst while keeping the configured sustained rate.
    fn events(rate: u32) -> Self {
        let mut bucket = Self::new(rate);
        bucket.capacity += (rate.min(50) * 3) as f64;
        bucket.tokens = bucket.capacity;
        bucket
    }

    fn allow(&mut self) -> bool {
        if self.refill_per_sec <= 0.0 {
            return true; // unlimited
        }
        let now = Instant::now();
        let dt = now.duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + dt * self.refill_per_sec).min(self.capacity);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// True when *any* filter in the set matches (NIP-01 OR semantics). An
/// empty filter set, or a `REQ` with no filters at all, matches
/// everything.
fn matches_any(filters: &[Value], ev: &NostrEvent) -> bool {
    filters.is_empty() || filters.iter().any(|f| filter_matches(f, ev))
}

/// Match one NIP-01 filter object against an event. Every present
/// constraint must hold (AND within a filter); unknown keys are ignored.
fn filter_matches(filter: &Value, ev: &NostrEvent) -> bool {
    let Some(obj) = filter.as_object() else {
        return false;
    };
    for (key, val) in obj {
        match key.as_str() {
            "ids" => {
                if !str_list_contains(val, &ev.id) {
                    return false;
                }
            }
            "authors" => {
                if !str_list_contains(val, &ev.pubkey) {
                    return false;
                }
            }
            "kinds" => {
                let ok = val
                    .as_array()
                    .map(|a| a.iter().any(|k| k.as_u64() == Some(ev.kind as u64)))
                    .unwrap_or(false);
                if !ok {
                    return false;
                }
            }
            "since" => {
                if let Some(s) = val.as_u64() {
                    if ev.created_at < s {
                        return false;
                    }
                }
            }
            "until" => {
                if let Some(u) = val.as_u64() {
                    if ev.created_at > u {
                        return false;
                    }
                }
            }
            "limit" => {}
            tag if tag.len() == 2 && tag.starts_with('#') => {
                let letter = &tag[1..];
                let ok = ev
                    .tags
                    .iter()
                    .any(|t| t.len() >= 2 && t[0] == letter && str_list_contains(val, &t[1]));
                if !ok {
                    return false;
                }
            }
            _ => {}
        }
    }
    true
}

fn str_list_contains(val: &Value, needle: &str) -> bool {
    val.as_array()
        .map(|a| a.iter().any(|x| x.as_str() == Some(needle)))
        .unwrap_or(false)
}

/// NIP-01: ephemeral events (`20000..=29999`) are never stored; every
/// other kind is replayable.
fn is_stored_kind(kind: u16) -> bool {
    !(20000..=29999).contains(&kind)
}

fn prune(stored: &mut VecDeque<StoredEvent>) {
    let now = Instant::now();
    while let Some(front) = stored.front() {
        if now.duration_since(front.received_at) > STORED_RETENTION {
            stored.pop_front();
        } else {
            break;
        }
    }
    while stored.len() > MAX_STORED_EVENTS {
        stored.pop_front();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(kind: u16, room: &str, created_at: u64) -> NostrEvent {
        NostrEvent {
            id: format!("id-{kind}-{created_at}"),
            pubkey: "pk".into(),
            created_at,
            kind,
            tags: vec![vec!["r".into(), room.into()]],
            content: "{}".into(),
            sig: "sig".into(),
        }
    }

    #[test]
    fn kind_storage_split_matches_nip01() {
        assert!(is_stored_kind(1077));
        assert!(!is_stored_kind(21077));
        assert!(is_stored_kind(0));
        assert!(!is_stored_kind(20000));
        assert!(!is_stored_kind(29999));
        assert!(is_stored_kind(30000));
    }

    #[test]
    fn limits_separate_admission_from_event_pressure_and_read_legacy_stats() {
        let old: RelayStatsSnapshot = serde_json::from_value(json!({
            "connections":2,"connections_total":4,"events_relayed":25,"rooms":1
        }))
        .unwrap();
        assert_eq!(old.events_throttled, 0);
        assert_eq!(old.event_counts, RelayEventCounts::default());
        assert_eq!(old.offer_counts, RelayOfferCounts::default());
        let hub = Hub::new(Limits {
            max_connections_per_ip: 1,
            max_event_rate: 1,
            ..Limits::default()
        });
        let (out, mut rx) = mpsc::unbounded_channel();
        let ip = IpAddr::from([127, 0, 0, 1]);
        let id = hub.register(out.clone(), ip).unwrap();
        assert!(hub.register(out, ip).is_none());
        for _ in 0..(4 + STRIKE_LIMIT) {
            assert!(hub.on_client_message(id, r#"["EVENT",{}]"#));
        }
        assert!(!hub.on_client_message(id, r#"["EVENT",{}]"#));
        assert!(rx
            .try_recv()
            .unwrap()
            .into_text()
            .unwrap()
            .contains("rate limit exceeded"));
        let stats = hub.snapshot();
        assert_eq!(stats.admissions_refused, 1);
        assert_eq!(stats.events_throttled, 51);
        assert_eq!(stats.limit_disconnects, 1);
    }

    #[test]
    fn offer_accounting_is_bounded_and_scoped_to_publisher_room_and_recipient() {
        let mut recent = RecentOffers::default();
        let mut stats = RelayStatsSnapshot::default();
        let mut offer = ev(SIGNALING_EPHEMERAL_KIND, "room", 1);
        let mut publish = |sender: &str, room: &str, to: &str, id: &str| {
            offer.pubkey = sender.into();
            offer.tags = vec![vec!["r".into(), room.into()]];
            offer.content = json!({"kind":"offer", "to":to, "offer_id":id}).to_string();
            stats.record_publication(&offer, false, &mut recent);
        };
        publish("a", "r", "b", "1");
        publish("a", "r", "b", "1");
        publish("a", "r", "c", "1");
        publish("a", "s", "b", "1");
        publish("c", "r", "b", "1");
        publish("a", "r", "b", "");
        for i in 0..RecentOffers::CAPACITY {
            publish("a", "r", "b", &format!("fill-{i}"));
        }
        publish("a", "r", "b", "1"); // evicted
        assert_eq!(recent.seen.len(), RecentOffers::CAPACITY);
        assert_eq!(recent.order.len(), RecentOffers::CAPACITY);
        assert_eq!(
            stats.offer_counts.first_seen,
            RecentOffers::CAPACITY as u64 + 5
        );
        assert_eq!(stats.offer_counts.repeats, 1);
        assert_eq!(stats.offer_counts.unidentified, 1);
        assert_eq!(stats.events_relayed, stats.event_counts.offers);
        assert_eq!(stats.event_counts.offers, stats.offer_counts.first_seen + 2);
    }

    #[test]
    fn ice_burst_has_bounded_credit_and_unchanged_refill() {
        let mut events = TokenBucket::events(50);
        assert_eq!(events.refill_per_sec, 50.0);
        assert_eq!(events.capacity, 200.0);
        for _ in 0..150 {
            assert!(events.allow());
        }
        assert!(!(0..100).all(|_| events.allow()));
        assert_eq!(TokenBucket::new(20).capacity, 20.0);
        assert_eq!(TokenBucket::events(5000).capacity, 5150.0);
        assert!((0..1000).all(|_| TokenBucket::events(0).allow()));
    }

    #[test]
    fn filter_matches_room_and_kind() {
        let e = ev(1077, "room-a", 1000);
        let f = json!({ "kinds": [1077, 21077], "#r": ["room-a"] });
        assert!(filter_matches(&f, &e));
        assert!(!filter_matches(&json!({ "#r": ["room-b"] }), &e));
        assert!(!filter_matches(&json!({ "kinds": [9999] }), &e));
    }

    #[test]
    fn filter_since_until() {
        let e = ev(1077, "r", 1000);
        assert!(filter_matches(&json!({ "since": 999 }), &e));
        assert!(filter_matches(&json!({ "since": 1000 }), &e));
        assert!(!filter_matches(&json!({ "since": 1001 }), &e));
        assert!(filter_matches(&json!({ "until": 1000 }), &e));
        assert!(!filter_matches(&json!({ "until": 999 }), &e));
    }

    #[test]
    fn empty_filter_matches_everything() {
        let e = ev(1077, "r", 1000);
        assert!(matches_any(&[], &e));
        assert!(matches_any(&[json!({})], &e));
    }

    #[test]
    fn unknown_filter_keys_ignored() {
        let e = ev(1077, "r", 1000);
        assert!(filter_matches(&json!({ "futurefield": ["x"] }), &e));
    }

    #[test]
    fn presence_extracted_only_from_real_announces() {
        // A real mesh announce: kind 1077, r tag, content envelope.
        let mut a = ev(1077, "room-a", 1000);
        a.content = json!({ "from": "devA", "kind": "announce", "peer_id": "devA" }).to_string();
        assert_eq!(presence_of(&a), Some(("room-a".into(), "devA".into())));

        // Negotiation traffic (ephemeral kind) is not presence.
        let mut o = ev(21077, "room-a", 1000);
        o.content = json!({ "from": "devA", "kind": "offer", "peer_id": "devA" }).to_string();
        assert_eq!(presence_of(&o), None);

        // A simplified event with non-envelope content is not presence.
        assert_eq!(presence_of(&ev(1077, "room-a", 1000)), None);
    }

    #[test]
    fn token_bucket_zero_is_unlimited() {
        let mut b = TokenBucket::new(0);
        for _ in 0..1000 {
            assert!(b.allow());
        }
    }

    #[test]
    fn token_bucket_limits_burst() {
        // Capacity == rate, so the first `rate` calls pass and the next
        // is denied (no time elapsed to refill).
        let mut b = TokenBucket::new(5);
        let mut passed = 0;
        for _ in 0..20 {
            if b.allow() {
                passed += 1;
            }
        }
        assert_eq!(passed, 5);
    }

    #[test]
    fn loopback_proxy_uses_rightmost_forwarded_client_ip() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            "198.51.100.8, 203.0.113.42".parse().unwrap(),
        );
        assert_eq!(
            forwarded_client_ip("127.0.0.1".parse().unwrap(), &headers),
            Some("203.0.113.42".parse().unwrap())
        );
    }

    #[test]
    fn direct_peer_cannot_spoof_forwarded_client_ip() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", "203.0.113.42".parse().unwrap());
        assert_eq!(
            forwarded_client_ip("198.51.100.8".parse().unwrap(), &headers),
            None
        );
    }

    #[test]
    fn malformed_forwarded_entries_are_ignored() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", "not-an-ip, also-bad".parse().unwrap());
        assert_eq!(forwarded_client_ip("::1".parse().unwrap(), &headers), None);
    }

    #[test]
    fn build_leave_event_is_parseable_envelope() {
        let id = NostrIdentity::generate();
        let leave = build_leave_event(&id, "room-a", "devA");
        assert_eq!(leave.kind, SIGNALING_EPHEMERAL_KIND);
        let content: Value = serde_json::from_str(&leave.content).unwrap();
        assert_eq!(content["kind"], "leave");
        assert_eq!(content["peer_id"], "devA");
        assert_eq!(content["from"], "devA");
        assert!(leave
            .tags
            .iter()
            .any(|t| t.len() >= 2 && t[0] == "r" && t[1] == "room-a"));
        assert!(
            leave
                .tags
                .iter()
                .any(|t| t.len() >= 2 && t[0] == "p" && t[1] == "room-a"),
            "synthesized leave is room-addressed so narrowed subscriptions match it"
        );
    }
}
