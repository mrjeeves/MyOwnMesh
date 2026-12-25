//! Concrete Nostr signaling driver. Connects to N relays in
//! parallel, publishes ephemeral signaling events tagged with
//! the room handle, subscribes to inbound events on the same
//! tag, and routes them back to the caller via mpsc channels.
//!
//! Resilience features baked in (see `crate::upstream`):
//!
//! - The subscription REQ is re-sent on every fresh socket, and the
//!   per-socket reconnect backoff (2 → 60 s, jittered) is the single
//!   anti-flood pace for a flapping relay.
//! - Transition-only logging — no per-event spam.
//! - Directed negotiation (offer / answer / candidate) is tagged with
//!   its recipient (`["p", device_id]`); once every announced peer in
//!   the room advertises [`crate::SIG_CAP_PTAG`], the subscription
//!   narrows to "presence + directed-to-me" and pairwise negotiation
//!   stops being delivered to the whole room (see `desired_filters`).
//!
//! The driver is independent of the engine; the
//! [`crate::SignalingChannel`] trait is the seam.

use std::sync::Arc;
use std::time::{Duration, Instant};

use super::socket::Subscription;
use myownmesh_protocol::locality::{public_endpoints, EndpointPolicy, Scope};
use parking_lot::Mutex;
use serde_json::Value;
use tokio::sync::{broadcast, mpsc, watch};
use tokio::time::sleep;
use tracing::{debug, info, trace, warn};

use super::event::{
    now_secs, NostrEvent, NostrIdentity, SIGNALING_EPHEMERAL_KIND, SIGNALING_EVENT_KIND,
};
use super::handle::derive_room_handle;
use super::shuffle::select_top_n;
use crate::upstream::{ANNOUNCE_BACKOFF_MS, ANNOUNCE_STEADY_MS, PRESENCE_REPLAY_WINDOW_SECS};
use crate::{SignalingMessage, SIG_CAP_PTAG};

/// Configuration for one driver instance.
#[derive(Debug, Clone)]
pub struct NostrDriverConfig {
    /// App-id used in the room-handle derivation. Forks pick
    /// their own here to isolate from upstream.
    pub app_id: String,
    /// Network id (the user-facing identifier; not the room
    /// handle — we derive that from `(app_id, network_id)`).
    pub network_id: String,
    /// Our peer's wire-level device id (the ed25519 pubkey
    /// surfaced by the mesh layer).
    pub device_id: String,
    /// User-supplied relay URLs. Empty = use built-in defaults.
    pub servers: Vec<String>,
    /// Hostnames excluded from the shuffle.
    pub denylist: Vec<String>,
    /// Top-N relays to maintain.
    pub redundancy: usize,
    /// Fall back to the built-in public relays when every primary relay is
    /// unreachable. On by default; the fallback is reactive (only while
    /// the primary set is down) so steady state stays on your own relays.
    pub public_fallback: bool,
    /// Publish presence announces (the periodic ticker and the per-relay
    /// open-announce). `false` is a **listen-only** join: the driver
    /// subscribes to the room and receives every event, but never
    /// advertises this device — to the room, it simply isn't there. The
    /// shape a queue/monitor watcher wants; directed sends (offers /
    /// answers / candidates) are unaffected, so a listen-only peer can
    /// still deliberately dial someone it observed.
    pub announce: bool,
}

/// Inbound signaling events the driver pushes to the engine.
#[derive(Debug, Clone)]
pub enum NostrInbound {
    /// A peer announced their presence in the room.
    PeerAnnounced { device_id: String },
    /// A departure from discovery. A relay may synthesize this on
    /// WebSocket loss while the authenticated peer remains healthy.
    PeerLeft { device_id: String },
    /// A peer addressed us directly with a signaling message.
    Message { from: String, msg: SignalingMessage },
}

/// Outbound signaling messages the engine emits.
#[derive(Debug, Clone)]
pub enum NostrOutbound {
    Announce,
    /// Graceful departure broadcast — the dual of [`Announce`]. Publishes a
    /// `leave` envelope so peers tear our session down promptly instead of
    /// waiting out their heartbeat timeout. Rides the ephemeral kind (like
    /// the rest of the live negotiation traffic) so a relay never replays it
    /// onto a future session.
    Leave,
    DirectedToPeer {
        to: String,
        msg: SignalingMessage,
    },
}

/// Start the driver. Spawns a coordinator task per relay; returns
/// the handle (drop to stop).
pub fn start(
    config: NostrDriverConfig,
    outbound_rx: mpsc::UnboundedReceiver<NostrOutbound>,
    inbound_tx: mpsc::UnboundedSender<NostrInbound>,
) -> NostrDriverHandle {
    let identity = NostrIdentity::generate();
    let room_handle = derive_room_handle(&config.app_id, &config.network_id);
    info!(
        network = %config.network_id,
        room_handle = %&room_handle[..16],
        pubkey = %&identity.pubkey_hex()[..16],
        "starting Nostr driver"
    );

    // Resolve the top-N relay set.
    let pool_storage: Vec<&str>;
    let pool: Vec<&str> = if config.servers.is_empty() {
        super::defaults::DEFAULT_RELAY_URLS.to_vec()
    } else {
        pool_storage = config.servers.iter().map(String::as_str).collect();
        pool_storage
    };
    let denylist = &config.denylist;
    let mut unique = std::collections::BTreeSet::new();
    let filtered: Vec<&str> = pool
        .into_iter()
        .filter(|u| !super::denylist::is_denied(u, denylist) && unique.insert(VenueKey::nostr(u)))
        .collect();
    let selected = select_top_n(&config.app_id, &filtered, config.redundancy);

    // Public-relay fallback pool. Computed now (before `selected` is
    // moved): the built-in public relays, minus the denylist and anything
    // already in the primary set. These are NOT connected in steady state
    // — a supervisor brings them up only after every primary has been down
    // for a grace window, and drops them again once one stays stable, so
    // presence isn't leaked to public infrastructure during normal
    // operation. Off entirely when `public_fallback` is false.
    let fallback_urls: Vec<String> = if config.public_fallback {
        super::defaults::FALLBACK_RELAY_URLS
            .iter()
            .map(|s| s.to_string())
            .filter(|u| {
                !super::denylist::is_denied(u, denylist)
                    && !selected
                        .iter()
                        .any(|url| VenueKey::nostr(url) == VenueKey::nostr(u))
            })
            .collect()
    } else {
        Vec::new()
    };

    // Fan-out channel for outbound events. Capacity is generous
    // so a slow relay can't backpressure the publish side.
    let (publish_tx, _) = broadcast::channel::<Arc<NostrEvent>>(OUTBOUND_REPLAY_CAP);
    // Force-reconnect signal. A bumped generation tells every relay
    // task to drop its current socket and redial *now*, skipping the
    // backoff wait — see `run_relay` / `run_relay_session`. The engine
    // bumps it on resume-from-sleep so a zombie relay socket (a TCP
    // connection the OS never tore down while the host was suspended)
    // is replaced immediately instead of waiting minutes for the
    // kernel to notice the peer is gone. `Arc` so the same sender is
    // shared by the driver tasks (which `.subscribe()` receivers) and
    // the engine (which holds a clone to bump it).
    let force_reconnect = Arc::new(watch::channel(0u64).0);
    // Bumped on every fresh relay connection so the engine can wait for
    // signaling to actually come back after a network change before it
    // renegotiates (see `relay_connected` on `DriverShared`).
    let relay_connected = Arc::new(watch::channel(0u64).0);
    // Subscription-shape signal. `true` = keep the legacy catch-all
    // directed filter (some peer in the room predates recipient tags);
    // `false` = presence + directed-to-me only. Starts conservative
    // (true) and narrows once every announced peer advertises the cap.
    let compat_directed = Arc::new(watch::channel(true).0);
    let shared = Arc::new(DriverShared {
        identity,
        room_handle,
        device_id: config.device_id.clone(),
        venues: Arc::default(),
        primary: selected.iter().cloned().collect(),
        outbound: tokio::sync::Mutex::new(Some(outbound_rx)),
        publish_tx,
        force_reconnect: force_reconnect.clone(),
        relay_connected: relay_connected.clone(),
        seen_event_ids: Mutex::new(std::collections::VecDeque::with_capacity(
            SEEN_EVENT_CAPACITY,
        )),
        outbound_replay: Mutex::new(std::collections::VecDeque::new()),
        room_caps: Mutex::new(std::collections::HashMap::new()),
        endpoints: Mutex::new(EndpointPolicy::default()),
        compat_directed,
        announce: config.announce,
    });
    let mut cancellers = Vec::new();

    // Only a continuously admitted subscription can retire fallback.
    let primary_live = Arc::new(PrimaryVenues {
        start: std::time::Instant::now(),
        recovery: Mutex::default(),
    });

    // Spawn one connection task per primary relay.
    for url in selected {
        let shared = shared.clone();
        let inbound_tx = inbound_tx.clone();
        let cancel_token = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cancel_token_for_task = cancel_token.clone();
        cancellers.push(cancel_token);
        let live = primary_live.clone();
        tokio::spawn(async move {
            run_relay(url, shared, inbound_tx, cancel_token_for_task, Some(live)).await;
        });
    }

    // Spawn the public-relay fallback supervisor (no-op unless the pool is
    // non-empty, i.e. `public_fallback` is on and there are relays to use).
    if !fallback_urls.is_empty() {
        let shared = shared.clone();
        let inbound_tx = inbound_tx.clone();
        let cancel_token = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cancel_token_for_task = cancel_token.clone();
        cancellers.push(cancel_token);
        let primary_live = primary_live.clone();
        tokio::spawn(async move {
            run_fallback_supervisor(
                fallback_urls,
                shared,
                inbound_tx,
                cancel_token_for_task,
                primary_live,
            )
            .await;
        });
    }

    // Spawn the outbound pump.
    let shared_for_outbound = shared.clone();
    let cancel_token = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let cancel_token_for_task = cancel_token.clone();
    cancellers.push(cancel_token);
    tokio::spawn(async move {
        run_outbound_pump(shared_for_outbound, cancel_token_for_task).await;
    });

    // Spawn the global announce task. Single ticker per driver
    // instance (NOT per relay) — fans out via `publish_tx`. See
    // `upstream.rs` item 7 for the schedule rationale and the
    // earlier "N-relay = N-publish" bug it fixes. A listen-only
    // driver never advertises, so the ticker isn't even spawned.
    if config.announce {
        let shared_for_announce = shared.clone();
        let cancel_token = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cancel_token_for_task = cancel_token.clone();
        cancellers.push(cancel_token);
        tokio::spawn(async move {
            run_announcer(shared_for_announce, cancel_token_for_task).await;
        });
    }

    NostrDriverHandle {
        venues: shared.venues.clone(),
        cancellers,
        force_reconnect,
        relay_connected,
    }
}

/// Handle returned by [`start`]. Drop or call [`Self::stop`] to
/// signal every spawned task to exit.
pub struct NostrDriverHandle {
    venues: Arc<VenueStats>,
    cancellers: Vec<Arc<std::sync::atomic::AtomicBool>>,
    force_reconnect: Arc<watch::Sender<u64>>,
    relay_connected: Arc<watch::Sender<u64>>,
}

impl NostrDriverHandle {
    pub fn venue_stats(&self) -> Arc<VenueStats> {
        self.venues.clone()
    }

    pub fn stop(self) {
        for c in &self.cancellers {
            c.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Clone of the force-reconnect signal. The engine stashes this
    /// (see `engine::state::NetworkState::set_relay_reconnect`) and
    /// bumps it to make every relay redial immediately — e.g. on
    /// resume from sleep, when the existing sockets are stale.
    pub fn reconnect_signal(&self) -> Arc<watch::Sender<u64>> {
        self.force_reconnect.clone()
    }

    /// Clone of the relay-connected signal. The engine subscribes and, after
    /// asking for a redial on a network change, waits for the next bump (a
    /// fresh relay session) before renegotiating ICE — so the offer isn't
    /// published into a not-yet-reconnected relay. See
    /// `engine::state::NetworkState::set_relay_connected_signal`.
    pub fn connected_signal(&self) -> Arc<watch::Sender<u64>> {
        self.relay_connected.clone()
    }
}

impl Drop for NostrDriverHandle {
    fn drop(&mut self) {
        for c in &self.cancellers {
            c.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

struct DriverShared {
    endpoints: Mutex<EndpointPolicy>,
    identity: NostrIdentity,
    room_handle: String,
    device_id: String,
    venues: Arc<VenueStats>,
    primary: std::collections::HashSet<String>,
    outbound: tokio::sync::Mutex<Option<mpsc::UnboundedReceiver<NostrOutbound>>>,
    publish_tx: broadcast::Sender<Arc<NostrEvent>>,
    /// Generation counter for forced reconnects. Bumping it wakes
    /// every relay task's `watch::Receiver` so it drops its socket
    /// and redials without waiting out the backoff. See the comment
    /// at the channel's creation in [`start`].
    force_reconnect: Arc<watch::Sender<u64>>,
    /// Monotonic counter bumped each time a relay establishes a fresh
    /// session. The engine waits on a change to this (after asking for a
    /// redial) before it fans out an ICE-restart offer, so the offer isn't
    /// published into a relay that hasn't reconnected yet — those ephemeral
    /// offers/candidates would reach nobody (the "0 remote candidates
    /// arrived" stall). See `engine::network_watch::on_network_change`.
    relay_connected: Arc<watch::Sender<u64>>,
    /// Cross-relay event-ID dedupe ring. Each Nostr event has a
    /// sha256 `id`; the same event published once to N relays
    /// arrives N times if we don't dedupe. Without this, the engine
    /// receives every announce N× (cosmetic log spam) AND every
    /// Offer / Answer N× (functional: calling
    /// `set_remote_description` twice on the same peer connection
    /// puts WebRTC into an unrecoverable state and stalls the
    /// handshake at Sighted — exactly the "they just sit there"
    /// symptom users hit in the field). 2048 entries covers the
    /// busiest realistic mesh comfortably without growing
    /// unboundedly.
    seen_event_ids: Mutex<std::collections::VecDeque<String>>,
    /// Outbound *directed* events (offers / answers / candidates) buffered
    /// while every relay socket was mid-reconnect, when `publish_tx` has no
    /// subscribers and a plain send would be dropped. This is the
    /// network-change race: the engine fires its ICE-restart offers the
    /// same instant the relay redials (both triggered by the IP change),
    /// so without buffering the restart offers vanish into the ~1 s
    /// reconnect window — the peer never hears them and the Offerer side
    /// never recovers (observed directly in the field). The next relay to
    /// (re)connect drains and replays these; see `run_outbound_pump` and
    /// the relay session's subscribe path. Bounded ([`OUTBOUND_REPLAY_CAP`])
    /// and TTL'd ([`OUTBOUND_REPLAY_TTL_MS`]) so a long outage can't grow it
    /// unboundedly or replay an offer the negotiation has moved past.
    outbound_replay: Mutex<std::collections::VecDeque<(std::time::Instant, Arc<NostrEvent>)>>,
    /// Signaling capabilities of every peer that has announced in this
    /// room, keyed by device id: `true` = the peer tags its directed
    /// events with the recipient (`SIG_CAP_PTAG`). Entries leave on
    /// `Leave`. Drives [`DriverShared::compat_directed`].
    room_caps: Mutex<std::collections::HashMap<String, bool>>,
    /// `true` while at least one announced peer predates recipient tags,
    /// so the subscription must keep the legacy catch-all directed
    /// filter. Relay sessions watch this and re-issue their REQ (same
    /// sub id — NIP-01 replaces the filters) when it flips. Narrowing is
    /// what stops every pairwise offer/answer/candidate in the room from
    /// being delivered to every member.
    compat_directed: Arc<watch::Sender<bool>>,
    /// Whether this driver advertises presence at all — `false` is a
    /// listen-only join (see [`NostrDriverConfig::announce`]). Gates the
    /// per-relay open-announce; the periodic announcer isn't even spawned.
    announce: bool,
}

/// Re-evaluate [`DriverShared::compat_directed`] from the current
/// `room_caps` map and signal sessions if it changed. Conservative: an
/// empty room keeps compat on (no evidence everyone tags), and any
/// announced peer without the cap keeps it on.
fn recompute_compat(shared: &DriverShared) {
    let caps = shared.room_caps.lock();
    let need_compat = caps.is_empty() || caps.values().any(|ptag| !*ptag);
    drop(caps);
    shared.compat_directed.send_if_modified(|current| {
        if *current != need_compat {
            debug!(
                room = %&shared.room_handle[..16.min(shared.room_handle.len())],
                need_compat,
                "directed-subscription shape changed"
            );
            *current = need_compat;
            true
        } else {
            false
        }
    });
}

/// The NIP-01 filter set for our room subscription, as the current
/// room composition wants it:
///
///   1. presence (stored kind, replayed over the `since` window),
///   2. directed-to-me negotiation (ephemeral kind, `#p` = us),
///   3. legacy catch-all negotiation — only while `compat` (some peer
///      in the room doesn't tag its directed events yet).
///
/// One REQ, multiple filters (OR semantics), so narrowing is a
/// same-sub-id REQ replacement rather than sub churn.
fn desired_filters(shared: &DriverShared, compat: bool) -> Vec<Value> {
    let since = now_secs().saturating_sub(PRESENCE_REPLAY_WINDOW_SECS);
    let mut filters = vec![
        serde_json::json!({
            "kinds": [SIGNALING_EVENT_KIND],
            "#r": [shared.room_handle.clone()],
            "since": since,
        }),
        // Directed-to-me, plus room-addressed broadcasts: a tagging
        // build stamps broadcast ephemerals (`leave`) with the room
        // handle as their recipient, so the narrowed shape still hears
        // departures. `#p` is an OR-list per NIP-01.
        serde_json::json!({
            "kinds": [SIGNALING_EPHEMERAL_KIND],
            "#r": [shared.room_handle.clone()],
            "#p": [shared.device_id.clone(), shared.room_handle.clone()],
        }),
    ];
    if compat {
        filters.push(serde_json::json!({
            "kinds": [SIGNALING_EPHEMERAL_KIND],
            "#r": [shared.room_handle.clone()],
        }));
    }
    filters
}

/// Serialize the room REQ for `desired_filters`.
fn build_req(shared: &DriverShared, sub_id: &str, compat: bool) -> String {
    let mut arr = vec![
        Value::String("REQ".to_string()),
        Value::String(sub_id.to_string()),
    ];
    arr.extend(desired_filters(shared, compat));
    Value::Array(arr).to_string()
}

use myownmesh_protocol::liveness::{jittered_ms, RelayRetryState, RELAY_STABLE_SESSION_MS};

/// Window size of `seen_event_ids` — re-exported from
/// [`crate::upstream`] which catalogues the rationale alongside the
/// other upstream-Trystero fixes. The dedup itself lives here in
/// the driver where the relay-fanout happens; the constant lives
/// there with the rest of the tuning surface.
use crate::upstream::SEEN_EVENT_CAPACITY;

/// Session aggregates only. No peer, endpoint, address or signaling text.
#[derive(Default)]
pub struct VenueStats {
    fallback_admissions: std::sync::atomic::AtomicU64,
    fallback_negotiations: std::sync::atomic::AtomicU64,
}

impl VenueStats {
    pub fn admissions(&self) -> u64 {
        self.fallback_admissions
            .load(std::sync::atomic::Ordering::Relaxed)
    }
    /// First accepted copy of directed signaling, after fan-out deduplication.
    pub fn negotiations(&self) -> u64 {
        self.fallback_negotiations
            .load(std::sync::atomic::Ordering::Relaxed)
    }
}

fn record_relay_failure(state: &mut RelayRetryState, url: &str, reason: &str) {
    let attempt = state.note_failure();
    if attempt == 1 {
        warn!(relay = %short(url), "relay unavailable: {reason}");
    } else {
        debug!(relay = %short(url), attempt, "relay still unavailable: {reason}");
    }
}

async fn run_relay(
    url: String,
    shared: Arc<DriverShared>,
    inbound_tx: mpsc::UnboundedSender<NostrInbound>,
    cancel: Arc<std::sync::atomic::AtomicBool>,
    live: Option<Arc<PrimaryVenues>>,
) {
    let mut retry = RelayRetryState::default();
    // Receiver for forced reconnects. `borrow_and_update` marks the
    // current generation as seen so a stale value from before this
    // task started can't fire a spurious immediate reconnect.
    let mut force_rx = shared.force_reconnect.subscribe();
    force_rx.borrow_and_update();
    // Include the room in the jitter seed. One process may have several
    // networks on the same relay; device-only jitter gives every one of them
    // the exact same delay and turns a rejection into a synchronized herd.
    let retry_seed = format!("{}:{}:{}", shared.device_id, shared.room_handle, url);
    loop {
        if cancel.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        match Subscription::open(&url, &shared.device_id, &shared.room_handle).await {
            Ok(stream) => {
                let report = run_relay_session(
                    &url,
                    stream,
                    &shared,
                    &inbound_tx,
                    &cancel,
                    &mut force_rx,
                    RelaySessionLifecycle {
                        retry: &mut retry,
                        live: live.as_ref(),
                    },
                )
                .await;
                trace!(relay = %short(&url), outcome = ?report.outcome, admitted = report.admitted, stable = report.stable, "relay session ended");
                match report.outcome {
                    RelaySessionOutcome::ForcedReconnect => {
                        // Engine asked us to redial now (e.g. resume from
                        // sleep). Skip the backoff entirely and reconnect on
                        // the next loop turn so a fresh socket — and the
                        // open-announce it sends — lands immediately.
                        debug!(relay = %short(&url), "forced reconnect — redialing now");
                        retry.reset_forced_reconnect();
                        continue;
                    }
                    RelaySessionOutcome::Cancelled => return,
                    RelaySessionOutcome::Rejected(reason) => {
                        record_relay_failure(
                            &mut retry,
                            &url,
                            &format!("session rejected by relay ({reason})"),
                        );
                    }
                    RelaySessionOutcome::Error(reason) if !report.stable => {
                        record_relay_failure(&mut retry, &url, &reason);
                    }
                    RelaySessionOutcome::SocketClosed if !report.stable => {
                        record_relay_failure(
                            &mut retry,
                            &url,
                            "session closed before becoming stable",
                        );
                    }
                    RelaySessionOutcome::Error(reason) => {
                        debug!(relay = %short(&url), "stable relay session ended with error: {reason}");
                    }
                    RelaySessionOutcome::SocketClosed => {}
                }
            }
            Err(e) => {
                record_relay_failure(&mut retry, &url, &format!("connect failed: {e}"));
            }
        }
        if cancel.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        // Reconnect backoff: 2 / 4 / 8 / 16 / 32 s capped at 60 s — the
        // increment precedes the shift, so a 1 s wait is unreachable —
        // then jittered ±15% per node so a shared outage (relay restart,
        // site-wide blip) doesn't recover as a synchronized redial herd.
        // A forced-reconnect bump cuts the wait short so resume-from-sleep
        // recovery doesn't sit through a backoff that accrued while the
        // host was suspended.
        let wait_ms = retry.next_wait_ms(&retry_seed);
        debug!(relay = %short(&url), wait_ms, "relay backoff before reconnect");
        tokio::select! {
            _ = sleep(Duration::from_millis(wait_ms)) => {}
            _ = force_rx.changed() => {
                debug!(relay = %short(&url), "forced reconnect during backoff — redialing now");
                retry.reset_forced_reconnect();
            }
        }
    }
}

/// How often the fallback supervisor samples primary-relay health.
const FALLBACK_POLL_MS: u64 = 3_000;

use myownmesh_protocol::recovery::{
    StandbyAction, VenueKey, VenueRecovery, FALLBACK_ACTIVATION_GRACE_MS,
};

struct PrimaryVenues {
    start: std::time::Instant,
    recovery: Mutex<VenueRecovery>,
}

impl PrimaryVenues {
    fn now(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }
}

/// Supervises the public-relay fallback. Steady state: idle, sampling
/// `primary_live`. When every primary relay has been down for
/// [`FALLBACK_ACTIVATION_GRACE_MS`] it spawns a `run_relay` task per
/// fallback URL. Keep them through a short overlap while a primary
/// demonstrates stability, then release every fallback subscription.
async fn run_fallback_supervisor(
    urls: Vec<String>,
    shared: Arc<DriverShared>,
    inbound_tx: mpsc::UnboundedSender<NostrInbound>,
    cancel: Arc<std::sync::atomic::AtomicBool>,
    primary_live: Arc<PrimaryVenues>,
) {
    use std::sync::atomic::Ordering::SeqCst;

    // Cancel tokens for the fallback relay tasks currently running.
    let mut active: Vec<Arc<std::sync::atomic::AtomicBool>> = Vec::new();

    loop {
        if cancel.load(SeqCst) {
            for c in &active {
                c.store(true, SeqCst);
            }
            return;
        }

        let decision = primary_live.recovery.lock().action(
            !active.is_empty(),
            primary_live.now(),
            FALLBACK_ACTIVATION_GRACE_MS,
        );
        match decision {
            StandbyAction::Activate => {
                warn!(
                    count = urls.len(),
                    "primary signaling unreachable — bringing up public fallback relays"
                );
                for url in &urls {
                    let task_cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
                    active.push(task_cancel.clone());
                    let shared = shared.clone();
                    let inbound_tx = inbound_tx.clone();
                    let url = url.clone();
                    tokio::spawn(async move {
                        run_relay(url, shared, inbound_tx, task_cancel, None).await;
                    });
                }
            }
            StandbyAction::Retire => {
                info!("primary signaling recovered — standing down public fallback relays");
                for c in &active {
                    c.store(true, SeqCst);
                }
                active.clear();
            }
            StandbyAction::Hold => {}
        }

        sleep(Duration::from_millis(FALLBACK_POLL_MS)).await;
    }
}

#[derive(Debug)]
#[allow(dead_code)] // Some variants are read only via their Debug impl in trace logs.
enum RelaySessionOutcome {
    Cancelled,
    SocketClosed,
    Error(String),
    /// The WebSocket upgrade succeeded, but the relay explicitly refused the
    /// Nostr session (for example, its connection-capacity NOTICE).
    Rejected(String),
    /// The engine bumped the force-reconnect signal — drop this socket
    /// and redial immediately, skipping the backoff. Matched in
    /// [`run_relay`].
    ForcedReconnect,
}

#[derive(Debug)]
struct RelaySessionReport {
    outcome: RelaySessionOutcome,
    /// The relay returned EOSE for our room subscription.
    admitted: bool,
    /// The admitted session survived [`RELAY_STABLE_SESSION_MS`].
    stable: bool,
}

struct RelaySessionLifecycle<'a> {
    retry: &'a mut RelayRetryState,
    live: Option<&'a Arc<PrimaryVenues>>,
}

impl RelaySessionReport {
    fn early(outcome: RelaySessionOutcome) -> Self {
        Self {
            outcome,
            admitted: false,
            stable: false,
        }
    }
}

/// How often the relay read loop wakes on an otherwise-idle socket to
/// re-check the cancel flag. The loop wakes immediately on any inbound
/// frame or outbound publish; this bounds how long a *stopped* driver
/// (handle dropped / `stop()`) holds an idle socket open before it tears
/// it down — which is what lets an intelligent relay emit our `leave`
/// promptly rather than waiting on its own connection timeout.
const RELAY_CANCEL_POLL_MS: u64 = 250;

async fn run_relay_session(
    url: &str,
    mut stream: Subscription,
    shared: &Arc<DriverShared>,
    inbound_tx: &mpsc::UnboundedSender<NostrInbound>,
    cancel: &Arc<std::sync::atomic::AtomicBool>,
    force_rx: &mut watch::Receiver<u64>,
    lifecycle: RelaySessionLifecycle<'_>,
) -> RelaySessionReport {
    // Open the room subscription — one REQ, several filters (see
    // `desired_filters`):
    //   - presence on the stored kind, with a `since` window that
    //     replays the last few minutes so a late joiner discovers
    //     everyone already here;
    //   - directed-to-me negotiation on the ephemeral kind (`#p` us);
    //   - while any peer in the room predates recipient tags, a
    //     legacy catch-all for untagged negotiation.
    // Ephemeral events are never stored, so `since` governs presence
    // replay only — negotiation always arrives live (see
    // `event::SIGNALING_EPHEMERAL_KIND`).
    let sub_id = stream.id.as_str();
    // Watch the subscription-shape signal; `borrow_and_update` seeds the
    // shape this session subscribes with and marks it seen, so only a
    // *later* flip re-issues the REQ.
    let mut compat_rx = shared.compat_directed.subscribe();
    let mut compat = *compat_rx.borrow_and_update();
    let req_text = build_req(shared, sub_id, compat);

    if let Err(e) = stream.request(req_text).await {
        return RelaySessionReport::early(RelaySessionOutcome::Error(format!("send REQ: {e}")));
    }

    // Subscribe to the broadcast so outbound events fan to this socket.
    // Announce ticking lives in `run_announcer` — one shared task
    // per driver instance, not one per relay — so the per-cycle
    // publish rate doesn't scale with relay count.
    let mut publish_rx = shared.publish_tx.subscribe();

    // Replay any directed events buffered while every relay was
    // mid-reconnect (the network-change race — see
    // `DriverShared::outbound_replay`). Now that this socket is subscribed,
    // re-publish them so they fan out to every connected relay and reach
    // the peer; draining means only the first relay back replays. This is
    // what lets the Offerer side's ICE-restart offers survive the relay
    // redial instead of being dropped.
    {
        let fresh = {
            let mut buf = shared.outbound_replay.lock();
            drain_fresh_outbound(&mut buf, std::time::Instant::now())
        };
        if !fresh.is_empty() {
            debug!(
                relay = %short(url),
                count = fresh.len(),
                "replaying buffered outbound events after relay reconnect"
            );
            for event in fresh {
                let _ = shared.publish_tx.send(event);
            }
        }
    }

    // One-shot "hello, I'm on this relay" publish so a freshly
    // (re)connected relay immediately learns we're here, rather
    // than waiting up to ANNOUNCE_STEADY_MS for the next global
    // tick. Cheap — the relay-side dedup (by event id) means a
    // tick that fires shortly after is harmless. Skipped on a
    // listen-only join: a watcher's presence is nobody's business.
    if shared.announce {
        let event = build_announce_event(shared);
        let frame = serde_json::json!(["EVENT", event]).to_string();
        if let Err(e) = stream.publish(frame).await {
            return RelaySessionReport::early(RelaySessionOutcome::Error(format!(
                "send open-announce: {e}"
            )));
        }
    }

    let admission = tokio::time::sleep(Duration::from_secs(10));
    tokio::pin!(admission);
    let mut admitted_at: Option<Instant> = None;
    let mut stable = false;
    let outcome = loop {
        if !stable
            && admitted_at
                .is_some_and(|at| at.elapsed() >= Duration::from_millis(RELAY_STABLE_SESSION_MS))
        {
            stable = true;
            let recovered_after = lifecycle.retry.note_stable();
            if recovered_after > 0 {
                info!(
                    relay = %short(url),
                    attempts = recovered_after,
                    "relay session stable after failed attempts"
                );
            }
        }
        if cancel.load(std::sync::atomic::Ordering::SeqCst) {
            break RelaySessionOutcome::Cancelled;
        }
        tokio::select! {
            _ = &mut admission, if admitted_at.is_none() => {
                break RelaySessionOutcome::Error("subscription acknowledgement timed out".into());
            }
            msg = stream.rx.recv() => {
                let Some(frame) = msg else { break RelaySessionOutcome::SocketClosed };
                match relay_control_frame(&frame) {
                    RelayControlFrame::Rejected(reason) => {
                        break RelaySessionOutcome::Rejected(reason);
                    }
                    RelayControlFrame::Eose if admitted_at.is_none() => {
                        admitted_at = Some(Instant::now());
                        if lifecycle.retry.note_admitted() {
                            info!(relay = %short(url), "relay connected");
                        } else {
                            debug!(relay = %short(url), "relay session re-admitted");
                        }
                        // A room subscription is actually live now. Tell the
                        // engine/fallback supervisor here, not at WebSocket
                        // upgrade time where a policy NOTICE can still reject
                        // the session.
                        shared
                            .relay_connected
                            .send_modify(|g| *g = g.wrapping_add(1));
                        if let Some(c) = lifecycle.live {
                            c.recovery.lock().admitted(VenueKey::nostr(url), c.now());
                        } else {
                            shared.venues.fallback_admissions.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                    _ => {}
                }
                if let Err(e) = handle_inbound_frame(url, &frame, shared, inbound_tx) {
                    trace!(relay = %short(url), "inbound frame parse: {e}");
                }
            }
            publish = publish_rx.recv() => {
                match publish {
                    Ok(event) => {
                        let frame = serde_json::json!(["EVENT", &*event]).to_string();
                        if let Err(e) = stream.publish(frame).await {
                            break RelaySessionOutcome::Error(format!("send publish: {e}"));
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        break RelaySessionOutcome::Cancelled;
                    }
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        warn!(relay = %short(url), "publish bus lagged {n} events");
                    }
                }
            }
            // Forced reconnect — the engine bumped the generation
            // (resume-from-sleep, etc.). Tear this session down so
            // `run_relay` redials immediately onto a fresh socket. We
            // skip the clean Close frame here: the whole point is that
            // the existing socket is likely a zombie, so spending up to
            // a second trying to close it gracefully would defeat the
            // "reconnect now" intent.
            _ = force_rx.changed() => {
                stream.retire();
                break RelaySessionOutcome::ForcedReconnect;
            }
            // The room's directed-subscription shape changed (a legacy
            // peer appeared, or the last one left). Re-issue the REQ
            // under the same sub id — NIP-01 replaces the filters in
            // place, no unsubscribe round-trip needed.
            changed = compat_rx.changed() => {
                if changed.is_ok() {
                    let now_compat = *compat_rx.borrow_and_update();
                    if now_compat != compat {
                        compat = now_compat;
                        let req_text = build_req(shared, sub_id, compat);
                        debug!(relay = %short(url), compat, "re-issuing room REQ (subscription shape changed)");
                        if let Err(e) = stream.request(req_text).await {
                            break RelaySessionOutcome::Error(format!("send REQ: {e}"));
                        }
                    }
                }
            }
            // Idle-wake so a stopped/dropped handle is noticed within one
            // poll interval even on a quiet socket. Without this, a
            // `read.next()` parked on an idle connection could hold the
            // socket open long after `stop()`, delaying the relay's
            // departure signal. Normal traffic wakes the loop sooner via
            // the branches above; this only bites when nothing is moving.
            _ = tokio::time::sleep(std::time::Duration::from_millis(RELAY_CANCEL_POLL_MS)) => {}
        }
    };

    let admitted = admitted_at.is_some();
    if admitted {
        if let Some(c) = lifecycle.live {
            c.recovery.lock().lost(&VenueKey::nostr(url), c.now());
        }
    }
    RelaySessionReport {
        outcome,
        admitted,
        stable,
    }
}

#[derive(Debug, PartialEq, Eq)]
enum RelayControlFrame {
    Eose,
    Rejected(String),
    Other,
}

/// Extract only lifecycle-significant NIP-01 frames. A capacity NOTICE is an
/// admission rejection, not a successful session followed by an ordinary
/// disconnect.
fn relay_control_frame(frame: &str) -> RelayControlFrame {
    let Ok(value) = serde_json::from_str::<Value>(frame) else {
        return RelayControlFrame::Other;
    };
    let Some(arr) = value.as_array() else {
        return RelayControlFrame::Other;
    };
    match arr.first().and_then(Value::as_str) {
        Some("EOSE") => RelayControlFrame::Eose,
        Some("CLOSED") => RelayControlFrame::Rejected("subscription closed".into()),
        Some("NOTICE") => {
            let body = arr.get(1).and_then(Value::as_str).unwrap_or("");
            if body.to_ascii_lowercase().contains("too many connections")
                || body.starts_with("rate limit exceeded")
            {
                RelayControlFrame::Rejected(body.to_string())
            } else {
                RelayControlFrame::Other
            }
        }
        _ => RelayControlFrame::Other,
    }
}

/// Global announce ticker. One instance per driver; publishes
/// presence events via `publish_tx` on the schedule defined by
/// [`ANNOUNCE_BACKOFF_MS`] / [`ANNOUNCE_STEADY_MS`].
///
/// The first announce fires immediately on driver start (a fresh
/// joiner wants to be visible to existing peers without delay).
/// Subsequent waits follow the curve in `upstream.rs` item 7:
/// a startup retry followed by the jittered two-minute heartbeat.
async fn run_announcer(shared: Arc<DriverShared>, cancel: Arc<std::sync::atomic::AtomicBool>) {
    let mut count: usize = 0;
    loop {
        if cancel.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        let event = build_announce_event(&shared);
        // `publish_tx` is a broadcast — every connected relay's
        // run_relay loop receives this on its `publish_rx` and
        // writes it to its own socket. One tick → one publish →
        // N writes (one per relay), independent of how many
        // relays are currently connected.
        let _ = shared.publish_tx.send(Arc::new(event));

        let base_ms = ANNOUNCE_BACKOFF_MS
            .get(count)
            .copied()
            .unwrap_or(ANNOUNCE_STEADY_MS);
        // Jitter the steady cadence (±15%) so nodes that came up together
        // — a site restoring power, a fleet rebooting after an update —
        // don't publish their presence in the same instant every cycle
        // forever. The dense early schedule stays exact: it exists to make
        // a fresh joiner visible fast, and determinism there keeps tests
        // and traces legible.
        let wait_ms = if base_ms == ANNOUNCE_STEADY_MS {
            jittered_ms(base_ms, &shared.device_id, count as u64)
        } else {
            base_ms
        };
        count = count.saturating_add(1);

        // Cancellation-aware sleep: chunked at 1s so a stop()
        // call doesn't have to wait a full steady tick to take
        // effect. Bounded by `chunk` since wait_ms can exceed it.
        let mut remaining = wait_ms;
        const CHUNK_MS: u64 = 1_000;
        while remaining > 0 {
            if cancel.load(std::sync::atomic::Ordering::SeqCst) {
                return;
            }
            let step = remaining.min(CHUNK_MS);
            sleep(Duration::from_millis(step)).await;
            remaining = remaining.saturating_sub(step);
        }
    }
}

fn handle_inbound_frame(
    url: &str,
    frame: &str,
    shared: &Arc<DriverShared>,
    inbound_tx: &mpsc::UnboundedSender<NostrInbound>,
) -> Result<(), String> {
    let value: Value = serde_json::from_str(frame).map_err(|e| e.to_string())?;
    let arr = value.as_array().ok_or_else(|| "not an array".to_string())?;
    let tag = arr.first().and_then(|v| v.as_str()).unwrap_or("");
    match tag {
        "EVENT" => {
            let event_value = arr.get(2).ok_or_else(|| "missing event body".to_string())?;
            let event: NostrEvent =
                serde_json::from_value(event_value.clone()).map_err(|e| e.to_string())?;
            // Never trust a relay to have performed NIP-01 verification for us.
            // Verify before touching the dedup ring: otherwise an invalid frame
            // that reuses a real event id can suppress the later authentic one.
            if !event.verify() {
                trace!(relay = %short(url), "invalid nostr event dropped");
                return Ok(());
            }
            if !event.tags.iter().any(|tag| {
                tag.first().map(String::as_str) == Some("r")
                    && tag.get(1) == Some(&shared.room_handle)
            }) {
                trace!(relay = %short(url), "nostr event for another room dropped");
                return Ok(());
            }
            // Skip events we sent ourselves.
            if event.pubkey == shared.identity.pubkey_hex() {
                return Ok(());
            }
            let envelope: SignalingEnvelope =
                serde_json::from_str(&event.content).map_err(|e| e.to_string())?;
            if !envelope.addressed_to(&shared.device_id) || envelope.from == shared.device_id {
                return Ok(());
            }
            // Another venue may have delivered the same event first. Its
            // ID suppresses duplicate negotiations, not routing observations.
            if let Some(scope) = event_value
                .get("mom_scope")
                .and_then(|v| serde_json::from_value::<Scope>(v.clone()).ok())
            {
                if matches!(
                    (&envelope.msg, event.kind),
                    (SignalingMessage::Announce { .. }, SIGNALING_EVENT_KIND)
                        | (
                            SignalingMessage::Offer { .. }
                                | SignalingMessage::Answer { .. }
                                | SignalingMessage::Candidate { .. },
                            SIGNALING_EPHEMERAL_KIND
                        )
                ) {
                    shared.endpoints.lock().observe(
                        &envelope.from,
                        scope,
                        event.created_at,
                        now_secs(),
                    );
                }
            }
            // Cross-relay dedup. The same Nostr event (same sha256
            // `id`) gets delivered by every relay that has it — with
            // `signaling.redundancy` typically 4-5, that's a 4-5×
            // amplification on every announce, offer, answer, and
            // candidate. The engine layer above us is mostly
            // idempotent on announces (`ensure_peer_session`
            // short-circuits) but NOT on Offer/Answer:
            // `set_remote_description` on an already-stable
            // RTCPeerConnection puts WebRTC into a permanently
            // wedged state — exactly the "they just sit there"
            // symptom users see when peers reach Sighted and
            // nothing advances. Filtering by event ID here is the
            // canonical fix per `upstream.rs` item 5: signaling-layer
            // concerns belong in signaling-layer code, not bolted
            // into every engine handler.
            {
                let mut seen = shared.seen_event_ids.lock();
                if seen.iter().any(|id| id == &event.id) {
                    return Ok(()); // already delivered via another relay
                }
                if seen.len() >= SEEN_EVENT_CAPACITY {
                    seen.pop_front();
                }
                seen.push_back(event.id.clone());
            }
            // Enforce the presence/negotiation kind split on receive.
            // This is the receive-side half of the replay fix: a
            // stored-kind event can be replayed from history, so we
            // only ever honour an Announce there; an offer/answer/
            // candidate must arrive live on the ephemeral kind. A
            // directed message on the stored kind is stale history
            // (a pre-split build, or a relay that wrongly persisted
            // an ephemeral event) and is dropped rather than applied
            // as a remote description against dead ICE credentials.
            match envelope.msg {
                SignalingMessage::Announce { peer_id, caps } => {
                    if event.kind != SIGNALING_EVENT_KIND {
                        trace!(
                            relay = %short(url),
                            kind = event.kind,
                            "ignoring announce on non-presence kind"
                        );
                        return Ok(());
                    }
                    if peer_id == shared.device_id {
                        return Ok(());
                    }
                    // Track whether this peer tags its directed events; the
                    // room-wide verdict decides whether our subscription
                    // still needs the legacy catch-all filter.
                    {
                        let ptag = caps.iter().any(|c| c == SIG_CAP_PTAG);
                        shared.room_caps.lock().insert(peer_id.clone(), ptag);
                    }
                    recompute_compat(shared);
                    let _ = inbound_tx.send(NostrInbound::PeerAnnounced { device_id: peer_id });
                }
                SignalingMessage::Leave { peer_id } => {
                    // Departure rides the ephemeral kind like the rest of
                    // the live negotiation traffic — a stored-kind "leave"
                    // would be stale history, so drop it.
                    if event.kind != SIGNALING_EPHEMERAL_KIND {
                        trace!(
                            relay = %short(url),
                            kind = event.kind,
                            "ignoring leave on non-ephemeral kind"
                        );
                        return Ok(());
                    }
                    if peer_id == shared.device_id {
                        return Ok(());
                    }
                    // The departed peer no longer votes on the room's
                    // subscription shape — the last legacy peer leaving is
                    // exactly when the catch-all filter can narrow away.
                    shared.room_caps.lock().remove(&peer_id);
                    recompute_compat(shared);
                    let _ = inbound_tx.send(NostrInbound::PeerLeft { device_id: peer_id });
                }
                other => {
                    if event.kind != SIGNALING_EPHEMERAL_KIND {
                        trace!(
                            relay = %short(url),
                            kind = event.kind,
                            "dropping replayed/stored-kind negotiation message"
                        );
                        return Ok(());
                    }
                    if !shared.primary.contains(url) {
                        shared
                            .venues
                            .fallback_negotiations
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    let _ = inbound_tx.send(NostrInbound::Message {
                        from: envelope.from,
                        msg: other,
                    });
                }
            }
        }
        "EOSE" => {
            trace!(relay = %short(url), "EOSE");
        }
        "NOTICE" => {
            let body = arr.get(1).and_then(|v| v.as_str()).unwrap_or("");
            // Keep the full message for lifecycle classification above.
            // Only render a bounded, escaped excerpt in human logs.
            debug!(relay = %short(url), notice = ?body.chars().take(256).collect::<String>(), "relay notice");
        }
        _ => {
            trace!(relay = %short(url), "unhandled tag: {tag}");
        }
    }
    Ok(())
}

use myownmesh_protocol::{event::sign_envelope, signaling::SignalingEnvelope};

/// The one announce builder — the periodic ticker, the per-session
/// open-announce, and the engine-driven reactive announce all publish
/// exactly this event, so there is a single place the announce's shape
/// (and its advertised signaling caps) can ever change.
fn build_announce_event(shared: &DriverShared) -> NostrEvent {
    let envelope = SignalingEnvelope {
        from: shared.device_id.clone(),
        to: None,
        msg: SignalingMessage::Announce {
            peer_id: shared.device_id.clone(),
            caps: vec![SIG_CAP_PTAG.to_string()],
        },
    };
    sign_envelope(&shared.identity, &shared.room_handle, &envelope, now_secs())
}

/// Cap on the outbound replay buffer — see [`DriverShared::outbound_replay`].
/// A network change produces a handful of offers plus a candidate trickle
/// per peer; 256 covers a large mesh's burst with headroom while bounding
/// memory if every relay stays down.
const OUTBOUND_REPLAY_CAP: usize = 256;

/// Buffered outbound events older than this are stale — the ICE
/// negotiation they belonged to has moved on — and are dropped rather than
/// replayed. Comfortably longer than a relay reconnect (sub-second to
/// ~2 s), shorter than the engine's checking-timeout, so a replay always
/// lands inside the attempt it was meant for.
pub(super) const OUTBOUND_REPLAY_TTL_MS: u64 = 10_000;

/// Push an outbound event onto the replay buffer, evicting the oldest if
/// it would exceed [`OUTBOUND_REPLAY_CAP`].
fn push_outbound_replay(
    buf: &mut std::collections::VecDeque<(std::time::Instant, Arc<NostrEvent>)>,
    now: std::time::Instant,
    event: Arc<NostrEvent>,
) {
    buf.push_back((now, event));
    while buf.len() > OUTBOUND_REPLAY_CAP {
        buf.pop_front();
    }
}

/// Drain the replay buffer, returning the events still within
/// [`OUTBOUND_REPLAY_TTL_MS`] in order. Stale entries are discarded; the
/// buffer is emptied either way, so the first relay back replays and the
/// rest see nothing.
fn drain_fresh_outbound(
    buf: &mut std::collections::VecDeque<(std::time::Instant, Arc<NostrEvent>)>,
    now: std::time::Instant,
) -> Vec<Arc<NostrEvent>> {
    let ttl = Duration::from_millis(OUTBOUND_REPLAY_TTL_MS);
    buf.drain(..)
        .filter(|(t, _)| now.duration_since(*t) <= ttl)
        .map(|(_, e)| e)
        .collect()
}

async fn run_outbound_pump(shared: Arc<DriverShared>, cancel: Arc<std::sync::atomic::AtomicBool>) {
    let mut rx_guard = shared.outbound.lock().await;
    let Some(mut rx) = rx_guard.take() else {
        return;
    };
    drop(rx_guard);
    while let Some(outbound) = rx.recv().await {
        if cancel.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        // Presence rides the stored kind; directed negotiation rides
        // the ephemeral kind so it's never replayed onto a future
        // session. The kind is chosen by message class, not content.
        let (event, kind) = match outbound {
            // Same builder as the ticker and the open-announce — one
            // announce shape, one place to change it.
            NostrOutbound::Announce => (
                Arc::new(build_announce_event(&shared)),
                SIGNALING_EVENT_KIND,
            ),
            // A departure is a broadcast (no `to`) on the ephemeral kind —
            // same envelope shape an intelligent signaling server synthesises
            // on a socket close (see `server::build_leave_event`), so
            // receivers handle a self-announced leave identically.
            NostrOutbound::Leave => {
                let envelope = SignalingEnvelope {
                    from: shared.device_id.clone(),
                    to: None,
                    msg: SignalingMessage::Leave {
                        peer_id: shared.device_id.clone(),
                    },
                };
                let event =
                    sign_envelope(&shared.identity, &shared.room_handle, &envelope, now_secs());
                (Arc::new(event), SIGNALING_EPHEMERAL_KIND)
            }
            // Directed negotiation carries its recipient both in the
            // envelope (`to`, the receive-side check) and as a `["p", …]`
            // tag — the tag is what lets subscribers narrow their REQ to
            // "directed to me" so the relay stops fanning every pairwise
            // negotiation to the whole room. See `SIG_CAP_PTAG`.
            NostrOutbound::DirectedToPeer { to, msg } => {
                let msg = if shared.endpoints.lock().remote(&to, now_secs()) {
                    let Some(filtered) = public_endpoints(msg) else {
                        continue;
                    };
                    filtered
                } else {
                    msg
                };
                let envelope = SignalingEnvelope {
                    from: shared.device_id.clone(),
                    to: Some(to.clone()),
                    msg,
                };
                let event =
                    sign_envelope(&shared.identity, &shared.room_handle, &envelope, now_secs());
                (Arc::new(event), SIGNALING_EPHEMERAL_KIND)
            }
        };
        // Fan out to every connected relay session via the
        // broadcast bus. Sessions that aren't subscribed yet
        // (still connecting / reconnecting) will pick up the
        // next event after their subscribe — for the
        // active-handshake path that's the periodic announce
        // running on each relay's own timer.
        if shared.publish_tx.receiver_count() == 0 {
            // Every relay is mid-reconnect. Buffer directed negotiation
            // (offers / answers / candidates, on the ephemeral kind) so the
            // next relay up replays it — without this the network-change
            // ICE-restart offers are lost to the reconnect window and the
            // Offerer side never recovers. Announce rides the stored kind
            // and is self-healing (the periodic tick + each relay's
            // open-announce re-send it), so buffering it would only add a
            // redundant publish.
            if kind == SIGNALING_EPHEMERAL_KIND {
                let mut buf = shared.outbound_replay.lock();
                push_outbound_replay(&mut buf, std::time::Instant::now(), event);
                debug!(
                    "no relay subscribers ready; buffered directed event for replay on reconnect"
                );
            } else {
                debug!("no relay subscribers ready; announce dropped (re-ticks on reconnect)");
            }
            continue;
        }
        let _ = shared.publish_tx.send(event);
    }
}

fn short(url: &str) -> &str {
    url.strip_prefix("wss://")
        .or_else(|| url.strip_prefix("ws://"))
        .unwrap_or(url)
        .split('/')
        .next()
        .unwrap_or(url)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nostr::event::NostrIdentity;

    #[test]
    fn fallback_waits_for_outage_and_stable_readmission() {
        let mut venues = VenueRecovery::default();
        let grace = FALLBACK_ACTIVATION_GRACE_MS;
        let venue = VenueKey::nostr("wss://a");
        assert_eq!(venues.action(false, grace - 1, grace), StandbyAction::Hold);
        assert_eq!(venues.action(false, grace, grace), StandbyAction::Activate);
        assert_eq!(venues.action(true, grace * 2, grace), StandbyAction::Hold);
        venues.admitted(venue.clone(), grace * 2);
        assert_eq!(
            venues.action(true, grace * 2 + 1, grace),
            StandbyAction::Hold
        );
        venues.lost(&venue, grace * 2 + 2);
        venues.admitted(venue, grace * 3);
        assert_eq!(
            venues.action(true, grace * 3 + RELAY_STABLE_SESSION_MS, grace),
            StandbyAction::Retire
        );
        assert_eq!(venues.action(false, grace * 4, grace), StandbyAction::Hold);
    }

    // The isolated peer lost its primary. Its sibling still has a path
    // to the same Nostr endpoint. Exercise both real sockets, subscriptions,
    // signed events, deduplication and retirement, without public traffic.
    #[tokio::test]
    async fn asymmetric_outage_meets_on_nostr_and_retires_after_stable_return() {
        use crate::server::{Limits, SignalingServer};
        use std::{
            sync::atomic::{AtomicBool, Ordering},
            time::Instant,
        };
        let relay = SignalingServer::start("127.0.0.1", 0, Limits::default())
            .await
            .unwrap();
        let url = format!("ws://{}", relay.local_addr());
        let left = fixture_shared();
        let mut right = fixture_shared();
        Arc::get_mut(&mut right).unwrap().device_id = "right-device".into();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (right_tx, _right_rx) = mpsc::unbounded_channel();
        let cancelled = Arc::new(AtomicBool::new(false));
        let clock = Arc::new(PrimaryVenues {
            start: Instant::now()
                - Duration::from_millis(FALLBACK_ACTIVATION_GRACE_MS + RELAY_STABLE_SESSION_MS),
            recovery: Mutex::default(),
        });
        let supervisor = tokio::spawn(run_fallback_supervisor(
            vec![url.clone()],
            left.clone(),
            tx,
            cancelled.clone(),
            clock.clone(),
        ));
        let other = tokio::spawn(run_relay(
            url,
            right.clone(),
            right_tx,
            cancelled.clone(),
            Some(Arc::new(PrimaryVenues {
                start: Instant::now(),
                recovery: Mutex::default(),
            })),
        ));
        tokio::time::timeout(Duration::from_secs(10), async {
            while left.venues.admissions() == 0 || *right.relay_connected.borrow() == 0 {
                sleep(Duration::from_millis(20)).await;
            }
            let msg = SignalingMessage::Offer {
                peer_id: right.device_id.clone(),
                offer_id: "same".into(),
                sdp: "opaque".into(),
            };
            let envelope = SignalingEnvelope {
                from: right.device_id.clone(),
                to: Some(left.device_id.clone()),
                msg,
            };
            let event = Arc::new(sign_envelope(
                &right.identity,
                &right.room_handle,
                &envelope,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs(),
            ));
            right.publish_tx.send(event.clone()).unwrap();
            right.publish_tx.send(event).unwrap();
            while let Some(message) = rx.recv().await {
                if let NostrInbound::Message { from, .. } = message {
                    assert_eq!(from, right.device_id);
                    break;
                }
            }
        })
        .await
        .expect("directed negotiation over the fallback Venue");
        assert_eq!(left.venues.negotiations(), 1);
        let key = VenueKey::nostr("wss://primary.example");
        clock.recovery.lock().admitted(key.clone(), clock.now());
        sleep(Duration::from_millis(FALLBACK_POLL_MS + 100)).await;
        assert_eq!(
            left.publish_tx.receiver_count(),
            1,
            "brief return retains fallback"
        );
        clock.recovery.lock().lost(&key, clock.now());
        clock
            .recovery
            .lock()
            .admitted(key, clock.now() - RELAY_STABLE_SESSION_MS);
        tokio::time::timeout(Duration::from_secs(8), async {
            while left.publish_tx.receiver_count() != 0 {
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("stable return retires fallback");
        cancelled.store(true, Ordering::SeqCst);
        supervisor.await.unwrap();
        other.await.unwrap();
    }

    fn test_event(signer: &NostrIdentity, n: u8) -> Arc<NostrEvent> {
        let envelope = SignalingEnvelope {
            from: "peer".into(),
            to: Some("self-device".into()),
            msg: SignalingMessage::Announce {
                peer_id: format!("p{n}"),
                caps: Vec::new(),
            },
        };
        Arc::new(crate::nostr::event::make_event(
            signer,
            SIGNALING_EPHEMERAL_KIND,
            vec![vec!["r".into(), "test-room".into()]],
            serde_json::to_string(&envelope).unwrap(),
            1_700_000_000,
        ))
    }

    #[test]
    fn outbound_replay_caps_at_limit_evicting_oldest() {
        use std::collections::VecDeque;
        let id = NostrIdentity::generate();
        let now = std::time::Instant::now();
        let mut buf: VecDeque<(std::time::Instant, Arc<NostrEvent>)> = VecDeque::new();
        for n in 0..(OUTBOUND_REPLAY_CAP as u32 + 50) {
            push_outbound_replay(&mut buf, now, test_event(&id, n as u8));
        }
        assert_eq!(
            buf.len(),
            OUTBOUND_REPLAY_CAP,
            "buffer must not grow past the cap"
        );
    }

    #[test]
    fn drain_fresh_outbound_keeps_recent_drops_stale_and_empties() {
        use std::collections::VecDeque;
        let id = NostrIdentity::generate();
        // Use Add (not Sub) to build a reference "now" 60 s ahead of the
        // stale timestamp — avoids any Instant underflow on a freshly
        // booted host while still putting the first event well past the TTL.
        let base = std::time::Instant::now();
        let now = base + Duration::from_secs(60);
        let mut buf: VecDeque<(std::time::Instant, Arc<NostrEvent>)> = VecDeque::new();
        push_outbound_replay(&mut buf, base, test_event(&id, 1)); // 60 s old → stale
        push_outbound_replay(&mut buf, now, test_event(&id, 2)); // fresh
        push_outbound_replay(&mut buf, now, test_event(&id, 3)); // fresh
        let fresh = drain_fresh_outbound(&mut buf, now);
        assert_eq!(fresh.len(), 2, "only the two fresh events should replay");
        assert!(
            buf.is_empty(),
            "drain empties the buffer regardless of which entries were stale"
        );
    }

    fn fixture_shared() -> Arc<DriverShared> {
        let identity = NostrIdentity::generate();
        let (publish_tx, _) = broadcast::channel::<Arc<NostrEvent>>(16);
        let (_out_tx, out_rx) = mpsc::unbounded_channel::<NostrOutbound>();
        Arc::new(DriverShared {
            identity,
            room_handle: "test-room".into(),
            device_id: "self-device".into(),
            venues: Arc::default(),
            primary: Default::default(),
            outbound: tokio::sync::Mutex::new(Some(out_rx)),
            publish_tx,
            force_reconnect: Arc::new(watch::channel(0u64).0),
            relay_connected: Arc::new(watch::channel(0u64).0),
            seen_event_ids: Mutex::new(std::collections::VecDeque::with_capacity(
                SEEN_EVENT_CAPACITY,
            )),
            outbound_replay: Mutex::new(std::collections::VecDeque::new()),
            room_caps: Mutex::new(std::collections::HashMap::new()),
            endpoints: Mutex::new(EndpointPolicy::default()),
            compat_directed: Arc::new(watch::channel(true).0),
            announce: true,
        })
    }

    #[tokio::test]
    async fn second_venue_can_narrow_native_publication_without_a_second_dial() {
        let shared = fixture_shared();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let peer = SignalingEnvelope {
            from: "phone".into(),
            to: None,
            msg: SignalingMessage::Announce {
                peer_id: "phone".into(),
                caps: vec![],
            },
        };
        let ev = sign_envelope(
            &NostrIdentity::generate(),
            &shared.room_handle,
            &peer,
            now_secs(),
        );
        let mut frame = serde_json::json!(["EVENT", "test", ev]);
        let feed = |frame: &Value| {
            handle_inbound_frame("ws://localhost", &frame.to_string(), &shared, &tx).unwrap()
        };
        let mut forged = frame.clone();
        forged[2]["mom_scope"] = serde_json::json!("remote");
        forged[2]["sig"] = serde_json::json!("invalid");
        feed(&forged);
        assert!(!shared.endpoints.lock().remote("phone", now_secs()));
        feed(&frame);
        assert!(matches!(
            rx.try_recv(),
            Ok(NostrInbound::PeerAnnounced { .. })
        ));
        frame[2]["mom_scope"] = serde_json::json!("remote");
        feed(&frame);
        assert!(rx.try_recv().is_err());

        let (out, inbound) = mpsc::unbounded_channel();
        *shared.outbound.lock().await = Some(inbound);
        let mut published = shared.publish_tx.subscribe();
        let private = "candidate:1 1 udp 5 10.0.0.10 5000 typ host";
        for to in ["phone", "legacy"] {
            out.send(NostrOutbound::DirectedToPeer {
                to: to.into(),
                msg: SignalingMessage::Candidate {
                    peer_id: shared.device_id.clone(),
                    candidate: private.into(),
                    sdp_mid: None,
                    sdp_mline_index: None,
                    username_fragment: None,
                },
            })
            .unwrap();
            out.send(NostrOutbound::DirectedToPeer {
                to: to.into(),
                msg: SignalingMessage::Answer {
                    peer_id: shared.device_id.clone(),
                    offer_id: "original".into(),
                    sdp: format!("v=0\r\na={private}\r\na=ice-ufrag:ok\r\n"),
                },
            })
            .unwrap();
        }
        drop(out);
        run_outbound_pump(shared, Arc::default()).await;
        let answer = published.try_recv().unwrap();
        assert!(answer.verify() && answer.content.contains("ice-ufrag:ok"));
        assert!(!answer.content.contains(private));
        for _ in 0..2 {
            let ev = published.try_recv().unwrap();
            assert!(ev.verify() && ev.content.contains(private) && ev.content.contains("legacy"));
        }
        assert!(published.try_recv().is_err());
    }

    /// Build a Nostr `EVENT` frame carrying an Announce envelope
    /// from a fixed peer. The event ID is whatever the signer
    /// produced; we wrap it the same way a relay would so
    /// `handle_inbound_frame` parses it exactly like in production.
    fn announce_frame_for(peer: &str, signer: &NostrIdentity) -> (String, String) {
        let envelope = SignalingEnvelope {
            from: peer.into(),
            to: None,
            msg: SignalingMessage::Announce {
                peer_id: peer.into(),
                caps: Vec::new(),
            },
        };
        let content = serde_json::to_string(&envelope).unwrap();
        let event = crate::nostr::event::make_event(
            signer,
            SIGNALING_EVENT_KIND,
            vec![vec!["r".into(), "test-room".into()]],
            content,
            1_700_000_000,
        );
        let frame = serde_json::json!(["EVENT", "sub-1", serde_json::to_value(&event).unwrap()])
            .to_string();
        (frame, event.id)
    }

    /// Same event delivered twice (simulating two relays carrying
    /// the same Nostr event) should produce exactly one inbound
    /// announce on the engine-facing channel. This is the canonical
    /// "Offer-applied-twice wedges WebRTC" regression — see
    /// `upstream.rs` item 6.
    #[test]
    fn duplicate_event_id_only_fires_inbound_once() {
        let shared = fixture_shared();
        let peer_signer = NostrIdentity::generate();
        let peer_pub = peer_signer.pubkey_hex().to_string();
        let (frame, event_id) = announce_frame_for(&peer_pub, &peer_signer);
        let (tx, mut rx) = mpsc::unbounded_channel::<NostrInbound>();

        handle_inbound_frame("wss://relay-a", &frame, &shared, &tx).expect("frame parses");
        handle_inbound_frame("wss://relay-b", &frame, &shared, &tx).expect("dup parses");
        handle_inbound_frame("wss://relay-c", &frame, &shared, &tx).expect("dup parses");

        let first = rx.try_recv().expect("first delivery lands");
        match first {
            NostrInbound::PeerAnnounced { device_id } => assert_eq!(device_id, peer_pub),
            other => panic!("expected PeerAnnounced, got {other:?}"),
        }
        assert!(
            rx.try_recv().is_err(),
            "no second delivery for same event id"
        );

        let seen = shared.seen_event_ids.lock();
        assert!(
            seen.iter().any(|id| id == &event_id),
            "event id recorded in dedupe ring"
        );
    }

    /// Different events from the same peer (e.g. periodic re-announces)
    /// must NOT be deduped — each one is a fresh signal that signaling
    /// is alive. Only relay-replays of the SAME event id should drop.
    #[test]
    fn distinct_events_each_fire_inbound() {
        let shared = fixture_shared();
        let peer_signer = NostrIdentity::generate();
        let peer_pub = peer_signer.pubkey_hex().to_string();
        let (frame1, id1) = announce_frame_for(&peer_pub, &peer_signer);

        // Bump the timestamp so the second event hashes to a
        // different id (NIP-01 events are content-addressed).
        let envelope = SignalingEnvelope {
            from: peer_pub.clone(),
            to: None,
            msg: SignalingMessage::Announce {
                peer_id: peer_pub.clone(),
                caps: Vec::new(),
            },
        };
        let ev2 = crate::nostr::event::make_event(
            &peer_signer,
            SIGNALING_EVENT_KIND,
            vec![vec!["r".into(), "test-room".into()]],
            serde_json::to_string(&envelope).unwrap(),
            1_700_000_005,
        );
        let frame2 =
            serde_json::json!(["EVENT", "sub-1", serde_json::to_value(&ev2).unwrap()]).to_string();
        assert_ne!(id1, ev2.id, "test fixture: events must have distinct ids");

        let (tx, mut rx) = mpsc::unbounded_channel::<NostrInbound>();
        handle_inbound_frame("wss://relay-a", &frame1, &shared, &tx).expect("frame 1 parses");
        handle_inbound_frame("wss://relay-a", &frame2, &shared, &tx).expect("frame 2 parses");

        assert!(matches!(
            rx.try_recv().expect("first announce"),
            NostrInbound::PeerAnnounced { .. }
        ));
        assert!(matches!(
            rx.try_recv().expect("second announce"),
            NostrInbound::PeerAnnounced { .. }
        ));
    }

    /// The dedup ring is bounded so a long-lived mesh doesn't grow
    /// without bound. Past `SEEN_EVENT_CAPACITY` the oldest entries
    /// roll off — a very old event could legitimately re-deliver,
    /// which is fine: at that age it's effectively a fresh event.
    #[test]
    fn seen_ring_bounded_at_capacity() {
        let shared = fixture_shared();
        {
            let mut seen = shared.seen_event_ids.lock();
            for i in 0..SEEN_EVENT_CAPACITY + 50 {
                if seen.len() >= SEEN_EVENT_CAPACITY {
                    seen.pop_front();
                }
                seen.push_back(format!("id-{i}"));
            }
        }
        let seen = shared.seen_event_ids.lock();
        assert_eq!(seen.len(), SEEN_EVENT_CAPACITY);
    }

    /// Build a directed Offer frame from `peer` to `to`, signed by
    /// `signer`, on the given Nostr `kind`. Used to exercise the
    /// presence/negotiation kind guard from both sides.
    fn offer_frame_for(peer: &str, to: &str, signer: &NostrIdentity, kind: u16) -> String {
        let envelope = SignalingEnvelope {
            from: peer.into(),
            to: Some(to.into()),
            msg: SignalingMessage::Offer {
                peer_id: peer.into(),
                offer_id: "off-1".into(),
                sdp: "v=0\r\n".into(),
            },
        };
        let content = serde_json::to_string(&envelope).unwrap();
        let event = crate::nostr::event::make_event(
            signer,
            kind,
            vec![vec!["r".into(), "test-room".into()]],
            content,
            1_700_000_000,
        );
        serde_json::json!(["EVENT", "sub-1", serde_json::to_value(&event).unwrap()]).to_string()
    }

    fn frame_for_envelope(
        envelope: SignalingEnvelope,
        signer: &NostrIdentity,
        kind: u16,
        room: &str,
    ) -> String {
        let event = crate::nostr::event::make_event(
            signer,
            kind,
            vec![vec!["r".into(), room.into()]],
            serde_json::to_string(&envelope).unwrap(),
            1_700_000_000,
        );
        serde_json::json!(["EVENT", "sub-1", serde_json::to_value(&event).unwrap()]).to_string()
    }

    #[test]
    fn invalid_signature_is_dropped_before_dedup() {
        let shared = fixture_shared();
        let peer_signer = NostrIdentity::generate();
        let peer_pub = peer_signer.pubkey_hex().to_string();
        let (frame, _) = announce_frame_for(&peer_pub, &peer_signer);
        let mut value: Value = serde_json::from_str(&frame).unwrap();
        value[2]["content"] = Value::String("tampered after signing".into());
        let (tx, mut rx) = mpsc::unbounded_channel::<NostrInbound>();

        handle_inbound_frame("wss://relay-a", &value.to_string(), &shared, &tx).unwrap();

        assert!(rx.try_recv().is_err());
        assert!(
            shared.seen_event_ids.lock().is_empty(),
            "invalid events must not poison the cross-relay dedup ring"
        );
    }

    #[test]
    fn mismatched_embedded_sender_is_dropped() {
        let shared = fixture_shared();
        let signer = NostrIdentity::generate();
        let frame = frame_for_envelope(
            SignalingEnvelope {
                from: "peer-a".into(),
                to: None,
                msg: SignalingMessage::Leave {
                    peer_id: "peer-b".into(),
                },
            },
            &signer,
            SIGNALING_EPHEMERAL_KIND,
            "test-room",
        );
        let (tx, mut rx) = mpsc::unbounded_channel::<NostrInbound>();

        handle_inbound_frame("wss://relay-a", &frame, &shared, &tx).unwrap();

        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn undirected_offer_and_wrong_room_are_dropped() {
        let shared = fixture_shared();
        let signer = NostrIdentity::generate();
        let peer = signer.pubkey_hex().to_string();
        let offer = || SignalingMessage::Offer {
            peer_id: peer.clone(),
            offer_id: "off-1".into(),
            sdp: "v=0\r\n".into(),
        };
        let undirected = frame_for_envelope(
            SignalingEnvelope {
                from: peer.clone(),
                to: None,
                msg: offer(),
            },
            &signer,
            SIGNALING_EPHEMERAL_KIND,
            "test-room",
        );
        let wrong_room = frame_for_envelope(
            SignalingEnvelope {
                from: peer.clone(),
                to: Some("self-device".into()),
                msg: offer(),
            },
            &signer,
            SIGNALING_EPHEMERAL_KIND,
            "other-room",
        );
        let (tx, mut rx) = mpsc::unbounded_channel::<NostrInbound>();

        handle_inbound_frame("wss://relay-a", &undirected, &shared, &tx).unwrap();
        handle_inbound_frame("wss://relay-a", &wrong_room, &shared, &tx).unwrap();

        assert!(rx.try_recv().is_err());
    }

    /// A live offer on the ephemeral kind is delivered to the engine.
    #[test]
    fn offer_on_ephemeral_kind_is_delivered() {
        let shared = fixture_shared();
        let peer_signer = NostrIdentity::generate();
        let peer_pub = peer_signer.pubkey_hex().to_string();
        let frame = offer_frame_for(
            &peer_pub,
            "self-device",
            &peer_signer,
            SIGNALING_EPHEMERAL_KIND,
        );
        let (tx, mut rx) = mpsc::unbounded_channel::<NostrInbound>();

        handle_inbound_frame("wss://relay-a", &frame, &shared, &tx).expect("frame parses");

        match rx.try_recv().expect("offer delivered") {
            NostrInbound::Message { from, msg } => {
                assert_eq!(from, peer_pub);
                assert!(matches!(msg, SignalingMessage::Offer { .. }));
            }
            other => panic!("expected Message(Offer), got {other:?}"),
        }
    }

    /// The replay-poisoning fix: an offer that arrives on the STORED
    /// presence kind is replayed history (or a pre-split build), not a
    /// live negotiation. It must be dropped so it can never bind a
    /// fresh PeerConnection to dead ICE credentials.
    #[test]
    fn offer_on_stored_kind_is_dropped() {
        let shared = fixture_shared();
        let peer_signer = NostrIdentity::generate();
        let peer_pub = peer_signer.pubkey_hex().to_string();
        let frame = offer_frame_for(&peer_pub, "self-device", &peer_signer, SIGNALING_EVENT_KIND);
        let (tx, mut rx) = mpsc::unbounded_channel::<NostrInbound>();

        handle_inbound_frame("wss://relay-a", &frame, &shared, &tx).expect("frame parses");

        assert!(
            rx.try_recv().is_err(),
            "a directed offer on the stored kind must be dropped, not applied"
        );
    }

    /// Mirror guard: presence is only honoured on the stored kind, so
    /// an Announce wrongly published on the ephemeral kind is ignored.
    #[test]
    fn announce_on_ephemeral_kind_is_dropped() {
        let shared = fixture_shared();
        let peer_signer = NostrIdentity::generate();
        let peer_pub = peer_signer.pubkey_hex().to_string();
        let envelope = SignalingEnvelope {
            from: peer_pub.clone(),
            to: None,
            msg: SignalingMessage::Announce {
                peer_id: peer_pub.clone(),
                caps: Vec::new(),
            },
        };
        let ev = crate::nostr::event::make_event(
            &peer_signer,
            SIGNALING_EPHEMERAL_KIND,
            vec![vec!["r".into(), "test-room".into()]],
            serde_json::to_string(&envelope).unwrap(),
            1_700_000_000,
        );
        let frame =
            serde_json::json!(["EVENT", "sub-1", serde_json::to_value(&ev).unwrap()]).to_string();
        let (tx, mut rx) = mpsc::unbounded_channel::<NostrInbound>();

        handle_inbound_frame("wss://relay-a", &frame, &shared, &tx).expect("frame parses");

        assert!(
            rx.try_recv().is_err(),
            "an announce on the ephemeral kind must be dropped"
        );
    }

    /// An announce frame from `peer` advertising the given signaling caps.
    fn announce_frame_with_caps(peer: &str, signer: &NostrIdentity, caps: &[&str]) -> String {
        let envelope = SignalingEnvelope {
            from: peer.into(),
            to: None,
            msg: SignalingMessage::Announce {
                peer_id: peer.into(),
                caps: caps.iter().map(|s| s.to_string()).collect(),
            },
        };
        let event = crate::nostr::event::make_event(
            signer,
            SIGNALING_EVENT_KIND,
            vec![vec!["r".into(), "test-room".into()]],
            serde_json::to_string(&envelope).unwrap(),
            1_700_000_000,
        );
        serde_json::json!(["EVENT", "sub-1", serde_json::to_value(&event).unwrap()]).to_string()
    }

    #[test]
    fn desired_filters_narrow_when_compat_off() {
        let shared = fixture_shared();
        let wide = desired_filters(&shared, true);
        assert_eq!(wide.len(), 3, "compat keeps the legacy catch-all filter");
        assert!(
            wide[2].get("#p").is_none(),
            "the catch-all filter has no recipient constraint"
        );
        let narrow = desired_filters(&shared, false);
        assert_eq!(narrow.len(), 2, "narrowed shape: presence + directed-to-me");
        assert_eq!(
            narrow[1]["#p"][0], "self-device",
            "the directed filter names us as the recipient"
        );
        assert_eq!(
            narrow[0]["kinds"][0],
            serde_json::json!(SIGNALING_EVENT_KIND),
            "presence filter carries the stored kind"
        );
    }

    #[test]
    fn compat_narrows_only_when_every_announced_peer_tags() {
        let shared = fixture_shared();
        assert!(
            *shared.compat_directed.borrow(),
            "empty room keeps compat on (no evidence)"
        );

        let a = NostrIdentity::generate();
        let b = NostrIdentity::generate();
        let (tx, _rx) = mpsc::unbounded_channel::<NostrInbound>();

        // One tagging peer: narrows (they're the whole room).
        let frame = announce_frame_with_caps(a.pubkey_hex(), &a, &[SIG_CAP_PTAG]);
        handle_inbound_frame("wss://r", &frame, &shared, &tx).unwrap();
        assert!(
            !*shared.compat_directed.borrow(),
            "all-tagging room narrows"
        );

        // A legacy peer announces: widen again.
        let frame = announce_frame_with_caps(b.pubkey_hex(), &b, &[]);
        handle_inbound_frame("wss://r", &frame, &shared, &tx).unwrap();
        assert!(
            *shared.compat_directed.borrow(),
            "legacy peer forces the catch-all back on"
        );

        // The legacy peer leaves: narrow once more.
        shared.room_caps.lock().remove(b.pubkey_hex());
        recompute_compat(&shared);
        assert!(
            !*shared.compat_directed.borrow(),
            "compat drops when the last legacy peer departs"
        );
    }

    #[test]
    fn build_req_replaces_same_sub_id() {
        let shared = fixture_shared();
        let req = build_req(&shared, "mom-sig-1", false);
        let v: Value = serde_json::from_str(&req).unwrap();
        assert_eq!(v[0], "REQ");
        assert_eq!(v[1], "mom-sig-1");
        assert_eq!(
            v.as_array().unwrap().len(),
            2 + 2,
            "REQ + sub id + two filters when narrowed"
        );
    }

    #[test]
    fn jitter_stays_within_15_percent_and_is_deterministic() {
        for salt in 0..64u64 {
            let w = jittered_ms(120_000, "some-device", salt);
            assert!((102_000..=138_000).contains(&w), "±15% bound, got {w}");
            assert_eq!(
                w,
                jittered_ms(120_000, "some-device", salt),
                "same inputs, same wait"
            );
        }
        // Different nodes land on different offsets (not all identical).
        let a = jittered_ms(120_000, "device-a", 1);
        let b = jittered_ms(120_000, "device-b", 1);
        let c = jittered_ms(120_000, "device-c", 1);
        assert!(
            !(a == b && b == c),
            "three nodes shouldn't share one jitter offset"
        );
        assert_eq!(jittered_ms(0, "x", 0), 0, "zero base stays zero");
    }

    #[test]
    fn relay_capacity_notice_is_an_admission_rejection() {
        assert_eq!(
            relay_control_frame(r#"["NOTICE","too many connections from your address"]"#),
            RelayControlFrame::Rejected("too many connections from your address".into())
        );
        assert_eq!(
            relay_control_frame(r#"["EOSE","mom-sig-1"]"#),
            RelayControlFrame::Eose
        );
        assert_eq!(
            relay_control_frame(r#"["NOTICE","scheduled maintenance"]"#),
            RelayControlFrame::Other,
            "an informational NOTICE is not an admission rejection"
        );
    }

    #[test]
    fn relay_retry_backoff_grows_until_a_session_is_stable() {
        let mut retry = RelayRetryState::default();
        assert_eq!(retry.note_failure(), 1);
        let first = retry.next_wait_ms("device:room:relay");
        assert_eq!(retry.note_failure(), 2);
        let second = retry.next_wait_ms("device:room:relay");
        assert!(first <= 2_300, "first retry is around two seconds");
        assert!(second >= 3_400, "second retry grows to around four seconds");

        assert_eq!(retry.note_stable(), 2);
        assert_eq!(retry.note_stable(), 0);
        let reset = retry.next_wait_ms("device:room:relay");
        assert_eq!(reset, first, "a stable session resets the retry curve");
    }

    #[test]
    fn network_room_decorrelates_same_device_retries() {
        let mut a = RelayRetryState::default();
        let mut b = RelayRetryState::default();
        let wait_a = a.next_wait_ms("same-device:room-a:wss://relay");
        let wait_b = b.next_wait_ms("same-device:room-b:wss://relay");
        assert_ne!(
            wait_a, wait_b,
            "separate networks on one device must not redial in lockstep"
        );
    }
}
