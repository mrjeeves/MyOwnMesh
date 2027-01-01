//! Shared per-network state. Exposes the operations subsystems
//! (`Channel<T>`, `Rpc`, `MeshHandle`) call to interact with the
//! engine; all per-peer state mutation is funneled through the
//! command queue so the driver loop owns serial access.

use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use parking_lot::{Mutex, RwLock};
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tracing::trace;

use crate::channels::{ChannelBytes, RawChannelFrame};
use crate::config::{NetworkConfig, TopologyMode};
use crate::error::{Error, Result};
use crate::events::{DiagEntry, DiagLevel, DropReason, MeshEvent, MeshPhase, PhaseEvent};
use crate::identity::Identity;
use crate::protocol::{rpc::RpcRequestMessage, CapabilityAdvert};
use crate::roster::Roster;
use crate::rpc::RpcInner;
use crate::topology::Topology;
use crate::transport::webrtc::{AudioSample, VideoSample};
use crate::transport::{LocalIceCandidate, Transport, TransportEvent};

use super::conn_trace::ConnTrace;
use super::connection::PeerConnection;
use super::scheduler::{
    LOCAL_SOCKET_PROBE_BACKOFF_MS, LOCAL_SOCKET_PROBE_INITIAL_DELAY_MS,
    LOCAL_SOCKET_RECOVERY_MEMORY_MS, RECONNECTING_GRACE_MS, RECONNECT_RETRY_BACKOFF_MS,
    RELAY_RESCUE_RETRY_BACKOFF_MS,
};

/// Number of joined networks in this process that have independently observed
/// host-local UDP allocation pressure and have not yet passed a capacity
/// probe. The Windows ephemeral-port pool is process/host-wide, not scoped to
/// one mesh network, so a circuit on network A must also pause gathers on B.
///
/// Unit tests intentionally retain instance-local behavior: Rust runs them in
/// parallel in one process, and an armed fixture must not suppress an unrelated
/// fixture. Integration tests and production binaries compile the real shared
/// counter.
#[cfg(not(test))]
static LOCAL_SOCKET_PRESSURE_OWNERS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(not(test))]
fn release_local_socket_pressure_owner() {
    let _ = LOCAL_SOCKET_PRESSURE_OWNERS.fetch_update(
        std::sync::atomic::Ordering::AcqRel,
        std::sync::atomic::Ordering::Acquire,
        |owners| owners.checked_sub(1),
    );
}

/// One assembled video access unit from a peer's track lane, as the
/// embedder-facing subscription surfaces it.
#[derive(Debug, Clone)]
pub struct InboundVideoSample {
    /// The authenticated peer the unit arrived from.
    pub from: String,
    pub sample: VideoSample,
}

/// One audio frame from a peer's track lane, as the engine's
/// subscribers receive it (tagged with the sending peer).
#[derive(Debug, Clone)]
pub struct InboundAudioSample {
    /// Sending peer's device id.
    pub from: String,
    pub sample: AudioSample,
}

/// Bookkeeping for an offerer-side reconnect intent. When we drop a peer we
/// were the *offerer* for (a recoverable `IceFailed`), we keep one of these
/// in [`NetworkState::reconnect_intents`] and the single state-watch tick
/// re-offers on a backoff until the link comes back or `give_up_at` passes.
/// This is the offerer-side counterpart to an answerer recovering from the
/// remote's re-offers — without it, an offerer-role peer that drops on a
/// network shift is never re-offered (it only comes back on the peer's slow
/// steady-state announce). The backoff (`next_retry_at`/`attempt`) keeps the
/// recovery from publishing an offer on every tick — one re-offer per
/// backoff step, never cadence traffic.
#[derive(Debug, Clone, Copy)]
pub struct ReconnectIntent {
    /// Stop retrying after this instant (drop time + `RECONNECTING_GRACE_MS`).
    /// A sticky intent ignores this — see [`ReconnectIntent::sticky`].
    pub give_up_at: std::time::Instant,
    /// Earliest instant for the next re-offer; advanced by the backoff each
    /// time the tick services this intent.
    pub next_retry_at: std::time::Instant,
    /// Number of re-offers issued so far — indexes `RECONNECT_RETRY_BACKOFF_MS`.
    pub attempt: usize,
    /// A parked pin saw its peer during the cooldown. Consume the sighting
    /// once at the existing deadline, even if the peer does not echo again.
    pending_sighting: bool,
    /// A pinned peer's intent: never expires, and once the active backoff
    /// schedule is spent it parks (no more tick-driven re-offers) and waits
    /// for the peer's next announce to dial — the recovery loop a support
    /// session needs on a Silent network, without endless blind offers to
    /// a peer that may be off for the weekend.
    pub sticky: bool,
}

/// Discovery outlives a WebRTC generation and the shorter active retry
/// window. A record alone never schedules a dial or owns a transport.
#[derive(Default)]
struct Discovery {
    last_seen: Option<Instant>,
    unanswered_attempts: usize,
    unanswered_until: Option<Instant>,
}

impl Discovery {
    // Two steady periods tolerate jitter and a missed departure.
    const GAP: Duration =
        Duration::from_millis(2 * myownmesh_signaling::upstream::ANNOUNCE_STEADY_MS);

    fn recent(&self, now: Instant) -> bool {
        self.last_seen
            .is_some_and(|at| now.saturating_duration_since(at) < Self::GAP)
    }

    fn delayed(&self, now: Instant) -> bool {
        self.unanswered_until.is_some_and(|until| now < until)
    }
}

/// Bump a reconnect intent's backoff after a re-offer: advance the attempt
/// and push `next_retry_at` out by the next step (saturating at the last
/// one). One offer per backoff window — never a per-tick publish.
fn advance_backoff(intent: &mut ReconnectIntent, now: std::time::Instant) {
    let step = RECONNECT_RETRY_BACKOFF_MS
        .get(intent.attempt)
        .copied()
        .or_else(|| RECONNECT_RETRY_BACKOFF_MS.last().copied())
        .unwrap_or(15_000);
    intent.pending_sighting = false;
    intent.attempt = intent.attempt.saturating_add(1);
    intent.next_retry_at = now + std::time::Duration::from_millis(step);
}

/// Evidence and pacing for the network-global "relay socket may be stale"
/// rescue. A relay redial is only a hypothesis test: until a remote candidate
/// arrives it has not proved that signaling recovered, so retries widen rather
/// than re-arming on every per-peer connect timeout.
#[derive(Debug, Default)]
struct RelayRescueWatch {
    last_attempt_at: Option<Instant>,
    unconfirmed_attempts: usize,
    awaiting_peer: Option<String>,
}

impl RelayRescueWatch {
    fn take_permit(&mut self, peer: &str, now: Instant) -> Option<usize> {
        if let Some(last) = self.last_attempt_at {
            let delay = RELAY_RESCUE_RETRY_BACKOFF_MS
                .get(self.unconfirmed_attempts.saturating_sub(1))
                .copied()
                .or_else(|| RELAY_RESCUE_RETRY_BACKOFF_MS.last().copied())
                .unwrap_or(300_000);
            if now.saturating_duration_since(last).as_millis() < u128::from(delay) {
                return None;
            }
        }

        self.last_attempt_at = Some(now);
        self.unconfirmed_attempts = self.unconfirmed_attempts.saturating_add(1);
        self.awaiting_peer = Some(peer.to_string());
        Some(self.unconfirmed_attempts)
    }

    fn note_remote_candidate(&mut self, peer: &str) {
        if self.awaiting_peer.as_deref() != Some(peer) {
            return;
        }
        self.last_attempt_at = None;
        self.unconfirmed_attempts = 0;
        self.awaiting_peer = None;
    }
}

/// Engine command queue entry. Anything that mutates per-peer
/// state, sends a frame, or reconfigures the network goes through
/// here so the driver loop handles it serially.
pub enum NetworkCmd {
    /// Stop the engine and tear down all peer sessions.
    Shutdown,
    /// Switch the topology selector at runtime.
    SetTopology(TopologyMode),
    /// Approve a peer into the roster (and emit the approve frame).
    ApproveRoster {
        device_id: String,
        label: String,
        reply: oneshot::Sender<Result<()>>,
    },
    /// Remove a peer from the roster and drop any active session.
    RemoveRoster {
        device_id: String,
        reply: oneshot::Sender<Result<()>>,
    },
    /// Drop a single peer, surfacing the given reason in the
    /// `Dropped` event.
    DropPeer {
        device_id: String,
        reason: DropReason,
    },
    /// Manually triggered in-place reconnect — the non-destructive twin of a
    /// leave-then-rejoin. `peer == None` reconnects the whole network (redial
    /// signaling + renegotiate ICE with every peer); `peer == Some(id)`
    /// reconnects just that one peer. Nothing is torn down and no `Leave` is
    /// announced, so peers keep their sessions and app-level state — this is
    /// the gentle recovery the GUI's refresh / reconnect controls drive
    /// instead of the old `NetworkRemove` + `NetworkAdd`. See
    /// [`super::network_watch::reconnect_all_in_place`].
    Reconnect { peer: Option<String> },
    /// Deliberately dial exactly one signaling-discovered peer as the
    /// offerer, opening the WebRTC session the announce path would have
    /// opened automatically on a non-Silent network. This is the manual
    /// "dial by device id" a `Silent` network exposes (via
    /// [`crate::JoinedNetwork::connect_peer`]): on a Silent mesh nothing
    /// connects on its own, so a connection is initiated only here or by
    /// answering an inbound offer. Idempotent — a no-op if a live session
    /// already exists; upgrades a discovery-only `Sighted` placeholder to a
    /// real session otherwise.
    ConnectPeer {
        device_id: String,
        /// Record a standing dial for this peer (see
        /// [`NetworkState::sticky_peers`]) so the engine keeps
        /// re-establishing the link across drops and announces.
        sticky: bool,
        /// When present, resolved once the peer reaches ACTIVE (or
        /// with the reason on a terminal failure). `None` preserves
        /// the fire-and-forget contract.
        reply: Option<oneshot::Sender<Result<()>>>,
    },
    /// Open the lowest free media lane of `kind` toward `peer`,
    /// resolving with the lane id. The explicit twin of the
    /// write-time auto-open.
    MediaLaneOpen {
        peer: String,
        kind: crate::transport::webrtc::LaneKind,
        reply: oneshot::Sender<Result<u8>>,
    },
    /// Close an open media lane (idempotent) — the track is removed
    /// and the next renegotiation drops its m-line send side.
    MediaLaneClose {
        peer: String,
        kind: crate::transport::webrtc::LaneKind,
        lane: u8,
        reply: oneshot::Sender<Result<()>>,
    },
    /// Queue a channel frame for acknowledged delivery (see
    /// [`super::reliable`]): parked until the peer's link is up,
    /// retransmitted across session rebuilds, resolved on the peer's
    /// cumulative ack (or with an error at TTL / terminal failure).
    SendChannelReliable {
        peer: String,
        channel: String,
        payload: serde_json::Value,
        ttl_ms: Option<u64>,
        reply: oneshot::Sender<Result<()>>,
    },
    /// Send a [`crate::protocol::MeshMessage::Channel`] frame to
    /// one peer.
    SendChannelFrame {
        data: Option<ChannelBytes>,
        peer: String,
        channel: String,
        payload: serde_json::Value,
        reply: oneshot::Sender<Result<()>>,
    },
    /// Broadcast a channel frame to every active peer.
    BroadcastChannelFrame {
        channel: String,
        payload: serde_json::Value,
        reply: oneshot::Sender<usize>,
    },
    /// Send an RPC request frame to one peer.
    SendRpcRequest {
        peer: String,
        request: RpcRequestMessage,
        reply: oneshot::Sender<Result<()>>,
    },
    /// Push a new capabilities advert to every active peer.
    BroadcastCapabilities {
        caps: CapabilityAdvert,
        reply: oneshot::Sender<usize>,
    },
    /// Per-peer transport event — pumped in from the per-peer
    /// transport task so the driver loop processes everything
    /// serially.
    TransportEvent {
        device_id: String,
        /// Epoch of the [`PeerConnection`](super::connection::PeerConnection)
        /// session this event came from. The driver drops the event if it
        /// no longer matches the peer's current epoch (a stale, torn-down
        /// session still draining its event queue).
        epoch: u64,
        event: TransportEvent,
    },

    // ---- governance (closed networks) ----
    /// Float a new signed transition. The engine signs with the
    /// local identity, persists the proposal to the governance
    /// state's pending list, and broadcasts a
    /// `NetworkStatePropose` to every active peer that supports
    /// `network_state_v1`. Reply carries the new proposal id so
    /// the caller can correlate acks.
    ProposeTransition {
        approval: Option<(u64, crate::network_state::OwnerSeal)>,
        variant: crate::network_state::TransitionVariant,
        /// Per-device custody second factor, if the network requires one on
        /// this device. `None` when no custody lock is enrolled.
        mfa_code: Option<String>,
        reply: oneshot::Sender<Result<String>>,
    },
    /// Sign an existing pending proposal. Verifies the local user
    /// has authority for the variant + that the proposal hasn't
    /// already been signed by this device, then signs and
    /// broadcasts a `NetworkStateAck { decision: Sign }`. If the
    /// signature satisfies the quorum, the engine ratifies the
    /// transition in the same step.
    SignProposal {
        proposal_id: String,
        /// Per-device custody second factor (see `ProposeTransition`).
        mfa_code: Option<String>,
        reply: oneshot::Sender<Result<()>>,
    },
    /// Deny a pending proposal. Any single deny invalidates the
    /// proposal — the engine drops it from pending and broadcasts
    /// the signed deny.
    DenyProposal {
        proposal_id: String,
        reply: oneshot::Sender<Result<()>>,
    },
    /// Withdraw a proposal the local device floated. No
    /// broadcast — peers see the proposal disappear via the
    /// next `NetworkState` snapshot.
    WithdrawProposal {
        proposal_id: String,
        reply: oneshot::Sender<Result<()>>,
    },
    /// Proposer-initiated split fallback. Spawns a derived closed
    /// network from the signers the proposer has so far. Reply
    /// carries the derived `network_id` so the caller can join
    /// the new network straight away.
    SpawnSplit {
        proposal_id: String,
        reply: oneshot::Sender<Result<String>>,
    },
    /// Snapshot of the current governance state. Used by the
    /// control protocol to surface live state to the GUI.
    GovernanceSnapshot {
        reply: oneshot::Sender<crate::network_state::NetworkState>,
    },
}

/// Inbound signaling messages from the signaling task.
#[derive(Debug)]
pub enum SignalingInbound {
    /// mDNS cache expiry / goodbye is advisory, never a membership decision.
    DiscoveryLost {
        device_id: String,
    },
    PeerAnnounced {
        device_id: String,
    },
    Offer {
        device_id: String,
        offer_id: String,
        sdp: String,
    },
    Answer {
        device_id: String,
        offer_id: String,
        sdp: String,
    },
    Candidate {
        device_id: String,
        candidate: LocalIceCandidate,
    },
    PeerLeft {
        device_id: String,
    },
}

impl SignalingInbound {
    /// Variant name for driver-liveness traces — cheap, no payload.
    pub fn kind_name(&self) -> &'static str {
        match self {
            SignalingInbound::DiscoveryLost { .. } => "discovery_lost",
            SignalingInbound::PeerAnnounced { .. } => "peer_announced",
            SignalingInbound::Offer { .. } => "offer",
            SignalingInbound::Answer { .. } => "answer",
            SignalingInbound::Candidate { .. } => "candidate",
            SignalingInbound::PeerLeft { .. } => "peer_left",
        }
    }
}

/// Outbound signaling messages from the engine to the signaling task.
/// `Clone` so the bridge's fan-out can hand one engine emission to
/// several concurrently-attached drivers (Nostr + mDNS).
#[derive(Debug, Clone)]
pub enum SignalingOutbound {
    Announce,
    /// Graceful departure broadcast — the dual of [`Announce`]. Tells every
    /// peer in the room to tear our session down *now* instead of waiting
    /// out the heartbeat timeout (~90 s). Emitted on a deliberate leave
    /// (network remove / transport restart / daemon shutdown) so that a
    /// "reconnect" — which is a leave-then-rejoin — doesn't strand peers
    /// holding a dead session whose ICE still falsely reports `Connected`.
    /// Public relays never synthesise a `Leave` for us (only an intelligent
    /// signaling server does), so the departing peer announces its own.
    Leave,
    Offer {
        device_id: String,
        offer_id: String,
        sdp: String,
    },
    Answer {
        device_id: String,
        offer_id: String,
        sdp: String,
    },
    Candidate {
        device_id: String,
        candidate: LocalIceCandidate,
    },
}

/// Network-scoped circuit for host UDP allocation pressure. A single empty
/// ICE generation is enough to arm it, but any number of peers reporting the
/// same symptom share one probe clock. Only failed capacity probes widen the
/// backoff; duplicate transport callbacks do not.
#[derive(Debug, Default)]
struct LocalSocketRecoveryWatch {
    active: bool,
    probe_inflight: bool,
    retry_at: Option<Instant>,
    backoff_level: usize,
    last_recovered_at: Option<Instant>,
}

impl LocalSocketRecoveryWatch {
    fn arm(&mut self, now: Instant) -> bool {
        if self.active {
            return false;
        }

        let rapid_reentry = self.last_recovered_at.is_some_and(|at| {
            now.saturating_duration_since(at)
                < Duration::from_millis(LOCAL_SOCKET_RECOVERY_MEMORY_MS)
        });
        let delay_ms = if rapid_reentry {
            self.backoff_level = self.backoff_level.saturating_add(1).max(1);
            LOCAL_SOCKET_PROBE_BACKOFF_MS[self
                .backoff_level
                .saturating_sub(1)
                .min(LOCAL_SOCKET_PROBE_BACKOFF_MS.len() - 1)]
        } else {
            self.backoff_level = 0;
            LOCAL_SOCKET_PROBE_INITIAL_DELAY_MS
        };

        self.active = true;
        self.probe_inflight = false;
        self.retry_at = Some(now + Duration::from_millis(delay_ms));
        true
    }

    fn take_probe_permit(&mut self, now: Instant) -> bool {
        if !self.active || self.probe_inflight {
            return false;
        }
        if self.retry_at.is_some_and(|at| now < at) {
            return false;
        }
        self.probe_inflight = true;
        true
    }

    /// Returns true only on a transition from pressured to recovered.
    fn finish_probe(&mut self, now: Instant, success: bool) -> bool {
        if !self.active || !self.probe_inflight {
            return false;
        }
        self.probe_inflight = false;
        if success {
            self.active = false;
            self.retry_at = None;
            self.last_recovered_at = Some(now);
            return true;
        }

        let delay_ms = LOCAL_SOCKET_PROBE_BACKOFF_MS[self
            .backoff_level
            .min(LOCAL_SOCKET_PROBE_BACKOFF_MS.len() - 1)];
        self.backoff_level = self.backoff_level.saturating_add(1);
        self.retry_at = Some(now + Duration::from_millis(delay_ms));
        false
    }
}

/// The shared state for a single joined network. Every long-lived
/// subsystem (driver loop, channels, rpc, handle) holds an
/// `Arc<NetworkState>`. Internally everything uses non-blocking
/// concurrent primitives (DashMap, RwLock, broadcast) so callers
/// don't serialize on a single lock.
pub struct NetworkState {
    pub network_id: String,
    pub identity: Arc<Identity>,
    pub transport: Transport,

    pub config: RwLock<NetworkConfig>,
    pub topology: RwLock<TopologyMode>,
    pub topology_impl: RwLock<Box<dyn Topology>>,
    pub(super) shape_recovery: Mutex<super::ladder::ShapeRecovery>,

    pub peers: DashMap<String, Arc<PeerConnection>>,
    pub roster: RwLock<Roster>,
    /// Signed governance state — kind + role assignments + the
    /// append-only signed transition log + pending proposals.
    /// Authority on a `closed` network derives from this; on an
    /// `open` network it's a no-op tracker that ratifies the
    /// open→closed transition if one ever fires.
    ///
    /// The on-disk projection lives at
    /// `~/.myownmesh/mesh/states/{network_id}.json` (per-network,
    /// 0600 on Unix). Loaded once on construction; the engine
    /// persists after every signed transition that lands.
    pub governance_state: RwLock<crate::network_state::NetworkState>,
    /// Stable zero-transition Open/Silent mismatches already reported for
    /// each peer. Legacy support clients can announce the old Open shape on
    /// every heartbeat while a current client holds the corrected Silent
    /// shape; the fact is useful once, not once per heartbeat forever.
    pub(crate) stable_governance_drifts: Mutex<
        std::collections::HashSet<(
            String,
            crate::network_state::NetworkKind,
            crate::network_state::NetworkKind,
        )>,
    >,
    pub current_phase: RwLock<MeshPhase>,

    pub events_tx: broadcast::Sender<MeshEvent>,
    pub channel_subscribers: DashMap<String, broadcast::Sender<RawChannelFrame>>,
    /// Fan-out for assembled video access units arriving on peers'
    /// track lanes. Bounded by pictures, not paced fragments; a lagging
    /// subscriber loses old samples with an ordered discontinuity signal.
    pub video_subscribers: super::video_fanout::VideoFanout,
    /// Fan-out for audio frames arriving on peers' audio lanes —
    /// deeper than video's (audio frames are tiny and a dropped one
    /// is an audible tick), still bounded so a lagging subscriber
    /// sheds the oldest instead of growing a backlog.
    pub audio_subscribers: broadcast::Sender<InboundAudioSample>,
    pub rpc: RwLock<Option<Arc<RpcInner>>>,

    pub signaling_tx: mpsc::UnboundedSender<SignalingOutbound>,
    pub signaling_inbound_tx: mpsc::UnboundedSender<SignalingInbound>,
    pub cmd_tx: mpsc::UnboundedSender<NetworkCmd>,

    /// Receiving end of `signaling_tx` — held here so callers can
    /// drain it via [`Self::take_signaling_outbound_rx`] when they
    /// bring up their signaling task.
    signaling_outbound_rx: Mutex<Option<mpsc::UnboundedReceiver<SignalingOutbound>>>,

    discovery: Mutex<std::collections::HashMap<String, Discovery>>,

    /// Offerer-side reconnect intents (see [`ReconnectIntent`]). Keyed by
    /// device id; an entry lives from the moment we drop a peer we owe an
    /// offer to until the link is re-established or the reconnecting grace
    /// expires. Events re-offer these immediately (relay reconnect, the
    /// peer's announce); the state-watch tick is the backstop that retries
    /// on a backoff for the cases no event covers.
    pub reconnect_intents: Mutex<std::collections::HashMap<String, ReconnectIntent>>,

    /// Peers this node maintains a standing dial for (config
    /// `pinned_peers` plus runtime `connect_peer(…, sticky)`). On a
    /// Silent network a pinned peer is dialed whenever it announces —
    /// the one exception to "Silent never auto-dials" — and its
    /// reconnect intent never expires. See `handle_signaling_inbound`.
    pub sticky_peers: Mutex<std::collections::HashSet<String>>,

    /// Whether this network's **signed governance** has evicted *this
    /// device* — the cached verdict of
    /// [`super::governance::refresh_self_evicted`], recomputed at startup
    /// and after every log adoption/ratification. While true the engine
    /// stands down on this network: no announces out, no dialing on
    /// announces in (every member would deny us anyway — with proof).
    /// Derived state, never persisted: the adopted signed log IS the
    /// durable record, so a restart recomputes the same verdict.
    pub self_evicted: std::sync::atomic::AtomicBool,

    /// Acked-delivery outboxes, one per peer with frames pending (see
    /// [`super::reliable`]). Driver-serial like all engine state; the
    /// mutex guards snapshot readers only.
    pub(crate) reliable_budget: Arc<tokio::sync::Semaphore>,
    pub(crate) reliable_out: Mutex<std::collections::HashMap<String, super::reliable::Outbox>>,

    /// Receive-side high-water marks for acked delivery, one per peer
    /// that has sent us `channel_seq` frames.
    pub(crate) reliable_in: Mutex<std::collections::HashMap<String, super::reliable::InboundMark>>,

    /// Routed-frame dedup ring: `(origin, frame id)` pairs already
    /// delivered/forwarded, so flood cross-paths and retransmits are
    /// dropped at the door. Bounded at
    /// [`super::routing::ROUTING_SEEN_CAPACITY`].
    pub(crate) routing_seen: Mutex<std::collections::VecDeque<(String, u64)>>,
    pub(super) private_routes: Mutex<super::private_route::Routes>,
    pub(super) roster_matches:
        Mutex<std::collections::BTreeMap<String, super::security::Agreement>>,

    /// Per-network traffic accounting (see [`super::traffic`]) —
    /// written from the frame chokepoints, read by the status surface.
    pub traffic: super::traffic::TrafficCounters,

    /// Callers waiting for a specific peer to reach ACTIVE (the
    /// `connect_peer_wait` contract). Resolved on the mutual-approve
    /// transition; failed on terminal drops and shutdown.
    pub(crate) connect_waiters:
        Mutex<std::collections::HashMap<String, Vec<oneshot::Sender<Result<()>>>>>,

    /// Discovery replies and recovery nudges share one broadcast budget.
    pub(crate) reactive_announce: Mutex<super::ReactiveAnnounce>,

    /// Host UDP-allocation pressure is shared by every peer, so recovery must
    /// be shared too. This circuit suppresses new gathers and signaling nudges
    /// until a local-only capacity probe proves enough headroom is back.
    local_socket_recovery: Mutex<LocalSocketRecoveryWatch>,

    /// ICE restarts requested while local socket recovery owns the network.
    /// Force is ORed per peer so overlapping watchdog/network/manual triggers
    /// collapse without losing the strongest request.
    deferred_ice_restarts: Mutex<std::collections::HashMap<String, bool>>,

    /// Peers whose previous transport generation is being closed. Session
    /// creation checks this set so a timer/signaling race cannot overlap the
    /// old and replacement socket generations.
    closing_peers: Mutex<std::collections::HashSet<String>>,

    /// Latched state of the passive clock-skew diagnostic — warn once when
    /// this device's wall clock has disagreed with its peers' (measured off
    /// the heartbeat pings they already send) for several consecutive
    /// ticks, clear once when it resolves. See `heartbeat::watch_clock_skew`.
    pub clock_skew_watch: Mutex<super::heartbeat::ClockSkewWatch>,

    /// Force-reconnect handle for the signaling driver, stashed by
    /// [`crate::engine::signaling_bridge::attach_nostr`] once the
    /// Nostr driver is up. Bumping the generation makes every relay
    /// drop its socket and redial immediately (see the driver's
    /// `force_reconnect`); the engine triggers it on resume-from-sleep
    /// so a zombie relay socket is replaced at once rather than after
    /// the kernel's multi-minute TCP timeout. `None` when no driver is
    /// attached (e.g. the in-process local broker used in tests).
    relay_reconnect: Mutex<Option<Arc<watch::Sender<u64>>>>,

    /// The signaling driver's relay-connected generation (its
    /// `relay_connected`); bumped on every fresh relay session. After a
    /// network change asks for a redial, the change handler waits for the
    /// next bump before renegotiating ICE, so the offer isn't published into
    /// a relay that hasn't reconnected yet. `None` when no driver is attached.
    relay_connected: Mutex<Option<Arc<watch::Sender<u64>>>>,

    /// State for the automatic "zero remote candidates" relay rescue. Tracks
    /// whether a forced redial actually produced candidate traffic and backs
    /// off unconfirmed retries so an unreachable peer cannot churn the shared
    /// signaling sockets forever.
    relay_rescue: Mutex<RelayRescueWatch>,

    /// Set by the network watcher when the OS reports *no* primary
    /// outbound IP (neither v4 nor v6) — i.e. the host is fully
    /// offline, the state macOS lands in for a second or two on wake
    /// before the interface comes back. While true, the ICE machinery
    /// holds off re-gathering and tearing down peers: a `restart_ice()`
    /// in this window can't bind a socket (the `Network is unreachable`
    /// wall in the logs) and would only burn a checking-timeout on a
    /// doomed attempt. Cleared the moment an interface returns, at which
    /// point the network-change handler drives a clean restart fan-out.
    offline: std::sync::atomic::AtomicBool,

    /// Broadcast of per-peer connection-state transitions for the
    /// Phase-0 connection tracer (`engine::conn_trace`). Kept separate
    /// from `events_tx` so trace volume can never evict real Peer /
    /// Phase events from the GUI's subscriber, and so `receiver_count()`
    /// cleanly reflects whether anyone is watching — which is what gates
    /// the sweep's cost in the driver loop.
    pub conn_trace_tx: broadcast::Sender<ConnTrace>,
    /// When true, the connection tracer emits even with no live
    /// subscriber, so daemon file logs capture transitions. Read once
    /// from `MYOWNMESH_CONN_TRACE` at construction (any non-empty value
    /// other than `0` enables it).
    conn_trace_force_on: bool,
}

impl NetworkState {
    /// Construct a new network state. Returns the state plus the
    /// inbound signaling receiver and the command-queue receiver
    /// the driver consumes.
    #[allow(clippy::type_complexity)]
    pub fn new(
        mut config: NetworkConfig,
        identity: Arc<Identity>,
        transport: Transport,
    ) -> Result<(
        Arc<Self>,
        mpsc::UnboundedReceiver<SignalingInbound>,
        mpsc::UnboundedReceiver<NetworkCmd>,
    )> {
        // Standing dials survive restarts by riding the network config —
        // the daemon re-joins with the same `pinned_peers`, and this seed
        // re-arms them without any runtime re-pinning.
        let mut canonical_pins = Vec::with_capacity(config.pinned_peers.len());
        for pin in &config.pinned_peers {
            let canonical = crate::identity::normalize_device_id(pin)
                .map_err(|e| Error::Config(format!("invalid pinned peer {pin:?}: {e}")))?;
            if !canonical_pins.contains(&canonical) {
                canonical_pins.push(canonical);
            }
        }
        config.pinned_peers = canonical_pins;
        let pinned: std::collections::HashSet<String> =
            config.pinned_peers.iter().cloned().collect();
        let mut roster = crate::roster::load(&config.network_id)?;
        // Load (or initialise) the per-network signed state log. If
        // the config requests Closed kind but the on-disk log says
        // Open (or vice-versa), the on-disk log wins — kind is
        // authoritatively a signed-state property, not a config one.
        // The config field only seeds new networks at first attach.
        let mut governance_state = {
            let mut s = crate::network_state::load(&config.network_id)?;
            if s.transitions.is_empty() && s.kind == crate::network_state::NetworkKind::Open {
                // Brand-new state log — adopt the config's initial
                // kind. (For the open default, this is a no-op; for
                // Closed, the engine emits the founder-self-election
                // transition on first ACTIVE.)
                s.kind = config.kind;
            }
            s
        };
        // Closed-network governance is authoritative, while the operative
        // roster is a separately-persisted cache used by the handshake. Repair
        // that projection before signaling starts so a crash between the two
        // atomic file writes cannot strand a valid signed member at
        // PendingApproval forever.
        if !governance_state.kind.is_open_governance() {
            match super::governance::reconcile_signed_projection(
                &config.network_id,
                &mut governance_state,
                &mut roster,
                identity.public_id(),
            ) {
                Ok(repair) => {
                    if repair.governance_updated {
                        if let Err(e) = crate::network_state::save(&governance_state) {
                            tracing::warn!(
                                network = %config.network_id,
                                "persist repaired governance state failed: {e}"
                            );
                        }
                    }
                    if repair.roster_changed() {
                        if let Err(e) = crate::roster::save(&roster) {
                            // Keep the verified repair in memory for this run;
                            // the next startup deterministically retries it.
                            tracing::warn!(
                                network = %config.network_id,
                                "persist repaired signed roster projection failed: {e}"
                            );
                        }
                        tracing::info!(
                            network = %config.network_id,
                            added = repair.added.len(),
                            removed = repair.removed.len(),
                            roles_updated = repair.roles_updated.len(),
                            "repaired signed roster projection at startup"
                        );
                    }
                }
                Err(e) => tracing::warn!(
                    network = %config.network_id,
                    "refusing to repair roster from invalid signed governance: {e}"
                ),
            }
        }
        // Topology has the same precedence as kind: a ratified
        // `TopologyChange` in the signed log outranks whatever the
        // local config says; the config value only shapes networks
        // governance hasn't spoken for.
        let effective_topology = governance_state
            .topology
            .clone()
            .unwrap_or_else(|| config.topology.clone());
        let topology_impl = crate::topology::from_mode(&effective_topology);
        let (events_tx, _) = broadcast::channel(256);
        let video_subscribers = super::video_fanout::VideoFanout::default();
        let (audio_subscribers, _) = broadcast::channel(64);
        // Deep enough to ride out a transition storm (a sleep/wake
        // fan-out re-handshaking every peer) without the watcher lagging;
        // lossy past that, with a `lagged` marker surfaced to the stream.
        let (conn_trace_tx, _) = broadcast::channel(512);
        let conn_trace_force_on = std::env::var("MYOWNMESH_CONN_TRACE")
            .map(|v| !v.is_empty() && v != "0")
            .unwrap_or(false);
        let (signaling_tx, signaling_outbound_rx) = mpsc::unbounded_channel();
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (signaling_inbound_tx, signaling_inbound_rx) = mpsc::unbounded_channel();
        let state = Arc::new(Self {
            network_id: config.network_id.clone(),
            identity,
            transport,
            config: RwLock::new(config.clone()),
            topology: RwLock::new(effective_topology),
            topology_impl: RwLock::new(topology_impl),
            shape_recovery: Mutex::default(),
            peers: DashMap::new(),
            roster: RwLock::new(roster),
            governance_state: RwLock::new(governance_state),
            stable_governance_drifts: Mutex::new(std::collections::HashSet::new()),
            current_phase: RwLock::new(MeshPhase::Joining),
            events_tx,
            channel_subscribers: DashMap::new(),
            video_subscribers,
            audio_subscribers,
            rpc: RwLock::new(None),
            signaling_tx,
            signaling_inbound_tx,
            cmd_tx,
            signaling_outbound_rx: Mutex::new(Some(signaling_outbound_rx)),
            discovery: Mutex::default(),
            reconnect_intents: Mutex::new(std::collections::HashMap::new()),
            sticky_peers: Mutex::new(pinned),
            self_evicted: std::sync::atomic::AtomicBool::new(false),
            reliable_budget: Arc::new(tokio::sync::Semaphore::new(super::reliable::BYTE_LIMIT)),
            reliable_out: Mutex::new(std::collections::HashMap::new()),
            reliable_in: Mutex::new(std::collections::HashMap::new()),
            routing_seen: Mutex::new(std::collections::VecDeque::new()),
            private_routes: Mutex::default(),
            roster_matches: Mutex::default(),
            traffic: super::traffic::TrafficCounters::default(),
            connect_waiters: Mutex::new(std::collections::HashMap::new()),
            reactive_announce: Mutex::new(super::ReactiveAnnounce::default()),
            local_socket_recovery: Mutex::new(LocalSocketRecoveryWatch::default()),
            deferred_ice_restarts: Mutex::new(std::collections::HashMap::new()),
            closing_peers: Mutex::new(std::collections::HashSet::new()),
            clock_skew_watch: Mutex::new(super::heartbeat::ClockSkewWatch::default()),
            relay_reconnect: Mutex::new(None),
            relay_connected: Mutex::new(None),
            relay_rescue: Mutex::new(RelayRescueWatch::default()),
            offline: std::sync::atomic::AtomicBool::new(false),
            conn_trace_tx,
            conn_trace_force_on,
        });
        Ok((state, signaling_inbound_rx, cmd_rx))
    }

    /// Take the outbound signaling receiver so the signaling task
    /// can drain it. Only one consumer is supported; subsequent
    /// calls return `None`.
    pub fn take_signaling_outbound_rx(
        self: &Arc<Self>,
    ) -> Option<mpsc::UnboundedReceiver<SignalingOutbound>> {
        self.signaling_outbound_rx.lock().take()
    }

    /// Remember that we owe `device_id` a fresh offer after a recoverable
    /// drop, so the engine self-drives the reconnect instead of waiting for
    /// the peer's slow steady-state announce. The *first* drop opens the
    /// grace window; subsequent drops while the intent is still live (a failed
    /// rebuild that never opened a channel) deliberately do NOT extend it, so
    /// a peer that never comes back ages out at the grace instead of spinning
    /// forever. A genuine reconnect clears the intent
    /// ([`clear_reconnect_intent`](Self::clear_reconnect_intent) on
    /// `DataChannelOpen`), so the next loss opens a fresh window.
    pub fn record_reconnect_intent(&self, device_id: &str, sticky: bool) {
        let now = std::time::Instant::now();
        let mut map = self.reconnect_intents.lock();
        let intent = map.entry(device_id.to_string()).or_insert(ReconnectIntent {
            give_up_at: now + std::time::Duration::from_millis(RECONNECTING_GRACE_MS),
            next_retry_at: now,
            attempt: 0,
            pending_sighting: false,
            sticky,
        });
        // A pin arriving while a plain intent is mid-backoff upgrades it —
        // stickiness must not be lost to entry order.
        intent.sticky = intent.sticky || sticky;
    }

    /// Returns true only on discovery or return. Never let a routine echo
    /// shorten the unanswered delay, even between transport generations.
    pub(super) fn observe_presence(&self, device_id: &str, now: Instant) -> bool {
        let mut discovery = self.discovery.lock();
        let entry = discovery.entry(device_id.to_owned()).or_default();
        let returned = !entry.recent(now);
        entry.last_seen = Some(now);
        if returned {
            entry.unanswered_until = None;
        } else if entry.delayed(now) {
            drop(discovery);
            if let Some(intent) = self.reconnect_intents.lock().get_mut(device_id) {
                intent.pending_sighting = intent.sticky;
            }
        }
        returned
    }

    pub(super) fn discovery_lost(&self, device_id: &str) {
        if let Some(entry) = self.discovery.lock().get_mut(device_id) {
            entry.last_seen = None;
        }
        if let Some(intent) = self.reconnect_intents.lock().get_mut(device_id) {
            intent.pending_sighting = false;
        }
    }

    pub(super) fn prune_discovery(&self, now: Instant) {
        // A pin can dial before its first sighting. Keep its failure
        // count between attempts even when the timeout elapses before
        // any presence arrives. Lock in supervisor order throughout.
        let intents = self.reconnect_intents.lock();
        self.discovery.lock().retain(|id, entry| {
            entry.recent(now) || entry.delayed(now) || intents.contains_key(id)
        });
    }

    pub fn back_off_unanswered_connect(&self, device_id: &str, now: Instant) {
        let mut map = self.reconnect_intents.lock();
        let Some(intent) = map.get_mut(device_id) else {
            return;
        };
        let mut discovery = self.discovery.lock();
        let entry = discovery.entry(device_id.to_owned()).or_default();
        let delay = myownmesh_protocol::recovery::unanswered_delay_ms(entry.unanswered_attempts);
        entry.unanswered_attempts = entry.unanswered_attempts.saturating_add(1);
        let until = now + Duration::from_millis(delay);
        entry.unanswered_until = Some(until);
        intent.next_retry_at = until;
        intent.pending_sighting = false;
        // Never extend give_up_at. A late refresh still respects this
        // cooldown after the supervisor stops actively retrying.
    }

    pub fn unanswered_connect_delayed(&self, device_id: &str, now: Instant) -> bool {
        self.discovery
            .lock()
            .get(device_id)
            .is_some_and(|entry| entry.delayed(now))
    }

    pub(super) fn retrying_known_peer(&self, device_id: &str) -> bool {
        self.discovery
            .lock()
            .get(device_id)
            .is_some_and(|entry| entry.unanswered_attempts > 0 && entry.recent(Instant::now()))
    }

    /// Explicit local actions can expedite a dial. Relay churn cannot.
    pub fn allow_reconnect_now(&self, device_id: &str) {
        if let Some(entry) = self.discovery.lock().get_mut(device_id) {
            entry.unanswered_until = None;
        }
    }

    pub(super) fn local_path_changed(&self) {
        let mut intents = self.reconnect_intents.lock();
        for (id, entry) in self.discovery.lock().iter_mut() {
            if entry.unanswered_until.take().is_some() {
                if let Some(intent) = intents.get_mut(id) {
                    intent.next_retry_at = Instant::now();
                }
            }
        }
    }

    pub(super) fn note_negotiation_progress(&self, device_id: &str) {
        if let Some(entry) = self.discovery.lock().get_mut(device_id) {
            entry.unanswered_attempts = 0;
            entry.unanswered_until = None;
        }
    }

    /// Forget a reconnect intent — the link is back (or the peer was
    /// explicitly removed). Cheap no-op if none was held.
    pub fn clear_reconnect_intent(&self, device_id: &str) {
        self.note_negotiation_progress(device_id);
        self.reconnect_intents.lock().remove(device_id);
    }

    /// Whether we're currently holding a reconnect intent for this peer.
    pub fn has_reconnect_intent(&self, device_id: &str) -> bool {
        self.reconnect_intents.lock().contains_key(device_id)
    }

    /// Intent ids whose backoff is due now. Drops expired intents (past the
    /// reconnecting grace) and advances the backoff of the ones returned, so
    /// the state-watch tick re-offers each at most once per backoff step.
    pub fn due_reconnect_intents(&self) -> Vec<String> {
        self.take_reconnect_intents(Instant::now(), false)
    }

    /// A network change can expedite a scheduled retry, but cannot
    /// override an unanswered offer, an expired deadline or a parked pin.
    pub fn flush_reconnect_intents(&self) -> Vec<String> {
        self.take_reconnect_intents(Instant::now(), true)
    }

    fn take_reconnect_intents(&self, now: Instant, flush: bool) -> Vec<String> {
        let closing = self.closing_peers.lock().clone();
        let mut due = Vec::new();
        self.reconnect_intents.lock().retain(|id, intent| {
            // Keep the original deadline through a final in-flight attempt
            // (including its close). Otherwise its timeout would record a
            // brand-new intent and restart the entire schedule. Never wait
            // for a peer shard while holding the intent lock.
            if closing.contains(id)
                || !matches!(
                    self.peers.try_get(id),
                    dashmap::try_result::TryResult::Absent
                )
            {
                return true;
            }
            if !intent.sticky && now >= intent.give_up_at {
                return false;
            }
            if (intent.sticky
                && !intent.pending_sighting
                && intent.attempt >= RECONNECT_RETRY_BACKOFF_MS.len() + 2)
                || self.unanswered_connect_delayed(id, now)
                || (!flush && now < intent.next_retry_at)
            {
                return true;
            }
            due.push(id.clone());
            advance_backoff(intent, now);
            true
        });
        due
    }

    /// Register the signaling driver's force-reconnect signal. Called
    /// once when the Nostr driver is attached.
    pub fn set_relay_reconnect(&self, signal: Arc<watch::Sender<u64>>) {
        *self.relay_reconnect.lock() = Some(signal);
    }

    /// Register the signaling driver's relay-connected signal (its
    /// `relay_connected` generation). Called once when the Nostr driver is
    /// attached, alongside [`set_relay_reconnect`].
    pub fn set_relay_connected_signal(&self, signal: Arc<watch::Sender<u64>>) {
        *self.relay_connected.lock() = Some(signal);
    }

    /// A receiver for the relay-connected generation, or `None` when no
    /// driver is attached (tests, the in-process broker). Callers
    /// `borrow_and_update()` to set a baseline, then `changed()` to wait for
    /// the next fresh relay session.
    pub fn relay_connected_rx(&self) -> Option<watch::Receiver<u64>> {
        self.relay_connected.lock().as_ref().map(|s| s.subscribe())
    }

    /// Ask every relay to drop its socket and redial immediately,
    /// skipping the backoff. Returns `true` if a driver was attached
    /// to receive the request. Used on resume-from-sleep so the node
    /// stops being invisible the moment it wakes instead of waiting
    /// for a stale socket to time out. Cheap and idempotent — bumps a
    /// `watch` generation the relay tasks observe.
    pub fn request_relay_reconnect(&self) -> bool {
        match self.relay_reconnect.lock().as_ref() {
            Some(signal) => {
                signal.send_modify(|gen| *gen = gen.wrapping_add(1));
                true
            }
            None => false,
        }
    }

    /// Try the automatic "zero remote candidates" relay rescue. The first
    /// attempt is immediate. If it produces no remote candidate traffic,
    /// retries follow [`RELAY_RESCUE_RETRY_BACKOFF_MS`]. A remote candidate
    /// from the peer the rescue targeted confirms that candidate delivery was
    /// restored and resets the backoff.
    ///
    /// Returns the one-based unconfirmed attempt number when a redial was
    /// actually issued, or `None` when no driver is attached, signaling was
    /// already proven healthy, or the retry is still backing off.
    pub fn request_relay_reconnect_throttled(&self, peer: &str) -> Option<usize> {
        if self.relay_reconnect.lock().is_none() {
            return None;
        }
        let attempt = self.relay_rescue.lock().take_permit(peer, Instant::now())?;
        self.request_relay_reconnect().then_some(attempt)
    }

    /// Record hard evidence that directed signaling is reaching this network.
    /// Called for every inbound ICE candidate, even when its peer session has
    /// already gone away, because receipt itself proves the relay path works.
    pub fn note_remote_candidate(&self, peer: &str) {
        self.relay_rescue.lock().note_remote_candidate(peer);
    }

    /// Record whether the host currently has any primary outbound IP.
    /// Called by the network watcher each time the snapshot changes.
    /// Returns the previous value so the caller can detect the
    /// online→offline / offline→online edges.
    pub fn set_offline(&self, offline: bool) -> bool {
        self.offline
            .swap(offline, std::sync::atomic::Ordering::Relaxed)
    }

    /// True while the host has no primary outbound IP. The ICE
    /// machinery checks this to avoid re-gathering or dropping peers
    /// during a brief network outage (see `set_offline`).
    pub fn is_offline(&self) -> bool {
        self.offline.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Arm the network-global UDP pressure circuit. Returns true only for the
    /// first symptom in a pressure wave, so callers can log once.
    pub(crate) fn note_local_socket_pressure(&self) -> bool {
        let first_for_network = self.local_socket_recovery.lock().arm(Instant::now());
        #[cfg(not(test))]
        if first_for_network {
            LOCAL_SOCKET_PRESSURE_OWNERS.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        }
        first_for_network
    }

    pub(crate) fn local_socket_recovery_active(&self) -> bool {
        let local_active = self.local_socket_recovery.lock().active;
        #[cfg(not(test))]
        {
            local_active
                || LOCAL_SOCKET_PRESSURE_OWNERS.load(std::sync::atomic::Ordering::Acquire) > 0
        }
        #[cfg(test)]
        {
            local_active
        }
    }

    pub(crate) fn take_local_socket_probe_permit(&self) -> bool {
        self.local_socket_recovery
            .lock()
            .take_probe_permit(Instant::now())
    }

    pub(crate) fn finish_local_socket_probe(&self, success: bool) -> bool {
        let recovered = self
            .local_socket_recovery
            .lock()
            .finish_probe(Instant::now(), success);
        #[cfg(not(test))]
        if recovered {
            release_local_socket_pressure_owner();
        }
        recovered
    }

    /// Remember recovery work that could not safely gather candidates while
    /// the host was under UDP allocation pressure.
    pub(crate) fn defer_ice_restart(&self, device_id: &str, force: bool) {
        self.deferred_ice_restarts
            .lock()
            .entry(device_id.to_string())
            .and_modify(|queued_force| *queued_force |= force)
            .or_insert(force);
    }

    /// Drain the coalesced pressure-deferred restart set after a successful
    /// capacity probe. Each peer appears once.
    pub(crate) fn take_deferred_ice_restarts(&self) -> Vec<(String, bool)> {
        self.deferred_ice_restarts.lock().drain().collect()
    }

    pub(crate) fn clear_deferred_ice_restart(&self, device_id: &str) {
        self.deferred_ice_restarts.lock().remove(device_id);
    }

    pub(crate) fn begin_peer_close(&self, device_id: &str) -> bool {
        self.closing_peers.lock().insert(device_id.to_string())
    }

    pub(crate) fn finish_peer_close(&self, device_id: &str) {
        self.closing_peers.lock().remove(device_id);
    }

    pub(crate) fn peer_is_closing(&self, device_id: &str) -> bool {
        self.closing_peers.lock().contains(device_id)
    }

    /// Emit a top-level mesh event. Silently drops if no
    /// subscribers — the broadcast channel returns an error on
    /// every send-with-zero-listeners, and we'd rather log nothing
    /// than spam on every emit.
    pub fn emit(&self, event: MeshEvent) {
        let _ = self.events_tx.send(event);
    }

    /// Subscribe to this network's connection-state transition trace.
    /// The control socket's `trace_subscribe` op hands the receiver to
    /// a `ctl trace` client; subscribing is also what flips
    /// [`conn_trace_enabled`](Self::conn_trace_enabled) on, so the
    /// driver's sweep starts emitting.
    pub fn subscribe_conn_trace(&self) -> broadcast::Receiver<ConnTrace> {
        self.conn_trace_tx.subscribe()
    }

    /// Whether the connection tracer should do any work this sweep.
    /// True when forced on via `MYOWNMESH_CONN_TRACE`, or when at least
    /// one subscriber is attached. The driver loop checks this first so
    /// the production path with no observer pays only one atomic load.
    pub fn conn_trace_enabled(&self) -> bool {
        self.conn_trace_force_on || self.conn_trace_tx.receiver_count() > 0
    }

    /// Emit one connection-state trace record. Lossy like
    /// [`emit`](Self::emit) — drops if there is no subscriber.
    pub fn emit_conn_trace(&self, trace: ConnTrace) {
        let _ = self.conn_trace_tx.send(trace);
    }

    /// Emit a structured diagnostic — both to the tracing layer
    /// (visible in daemon stderr) and to the broadcast channel as
    /// a [`MeshEvent::Diag`] (consumed by the GUI's Activity tab).
    /// Prefer this over a bare `tracing::info!`/`warn!` for events
    /// the user should see in the UI; the helper writes to both
    /// surfaces so operators reading logs and users watching the
    /// GUI stay in sync.
    pub fn log_diag(&self, level: DiagLevel, category: &str, message: impl Into<String>) {
        self.log_diag_with(level, category, message, serde_json::Value::Null);
    }

    /// Variant of [`log_diag`] that carries a structured `detail`
    /// payload alongside the message. Use for events where the GUI
    /// might want to drill into fields (peer id, error code, etc.)
    /// rather than just render the human-readable line.
    pub fn log_diag_with(
        &self,
        level: DiagLevel,
        category: &str,
        message: impl Into<String>,
        detail: serde_json::Value,
    ) {
        let message = message.into();
        // Console line reads "category: message" — clean, demo-like, no
        // field-suffix clutter. The structured network_id + category still
        // ride the MeshEvent::Diag below for the GUI; only the console
        // rendering is simplified.
        match level {
            DiagLevel::Debug => tracing::debug!("{category}: {message}"),
            DiagLevel::Info => tracing::info!("{category}: {message}"),
            DiagLevel::Warn => tracing::warn!("{category}: {message}"),
            DiagLevel::Error => tracing::error!("{category}: {message}"),
        }
        self.emit(MeshEvent::Diag(DiagEntry {
            ts: now_unix_ms(),
            network_id: self.network_id.clone(),
            level,
            category: category.to_string(),
            message,
            detail,
        }));
    }

    /// Update the per-network phase and emit on change.
    pub fn set_phase(&self, next: MeshPhase) {
        let mut current = self.current_phase.write();
        let prev = *current;
        if prev == next {
            return;
        }
        *current = next;
        drop(current);
        self.emit(MeshEvent::Phase(PhaseEvent::Changed {
            network_id: self.network_id.clone(),
            prev,
            next,
        }));
        self.log_diag(DiagLevel::Info, "phase", format!("{prev:?} → {next:?}"));
    }

    /// Subscribe to a named user channel. Returns a fresh
    /// broadcast::Receiver every call; the engine fan-outs each
    /// inbound channel frame to all subscribers.
    pub fn subscribe_channel(&self, name: &str) -> broadcast::Receiver<RawChannelFrame> {
        if let Some(tx) = self.channel_subscribers.get(name) {
            tx.subscribe()
        } else {
            let (tx, rx) = broadcast::channel(256);
            self.channel_subscribers.insert(name.to_string(), tx);
            rx
        }
    }

    /// Engine-side dispatch: route an inbound channel frame to
    /// the matching subscribers. Silently drops when no
    /// subscribers are registered for the named channel.
    pub fn dispatch_channel_frame(&self, name: &str, from: &str, payload: serde_json::Value) {
        self.dispatch_channel_parts(name, from, payload, None);
    }

    pub(super) fn dispatch_channel_parts(
        &self,
        name: &str,
        from: &str,
        payload: serde_json::Value,
        data: Option<ChannelBytes>,
    ) {
        if let Some(tx) = self.channel_subscribers.get(name) {
            let frame = RawChannelFrame {
                data,
                from: from.to_string(),
                payload,
            };
            let _ = tx.send(frame);
        } else {
            trace!(channel = name, "no subscriber for channel frame");
        }
    }

    /// Subscribe to assembled video access units from every peer on
    /// this network (filter by [`InboundVideoSample::from`]). Lagging
    /// loses old frames, never delays new ones — video is freshness.
    pub fn subscribe_video(&self) -> super::video_fanout::VideoReceiver {
        self.video_subscribers.subscribe()
    }

    /// Engine-side dispatch: fan an assembled access unit out to the
    /// video subscribers. Silently drops with none registered.
    pub fn dispatch_video(&self, from: &str, sample: VideoSample) {
        let _ = self.video_subscribers.send(InboundVideoSample {
            from: from.to_string(),
            sample,
        });
    }

    /// The engine can itself drain a buffered transport-command burst without
    /// awaiting I/O. Preserve fairness at this boundary too: a yield upstream
    /// in the RTP reader does not schedule these downstream subscribers.
    pub(crate) async fn dispatch_video_cooperative(&self, from: &str, sample: VideoSample) {
        self.dispatch_video(from, sample);
        tokio::task::yield_now().await;
    }

    /// Surface a receiver-side H.264 reference discontinuity through the same
    /// ordered subscription as access units. An empty payload is reserved for
    /// this sentinel; assembled H.264 units are always non-empty.
    pub fn dispatch_video_discontinuity(
        &self,
        from: &str,
        lane: u8,
        rtp_timestamp: u32,
        sequence: u64,
    ) {
        self.dispatch_video(
            from,
            VideoSample {
                rtp_timestamp,
                key: false,
                lane,
                sequence,
                data: bytes::Bytes::new(),
            },
        );
    }

    /// Write one encoded H.264 access unit (Annex-B) onto the video
    /// lane to `peer`. `duration` paces the RTP clock (1/fps). Errors
    /// when the peer is unknown or its session isn't established;
    /// writes on a lane the peer never consumes are simply discarded
    /// by the far side.
    pub async fn send_video_sample(
        &self,
        peer: &str,
        lane: u8,
        data: bytes::Bytes,
        duration: std::time::Duration,
    ) -> Result<()> {
        let session = {
            let Some(p) = self.peers.get(peer) else {
                return Err(Error::Network(format!("peer not found: {peer}")));
            };
            if !p.state.read().is_admitted() {
                return Err(Error::Network("media requires an admitted peer".into()));
            }
            let session = p.session.lock().clone();
            session
        };
        let session =
            session.ok_or_else(|| Error::Transport("session not yet established".into()))?;
        session.send_video(lane, data, duration).await
    }

    /// Subscribe to audio frames from every peer on this network
    /// (filter by [`InboundAudioSample::from`]). Lagging loses old
    /// frames, never delays new ones — live audio is freshness too.
    pub fn subscribe_audio(&self) -> broadcast::Receiver<InboundAudioSample> {
        self.audio_subscribers.subscribe()
    }

    /// Engine-side dispatch: fan an audio frame out to the audio
    /// subscribers. Silently drops with none registered.
    pub fn dispatch_audio(&self, from: &str, sample: AudioSample) {
        let _ = self.audio_subscribers.send(InboundAudioSample {
            from: from.to_string(),
            sample,
        });
    }

    /// Write one encoded Opus frame onto the audio lane to `peer`.
    /// `duration` is the frame length (20 ms canonically) — it paces
    /// the RTP clock. Same contract as [`Self::send_video_sample`].
    pub async fn send_audio_sample(
        &self,
        peer: &str,
        lane: u8,
        data: bytes::Bytes,
        duration: std::time::Duration,
    ) -> Result<()> {
        let session = {
            let Some(p) = self.peers.get(peer) else {
                return Err(Error::Network(format!("peer not found: {peer}")));
            };
            if !p.state.read().is_admitted() {
                return Err(Error::Network("media requires an admitted peer".into()));
            }
            let session = p.session.lock().clone();
            session
        };
        let session =
            session.ok_or_else(|| Error::Transport("session not yet established".into()))?;
        session.send_audio(lane, data, duration).await
    }

    /// Send a channel frame to one peer via the command queue.
    /// Used by [`crate::Channel::send_to`].
    pub async fn send_channel_frame(
        &self,
        peer: &str,
        channel: &str,
        payload: serde_json::Value,
    ) -> Result<()> {
        self.send_channel_parts(peer, channel, payload, None).await
    }

    pub(crate) async fn send_channel_parts(
        &self,
        peer: &str,
        channel: &str,
        payload: serde_json::Value,
        data: Option<ChannelBytes>,
    ) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(NetworkCmd::SendChannelFrame {
                data,
                peer: peer.to_string(),
                channel: channel.to_string(),
                payload,
                reply,
            })
            .map_err(|_| Error::Network("engine command queue closed".into()))?;
        rx.await
            .map_err(|_| Error::Network("engine dropped reply".into()))?
    }

    /// Broadcast a channel frame to every active peer. Returns
    /// the count of peers it was dispatched to.
    pub async fn broadcast_channel_frame(
        &self,
        channel: &str,
        payload: serde_json::Value,
    ) -> usize {
        let (reply, rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(NetworkCmd::BroadcastChannelFrame {
                channel: channel.to_string(),
                payload,
                reply,
            })
            .is_err()
        {
            return 0;
        }
        rx.await.unwrap_or(0)
    }

    /// Send an RPC request to one peer. Lower-level than the
    /// `Rpc` facade; `Rpc::call` builds the request, registers
    /// the pending entry, and then calls this.
    pub async fn send_rpc_request(&self, peer: &str, request: RpcRequestMessage) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(NetworkCmd::SendRpcRequest {
                peer: peer.to_string(),
                request,
                reply,
            })
            .map_err(|_| Error::Network("engine command queue closed".into()))?;
        rx.await
            .map_err(|_| Error::Network("engine dropped reply".into()))?
    }

    /// Broadcast a capabilities update to every active peer.
    pub async fn broadcast_capabilities(&self, caps: CapabilityAdvert) -> usize {
        let (reply, rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(NetworkCmd::BroadcastCapabilities { caps, reply })
            .is_err()
        {
            return 0;
        }
        rx.await.unwrap_or(0)
    }

    /// Persist `device_id` into the per-network roster. Does NOT
    /// transition any active session — call
    /// [`crate::engine::handshake::send_local_approve`] (or the
    /// higher-level [`crate::JoinedNetwork::roster_approve`])
    /// to actually emit the `approve` frame.
    pub async fn approve_roster(&self, device_id: &str, label: &str) -> Result<()> {
        // Defense in depth behind the handshake's eviction gate: on a
        // closed network a device the signed state evicted can't be
        // rostered by ANY path — not mutual-ACTIVE persistence, not a
        // manual approve from a stale UI. Re-admission is a signed member
        // grant (the owner re-claiming it), which flips the verdict first.
        {
            let gov = self.governance_state.read();
            if !gov.kind.is_open_governance() {
                let pubkey = crate::signing::pubkey_part(device_id).to_string();
                let evicted = !matches!(
                    gov.roles.get(&pubkey),
                    Some(crate::network_state::Role::Owner)
                        | Some(crate::network_state::Role::Controller)
                ) && crate::network_state::member_log_removed(
                    &gov,
                    &gov.member_log,
                    &self.network_id,
                )
                .contains(&pubkey);
                if evicted {
                    return Err(Error::Network(
                        "this device was evicted by the network's signed governance — \
                         re-admit it by signing it back in (re-claim), not by approving"
                            .into(),
                    ));
                }
            }
        }
        let mut roster = self.roster.write();
        crate::roster::add_peer_in(&mut roster, device_id, label);
        crate::roster::save(&roster)?;
        Ok(())
    }

    /// Remove a peer from the local roster cache.
    ///
    /// On a closed network the verified signed projection is authoritative:
    /// a legacy/local caller cannot subtract an active signed member. Such a
    /// removal must first be recorded in governance, after which projection
    /// reconciliation removes it everywhere. Unsigned manual approvals remain
    /// locally removable, and open-network behavior is unchanged.
    pub async fn remove_roster(&self, device_id: &str) -> Result<()> {
        // Keep the governance read lock through the roster mutation. Otherwise
        // a concurrent signed grant could land after the check but before the
        // local deletion, briefly making the cache contradict its authority.
        // Governance reconciliation takes these locks in the same order.
        let governance = self.governance_state.read();
        if !governance.kind.is_open_governance()
            && super::governance::signed_projection_contains(
                &self.network_id,
                &governance,
                device_id,
            )?
        {
            return Err(Error::Network(
                "cannot remove an active signed member from a closed network's local roster; record a signed membership removal instead"
                    .into(),
            ));
        }
        let mut roster = self.roster.write();
        crate::roster::remove_peer_in(&mut roster, device_id);
        crate::roster::save(&roster)?;
        Ok(())
    }

    /// True if the peer is currently in the roster.
    pub fn is_rostered(&self, device_id: &str) -> bool {
        crate::roster::is_authorized(&self.roster.read(), device_id)
    }

    /// Total count of peers in any state.
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Snapshot the current per-peer view as an owned list. The
    /// engine drops behind the lock during this call; callers
    /// should treat the snapshot as instantaneous and re-fetch
    /// for fresh data.
    pub fn peer_snapshot(&self) -> Vec<crate::handle::PeerInfo> {
        self.peers
            .iter()
            .map(|e| {
                let device_id = e.key().clone();
                let data = e.value().state.read();
                let pubkey = crate::signing::pubkey_part(&device_id);
                let device_suffix = crate::identity::display_suffix(pubkey.as_bytes());
                crate::handle::PeerInfo {
                    device_id: device_id.clone(),
                    status: data.status,
                    data_protection: data.handshake.protection(),
                    tier: data.tier,
                    rtt_ms: data.rtt_ms,
                    clock_skew_ms: data.clock_skew_ms,
                    label: data.label.clone(),
                    capabilities: data.capabilities.clone(),
                    local_shelved: data.local_shelved,
                    remote_shelved: data.remote_shelved,
                    authenticated: data.handshake.authenticated(),
                    device_suffix,
                    verification_code_received: data.verification_code_received.clone(),
                    verification_code_sent: data.verification_code_sent.clone(),
                    local_approve_sent: data.local_approve_sent,
                    remote_approve_seen: data.remote_approve_seen,
                    needs_turn: data.no_turn_diag_emitted,
                    local_candidates: data.diag.local_candidates.clone(),
                    remote_candidates: data.diag.remote_candidates.clone(),
                    selected_pair: data.selected_pair,
                }
            })
            .collect()
    }

    /// Per-peer detail. Returns `None` if the peer is not in the
    /// engine's map.
    pub fn peer_info(&self, device_id: &str) -> Option<crate::handle::PeerInfo> {
        let canonical = crate::identity::normalize_device_id(device_id).ok();
        let lookup = canonical.as_deref().unwrap_or(device_id);
        let peer = self.peers.get(lookup)?;
        let data = peer.state.read();
        let pubkey = crate::signing::pubkey_part(lookup);
        let device_suffix = crate::identity::display_suffix(pubkey.as_bytes());
        Some(crate::handle::PeerInfo {
            device_id: lookup.to_string(),
            status: data.status,
            data_protection: data.handshake.protection(),
            tier: data.tier,
            rtt_ms: data.rtt_ms,
            clock_skew_ms: data.clock_skew_ms,
            label: data.label.clone(),
            capabilities: data.capabilities.clone(),
            local_shelved: data.local_shelved,
            remote_shelved: data.remote_shelved,
            authenticated: data.handshake.authenticated(),
            device_suffix,
            verification_code_received: data.verification_code_received.clone(),
            verification_code_sent: data.verification_code_sent.clone(),
            local_approve_sent: data.local_approve_sent,
            remote_approve_seen: data.remote_approve_seen,
            needs_turn: data.no_turn_diag_emitted,
            local_candidates: data.diag.local_candidates.clone(),
            remote_candidates: data.diag.remote_candidates.clone(),
            selected_pair: data.selected_pair,
        })
    }

    /// Tear down every active peer session. Called from the
    /// driver's shutdown path.
    pub async fn shutdown(&self) {
        // Break the NetworkState -> RpcInner -> NetworkState cycle.
        if let Some(rpc) = self.rpc.write().take() {
            rpc.interrupt(None);
        }
        for peer in self.peers.iter() {
            peer.retired.cancel();
        }
        let sessions: Vec<_> = self
            .peers
            .iter()
            .filter_map(|e| e.value().session.lock().clone())
            .collect();
        for s in sessions {
            let _ = s.close().await;
        }
        self.peers.clear();
        // Nothing outlives the engine: parked connect waits and queued
        // reliable sends resolve with the truth instead of hanging.
        let waiting: Vec<String> = self.connect_waiters.lock().keys().cloned().collect();
        for peer in waiting {
            self.resolve_connect_waiters(&peer, Some("network shut down"));
        }
        let queued: Vec<String> = self.reliable_out.lock().keys().cloned().collect();
        for peer in queued {
            super::reliable::fail_peer(self, &peer, "network shut down");
        }
    }

    /// Broadcast a graceful departure so peers drop our session immediately
    /// rather than waiting out the ~90 s heartbeat timeout. Fire-and-forget,
    /// like every other signaling publish: the message is handed to the
    /// signaling driver and rides the relays best-effort. Callers tearing
    /// the network down (see [`crate::JoinedNetwork::announce_leave`]) should
    /// emit this *before* dropping the signaling driver and give it a brief
    /// moment to reach the relays.
    pub fn announce_departure(&self) {
        let _ = self.signaling_tx.send(SignalingOutbound::Leave);
    }

    /// Queue an in-place reconnect on the engine driver — redial signaling and
    /// renegotiate ICE without leaving the room. `peer == None` reconnects
    /// every peer on this network; `peer == Some(id)` reconnects just that one.
    /// The non-destructive twin of [`Self::announce_departure`] + rejoin: no
    /// `Leave` is announced and no session is torn down, so peers keep their
    /// connections and app-level state. The actual work runs on the driver via
    /// [`NetworkCmd::Reconnect`] so it's serialized with every other per-peer
    /// mutation. See [`super::network_watch::reconnect_all_in_place`].
    pub fn reconnect(&self, peer: Option<String>) {
        let _ = self.cmd_tx.send(NetworkCmd::Reconnect { peer });
    }

    /// Queue a deliberate offerer-side dial of exactly one peer on the engine
    /// driver. The manual-connect primitive a `Silent` network needs: on a
    /// Silent mesh the engine never auto-dials on presence, so a session is
    /// opened only here (or by answering an inbound offer). Fire-and-forget,
    /// like [`Self::reconnect`]; the work runs on the driver via
    /// [`NetworkCmd::ConnectPeer`]. Backs [`crate::JoinedNetwork::connect_peer`].
    pub fn connect_peer(&self, device_id: &str) {
        let _ = self.cmd_tx.send(NetworkCmd::ConnectPeer {
            device_id: device_id.to_string(),
            sticky: false,
            reply: None,
        });
    }

    /// Deliberately dial one peer and resolve when the link reaches
    /// ACTIVE (or fail with the terminal reason). `sticky` records a
    /// standing dial: the engine re-dials on presence subject to unanswered
    /// backoff and holds a
    /// never-expiring reconnect intent — the "support session" contract
    /// on a Silent network. The returned future is bounded only by the
    /// caller's own timeout.
    pub async fn connect_peer_wait(&self, device_id: &str, sticky: bool) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(NetworkCmd::ConnectPeer {
                device_id: device_id.to_string(),
                sticky,
                reply: Some(reply),
            })
            .map_err(|_| Error::Network("engine command queue closed".into()))?;
        rx.await
            .map_err(|_| Error::Network("engine dropped the connect wait".into()))?
    }

    /// Queue a frame for acknowledged delivery to `peer` — see
    /// [`NetworkCmd::SendChannelReliable`] for the contract. Resolves on
    /// the peer's ack; errs on TTL expiry, outbox backpressure, or
    /// terminal peer failure.
    pub async fn send_channel_reliable(
        &self,
        peer: &str,
        channel: &str,
        payload: serde_json::Value,
        ttl_ms: Option<u64>,
    ) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(NetworkCmd::SendChannelReliable {
                peer: peer.to_string(),
                channel: channel.to_string(),
                payload,
                ttl_ms,
                reply,
            })
            .map_err(|_| Error::Network("engine command queue closed".into()))?;
        rx.await
            .map_err(|_| Error::Network("engine dropped the reliable send".into()))?
    }

    /// Point-in-time traffic accounting for this network, with the
    /// acked-delivery backlog folded in — the number an operator (or a
    /// topology experiment) compares across configurations.
    pub fn traffic_snapshot(&self) -> super::traffic::TrafficSnapshot {
        let mut snap = self.traffic.snapshot();
        snap.rpc_pending = self
            .rpc
            .read()
            .as_ref()
            .map_or(0, |rpc| rpc.pending.len() as u64);
        snap.reliable_pending_bytes =
            (super::reliable::BYTE_LIMIT - self.reliable_budget.available_permits()) as u64;
        snap.reliable_pending = super::reliable::pending_total(self) as u64;
        snap
    }

    /// Open the lowest free media lane of `kind` toward `peer`.
    pub async fn media_lane_open(
        &self,
        peer: &str,
        kind: crate::transport::webrtc::LaneKind,
    ) -> Result<u8> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(NetworkCmd::MediaLaneOpen {
                peer: peer.to_string(),
                kind,
                reply,
            })
            .map_err(|_| Error::Network("engine command queue closed".into()))?;
        rx.await
            .map_err(|_| Error::Network("engine dropped the lane open".into()))?
    }

    /// Close a media lane toward `peer` (idempotent).
    pub async fn media_lane_close(
        &self,
        peer: &str,
        kind: crate::transport::webrtc::LaneKind,
        lane: u8,
    ) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(NetworkCmd::MediaLaneClose {
                peer: peer.to_string(),
                kind,
                lane,
                reply,
            })
            .map_err(|_| Error::Network("engine command queue closed".into()))?;
        rx.await
            .map_err(|_| Error::Network("engine dropped the lane close".into()))?
    }

    /// Whether `device_id` has a standing dial (config pin or runtime
    /// `connect_peer(…, sticky)`).
    pub fn is_sticky(&self, device_id: &str) -> bool {
        self.sticky_peers.lock().contains(device_id)
    }

    /// Record a standing dial for `device_id`, mirrored into the live
    /// config's `pinned_peers` so a config read-back (and the daemon's
    /// persistence of it) carries the pin across restarts.
    pub fn add_sticky(&self, device_id: &str) {
        self.sticky_peers.lock().insert(device_id.to_string());
        let mut cfg = self.config.write();
        if !cfg.pinned_peers.iter().any(|p| p == device_id) {
            cfg.pinned_peers.push(device_id.to_string());
        }
    }

    /// Drop a standing dial (and its never-expiring intent), e.g. when
    /// the app "forgets" the peer.
    pub fn remove_sticky(&self, device_id: &str) {
        self.sticky_peers.lock().remove(device_id);
        self.config.write().pinned_peers.retain(|p| p != device_id);
        self.clear_reconnect_intent(device_id);
    }

    /// Park a waiter to be resolved when `device_id` reaches ACTIVE.
    pub(crate) fn register_connect_waiter(
        &self,
        device_id: &str,
        reply: oneshot::Sender<Result<()>>,
    ) {
        self.connect_waiters
            .lock()
            .entry(device_id.to_string())
            .or_default()
            .push(reply);
    }

    /// Resolve every waiter parked on `device_id`. `error == None`
    /// resolves Ok; otherwise each waiter gets the reason.
    pub(crate) fn resolve_connect_waiters(&self, device_id: &str, error: Option<&str>) {
        let waiters = self.connect_waiters.lock().remove(device_id);
        let Some(waiters) = waiters else { return };
        for w in waiters {
            let result = match error {
                None => Ok(()),
                Some(e) => Err(Error::Network(format!("connect {device_id}: {e}"))),
            };
            let _ = w.send(result);
        }
    }

    /// True when this network's governance kind is `Silent`. The load-bearing
    /// predicate for the two Silent behaviours: the engine suppresses
    /// auto-dial-on-presence (see `handle_signaling_inbound`) and roster
    /// gossip (see [`super::governance::broadcast_roster_summary`]). Read off
    /// the authoritative signed-state kind, which is seeded from
    /// `NetworkConfig.kind` at attach.
    pub fn is_silent(&self) -> bool {
        matches!(
            self.governance_state.read().kind,
            crate::network_state::NetworkKind::Silent
        )
    }

    /// Whether this network gossips its roster (the membership summary /
    /// entries anti-entropy). True everywhere except `Silent` networks, on
    /// which membership is never advertised — every connection is deliberate,
    /// so there is nothing to converge. Presence (`Sighted`) and the per-peer
    /// handshake are unaffected; only the roster gossip is suppressed.
    pub fn gossip_roster_enabled(&self) -> bool {
        !self.is_silent()
    }
}

#[cfg(not(test))]
impl Drop for NetworkState {
    fn drop(&mut self) {
        // A joined network can be removed while its circuit is armed. Release
        // its process-global ownership here so other networks are not paused
        // forever waiting for a probe that can no longer run.
        if self.local_socket_recovery.get_mut().active {
            release_local_socket_pressure_owner();
        }
    }
}

/// Unix epoch milliseconds. Stamped on every [`DiagEntry`] so the
/// GUI's Activity log can render a per-entry HH:MM:SS clock — wall
/// time, not monotonic: the user cares what time it actually was
/// when something happened, not how long after process start.
pub(crate) fn now_unix_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod relay_rescue_tests {
    use super::RelayRescueWatch;
    use std::time::{Duration, Instant};

    #[test]
    fn unconfirmed_rescues_back_off_instead_of_following_connect_timeouts() {
        let started = Instant::now();
        let mut watch = RelayRescueWatch::default();

        assert_eq!(watch.take_permit("peer-a", started), Some(1));
        assert_eq!(
            watch.take_permit("peer-b", started + Duration::from_secs(32)),
            None,
            "a second peer's timeout must share the network-global backoff"
        );
        assert_eq!(
            watch.take_permit("peer-b", started + Duration::from_secs(60)),
            Some(2)
        );
        assert_eq!(
            watch.take_permit("peer-a", started + Duration::from_secs(179)),
            None,
            "after a second unconfirmed rescue the gap widens to two minutes"
        );
        assert_eq!(
            watch.take_permit("peer-a", started + Duration::from_secs(180)),
            Some(3)
        );
    }

    #[test]
    fn candidate_traffic_proves_the_relay_for_the_inflight_session() {
        let started = Instant::now();
        let mut watch = RelayRescueWatch::default();
        assert_eq!(watch.take_permit("peer-a", started), Some(1));

        watch.note_remote_candidate("peer-b");
        assert_eq!(
            watch.take_permit("peer-a", started + Duration::from_secs(32)),
            None,
            "an unrelated peer does not falsely confirm this rescue"
        );

        watch.note_remote_candidate("peer-a");
        assert_eq!(
            watch.take_permit("peer-a", started + Duration::from_secs(33)),
            Some(1),
            "a candidate from the rescued peer confirms recovery and resets backoff"
        );
    }

    #[test]
    fn unconfirmed_rescue_backoff_caps_at_five_minutes() {
        let started = Instant::now();
        let mut watch = RelayRescueWatch {
            last_attempt_at: Some(started),
            unconfirmed_attempts: 99,
            awaiting_peer: Some("peer-a".into()),
        };
        assert_eq!(
            watch.take_permit("peer-a", started + Duration::from_secs(299)),
            None
        );
        assert_eq!(
            watch.take_permit("peer-a", started + Duration::from_secs(300)),
            Some(100)
        );
    }
}

#[cfg(test)]
mod local_socket_recovery_tests {
    use super::LocalSocketRecoveryWatch;
    use std::time::{Duration, Instant};

    #[test]
    fn peer_failure_wave_coalesces_into_one_probe_clock() {
        let started = Instant::now();
        let mut watch = LocalSocketRecoveryWatch::default();
        assert!(watch.arm(started));
        assert!(!watch.arm(started + Duration::from_secs(1)));
        assert!(!watch.take_probe_permit(started + Duration::from_secs(4)));
        assert!(watch.take_probe_permit(started + Duration::from_secs(5)));
        assert!(!watch.take_probe_permit(started + Duration::from_secs(5)));
    }

    #[test]
    fn failed_probes_back_off_and_success_closes_the_circuit() {
        let started = Instant::now();
        let mut watch = LocalSocketRecoveryWatch::default();
        watch.arm(started);
        assert!(watch.take_probe_permit(started + Duration::from_secs(5)));
        assert!(!watch.finish_probe(started + Duration::from_secs(5), false));
        assert!(!watch.take_probe_permit(started + Duration::from_secs(19)));
        assert!(watch.take_probe_permit(started + Duration::from_secs(20)));
        assert!(watch.finish_probe(started + Duration::from_secs(20), true));
        assert!(!watch.active);
    }

    #[test]
    fn rapid_reentry_uses_a_wider_delay_instead_of_flapping() {
        let started = Instant::now();
        let mut watch = LocalSocketRecoveryWatch::default();
        watch.arm(started);
        assert!(watch.take_probe_permit(started + Duration::from_secs(5)));
        assert!(watch.finish_probe(started + Duration::from_secs(5), true));

        let reentered = started + Duration::from_secs(30);
        assert!(watch.arm(reentered));
        assert!(!watch.take_probe_permit(reentered + Duration::from_secs(14)));
        assert!(watch.take_probe_permit(reentered + Duration::from_secs(15)));
    }
}

#[cfg(test)]
mod recovery_collision_state_tests {
    use super::{Discovery, Duration, Instant, RECONNECT_RETRY_BACKOFF_MS};
    use crate::engine::build_test_state;

    #[tokio::test]
    async fn buffered_video_fanout_does_not_lag_a_ready_subscriber() {
        for cooperative in [false, true] {
            let state = build_test_state(if cooperative {
                "video-fair-handoff"
            } else {
                "video-burst-repro"
            });
            let mut rx = state.subscribe_video();
            let consumer = tokio::spawn(async move {
                let mut sequences = Vec::new();
                for _ in 0..32 {
                    sequences.push(rx.recv().await?.sample.sequence);
                }
                Ok::<_, tokio::sync::broadcast::error::RecvError>(sequences)
            });
            for sequence in 1..=32 {
                let sample = crate::transport::VideoSample {
                    rtp_timestamp: sequence as u32,
                    key: sequence == 1,
                    lane: 0,
                    sequence,
                    data: bytes::Bytes::from_static(&[1]),
                };
                if cooperative {
                    state.dispatch_video_cooperative("peer", sample).await;
                } else {
                    state.dispatch_video("peer", sample);
                }
            }
            let result = consumer.await.unwrap();
            if cooperative {
                assert_eq!(result.unwrap(), (1..=32).collect::<Vec<_>>());
            } else {
                assert!(
                    matches!(
                        result,
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(16))
                    ),
                    "the pre-fix synchronous handoff reproduces local loss"
                );
            }
        }
    }

    #[test]
    fn deferred_restart_requests_coalesce_and_preserve_force() {
        let state = build_test_state("deferred-restart-coalesce");
        state.defer_ice_restart("peer-a", false);
        state.defer_ice_restart("peer-a", true);
        state.defer_ice_restart("peer-b", false);

        let mut deferred = state.take_deferred_ice_restarts();
        deferred.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            deferred,
            vec![("peer-a".to_string(), true), ("peer-b".to_string(), false)]
        );
        assert!(state.take_deferred_ice_restarts().is_empty());
    }

    #[test]
    fn parked_pin_coalesces_refreshes_into_one_deferred_retry() {
        let state = build_test_state("parked-pin-refresh");
        let now = Instant::now();
        state.observe_presence("pin", now);
        state.record_reconnect_intent("pin", true);
        for _ in 0..RECONNECT_RETRY_BACKOFF_MS.len() + 2 {
            assert_eq!(state.take_reconnect_intents(now, true), ["pin"]);
        }
        state.back_off_unanswered_connect("pin", now);
        for _ in 0..8 {
            assert!(!state.observe_presence("pin", now));
            assert!(state.take_reconnect_intents(now, true).is_empty());
        }
        let due = now + Duration::from_secs(2);
        assert_eq!(state.take_reconnect_intents(due, false), ["pin"]);
        assert!(state.take_reconnect_intents(due, true).is_empty());
        state.back_off_unanswered_connect("pin", due);
        assert!(!state.observe_presence("pin", due));
        state.discovery_lost("pin");
        assert!(state
            .take_reconnect_intents(due + Duration::from_secs(8), true)
            .is_empty());
    }

    #[test]
    fn cooldown_survives_the_grace_window_but_does_not_create_an_intent() {
        let state = build_test_state("grace-and-discovery");
        state.record_reconnect_intent("peer", false);
        let end = state.reconnect_intents.lock()["peer"].give_up_at;
        state.observe_presence("peer", end);
        state.back_off_unanswered_connect("peer", end);
        assert!(state.take_reconnect_intents(end, true).is_empty());
        assert!(!state.has_reconnect_intent("peer"));
        assert!(!state.observe_presence("peer", end));
        assert!(state.unanswered_connect_delayed("peer", end));
        assert!(state
            .take_reconnect_intents(end + Duration::from_secs(2), true)
            .is_empty());
        state.prune_discovery(end + Discovery::GAP);
        assert!(state.discovery.lock().is_empty());
    }

    #[test]
    fn a_pin_without_any_presence_still_advances_its_retry_schedule() {
        let state = build_test_state("silent-pin-before-discovery");
        state.record_reconnect_intent("pin", true);
        let mut now = Instant::now();
        for delay in [2, 8, 30, 60, 120] {
            state.back_off_unanswered_connect("pin", now);
            now += Duration::from_secs(delay);
            assert!(state.unanswered_connect_delayed("pin", now - Duration::from_secs(1)));
            state.prune_discovery(now);
            assert_eq!(state.take_reconnect_intents(now, false), ["pin"]);
        }
        state.remove_sticky("pin");
        state.prune_discovery(now);
        assert!(state.discovery.lock().is_empty());
    }

    #[test]
    fn real_path_change_and_progress_have_distinct_recovery_effects() {
        let state = build_test_state("local-path");
        let now = Instant::now();
        state.observe_presence("peer", now);
        state.record_reconnect_intent("peer", false);
        state.back_off_unanswered_connect("peer", now);
        assert!(state.take_reconnect_intents(now, true).is_empty());
        state.local_path_changed();
        assert_eq!(state.due_reconnect_intents(), ["peer"]);
        state.back_off_unanswered_connect("peer", now);
        assert!(state.unanswered_connect_delayed("peer", now + Duration::from_secs(7)));
        state.note_negotiation_progress("peer");
        state.back_off_unanswered_connect("peer", now);
        assert!(!state.unanswered_connect_delayed("peer", now + Duration::from_secs(2)));
    }

    #[test]
    fn relay_rejoins_cannot_skip_unanswered_backoff_or_revive_a_parked_pin() {
        let state = build_test_state("parked-pin");
        state.record_reconnect_intent("phone", true);
        let now = Instant::now();
        state.back_off_unanswered_connect("phone", now);
        assert!(state.take_reconnect_intents(now, true).is_empty());
        let later = now + std::time::Duration::from_secs(300);
        for _ in 0..RECONNECT_RETRY_BACKOFF_MS.len() + 2 {
            assert_eq!(state.take_reconnect_intents(later, true), ["phone"]);
        }
        assert!(state.take_reconnect_intents(later, true).is_empty());
        assert!(state.has_reconnect_intent("phone"));
        state.back_off_unanswered_connect("phone", later);
        assert!(state.unanswered_connect_delayed("phone", later));
        state.allow_reconnect_now("phone");
        assert!(!state.unanswered_connect_delayed("phone", later));
        assert!(state.take_reconnect_intents(later, true).is_empty());
    }

    #[test]
    fn closing_peer_is_not_returned_or_advanced_by_reconnect_scans() {
        let state = build_test_state("closing-peer-reconnect-gate");
        state.record_reconnect_intent("peer-a", false);
        assert!(state.begin_peer_close("peer-a"));
        assert!(state.due_reconnect_intents().is_empty());
        assert!(state.flush_reconnect_intents().is_empty());

        state.finish_peer_close("peer-a");
        assert_eq!(state.due_reconnect_intents(), vec!["peer-a".to_string()]);
    }
}
