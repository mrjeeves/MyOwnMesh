//! Per-peer connection state held by the engine.
//!
//! Each entry in the engine's `peers` map is a [`PeerConnection`]:
//! the shared [`PeerStateData`] (status, tier, watermarks,
//! capabilities) plus the optional [`PeerSession`] handle to the
//! WebRTC layer.

use std::sync::Arc;
use std::time::Instant;

use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};

use crate::handle::DataProtection;
use crate::protocol::CapabilityAdvert;
use crate::transport::{
    IceCandidateKind, IceCandidateStats, LocalIceCandidate, PeerDiag, PeerSession,
    SelectedCandidatePair,
};

use super::ladder::ConnectionTier;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerStatus {
    /// Signaling has surfaced the peer; transport is being
    /// brought up.
    Sighted,
    /// Data channel is open; hello/auth_response in flight.
    Handshaking,
    /// Auth verified; awaiting user (or auto-roster) approval.
    PendingApproval,
    /// Both sides have exchanged `approve`; app traffic flows.
    Active,
    /// Active connection demoted by the topology selector. The
    /// data channel stays open as a heartbeat path.
    Shelved,
    /// Connection dropped; reconnect attempts in progress.
    Reconnecting,
    /// Connection torn down. The engine retains the entry only
    /// briefly so an immediate reconnect can short-circuit
    /// approval.
    Offline,
    /// Fatal error — peer is excluded until user intervention.
    Error,
}

/// One progression per WebRTC session. Either half of the signed exchange
/// may arrive first. Only the two established states can reach approval.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Handshake {
    #[default]
    Waiting,
    ResponseSent,
    ProofVerified {
        hybrid: bool,
    },
    NegotiatingHybrid,
    Classical,
    Hybrid,
    Closing,
}

impl Handshake {
    pub fn protection(self) -> Option<DataProtection> {
        match self {
            Self::Classical => Some(DataProtection::ClassicalDtls),
            Self::Hybrid => Some(DataProtection::HybridTls),
            Self::NegotiatingHybrid => Some(DataProtection::NegotiatingHybrid),
            _ => None,
        }
    }

    pub fn authenticated(self) -> bool {
        matches!(self, Self::Classical | Self::Hybrid)
    }

    pub fn exchanging(self) -> bool {
        matches!(
            self,
            Self::Waiting | Self::ResponseSent | Self::ProofVerified { .. }
        )
    }
}

#[derive(Debug, Clone)]
pub struct PeerStateData {
    pub status: PeerStatus,
    pub tier: ConnectionTier,
    pub(crate) handshake: Handshake,
    /// Features the peer advertised in its `hello` (see
    /// `protocol::features`). Empty until the hello lands — and empty
    /// forever for a pre-features build, which is exactly the "assume
    /// nothing optional" senders must gate on.
    pub features: Vec<String>,
    pub local_approve_sent: bool,
    pub remote_approve_seen: bool,
    pub local_shelved: bool,
    pub remote_shelved: bool,
    pub label: String,
    pub capabilities: Option<CapabilityAdvert>,
    pub nonce_sent: Option<String>,
    pub nonce_received: Option<String>,
    pub verification_code_sent: Option<String>,
    pub verification_code_received: Option<String>,
    /// Last accepted data-channel frame or admitted current-session SRTP
    /// sample. Media must count too: silence checks govern the whole transport.
    pub last_recv_at: Option<Instant>,
    pub last_ping_sent_at: Option<Instant>,
    /// Wall-clock of the most recent SDP offer we sent for this
    /// peer (either the original from `ensure_peer_session` or a
    /// re-poke from `handle_signaling_inbound`). Used to rate-
    /// limit the announce-driven re-offer path so a burst of
    /// inbound announces (e.g. REQ-replay delivering 14 stored
    /// announces in one ms) doesn't translate into 14 outbound
    /// offers. `None` until we've sent the first offer for this
    /// session; cleared on `drop_peer`.
    pub last_offer_sent_at: Option<Instant>,
    /// Correlation id of the newest offer this session emitted. A late Answer
    /// may arrive while a newer offer is already outstanding; signaling state
    /// alone only says "awaiting some answer", so this id prevents applying the
    /// old response to the new negotiation.
    pub pending_offer_id: Option<String>,
    /// Last offer this session answered. A retransmission with the same id
    /// should get the current answer without applying remote SDP again.
    pub last_answered_offer_id: Option<String>,
    /// Wall-clock of the most recent announce-driven liveness probe we
    /// fired for this peer. When a peer we believe is connected re-announces
    /// but its inbound has gone silent, we ping it and rebuild if no traffic
    /// confirms the link (see `confirm_active_session_on_announce`). This
    /// single-flights that probe so an announce burst (REQ replay) can't
    /// stack a dozen probe tasks on one peer. `None` until the first probe;
    /// cleared with the rest of the state on `drop_peer` (a rebuild starts a
    /// fresh `PeerStateData`).
    pub last_liveness_probe_at: Option<Instant>,
    pub last_ping_t: Option<i64>,
    pub rtt_ms: Option<u32>,
    /// Rolling clock-skew samples against this peer, newest last (ms;
    /// positive = the peer's wall clock reads ahead of ours). Each inbound
    /// heartbeat ping contributes one — its `t` is the sender's wall clock,
    /// corrected by half our measured RTT — so the estimate is purely
    /// passive: no extra traffic to any node. Capped at
    /// `heartbeat::SKEW_WINDOW`.
    pub clock_skew_samples: Vec<i64>,
    /// Median of [`Self::clock_skew_samples`] — the per-peer estimate
    /// surfaced in `PeerInfo` and folded into the network-wide check in
    /// `heartbeat::tick`. `None` until the first inbound ping.
    pub clock_skew_ms: Option<i64>,
    /// When this peer's transport session (the `RTCPeerConnection`) was
    /// created. The single clock for a *connecting* peer: if its data
    /// channel hasn't opened within `DATA_CHANNEL_OPEN_TIMEOUT_MS` of
    /// this, the attempt is treated as failed and rebuilt. Replaces the
    /// old ICE-`Checking` timeout — we time the reliable milestone (a data
    /// channel that actually opened) instead of webrtc-rs's unreliable ICE
    /// connection state. Discovery entries have no timestamp until
    /// `ensure_peer_session` opens a session.
    pub session_started_at: Option<Instant>,
    /// A media lane opened or closed on this session and the SDP no
    /// longer matches — the media-renegotiation pass owes this peer one
    /// in-place offer. Coalesced: any number of lane changes between
    /// passes costs a single renegotiation.
    pub media_reneg_pending: bool,
    /// A media-renegotiation task is currently running for this peer
    /// (spawned off the driver — see `service_media_renegotiations`).
    /// Single-flight guard: the tick skips a peer whose offer is still
    /// in flight instead of stacking a second one onto webrtc-rs.
    pub media_reneg_inflight: bool,
    /// True once this session's data channel has fired `on_open` — the one
    /// reliable "transport is up" signal (DTLS + SCTP genuinely
    /// established). The connect-timeout watchdog only reclaims a peer
    /// whose channel never opened; once it's open, liveness is governed by
    /// inbound-frame recency (heartbeat), not by ICE state.
    pub data_channel_open: bool,
    pub handshake_started_at: Option<Instant>,
    pub hello_attempt: u32,
    /// Consecutive `ICE failed` events since the last successful
    /// transition to Active. Drives the no-TURN diagnostic: after
    /// a few failures with zero relay candidates we tell the user
    /// their setup will never work without TURN.
    pub ice_failed_count: u32,
    /// One-shot guard so we don't re-emit the no-TURN diagnostic
    /// every time the ladder cycles. Reset when the peer becomes
    /// Active again.
    pub no_turn_diag_emitted: bool,
    /// The ICE candidate pair actually in use, once the agent has
    /// nominated one. The graph uses this to classify the link as
    /// LAN (host↔host), STUN (srflx involved), or TURN (relay
    /// involved) without relying on heuristics over the gathered-
    /// candidate counts. `None` until ICE reaches Connected.
    pub selected_pair: Option<SelectedCandidatePair>,
    /// True once we've successfully applied the peer's SDP via
    /// `set_remote_description`. Until this is true, inbound ICE
    /// candidates can't be added to the PC (webrtc-rs returns
    /// "remote description is not set") and would otherwise be
    /// dropped — including the LAN Host candidate that arrives
    /// trickle-style fractions of a second before the answer on a
    /// fast local network, which leaves the agent classifying the
    /// remote as `PeerReflexive` (discovered via STUN binding) and
    /// the GUI mis-painting a LAN link as STUN. We instead queue
    /// pre-SDP candidates in `pending_remote_candidates` and
    /// drain them inside `apply_remote_sdp` once the description
    /// is in place.
    pub remote_description_set: bool,
    /// Remote ICE candidates that arrived before we'd applied the
    /// peer's SDP, including a new answer during an ICE restart.
    /// Filtered by ICE generation and drained after a successful
    /// `set_remote_description`; see [`remote_description_set`].
    pub pending_remote_candidates: Vec<LocalIceCandidate>,
    /// Count of inbound frames the admission gate dropped because the peer
    /// hadn't reached the phase they require (an application/RPC/reliable/
    /// governance/media frame arriving before the ed25519 handshake + approval
    /// finished). Drives a power-of-two-throttled warn so a pre-admission
    /// flood can't be turned into a log-amplification primitive.
    pub admission_rejected: u64,
    /// Candidate counts for the current ICE gathering generation only.
    /// `diag.local_candidates` is intentionally cumulative and therefore
    /// cannot tell whether a restart produced zero candidates.
    pub local_gather_candidates: IceCandidateStats,
    /// True between Gathering and Complete for the current generation.
    /// Makes duplicate Complete callbacks harmless.
    pub local_gather_in_progress: bool,
    pub diag: PeerDiag,
}

impl PeerStateData {
    /// A disconnect arms the watchdog once. A restart already waiting for
    /// traffic owns its deadline, even if ICE keeps reporting Disconnected.
    pub(super) fn note_ice_disconnected(&mut self, now: Instant) {
        if !matches!(
            self.tier,
            ConnectionTier::IceWatchdog { .. } | ConnectionTier::IceRestart { .. }
        ) {
            self.tier = ConnectionTier::IceWatchdog { since: now };
        }
    }

    /// The admission boundary: `true` once this peer has proven its ed25519
    /// identity (`authenticated`) **and** both sides have approved (`Active`,
    /// or `Shelved` — an admitted `Active` peer parked by the topology
    /// selector). This is the single predicate every inbound application/RPC/
    /// reliable/governance/routing/media path — and the application-level
    /// outbound senders — gate on. A merely-connected peer (`Sighted`/
    /// `Handshaking`/`PendingApproval`) is **not** admitted: a live DTLS data
    /// channel is not authorization. The `authenticated` conjunct is defence in
    /// depth — even if some path reached `Active` without authenticating, no
    /// traffic flows.
    pub fn is_admitted(&self) -> bool {
        self.handshake.authenticated()
            && matches!(self.status, PeerStatus::Active | PeerStatus::Shelved)
    }

    pub(crate) fn begin_local_gather(&mut self) {
        // The state callback is normally delivered before candidates, but
        // callbacks are asynchronous. If a candidate defensively opened the
        // generation first, a late/duplicate Gathering event must not erase it.
        if self.local_gather_in_progress {
            return;
        }
        self.local_gather_candidates = IceCandidateStats::default();
        self.local_gather_in_progress = true;
    }

    pub(crate) fn record_local_candidate(&mut self, kind: IceCandidateKind) {
        // Defensive against a transport delivering the first candidate just
        // before its Gathering state callback.
        if !self.local_gather_in_progress {
            self.begin_local_gather();
        }
        self.local_gather_candidates.record(kind);
        self.diag.local_candidates.record(kind);
    }

    pub(crate) fn finish_local_gather(&mut self) -> Option<IceCandidateStats> {
        if !self.local_gather_in_progress {
            return None;
        }
        self.local_gather_in_progress = false;
        Some(self.local_gather_candidates.clone())
    }
}

impl Default for PeerStateData {
    fn default() -> Self {
        Self {
            status: PeerStatus::Sighted,
            tier: ConnectionTier::Steady,
            handshake: Handshake::Waiting,
            features: Vec::new(),
            local_approve_sent: false,
            remote_approve_seen: false,
            local_shelved: false,
            remote_shelved: false,
            label: String::new(),
            capabilities: None,
            nonce_sent: None,
            nonce_received: None,
            verification_code_sent: None,
            verification_code_received: None,
            last_recv_at: None,
            last_ping_sent_at: None,
            last_offer_sent_at: None,
            pending_offer_id: None,
            last_answered_offer_id: None,
            last_liveness_probe_at: None,
            last_ping_t: None,
            rtt_ms: None,
            clock_skew_samples: Vec::new(),
            clock_skew_ms: None,
            session_started_at: None,
            media_reneg_pending: false,
            media_reneg_inflight: false,
            data_channel_open: false,
            handshake_started_at: None,
            hello_attempt: 0,
            ice_failed_count: 0,
            no_turn_diag_emitted: false,
            selected_pair: None,
            remote_description_set: false,
            pending_remote_candidates: Vec::new(),
            admission_rejected: 0,
            local_gather_candidates: IceCandidateStats::default(),
            local_gather_in_progress: false,
            diag: PeerDiag::default(),
        }
    }
}

pub struct PeerConnection {
    pub device_id: String,
    pub state: RwLock<PeerStateData>,
    pub session: Mutex<Option<Arc<PeerSession>>>,
    /// Monotonic id for *this* session of the peer. Each rebuild (drop +
    /// re-open) gets a fresh epoch, so transport events pumped in from a
    /// torn-down session — a `DataChannelClosed` for the old PC that lands
    /// a millisecond after the replacement session was created — can be
    /// recognised as stale and ignored, instead of calling `drop_peer` on
    /// the live session and triggering yet another needless rebuild.
    pub epoch: u64,
    /// Transport pump and inbound RPC work belong to this installation.
    pub(super) retired: tokio_util::sync::CancellationToken,
}

/// Process-wide monotonic source for [`PeerConnection::epoch`]. A plain
/// counter: uniqueness across a process lifetime is all the staleness
/// check needs, and wrap-around at u64 is not reachable in practice.
static SESSION_EPOCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

impl Drop for PeerConnection {
    fn drop(&mut self) {
        self.retired.cancel();
    }
}

impl PeerConnection {
    pub fn new(device_id: String, session: Option<Arc<PeerSession>>) -> Self {
        Self {
            device_id,
            state: RwLock::new(PeerStateData::default()),
            session: Mutex::new(session),
            retired: tokio_util::sync::CancellationToken::new(),
            epoch: SESSION_EPOCH.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod gathering_tests {
    use super::PeerStateData;
    use crate::transport::IceCandidateKind;

    #[test]
    fn gathering_counts_are_per_generation_but_diagnostics_are_cumulative() {
        let mut data = PeerStateData::default();
        data.begin_local_gather();
        data.record_local_candidate(IceCandidateKind::Host);
        let first = data.finish_local_gather().expect("first completion");
        assert_eq!(first.total(), 1);
        assert_eq!(data.diag.local_candidates.total(), 1);

        data.begin_local_gather();
        let second = data.finish_local_gather().expect("second completion");
        assert_eq!(second.total(), 0, "the new generation must start empty");
        assert_eq!(
            data.diag.local_candidates.total(),
            1,
            "operator diagnostics remain cumulative"
        );
    }

    #[test]
    fn duplicate_gathering_complete_is_ignored() {
        let mut data = PeerStateData::default();
        data.begin_local_gather();
        assert!(data.finish_local_gather().is_some());
        assert!(data.finish_local_gather().is_none());
    }

    #[test]
    fn late_gathering_state_does_not_erase_an_early_candidate() {
        let mut data = PeerStateData::default();
        data.record_local_candidate(IceCandidateKind::Host);
        data.begin_local_gather();
        assert_eq!(data.finish_local_gather().expect("completion").total(), 1);
    }
}
