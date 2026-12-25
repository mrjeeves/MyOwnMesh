//! Per-network traffic accounting — the measurement layer that turns
//! "quieter" from a claim into a number.
//!
//! Two chokepoints count every mesh frame ([`super::send_to_peer`] and
//! the inbound dispatcher), classed by what the frame is *for*; the
//! signaling handler counts discovery/negotiation events the same way.
//! Everything is a relaxed atomic — counting must never contend with
//! the driver — and the snapshot is a plain serializable struct the
//! status surface exposes, so a topology experiment reads as a diff of
//! two snapshots instead of a feeling.

use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::protocol::MeshMessage;

/// What a mesh frame is for — the accounting class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameClass {
    /// `ping` / `pong`.
    Keepalive,
    /// Handshake + topology negotiation (`hello`, `auth_response`,
    /// `approve`, `deny`, `shelve`, `unshelve`, capabilities).
    Control,
    /// Roster + governance anti-entropy.
    Gossip,
    /// Application frames: typed channels (plain and acked) + RPC.
    App,
    /// Frames that don't fit (future revisions land here).
    Other,
}

/// Classify one wire frame.
pub fn class_of(msg: &MeshMessage) -> FrameClass {
    match msg {
        MeshMessage::Ping(_) | MeshMessage::Pong(_) => FrameClass::Keepalive,
        MeshMessage::Hello(_)
        | MeshMessage::AuthResponse(_)
        | MeshMessage::Approve(_)
        | MeshMessage::Deny(_)
        | MeshMessage::Shelve(_)
        | MeshMessage::Unshelve(_)
        | MeshMessage::CapabilitiesUpdate(_) => FrameClass::Control,
        MeshMessage::NetworkState(_)
        | MeshMessage::NetworkStatePropose(_)
        | MeshMessage::NetworkStateAck(_)
        | MeshMessage::NetworkStateSplit(_)
        | MeshMessage::RosterSummary(_)
        | MeshMessage::RosterRequest(_)
        | MeshMessage::RosterEntries(_) => FrameClass::Gossip,
        MeshMessage::Channel { .. }
        | MeshMessage::ChannelSeq { .. }
        | MeshMessage::ChannelAck { .. }
        | MeshMessage::RpcRequest(_)
        | MeshMessage::RpcResponse(_)
        | MeshMessage::RpcStreamChunk(_)
        | MeshMessage::RpcStreamEnd(_) => FrameClass::App,
        MeshMessage::Unknown => FrameClass::Other,
    }
}

/// One direction's counters for one class.
#[derive(Default)]
struct Lane {
    frames: AtomicU64,
    bytes: AtomicU64,
}

impl Lane {
    fn record(&self, bytes: usize) {
        self.frames.fetch_add(1, Ordering::Relaxed);
        self.bytes.fetch_add(bytes as u64, Ordering::Relaxed);
    }
    fn read(&self) -> LaneSnapshot {
        LaneSnapshot {
            frames: self.frames.load(Ordering::Relaxed),
            bytes: self.bytes.load(Ordering::Relaxed),
        }
    }
}

// Inclusive upper bounds in milliseconds. The final bucket is overflow.
// Storage and update costs are independent of lifetime and number of peers.
const OPEN_MS: [u64; 14] = [
    50,
    100,
    250,
    500,
    750,
    1000,
    1500,
    2000,
    3000,
    5000,
    8000,
    15000,
    30000,
    u64::MAX,
];

/// Live counters for one network. Held on `NetworkState`; written from
/// the frame chokepoints and the signaling handler.
#[derive(Default)]
pub struct TrafficCounters {
    keepalive_tx: Lane,
    keepalive_rx: Lane,
    control_tx: Lane,
    control_rx: Lane,
    gossip_tx: Lane,
    gossip_rx: Lane,
    app_tx: Lane,
    app_rx: Lane,
    other_tx: Lane,
    other_rx: Lane,
    /// Routed envelopes we re-forwarded for someone else (already
    /// counted under `app` at the wire; this names the forwarding duty
    /// itself so hubs can see the load they carry).
    relayed_forwarded: AtomicU64,
    /// Signaling events, by discovery vs pairwise negotiation.
    announces_rx: AtomicU64,
    negotiation_rx: AtomicU64,
    announces_tx: AtomicU64,
    negotiation_tx: AtomicU64,
    discoveries: AtomicU64,
    initial_offers: AtomicU64,
    recovery_offers: AtomicU64,
    replayed_offers: AtomicU64,
    restart_offers: AtomicU64,
    media_offers: AtomicU64,
    unanswered_timeouts: AtomicU64,
    activations: AtomicU64,
    opened: [AtomicU64; OPEN_MS.len()],
    started: AtomicU64,
    direct: AtomicU64,
    turn: AtomicU64,
    recovered: AtomicU64,
    replayed_answers: AtomicU64,
    venues:
        parking_lot::Mutex<Option<std::sync::Arc<myownmesh_signaling::nostr::driver::VenueStats>>>,
    reliable_refused: AtomicU64,
    reliable_expired: AtomicU64,
}

pub(super) enum OfferKind {
    Initial,
    Recovery,
    Replay,
    Restart,
    Media,
}

impl TrafficCounters {
    pub(super) fn attach_venues(
        &self,
        stats: std::sync::Arc<myownmesh_signaling::nostr::driver::VenueStats>,
    ) {
        *self.venues.lock() = Some(stats);
    }

    pub(super) fn record_start(&self) {
        self.started.fetch_add(1, Ordering::Relaxed);
    }
    pub(super) fn record_replayed_answer(&self) {
        self.replayed_answers.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_open(
        &self,
        elapsed_ms: u64,
        pair: Option<crate::transport::SelectedCandidatePair>,
        recovery: bool,
    ) {
        use crate::transport::IceCandidateKind::{Relay, Unknown};
        self.opened[OPEN_MS.partition_point(|&bound| bound < elapsed_ms)]
            .fetch_add(1, Ordering::Relaxed);
        if recovery {
            self.recovered.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(pair) = pair {
            match (pair.local, pair.remote) {
                (Relay, _) | (_, Relay) => {
                    self.turn.fetch_add(1, Ordering::Relaxed);
                }
                (Unknown, _) | (_, Unknown) => {}
                _ => {
                    self.direct.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    pub(super) fn record_discovery(&self) {
        self.discoveries.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_offer(&self, kind: OfferKind) {
        let counter = match kind {
            OfferKind::Initial => &self.initial_offers,
            OfferKind::Recovery => &self.recovery_offers,
            OfferKind::Replay => &self.replayed_offers,
            OfferKind::Restart => &self.restart_offers,
            OfferKind::Media => &self.media_offers,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_unanswered_timeout(&self) {
        self.unanswered_timeouts.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_activation(&self) {
        self.activations.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_reliable_refusal(&self) {
        self.reliable_refused.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_reliable_expired(&self, count: usize) {
        if count != 0 {
            self.reliable_expired
                .fetch_add(count as u64, Ordering::Relaxed);
        }
    }

    fn lane(&self, class: FrameClass, tx: bool) -> &Lane {
        match (class, tx) {
            (FrameClass::Keepalive, true) => &self.keepalive_tx,
            (FrameClass::Keepalive, false) => &self.keepalive_rx,
            (FrameClass::Control, true) => &self.control_tx,
            (FrameClass::Control, false) => &self.control_rx,
            (FrameClass::Gossip, true) => &self.gossip_tx,
            (FrameClass::Gossip, false) => &self.gossip_rx,
            (FrameClass::App, true) => &self.app_tx,
            (FrameClass::App, false) => &self.app_rx,
            (FrameClass::Other, true) => &self.other_tx,
            (FrameClass::Other, false) => &self.other_rx,
        }
    }

    pub fn record_tx(&self, class: FrameClass, bytes: usize) {
        self.lane(class, true).record(bytes);
    }

    pub fn record_rx(&self, class: FrameClass, bytes: usize) {
        self.lane(class, false).record(bytes);
    }

    pub fn record_forwarded(&self) {
        self.relayed_forwarded.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_signaling_rx(&self, announce: bool) {
        if announce {
            self.announces_rx.fetch_add(1, Ordering::Relaxed);
        } else {
            self.negotiation_rx.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_signaling_tx(&self, announce: bool) {
        if announce {
            self.announces_tx.fetch_add(1, Ordering::Relaxed);
        } else {
            self.negotiation_tx.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// A serializable point-in-time read of every counter.
    pub fn snapshot(&self) -> TrafficSnapshot {
        let buckets = self.opened.each_ref().map(|n| n.load(Ordering::Relaxed));
        let opens: u64 = buckets.iter().sum();
        let percentile = |p: u64| {
            if opens == 0 {
                return None;
            }
            let mut cumulative = 0;
            let target = opens.saturating_mul(p).div_ceil(100);
            OPEN_MS.into_iter().zip(buckets).find_map(|(bound, count)| {
                cumulative += count;
                (cumulative >= target && bound != u64::MAX).then_some(bound)
            })
        };
        let venues = self.venues.lock();
        TrafficSnapshot {
            keepalive_tx: self.keepalive_tx.read(),
            keepalive_rx: self.keepalive_rx.read(),
            control_tx: self.control_tx.read(),
            control_rx: self.control_rx.read(),
            gossip_tx: self.gossip_tx.read(),
            gossip_rx: self.gossip_rx.read(),
            app_tx: self.app_tx.read(),
            app_rx: self.app_rx.read(),
            other_tx: self.other_tx.read(),
            other_rx: self.other_rx.read(),
            relayed_forwarded: self.relayed_forwarded.load(Ordering::Relaxed),
            announces_rx: self.announces_rx.load(Ordering::Relaxed),
            negotiation_rx: self.negotiation_rx.load(Ordering::Relaxed),
            announces_tx: self.announces_tx.load(Ordering::Relaxed),
            negotiation_tx: self.negotiation_tx.load(Ordering::Relaxed),
            recovery: RecoverySnapshot {
                discoveries: self.discoveries.load(Ordering::Relaxed),
                initial_offers: self.initial_offers.load(Ordering::Relaxed),
                recovery_offers: self.recovery_offers.load(Ordering::Relaxed),
                replayed_offers: self.replayed_offers.load(Ordering::Relaxed),
                restart_offers: self.restart_offers.load(Ordering::Relaxed),
                media_offers: self.media_offers.load(Ordering::Relaxed),
                unanswered_timeouts: self.unanswered_timeouts.load(Ordering::Relaxed),
                activations: self.activations.load(Ordering::Relaxed),
                starts: self.started.load(Ordering::Relaxed),
                opens,
                open_p50_ms: percentile(50),
                open_p95_ms: percentile(95),
                direct_opens: self.direct.load(Ordering::Relaxed),
                turn_opens: self.turn.load(Ordering::Relaxed),
                recovery_opens: self.recovered.load(Ordering::Relaxed),
                replayed_answers: self.replayed_answers.load(Ordering::Relaxed),
                fallback_admissions: venues.as_ref().map_or(0, |v| v.admissions()),
                fallback_negotiations: venues.as_ref().map_or(0, |v| v.negotiations()),
            },
            reliable_pending_bytes: 0,
            reliable_byte_limit: super::reliable::BYTE_LIMIT as u64,
            reliable_refused: self.reliable_refused.load(Ordering::Relaxed),
            reliable_expired: self.reliable_expired.load(Ordering::Relaxed),
            rpc_pending: 0,
            reliable_pending: 0, // filled by the caller, which can see the outboxes
        }
    }
}

/// Frames + bytes for one class in one direction.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaneSnapshot {
    pub frames: u64,
    pub bytes: u64,
}

/// Local lifecycle events. The five outbound offer buckets are disjoint.
/// An activation is a successful mutual approval on either side of a link.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RecoverySnapshot {
    /// First sightings and returns, a subset of announces_rx.
    pub discoveries: u64,
    pub initial_offers: u64,
    pub recovery_offers: u64,
    pub replayed_offers: u64,
    pub restart_offers: u64,
    pub media_offers: u64,
    pub unanswered_timeouts: u64,
    pub activations: u64,
    pub starts: u64,
    pub opens: u64,
    /// Histogram upper bounds. None for no samples or overflow (>30 s).
    pub open_p50_ms: Option<u64>,
    pub open_p95_ms: Option<u64>,
    pub direct_opens: u64,
    pub turn_opens: u64,
    pub recovery_opens: u64,
    pub replayed_answers: u64,
    pub fallback_admissions: u64,
    pub fallback_negotiations: u64,
}

/// The status-surface shape — everything an operator (or a topology
/// experiment) needs to compare two configurations honestly.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficSnapshot {
    pub keepalive_tx: LaneSnapshot,
    pub keepalive_rx: LaneSnapshot,
    pub control_tx: LaneSnapshot,
    pub control_rx: LaneSnapshot,
    pub gossip_tx: LaneSnapshot,
    pub gossip_rx: LaneSnapshot,
    pub app_tx: LaneSnapshot,
    pub app_rx: LaneSnapshot,
    pub other_tx: LaneSnapshot,
    pub other_rx: LaneSnapshot,
    /// Envelopes this node carried onward for other members.
    pub relayed_forwarded: u64,
    /// Engine presence announcements received / submitted to signaling.
    /// Driver startup and periodic publications are counted by the relay.
    pub announces_rx: u64,
    pub announces_tx: u64,
    /// Signaling: pairwise negotiation events (offer/answer/candidate/
    /// leave) seen / published.
    pub negotiation_rx: u64,
    pub negotiation_tx: u64,
    #[serde(default)]
    pub recovery: RecoverySnapshot,
    /// Acked-delivery frames currently queued across all peers.
    pub reliable_pending: u64,
    /// Encoded channel and payload bytes retained across all peer outboxes.
    #[serde(default)]
    pub reliable_pending_bytes: u64,
    #[serde(default)]
    pub reliable_byte_limit: u64,
    /// Cumulative admission refusals and delivery deadlines missed.
    #[serde(default)]
    pub reliable_refused: u64,
    #[serde(default)]
    pub reliable_expired: u64,
    /// Outstanding outgoing requests, including active streams.
    #[serde(default)]
    pub rpc_pending: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opening_stats_count_unknown_routes_separately_and_read_old_snapshots() {
        use crate::transport::{IceCandidateKind::*, SelectedCandidatePair};
        let c = TrafficCounters::default();
        for i in 1..=20 {
            c.record_start();
            c.record_open(
                i * 100,
                (i < 20).then_some(SelectedCandidatePair {
                    local: Host,
                    remote: if i == 1 { Relay } else { Host },
                }),
                i == 1,
            );
        }
        let r = c.snapshot().recovery;
        assert_eq!((r.starts, r.opens, r.recovery_opens), (20, 20, 1));
        assert_eq!((r.direct_opens, r.turn_opens), (18, 1));
        assert_eq!((r.open_p50_ms, r.open_p95_ms), (Some(1000), Some(2000)));
        let old: RecoverySnapshot = serde_json::from_str(r#"{"activations":3}"#).unwrap();
        assert_eq!(old.activations, 3);
        assert_eq!(old.open_p95_ms, None);
    }

    #[test]
    fn older_status_without_queue_metrics_deserializes() {
        let mut old = serde_json::to_value(TrafficSnapshot::default()).unwrap();
        for key in [
            "rpc_pending",
            "reliable_pending_bytes",
            "reliable_byte_limit",
            "reliable_refused",
            "reliable_expired",
        ] {
            old.as_object_mut().unwrap().remove(key);
        }
        assert_eq!(
            serde_json::from_value::<TrafficSnapshot>(old).unwrap(),
            TrafficSnapshot::default()
        );
    }

    use crate::protocol::keepalive::PingMessage;

    #[test]
    fn classes_cover_the_wire() {
        assert_eq!(
            class_of(&MeshMessage::Ping(PingMessage { t: 0 })),
            FrameClass::Keepalive
        );
        assert_eq!(
            class_of(&MeshMessage::Channel {
                channel: "c".into(),
                payload: serde_json::json!(1)
            }),
            FrameClass::App
        );
        assert_eq!(class_of(&MeshMessage::Unknown), FrameClass::Other);
    }

    #[test]
    fn counters_accumulate_and_snapshot() {
        let t = TrafficCounters::default();
        t.record_tx(FrameClass::App, 100);
        t.record_tx(FrameClass::App, 50);
        t.record_rx(FrameClass::Keepalive, 10);
        t.record_signaling_rx(true);
        t.record_signaling_tx(false);
        t.record_forwarded();
        let s = t.snapshot();
        assert_eq!(
            s.app_tx,
            LaneSnapshot {
                frames: 2,
                bytes: 150
            }
        );
        assert_eq!(s.keepalive_rx.frames, 1);
        assert_eq!(s.announces_rx, 1);
        assert_eq!(s.negotiation_tx, 1);
        assert_eq!(s.relayed_forwarded, 1);
        let mut legacy = serde_json::to_value(s).unwrap();
        legacy.as_object_mut().unwrap().remove("recovery");
        assert_eq!(
            serde_json::from_value::<TrafficSnapshot>(legacy).unwrap(),
            s
        );
    }
}
