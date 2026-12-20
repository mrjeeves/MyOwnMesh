//! Connection tiers + topology reevaluation.
//!
//! [`ConnectionTier`] is the per-peer recovery-state tag surfaced in
//! diagnostics and the GUI. The recovery *logic* itself lives where the
//! reliable signals are: in-place ICE restart in [`super::ice_watchdog`]
//! and [`super::network_watch`], traffic-confirmed promotion back to
//! `Steady` in the engine's inbound path, and rebuild-on-silence in
//! [`super::heartbeat`]. See `CONNECTION-ENGINE.md` for the model. This
//! module also owns the topology selector pass ([`reevaluate_topology`]).

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tracing::debug;

use crate::events::MeshEvent;

use super::connection::PeerStatus;
use super::state::NetworkState;

#[derive(Copy, Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum ConnectionTier {
    /// Tier 1 — receiving app traffic; nothing to do.
    Steady,
    /// Tier 2 — wake event observed; ping all peers + wait.
    WakeProbe,
    /// Tier 2.5 — ICE went disconnected; per-peer watchdog
    /// scheduled. `since` is when the watchdog started.
    IceWatchdog {
        #[serde(skip, default = "now")]
        since: std::time::Instant,
    },
    /// Tier 3 — `pc.restart_ice()` running; awaiting traffic
    /// confirmation. `started` is re-stamped when ICE reconnects, so the
    /// restart-verify watchdog measures "time since the path should be
    /// carrying frames".
    IceRestart {
        #[serde(skip, default = "now")]
        started: std::time::Instant,
    },
    /// Retained for wire / GUI compatibility — the engine no longer
    /// drives a re-handshake loop (silence rebuilds instead), so this is
    /// never produced.
    Rehandshake {
        attempt: u32,
        #[serde(skip, default = "now")]
        next_at: std::time::Instant,
    },
    /// Retained for wire / GUI compatibility — see [`Self::Rehandshake`].
    RoomRejoin {
        attempt: u32,
        #[serde(skip, default = "now")]
        next_at: std::time::Instant,
    },
    /// Tier 6 — signaling / STUN / TURN config edit forced
    /// stop+start.
    StopStart,
}

/// `serde(default)` helper for the skipped `Instant` fields.
fn now() -> std::time::Instant {
    std::time::Instant::now()
}

impl Default for ConnectionTier {
    fn default() -> Self {
        Self::Steady
    }
}

// The signed topology is also the forwarding policy. Recovery can add
// direct links, never nominate a new forwarder or rewrite that policy.
#[derive(Default)]
pub(super) struct ShapeRecovery {
    mode: Option<crate::config::TopologyMode>,
    missing_since: Option<Instant>,
    healthy_since: Option<Instant>,
    extra: HashSet<String>,
}

impl ShapeRecovery {
    fn update(
        &mut self,
        mode: &crate::config::TopologyMode,
        me: &str,
        peers: &[String],
        live: &HashSet<String>,
        now: Instant,
    ) {
        use super::scheduler::{DATA_CHANNEL_OPEN_TIMEOUT_MS, INITIAL_OFFER_REPLAY_MS};
        use crate::config::TopologyMode;
        use crate::topology::{from_mode, Topology};
        let step = Duration::from_millis(INITIAL_OFFER_REPLAY_MS);
        if self.mode.as_ref() != Some(mode) {
            *self = Self {
                mode: Some(mode.clone()),
                ..Self::default()
            };
        }
        let key = crate::signing::pubkey_part;
        let mut candidates = Vec::new();
        let primary_ok;
        let need;
        let mut direct_after = None;
        match mode {
            TopologyMode::Hubs {
                hubs,
                spoke_redundancy,
            } if !hubs.iter().any(|h| key(h) == key(me)) => {
                let links = spoke_redundancy
                    .unwrap_or(TopologyMode::DEFAULT_SPOKE_REDUNDANCY)
                    .max(1) as usize;
                let target = links.min(hubs.len());
                let primary = from_mode(mode).select_preferred(me, peers);
                need = target.saturating_sub(primary.intersection(live).count());
                primary_ok = need == 0;
                let is_hub = |id: &str| hubs.iter().any(|h| key(h) == key(id));
                let count = live.iter().filter(|p| is_hub(p)).count();
                if !primary_ok {
                    candidates.extend(
                        peers
                            .iter()
                            .filter(|p| is_hub(p) && !primary.contains(*p))
                            .cloned(),
                    );
                    candidates.sort_unstable();
                }
                // No hub can carry our traffic. After a full connection
                // watchdog window, try other members directly, a few at
                // a time. Spokes still cannot relay for other devices.
                if count == 0 {
                    direct_after = Some(Duration::from_millis(DATA_CHANNEL_OPEN_TIMEOUT_MS));
                }
            }
            TopologyMode::Ring { n_preferred } => {
                let n = n_preferred
                    .unwrap_or(TopologyMode::DEFAULT_RING_N_PREFERRED)
                    .max(2);
                let primary = crate::topology::ring::RingSelector { n_preferred: n }
                    .select_preferred(me, peers);
                need = primary.difference(live).count();
                primary_ok = need == 0;
                // Walk outwards on both sides of the gap. Only missing
                // neighbours need replacing, not every pair in the ring.
                let mut ring: Vec<_> = peers
                    .iter()
                    .filter(|p| !primary.contains(*p))
                    .cloned()
                    .collect();
                ring.sort_unstable();
                let split = ring.partition_point(|p| p.as_str() < me);
                ring.rotate_left(split);
                let mut iter = ring.into_iter();
                while let Some(next) = iter.next() {
                    candidates.push(next);
                    if let Some(prev) = iter.next_back() {
                        candidates.push(prev);
                    }
                }
            }
            _ => {
                *self = Self::default();
                return;
            }
        }
        if primary_ok || peers.is_empty() {
            self.missing_since = None;
            if peers.is_empty()
                || now.duration_since(*self.healthy_since.get_or_insert(now)) >= step
            {
                self.extra.clear();
            }
            return;
        }
        self.healthy_since = None;
        let elapsed = now.duration_since(*self.missing_since.get_or_insert(now));
        if elapsed < step {
            return;
        }
        let width = |age: Duration| (age.as_millis() / step.as_millis()) as usize;
        let mut next = HashSet::new();
        // Keep the usable replacements ahead of unresponsive candidates.
        for id in candidates.iter().filter(|p| live.contains(*p)).take(need) {
            next.insert(id.clone());
        }
        if next.len() < need {
            next.extend(candidates.into_iter().take(width(elapsed) * 2));
        }
        if let Some(delay) = direct_after.filter(|delay| elapsed >= *delay) {
            let mut direct = peers.to_vec();
            direct.sort_unstable();
            let first = direct.partition_point(|p| p.as_str() < me);
            direct.rotate_left(first);
            next.extend(direct.into_iter().take(2 + width(elapsed - delay) * 2));
        }
        self.extra = next;
    }
}

/// Re-run the topology selector and apply any preferred-set diff
/// as shelve / unshelve frames.
pub async fn reevaluate_topology(state: &Arc<NetworkState>) {
    // A stood-down engine (signed-evicted from this network) plans no
    // links: peers are dropping us and every dial would be denied.
    if state.self_evicted.load(std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    let me = state.identity.public_id().to_string();
    let active_peers: Vec<String> = state
        .peers
        .iter()
        .filter(|e| {
            matches!(
                e.value().state.read().status,
                PeerStatus::Active | PeerStatus::Shelved
            )
        })
        .map(|e| e.key().clone())
        .collect();
    if active_peers.is_empty() {
        return;
    }
    // Compute the preferred set with the lock held just long
    // enough to call the selector; drop before any awaits.
    let mut preferred = {
        let topology = state.topology_impl.read();
        topology.select_preferred(&me, &active_peers)
    };

    {
        let mode = state.topology.read();
        let recovery = state.shape_recovery.lock();
        if recovery.mode.as_ref() == Some(&*mode) {
            preferred.extend(recovery.extra.iter().cloned());
        }
    }
    for peer_id in &active_peers {
        // A sticky (pinned) peer outranks the shape here exactly as it does
        // in the announce-dial and prune passes. The pin lives on one side
        // only, and pruning a non-edge needs BOTH sides shelved — so the
        // pin-holder must never send its half of that agreement. Without
        // this, a technician's pinned support session was shelved by its
        // own daemon, the customer's pinless daemon saw both-sides-shelved
        // and pruned the link, the pin redialed it, and the session dropped
        // on a loop every few seconds. Marking a pinned peer preferred also
        // heals one shelved before the pin existed (it unshelves below).
        let should_be_shelved = !preferred.contains(peer_id) && !state.is_sticky(peer_id);
        let needs_shelve = {
            let Some(peer) = state.peers.get(peer_id) else {
                continue;
            };
            let mut data = peer.state.write();
            let prev = data.local_shelved;
            data.local_shelved = should_be_shelved;
            if should_be_shelved && data.status == PeerStatus::Active {
                data.status = PeerStatus::Shelved;
            } else if !should_be_shelved && data.status == PeerStatus::Shelved {
                data.status = PeerStatus::Active;
            }
            prev != should_be_shelved
        };
        if needs_shelve {
            send_shelve_unshelve(state, peer_id, should_be_shelved).await;
        }
    }
}

/// The connection-shaping pass for pruning topologies — the second
/// half of what [`reevaluate_topology`] starts. Where the shelve pass
/// only marks links, this one changes the connection set:
///
/// * **Prune** a connected non-edge once BOTH sides have shelved it —
///   the deterministic signal that both nodes computed "not preferred"
///   from their own view, which is the coordination-free agreement to
///   close. The member is re-recorded as Sighted, so it stays visible
///   and a later shape change redials it.
/// * **Dial** a Sighted-but-unconnected member the shape wants an edge
///   to, lex-lower side initiating (both sides agree the edge exists;
///   exactly one may offer or they'd glare).
///
/// Runs on the state-watch tick (see `engine::tick`) rather than
/// inside [`reevaluate_topology`]: the shelve handshake this keys on
/// completes asynchronously, and drop-driven reevaluation calling back
/// into drops would recurse. Idempotent and cheap when the shape is
/// settled; a no-op entirely for non-pruning modes.
pub(crate) async fn shape_connections(state: &Arc<NetworkState>) {
    if !state.topology_impl.read().prunes()
        || state.is_silent()
        || state.self_evicted.load(std::sync::atomic::Ordering::SeqCst)
    {
        *state.shape_recovery.lock() = ShapeRecovery::default();
        return;
    }
    if state.is_offline() || state.local_socket_recovery_active() {
        return;
    }
    let me = state.identity.public_id().to_string();
    let mut known: Vec<String> = state.peers.iter().map(|e| e.key().clone()).collect();
    let live = state
        .peers
        .iter()
        .filter(|p| {
            let data = p.state.read();
            data.is_admitted() && data.data_channel_open
        })
        .map(|p| p.key().clone())
        .collect();
    let (extra, changed) = {
        let mode = state.topology.read();
        let mut recovery = state.shape_recovery.lock();
        let previous = recovery.extra.clone();
        recovery.update(&mode, &me, &known, &live, Instant::now());
        (recovery.extra.clone(), recovery.extra != previous)
    };
    if changed {
        reevaluate_topology(state).await;
    }
    known.push(me.clone());

    let mut to_prune: Vec<String> = Vec::new();
    let mut to_dial: Vec<String> = Vec::new();
    {
        let topo = state.topology_impl.read();
        for entry in state.peers.iter() {
            let id = entry.key();
            let has_session = entry.value().session.lock().is_some();
            let edge = extra.contains(id) || topo.edge(&me, id, &known);
            if has_session {
                let data = entry.value().state.read();
                let both_shelved = data.local_shelved && data.remote_shelved;
                let settled = matches!(data.status, PeerStatus::Shelved);
                if !edge && both_shelved && settled && !state.is_sticky(id) {
                    to_prune.push(id.clone());
                }
            } else if extra.contains(id) || ((edge || state.is_sticky(id)) && me < *id) {
                // Only this side may be missing its normal route. As with
                // a one-sided pin, waiting for the other offer can deadlock.
                to_dial.push(id.clone());
            }
        }
    }

    for id in to_prune {
        state.log_diag_with(
            crate::events::DiagLevel::Info,
            "topology",
            format!(
                "closing shaped-out connection to {} (stays reachable via forwarders)",
                super::short_peer(&id)
            ),
            serde_json::json!({ "peer": id }),
        );
        super::drop_peer(state, &id, crate::events::DropReason::TopologyPruned).await;
        // Keep the member on the map: visible, and redialable the
        // moment the shape wants it again.
        super::note_sighted_without_dialing(state, &id, "topology pruned");
    }
    for id in to_dial {
        if super::governance::log_evicted(state, &id)
            || state.unanswered_connect_delayed(&id, Instant::now())
            || state.peer_is_closing(&id)
        {
            continue;
        }
        state.log_diag_with(
            crate::events::DiagLevel::Info,
            "topology",
            format!("dialing shape edge to {}", super::short_peer(&id)),
            serde_json::json!({ "peer": id }),
        );
        super::ensure_peer_session(state, id, crate::transport::Role::Offerer).await;
    }
}

async fn send_shelve_unshelve(state: &Arc<NetworkState>, device_id: &str, shelved: bool) {
    use crate::protocol::topology::{ShelveMessage, UnshelveMessage};
    use crate::protocol::MeshMessage;
    let msg = if shelved {
        MeshMessage::Shelve(ShelveMessage {
            reason: Some("topology-rebalance".into()),
        })
    } else {
        MeshMessage::Unshelve(UnshelveMessage {})
    };
    if let Err(e) = super::send_to_peer(state, device_id, &msg).await {
        debug!(peer = %device_id, "shelve/unshelve send failed: {e}");
    }
    state.emit(if shelved {
        MeshEvent::Peer(crate::events::PeerEvent::Shelved {
            network_id: state.network_id.clone(),
            device_id: device_id.to_string(),
            reason: Some("topology-rebalance".into()),
            by_us: true,
        })
    } else {
        MeshEvent::Peer(crate::events::PeerEvent::Unshelved {
            network_id: state.network_id.clone(),
            device_id: device_id.to_string(),
            by_us: true,
        })
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::TopologyMode;
    use crate::engine::{build_test_state, insert_session_less_peer};
    use crate::topology::from_mode;

    #[test]
    fn spare_hub_stays_until_primary_is_stable() {
        let peers = ["a", "b", "c", "d"].map(String::from);
        let mode = TopologyMode::Hubs {
            hubs: peers[..2].to_vec(),
            spoke_redundancy: Some(1),
        };
        let primary = from_mode(&mode).select_preferred("me", &peers);
        assert_eq!(primary.len(), 1);
        let spare = peers[..2]
            .iter()
            .find(|id| !primary.contains(*id))
            .unwrap()
            .clone();
        let mut recovery = ShapeRecovery::default();
        let t = Instant::now();
        let at = |seconds| t + Duration::from_secs(seconds);
        let mut live = HashSet::new();
        for sec in [0, 7] {
            recovery.update(&mode, "me", &peers, &live, at(sec));
            assert!(recovery.extra.is_empty());
        }
        recovery.update(&mode, "me", &peers, &live, at(8));
        live.insert(spare.clone());
        assert_eq!(recovery.extra, live);
        recovery.update(&mode, "me", &peers, &live, at(50));
        assert_eq!(recovery.extra, live);
        live.extend(primary);
        recovery.update(&mode, "me", &peers, &live, at(51));
        assert!(recovery.extra.contains(&spare));
        recovery.update(&mode, "me", &peers, &live, at(59));
        assert!(recovery.extra.is_empty());
    }

    #[test]
    fn missing_hub_widens_gradually_and_policy_change_resets_recovery() {
        let peers = ["a", "b", "c", "d", "e", "f"].map(String::from);
        let mode = TopologyMode::Hubs {
            hubs: vec!["gone".into()],
            spoke_redundancy: None,
        };
        let t = Instant::now();
        let mut recovery = ShapeRecovery::default();
        for (sec, expected) in [(0, 0), (29, 0), (30, 2), (38, 4), (46, 6)] {
            recovery.update(
                &mode,
                "me",
                &peers,
                &HashSet::new(),
                t + Duration::from_secs(sec),
            );
            assert_eq!(recovery.extra.len(), expected);
        }
        recovery.update(
            &TopologyMode::FullMesh,
            "me",
            &peers,
            &HashSet::new(),
            t + Duration::from_secs(47),
        );
        assert!(recovery.extra.is_empty());
        assert!(recovery.missing_since.is_none());
    }

    #[test]
    fn broken_ring_tries_nearby_replacements_and_stops_at_a_live_one() {
        let peers = ["a", "b", "c", "d", "e", "f"].map(String::from);
        let mode = TopologyMode::Ring {
            n_preferred: Some(2),
        };
        let mut live = from_mode(&mode).select_preferred("me", &peers);
        assert_eq!(live.len(), 2);
        let t = Instant::now();
        let mut recovery = ShapeRecovery::default();
        recovery.update(&mode, "me", &peers, &live, t);
        assert!(recovery.extra.is_empty());
        let id = live.iter().next().unwrap().clone();
        live.remove(&id);
        recovery.update(&mode, "me", &peers, &live, t);
        recovery.update(&mode, "me", &peers, &live, t + Duration::from_secs(8));
        assert_eq!(recovery.extra.len(), 2);
        let backup = recovery.extra.iter().next().unwrap().clone();
        live.insert(backup.clone());
        recovery.update(&mode, "me", &peers, &live, t + Duration::from_secs(48));
        assert_eq!(recovery.extra, HashSet::from([backup]));
    }

    #[tokio::test]
    async fn full_mesh_shape_pass_is_a_noop() {
        let state = build_test_state("shape-noop");
        insert_session_less_peer(&state, "peer-a", None);
        shape_connections(&state).await;
        assert!(
            state.peers.contains_key("peer-a"),
            "non-pruning mode touches nothing"
        );
    }

    #[tokio::test]
    async fn shape_pass_dials_missing_edges_lex_lower_first() {
        let state = build_test_state("shape-dial");
        // Star with the placeholder itself as hub: the edge exists, and
        // '~' sorts above every base32 identity char so we are lex-lower
        // and must initiate.
        *state.topology.write() = TopologyMode::Star { hub: "~hub".into() };
        *state.topology_impl.write() = from_mode(&TopologyMode::Star { hub: "~hub".into() });
        insert_session_less_peer(&state, "~hub", None);
        assert!(state.peers.get("~hub").unwrap().session.lock().is_none());
        shape_connections(&state).await;
        assert!(
            state.peers.get("~hub").unwrap().session.lock().is_some(),
            "the shape pass upgrades a wanted placeholder to a real dial"
        );
    }

    #[tokio::test]
    async fn shape_pass_prunes_only_when_both_sides_shelved() {
        let state = build_test_state("shape-prune");
        let mode = TopologyMode::Star { hub: "~hub".into() };
        *state.topology.write() = mode.clone();
        *state.topology_impl.write() = from_mode(&mode);
        // A spoke↔spoke connection (no edge under Star): built as a real
        // session so the prune has something to close.
        crate::engine::ensure_peer_session(
            &state,
            "spoke-b".into(),
            crate::transport::Role::Offerer,
        )
        .await;
        {
            let peer = state.peers.get("spoke-b").unwrap();
            let mut data = peer.state.write();
            data.status = PeerStatus::Shelved;
            data.local_shelved = true;
            data.remote_shelved = false; // remote hasn't agreed yet
        }
        shape_connections(&state).await;
        assert!(
            state.peers.get("spoke-b").unwrap().session.lock().is_some(),
            "one-sided shelve must NOT prune"
        );
        {
            let peer = state.peers.get("spoke-b").unwrap();
            peer.state.write().remote_shelved = true;
        }
        shape_connections(&state).await;
        let entry = state.peers.get("spoke-b").unwrap();
        assert!(
            entry.session.lock().is_none(),
            "both-sides-shelved non-edge closes, member stays Sighted"
        );
    }

    #[tokio::test]
    async fn reevaluate_never_shelves_a_pinned_peer() {
        let state = build_test_state("shelve-sticky");
        let mode = TopologyMode::Star { hub: "~hub".into() };
        *state.topology.write() = mode.clone();
        *state.topology_impl.write() = from_mode(&mode);
        // A live spoke↔spoke session (no edge under Star) held by a pin —
        // a technician's standing support dial.
        crate::engine::ensure_peer_session(
            &state,
            "spoke-b".into(),
            crate::transport::Role::Offerer,
        )
        .await;
        state.add_sticky("spoke-b");
        {
            let peer = state.peers.get("spoke-b").unwrap();
            peer.state.write().status = PeerStatus::Active;
        }
        reevaluate_topology(&state).await;
        let entry = state.peers.get("spoke-b").unwrap();
        let data = entry.state.read();
        assert!(
            !data.local_shelved,
            "the pin-holder must not shelve its pinned peer — its Shelve is \
             the far (pinless) side's missing half of the prune agreement"
        );
        assert_eq!(data.status, PeerStatus::Active, "the link stays Active");
    }

    #[tokio::test]
    async fn reevaluate_unshelves_a_peer_that_became_pinned() {
        let state = build_test_state("unshelve-sticky");
        let mode = TopologyMode::Star { hub: "~hub".into() };
        *state.topology.write() = mode.clone();
        *state.topology_impl.write() = from_mode(&mode);
        crate::engine::ensure_peer_session(
            &state,
            "spoke-b".into(),
            crate::transport::Role::Offerer,
        )
        .await;
        // Shelved before the pin existed (the dial raced the shelve pass) —
        // the next reevaluation must heal it back to Active.
        {
            let peer = state.peers.get("spoke-b").unwrap();
            let mut data = peer.state.write();
            data.status = PeerStatus::Shelved;
            data.local_shelved = true;
        }
        state.add_sticky("spoke-b");
        reevaluate_topology(&state).await;
        let entry = state.peers.get("spoke-b").unwrap();
        let data = entry.state.read();
        assert!(!data.local_shelved, "the pin un-shelves the link");
        assert_eq!(data.status, PeerStatus::Active);
    }

    #[tokio::test]
    async fn shape_pass_never_prunes_a_pinned_peer() {
        let state = build_test_state("shape-sticky");
        let mode = TopologyMode::Star { hub: "~hub".into() };
        *state.topology.write() = mode.clone();
        *state.topology_impl.write() = from_mode(&mode);
        crate::engine::ensure_peer_session(
            &state,
            "spoke-b".into(),
            crate::transport::Role::Offerer,
        )
        .await;
        state.add_sticky("spoke-b");
        {
            let peer = state.peers.get("spoke-b").unwrap();
            let mut data = peer.state.write();
            data.status = PeerStatus::Shelved;
            data.local_shelved = true;
            data.remote_shelved = true;
        }
        shape_connections(&state).await;
        assert!(
            state.peers.get("spoke-b").unwrap().session.lock().is_some(),
            "a standing dial outranks the shape"
        );
    }
}
