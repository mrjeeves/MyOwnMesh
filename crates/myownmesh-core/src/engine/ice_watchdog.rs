//! Tier 2.5 — per-peer ICE watchdog. Fires at
//! `ICE_DISCONNECTED_RESTART_MS` after a peer's ICE state goes
//! `disconnected` — earlier than the underlying WebRTC stack's
//! own consent-freshness timer would notice a stale network.
//!
//! Recovery goes through [`super::renegotiate_ice`], which does
//! `restart_ice()` *and* sends a fresh offer — a bare `restart_ice()`
//! only re-gathers our own candidates and rotates our ufrag, which the
//! peer never hears about, so the link can't actually come back. Once
//! the restart is underway, traffic confirmation or the existing rebuild
//! deadline takes over. Polls cannot restart that deadline.

use std::net::UdpSocket;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tracing::warn;
use webrtc::ice_transport::ice_connection_state::RTCIceConnectionState;

use super::connection::{PeerStateData, PeerStatus};
use super::ladder::ConnectionTier;
use super::scheduler::{
    DATA_CHANNEL_OPEN_TIMEOUT_MS, HEARTBEAT_TIMEOUT_MS, ICE_DISCONNECTED_RESTART_MS,
    LOCAL_SOCKET_PROBE_WIDTH, RESTART_TRAFFIC_GRACE_MS, WAKE_DETECTION_THRESHOLD_MS,
};
use super::state::NetworkState;
use crate::events::{DiagEntry, DiagLevel, MeshEvent};

/// After this many consecutive ICE failures with zero relay
/// candidates on both sides, surface the no-TURN diagnostic. Three
/// gives the connection a fair chance to recover on its own
/// (signaling races, transient network drops) before we tell the
/// user the topology won't ever work without TURN.
const NO_TURN_DIAG_AFTER_FAILURES: u32 = 3;

/// Use the same evidence on the failure edge and on each poll. A committed
/// restart has handed off to traffic verification, in either signaling role.
pub(super) fn restart_due(data: &PeerStateData, ice: RTCIceConnectionState, now: Instant) -> bool {
    match (data.tier, ice) {
        (ConnectionTier::IceRestart { .. }, _) => false,
        (ConnectionTier::IceWatchdog { since }, RTCIceConnectionState::Disconnected) => {
            now.saturating_duration_since(since)
                >= Duration::from_millis(ICE_DISCONNECTED_RESTART_MS)
        }
        // Failed can fire on a working path, and may never fire a second time.
        (_, RTCIceConnectionState::Failed) => !data.last_recv_at.is_some_and(|last| {
            now.saturating_duration_since(last) < Duration::from_millis(HEARTBEAT_TIMEOUT_MS)
        }),
        _ => false,
    }
}

/// Periodic poll — checks every active peer's ICE state and
/// triggers `restart_ice()` for any past the disconnected
/// threshold. Cheap to call on every tick: it's an O(N) scan
/// over the peers map with no per-peer locks held across awaits.
pub async fn poll_all(state: &Arc<NetworkState>) {
    service_local_socket_recovery(state).await;

    let now = Instant::now();
    let candidates: Vec<_> = state
        .peers
        .iter()
        .filter_map(|e| {
            let ice = e.value().session.lock().as_ref()?.ice_connection_state();
            let data = e.value().state.read();
            if !matches!(data.status, PeerStatus::Active | PeerStatus::Shelved) {
                return None;
            }
            restart_due(&data, ice, now).then(|| (e.key().clone(), e.value().epoch, ice))
        })
        .collect();

    for (peer_id, epoch, ice) in candidates {
        if ice == RTCIceConnectionState::Failed {
            on_failed(state, &peer_id, epoch).await;
            continue;
        }
        // A throttled attempt stays in IceWatchdog until it can commit.
        super::renegotiate_ice(
            state,
            &peer_id,
            false,
            "ice-disconnected-watchdog",
            Some(epoch),
        )
        .await;
    }

    // Retry selected-pair classification for any peer whose ICE
    // reached Connected/Completed but whose `selected_pair` is
    // still `None`. The single-shot record on the state callback
    // (`engine::mod::handle_ice_state_change`) can fire before
    // webrtc-rs has flipped the `nominated` bit on the
    // CandidatePair stats — particularly on the controlling
    // (Offerer) side, where the agent only marks the pair
    // nominated after it sends USE-CANDIDATE and receives a
    // success response. Without this retry, the GUI's LAN /
    // STUN / TURN classification stays blank even though packets
    // are flowing — exactly the symptom we kept seeing on the
    // Offerer-side laptop in a working LAN pair. Cheap re-query:
    // skips any peer whose pair is already known, only touches
    // the stats API for peers in `Active`/`Shelved` with no
    // pair recorded yet.
    let need_pair: Vec<String> = state
        .peers
        .iter()
        .filter_map(|e| {
            let data = e.value().state.read();
            if !matches!(data.status, PeerStatus::Active | PeerStatus::Shelved) {
                return None;
            }
            if data.selected_pair.is_some() {
                return None;
            }
            Some(e.key().clone())
        })
        .collect();
    for peer_id in need_pair {
        super::record_selected_pair(state, &peer_id).await;
    }

    // Live ICE-establishment progress — diagnostic only. For any peer
    // still in `Checking`, emit a one-line snapshot each poll so the user
    // can watch, in real time, how many candidate pairs have reached
    // `succeeded` and whether anything is nominated yet (the only pair
    // fields webrtc-ice actually maintains; see `diag::IcePairSnapshot`).
    // This drives no decisions — the connect-timeout below keys off the
    // data channel, not this — it's purely the "why isn't it connecting"
    // trail. Self-limiting: a peer only sits in Checking briefly before it
    // connects, fails, or hits the connect-timeout.
    let checking: Vec<String> = state
        .peers
        .iter()
        .filter_map(|e| {
            let session = e.value().session.lock().clone()?;
            if session.ice_connection_state() == RTCIceConnectionState::Checking {
                Some(e.key().clone())
            } else {
                None
            }
        })
        .collect();
    for peer_id in checking {
        super::log_ice_check_snapshot(state, &peer_id, "checking", false).await;
    }

    // Connect-timeout watchdog — the single teardown clock for a
    // *connecting* peer. A session whose data channel hasn't opened within
    // DATA_CHANNEL_OPEN_TIMEOUT_MS of being created isn't going to on this
    // attempt; rebuild it (and re-seed discovery) rather than waiting out
    // webrtc-rs's ~30 s internal ICE timer. Keyed off the reliable
    // milestone — `data_channel_open` — not ICE state, which has been seen
    // to lie in both directions. A peer whose channel already opened is
    // never a candidate here; its liveness is the heartbeat.
    let timed_out: Vec<(String, u64)> = state
        .peers
        .iter()
        .filter_map(|e| {
            let data = e.value().state.read();
            if data.data_channel_open {
                return None;
            }
            let started = data.session_started_at?;
            (now.saturating_duration_since(started).as_millis() as u64
                >= DATA_CHANNEL_OPEN_TIMEOUT_MS)
                .then(|| (e.key().clone(), e.value().epoch))
        })
        .collect();
    for (peer_id, epoch) in timed_out {
        on_connect_timeout(state, &peer_id, epoch).await;
    }

    let unanswered_offers: Vec<String> = state
        .peers
        .iter()
        .filter_map(|peer| {
            let data = peer.state.read();
            (!data.remote_description_set && data.pending_offer_id.is_some())
                .then(|| peer.key().clone())
        })
        .collect();
    for device_id in unanswered_offers {
        super::replay_initial_offer(state, &device_id).await;
    }

    // Restart-verify watchdog. A peer recovering from an ICE restart stays
    // in the IceRestart tier until *inbound traffic* confirms the path —
    // ICE-Connected alone doesn't (it's been seen Connected on a dead TURN
    // path that delivered nothing for 90 s). Rebuild one whose restart
    // never produced traffic: a short grace once ICE is up (a live path
    // pongs the confirm-ping within an RTT), or the full connect-timeout
    // while it's still re-gathering — the clock is re-stamped to the moment
    // ICE reconnects, so a restart legitimately crossing slow signaling
    // isn't killed early.
    let restart_unconfirmed: Vec<(String, u64)> = state
        .peers
        .iter()
        .filter_map(|e| {
            let started = match e.value().state.read().tier {
                ConnectionTier::IceRestart { started } => started,
                _ => return None,
            };
            let ice_up = e
                .value()
                .session
                .lock()
                .as_ref()
                .map(|s| {
                    matches!(
                        s.ice_connection_state(),
                        RTCIceConnectionState::Connected | RTCIceConnectionState::Completed
                    )
                })
                .unwrap_or(false);
            let deadline = if ice_up {
                RESTART_TRAFFIC_GRACE_MS
            } else {
                DATA_CHANNEL_OPEN_TIMEOUT_MS
            };
            (now.saturating_duration_since(started).as_millis() as u64 >= deadline)
                .then(|| (e.key().clone(), e.value().epoch))
        })
        .collect();
    for (peer_id, epoch) in restart_unconfirmed {
        on_restart_unconfirmed(state, &peer_id, epoch).await;
    }
}

/// An empty local ICE generation means the host could not allocate even a
/// host candidate. Treat that as network-global socket pressure, not as N
/// independent peer failures. A never-opened or already-stale session is
/// closed now to release anything it owns, while a recently active path is
/// preserved until heartbeat evidence says it is actually dead.
pub(crate) async fn on_empty_local_gather(state: &Arc<NetworkState>, device_id: &str, epoch: u64) {
    let first_in_wave = state.note_local_socket_pressure();
    if first_in_wave {
        state.log_diag_with(
            DiagLevel::Warn,
            "ice",
            "local ICE gathering produced zero candidates — pausing new gathers while UDP capacity recovers",
            serde_json::json!({
                "peer": device_id,
                "scope": "network",
                "probe_width": LOCAL_SOCKET_PROBE_WIDTH,
            }),
        );
    }

    let Some(reclaim) = state.peers.get(device_id).and_then(|peer| {
        (peer.epoch == epoch)
            .then(|| should_reclaim_after_empty_gather(&peer.state.read(), Instant::now()))
    }) else {
        return;
    };
    if reclaim {
        super::drop_peer_if_epoch(
            state,
            device_id,
            epoch,
            crate::events::DropReason::IceFailed,
        )
        .await;
    } else {
        // The old path may still be carrying traffic, so do not tear it down.
        // It still owes one forced re-gather once the capacity probe succeeds;
        // otherwise the path can die later with no recovery owner.
        state.defer_ice_restart(device_id, true);
        state.log_diag_with(
            DiagLevel::Debug,
            "ice",
            format!(
                "empty gather for {} but its recent data path is still live — preserving it",
                super::short_peer(device_id)
            ),
            serde_json::json!({ "peer": device_id, "preserved": true }),
        );
    }
}

fn should_reclaim_after_empty_gather(
    data: &super::connection::PeerStateData,
    now: Instant,
) -> bool {
    if !data.data_channel_open {
        return true;
    }
    let freshest_evidence = data.last_recv_at.or(data.session_started_at);
    freshest_evidence
        .map(|at| {
            now.saturating_duration_since(at)
                >= Duration::from_millis(HEARTBEAT_TIMEOUT_MS + WAKE_DETECTION_THRESHOLD_MS)
        })
        .unwrap_or(false)
}

/// Run one quiet, local-only capacity check when the shared circuit allows.
/// The sockets are held together so one lucky free port cannot reopen the
/// full peer fan-out; no packets are emitted, and every probe socket is
/// dropped before reconnect work resumes.
async fn service_local_socket_recovery(state: &Arc<NetworkState>) {
    if state.is_offline() {
        return;
    }

    let mut recovered = false;
    if state.take_local_socket_probe_permit() {
        let probe = probe_local_udp_capacity();
        let success = probe.is_ok();
        recovered = state.finish_local_socket_probe(success);
        if recovered {
            state.log_diag_with(
                DiagLevel::Info,
                "ice",
                "local UDP capacity recovered — resuming queued peer reconnects",
                serde_json::json!({ "probe_width": LOCAL_SOCKET_PROBE_WIDTH }),
            );
        } else if let Err(error) = probe {
            state.log_diag_with(
                DiagLevel::Debug,
                "ice",
                format!("local UDP capacity still constrained — recovery remains paused: {error}"),
                serde_json::json!({
                    "probe_width": LOCAL_SOCKET_PROBE_WIDTH,
                    "error": error.to_string(),
                }),
            );
        }
    }
    if state.local_socket_recovery_active() {
        return;
    }

    // Replay coalesced recovery requests. A request that still collides with
    // Checking or the two-second offer single-flight requeues itself and is
    // retried by the next watchdog poll instead of being lost.
    for (device_id, force) in state.take_deferred_ice_restarts() {
        if state.local_socket_recovery_active() {
            state.defer_ice_restart(&device_id, force);
            continue;
        }
        if state.peers.contains_key(&device_id) {
            super::renegotiate_ice(state, &device_id, force, "socket-recovery", None).await;
        } else {
            super::try_reoffer(state, &device_id).await;
        }
    }
    if recovered {
        // One discovery nudge for the whole pressure wave. Any announce calls
        // made by answerer-side deferred restarts collapse through the same
        // global rate limiter.
        super::maybe_reactive_announce(state);
    }
}

fn probe_local_udp_capacity() -> std::io::Result<()> {
    let mut sockets = Vec::with_capacity(LOCAL_SOCKET_PROBE_WIDTH);
    for _ in 0..LOCAL_SOCKET_PROBE_WIDTH {
        sockets.push(UdpSocket::bind(("0.0.0.0", 0))?);
    }
    Ok(())
}

/// A connecting peer whose data channel never opened within the timeout.
/// The attempt failed — rebuild it. (An already-open peer is never a
/// candidate for this; its liveness is the heartbeat.)
///
/// Unlike the old ICE-`Checking` timeout, the data-channel-open milestone
/// is unambiguous, so there's no "succeeded-but-not-nominated" grace to
/// weigh and no nominated-pair heuristic to second-guess: if the channel
/// didn't open, the attempt didn't work. We still surface *why* (the full
/// connectivity-check snapshot) and, when the fingerprint is "no remote
/// candidates ever arrived" (a signaling problem, not a network block),
/// force a throttled relay redial before rebuilding — a wedged relay
/// socket left by a network blip is the usual cause, and redialing is what
/// unblocks candidate delivery for the rebuilt session. The re-announce is
/// rate-limited so a wave of timeouts can't flood the relays.
async fn on_connect_timeout(state: &Arc<NetworkState>, device_id: &str, epoch: u64) {
    // While the host is offline (no primary interface) every peer will time
    // out, but tearing them all down now just means re-discovering them a
    // second later when the interface returns. Hold in place — the
    // network-change handler restarts everything once we're back online.
    if state.is_offline() {
        return;
    }
    if !super::peer_epoch_matches(state, device_id, epoch) {
        return;
    }
    if state.local_socket_recovery_active() {
        // Another peer already proved host-local allocation pressure. Reclaim
        // this failed attempt, but do not misdiagnose it as a relay problem or
        // force a signaling redial while the shared circuit is intentionally
        // quiet.
        super::drop_peer_if_epoch(
            state,
            device_id,
            epoch,
            crate::events::DropReason::IceFailed,
        )
        .await;
        return;
    }

    state.log_diag_with(
        DiagLevel::Warn,
        "ice",
        format!(
            "data channel never opened within {}s for {}",
            DATA_CHANNEL_OPEN_TIMEOUT_MS / 1000,
            super::short_peer(device_id),
        ),
        serde_json::json!({
            "peer": device_id,
            "connect_timeout_ms": DATA_CHANNEL_OPEN_TIMEOUT_MS,
        }),
    );
    // The full snapshot (candidates + per-pair states + a plain-language
    // diagnosis) is the record of why this attempt never completed — log
    // it before the teardown removes the agent.
    super::log_ice_check_snapshot(state, device_id, "connect timed out", true).await;
    // The snapshot is bounded but asynchronous. A replacement can land while
    // it is being collected; never diagnose or redial signaling on behalf of
    // the new generation. Pressure may also arm during the read, in which case
    // the circuit owns recovery and relay rescue must stay quiet.
    if !super::peer_epoch_matches(state, device_id, epoch) {
        return;
    }
    if state.local_socket_recovery_active() {
        super::drop_peer_if_epoch(
            state,
            device_id,
            epoch,
            crate::events::DropReason::IceFailed,
        )
        .await;
        return;
    }

    // Zero remote candidates is the fingerprint of wedged signaling, not a
    // blocked network: the peer's candidates never crossed the relay (or
    // ours never reached it). The usual cause is a relay socket left a
    // zombie by a network change on one side — held open for minutes
    // because the kernel never saw a FIN/RST.
    //
    // We force a relay redial *only when no other peer is currently up*.
    // This looks conservative but it's load-bearing: a forced relay
    // reconnect on a node tears down every WebRTC peer that node holds —
    // observed directly in the field, where one flaky peer hitting this
    // path took an otherwise-healthy 4-peer box from Active to Alone, all
    // four links resetting in the same 70 ms as the redial (the peer that
    // *didn't* redial stayed stable throughout). So redialing to rescue a
    // single stuck peer while others are live trades one bad link for all
    // of them. When we're already alone there's nothing to lose, and a
    // genuinely-stale socket is the likeliest reason we can't reach
    // anyone — that's the case worth the redial. Candidate traffic now
    // validates the hypothesis; unconfirmed rescues retry on exponential
    // backoff rather than this peer's flat connect-timeout cadence.
    let no_remote = state
        .peers
        .get(device_id)
        .map(|p| p.state.read().diag.remote_candidates.total() == 0)
        .unwrap_or(false);
    let unanswered_offer = no_remote
        && state.peers.get(device_id).is_some_and(|peer| {
            let data = peer.state.read();
            data.pending_offer_id.is_some() && !data.remote_description_set
        });
    let other_live_peers = state
        .peers
        .iter()
        .filter(|e| {
            e.key() != device_id
                && matches!(
                    e.value().state.read().status,
                    PeerStatus::Active | PeerStatus::Shelved
                )
        })
        .count();
    if no_remote {
        if other_live_peers > 0 {
            // Suppressed on purpose — DEBUG so the decision is greppable
            // when chasing a stuck peer, without adding an INFO line to the
            // default stream every time a single link flaps while the rest
            // of the mesh is healthy.
            state.log_diag_with(
                DiagLevel::Debug,
                "signaling",
                format!(
                    "no remote candidates arrived for {} — NOT redialing the relay \
                     ({other_live_peers} other peer(s) live; a forced reconnect would reset them too)",
                    super::short_peer(device_id),
                ),
                serde_json::json!({
                    "peer": device_id,
                    "reason": "no_remote_candidates",
                    "other_live_peers": other_live_peers,
                    "redial": false,
                }),
            );
        } else if let Some(attempt) = state.request_relay_reconnect_throttled(device_id) {
            state.log_diag_with(
                DiagLevel::Info,
                "signaling",
                format!(
                    "no remote candidates arrived for {} and we're alone — forcing relay \
                     reconnect (unconfirmed rescue attempt {attempt})",
                    super::short_peer(device_id),
                ),
                serde_json::json!({
                    "peer": device_id,
                    "reason": "no_remote_candidates",
                    "other_live_peers": 0,
                    "redial": true,
                    "unconfirmed_attempt": attempt,
                }),
            );
        }
    }

    let dropped = super::drop_peer_if_epoch(
        state,
        device_id,
        epoch,
        crate::events::DropReason::IceFailed,
    )
    .await;
    // Pace unanswered attempts across generations. For a peer we already
    // heard from, keep the existing fast discovery nudge on failure.
    if dropped && unanswered_offer {
        state.traffic.record_unanswered_timeout();
        state.back_off_unanswered_connect(device_id, Instant::now());
    } else if dropped {
        super::maybe_reactive_announce(state);
    }
}

/// A peer whose ICE restart reconnected (or should have) but never produced
/// inbound traffic — the restart didn't actually restore the link. Rebuild
/// rather than ride a dead "connected" peer until the heartbeat notices a
/// minute later. (Real traffic would have promoted it back to Steady in
/// `handle_inbound_frame`, taking it out of this watchdog's sights.)
async fn on_restart_unconfirmed(state: &Arc<NetworkState>, device_id: &str, epoch: u64) {
    if state.is_offline() {
        return;
    }
    if !super::peer_epoch_matches(state, device_id, epoch) {
        return;
    }
    state.log_diag_with(
        DiagLevel::Warn,
        "ice",
        format!(
            "ICE restart for {} did not restore traffic — rebuilding",
            super::short_peer(device_id),
        ),
        serde_json::json!({ "peer": device_id }),
    );
    let dropped = super::drop_peer_if_epoch(
        state,
        device_id,
        epoch,
        crate::events::DropReason::IceFailed,
    )
    .await;
    if dropped {
        super::maybe_reactive_announce(state);
    }
}

/// A failed path can become actionable in the callback or on a later
/// watchdog tick. Recheck after any awaits for diagnostics or other peers.
pub async fn on_failed(state: &Arc<NetworkState>, device_id: &str, epoch: u64) {
    let actionable = state.peers.get(device_id).is_some_and(|peer| {
        let ice = peer
            .session
            .lock()
            .as_ref()
            .map(|s| s.ice_connection_state());
        peer.epoch == epoch
            && ice == Some(RTCIceConnectionState::Failed)
            && restart_due(
                &peer.state.read(),
                RTCIceConnectionState::Failed,
                Instant::now(),
            )
    });
    if !actionable {
        return;
    }
    state.log_diag_with(
        crate::events::DiagLevel::Warn,
        "ice",
        format!("ICE failed for {device_id} — renegotiating"),
        serde_json::json!({ "peer": device_id }),
    );
    maybe_emit_no_turn_diag(state, device_id);
    // The right response to a hard ICE failure is the same as a network
    // change: restart_ice + a fresh offer so both ends re-gather and
    // re-exchange. The old path escalated to a Tier-4 re-handshake, which
    // only re-sends `hello` over the already-dead data channel and can't
    // bring the transport back. Single-flighted in `renegotiate_ice`.
    super::renegotiate_ice(state, device_id, false, "ice-failed", Some(epoch)).await;
}

/// Inspect the peer's candidate stats after an ICE failure and, if
/// neither side ever produced a relay candidate, surface a
/// human-readable diagnostic pointing at the missing TURN config.
/// Throttled: the `no_turn_diag_emitted` flag stops us re-emitting
/// once per ladder cycle. Reset by the engine's Active transition.
fn maybe_emit_no_turn_diag(state: &Arc<NetworkState>, device_id: &str) {
    let snapshot = {
        let Some(peer) = state.peers.get(device_id) else {
            return;
        };
        let mut data = peer.state.write();
        data.ice_failed_count = data.ice_failed_count.saturating_add(1);
        if data.no_turn_diag_emitted {
            return;
        }
        // Need enough consecutive failures to rule out transient
        // signaling glitches. With zero relay candidates on either
        // side, no amount of retrying will fix the symmetric-NAT
        // case — surface that now.
        if data.ice_failed_count < NO_TURN_DIAG_AFTER_FAILURES {
            return;
        }
        let local_relay = data.diag.local_candidates.relay;
        let remote_relay = data.diag.remote_candidates.relay;
        if local_relay > 0 || remote_relay > 0 {
            return;
        }
        data.no_turn_diag_emitted = true;
        (
            data.ice_failed_count,
            data.diag.local_candidates.host,
            data.diag.local_candidates.server_reflexive,
            data.diag.remote_candidates.host,
            data.diag.remote_candidates.server_reflexive,
        )
    };
    let (failures, local_host, local_srflx, remote_host, remote_srflx) = snapshot;
    let message = format!(
        "ICE failed {failures} times for peer {device_id} with zero relay (TURN) candidates \
         on either side. Direct connectivity isn't reaching this peer — add a TURN server to \
         this network's settings so the engine can fall back to a relay."
    );
    warn!(
        peer = %device_id,
        failures,
        local_host,
        local_srflx,
        remote_host,
        remote_srflx,
        "no TURN configured and ICE keeps failing"
    );
    state.emit(MeshEvent::Diag(DiagEntry {
        ts: crate::engine::state::now_unix_ms(),
        network_id: state.network_id.clone(),
        level: DiagLevel::Warn,
        category: "ice".to_string(),
        message,
        detail: serde_json::json!({
            "peer": device_id,
            "failures": failures,
            "local_candidates": {
                "host": local_host,
                "server_reflexive": local_srflx,
                "relay": 0,
            },
            "remote_candidates": {
                "host": remote_host,
                "server_reflexive": remote_srflx,
                "relay": 0,
            },
            "hint": "add_turn_server",
        }),
    }));
}

/// Renegotiate ICE on every active or shelved peer. Used by the
/// network-change watcher: when the OS reports the primary outbound IP
/// just changed, every existing connection's local candidates are stale
/// and ICE won't notice until its ~30 s consent-freshness timer expires.
/// Pre-empting that here — `restart_ice()` **plus** a fresh offer (see
/// [`super::renegotiate_ice`]) — gets both ends re-gathered and
/// reconnected within seconds instead of half a minute, and the
/// per-peer single-flight keeps the fan-out from flooding signaling.
pub async fn force_ice_restart_all(state: &Arc<NetworkState>) {
    let candidates: Vec<(String, u64)> = state
        .peers
        .iter()
        .filter_map(|e| {
            let data = e.value().state.read();
            matches!(data.status, PeerStatus::Active | PeerStatus::Shelved)
                .then(|| (e.key().clone(), e.value().epoch))
        })
        .collect();

    for (peer_id, epoch) in candidates {
        // Forced: on a network change ICE often still reads Connected
        // (consent-freshness hasn't fired), so push past the stale state.
        super::renegotiate_ice(state, &peer_id, true, "network-change", Some(epoch)).await;
    }
}

#[cfg(test)]
mod failure_tests {
    use super::*;
    use RTCIceConnectionState::{Connected, Disconnected, Failed};

    #[test]
    fn repeated_disconnects_cannot_slide_either_deadline() {
        let now = Instant::now();
        let due = now + Duration::from_millis(ICE_DISCONNECTED_RESTART_MS);
        let mut peer = PeerStateData::default();
        peer.note_ice_disconnected(now);
        assert!(!restart_due(&peer, Disconnected, now));
        peer.note_ice_disconnected(due);
        assert!(restart_due(&peer, Disconnected, due));
        assert!(!restart_due(&peer, Connected, due));
        peer.tier = ConnectionTier::IceRestart { started: due };
        let later = due + Duration::from_millis(DATA_CHANNEL_OPEN_TIMEOUT_MS);
        peer.note_ice_disconnected(later);
        assert!(!restart_due(&peer, Disconnected, later));
        assert_eq!(peer.tier, ConnectionTier::IceRestart { started: due });
    }

    #[test]
    fn deferred_failure_follows_the_last_frame_not_the_failure_edge() {
        let now = Instant::now();
        let window = Duration::from_millis(HEARTBEAT_TIMEOUT_MS);
        let mut peer = PeerStateData {
            last_recv_at: Some(now),
            ..PeerStateData::default()
        };
        assert!(!restart_due(
            &peer,
            Failed,
            now + window - Duration::from_millis(1)
        ));
        assert!(restart_due(&peer, Failed, now + window));
        peer.last_recv_at = Some(now + window);
        assert!(!restart_due(&peer, Failed, now + window));
        assert!(restart_due(&peer, Failed, now + window * 2));
    }

    #[test]
    fn failure_does_not_rearm_the_restart_verification_deadline() {
        let now = Instant::now();
        let mut peer = PeerStateData::default();
        assert!(restart_due(&peer, Failed, now));
        peer.tier = ConnectionTier::IceRestart { started: now };
        assert!(!restart_due(
            &peer,
            Failed,
            now + Duration::from_millis(DATA_CHANNEL_OPEN_TIMEOUT_MS)
        ));
    }
}

#[cfg(test)]
mod local_socket_pressure_tests {
    use super::should_reclaim_after_empty_gather;
    use crate::engine::connection::PeerStateData;
    use std::time::{Duration, Instant};

    #[test]
    fn empty_gather_reclaims_a_session_that_never_opened() {
        let data = PeerStateData::default();
        assert!(should_reclaim_after_empty_gather(&data, Instant::now()));
    }

    #[test]
    fn empty_restart_gather_preserves_a_recently_live_path() {
        let now = Instant::now();
        let data = PeerStateData {
            data_channel_open: true,
            last_recv_at: Some(now),
            ..PeerStateData::default()
        };
        assert!(!should_reclaim_after_empty_gather(&data, now));
    }

    #[test]
    fn empty_restart_gather_reclaims_a_stale_path() {
        let now = Instant::now();
        let data = PeerStateData {
            data_channel_open: true,
            last_recv_at: Some(now - Duration::from_secs(91)),
            ..PeerStateData::default()
        };
        assert!(should_reclaim_after_empty_gather(&data, now));
    }
}
