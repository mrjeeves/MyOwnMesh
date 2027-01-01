//! Connection engine — the runtime that turns the protocol +
//! transport + topology primitives into a working mesh.
//!
//! Each joined network spins up one engine task graph:
//!
//! - **Driver** loop (`run_driver`) — owns the
//!   [`state::NetworkState`] and processes the per-network
//!   command queue, signaling events, and per-peer transport
//!   events serially.
//! - **Scheduler** ticks ([`scheduler`]) — heartbeat, offline
//!   check, reconnect prune, ICE poll. Each tick is named so the
//!   wake detector can attribute a tick gap to the right timer.
//! - **Per-peer transport pumps** — one task per active peer
//!   draining the transport mpsc into the driver via the command
//!   queue.
//!
//! Constants are mirrored from MyOwnLLM's `mesh-client.svelte.ts`
//! and are documented in `CONNECTION-ENGINE.md`. Do not relax them
//! without understanding the corresponding field-discovered bug.

mod channel_bytes;
pub mod conn_trace;
pub mod connection;
pub mod governance;
pub mod handshake;
pub mod heartbeat;
pub mod ice_watchdog;
pub mod ladder;
pub mod network_watch;
pub mod phase;
pub(crate) mod private_route;
pub mod reconcile;
pub mod reliable;
pub mod routing;
pub mod scheduler;
pub mod security;
pub mod signaling_bridge;
pub mod state;
pub mod tick;
pub mod traffic;
pub mod video_fanout;
pub mod wake;

pub use signaling_bridge::{
    attach_local, attach_mdns, attach_nostr, attach_signaling, SignalingDrivers,
};

/// Discovery and recovery share this per-network broadcast floor.
const REACTIVE_ANNOUNCE_MIN_INTERVAL_MS: u64 = 1_000;

/// Minimum gap between re-offers we send to the same peer while
/// their session is stuck at `Sighted` (PC created, data channel
/// never opened). Coalesces REQ-replay announce bursts into one
/// re-offer per window so we don't pile up SDP renegotiations on
/// the remote PC. Sized small enough that two restart-aligned
/// peers converge inside a handful of seconds.
const REOFFER_MIN_INTERVAL_MS: u64 = 2_000;

/// Bound early trickle candidates per peer. A missing/malformed remote SDP
/// must not turn candidate traffic into an unbounded queue.
use myownmesh_protocol::recovery::{self, MAX_PENDING_REMOTE_CANDIDATES};

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::mpsc;
use tracing::{debug, trace, warn};
use webrtc::ice_transport::ice_connection_state::RTCIceConnectionState;
use webrtc::ice_transport::ice_gatherer_state::RTCIceGathererState;
use webrtc::peer_connection::peer_connection_state::RTCPeerConnectionState;
use webrtc::peer_connection::sdp::sdp_type::RTCSdpType;
use webrtc::peer_connection::sdp::session_description::RTCSessionDescription;

use crate::config::NetworkConfig;
use crate::error::{Error, Result};
use crate::events::{DropReason, MeshEvent, PeerEvent};
use crate::handle::DataProtection;
use crate::identity::Identity;
use crate::protocol::{
    rpc::{
        CapabilitiesUpdateMessage, RpcRequestMessage, RpcResponseMessage, RpcStreamChunkMessage,
        RpcStreamEndMessage,
    },
    topology::ShelveMessage,
    CapabilityAdvert, MeshMessage,
};
use crate::transport::{Role, Transport, TransportEvent};

use connection::{PeerConnection, PeerStatus};
use ladder::ConnectionTier;
pub use state::{
    InboundAudioSample, InboundVideoSample, NetworkCmd, NetworkState, SignalingInbound,
    SignalingOutbound,
};
use traffic::OfferKind;

/// Spawn the engine for a single joined network. Returns the
/// shared [`NetworkState`] handle plus the join handle of the
/// driver task (waitable for clean shutdown).
pub async fn spawn_network(
    config: NetworkConfig,
    identity: Arc<Identity>,
    transport: Transport,
) -> Result<(Arc<NetworkState>, tokio::task::JoinHandle<()>)> {
    let (state, signaling_inbound_rx, cmd_rx) = NetworkState::new(config, identity, transport)?;
    let driver_state = state.clone();
    let handle = tokio::spawn(async move {
        run_driver(driver_state, signaling_inbound_rx, cmd_rx).await;
    });
    Ok((state, handle))
}

/// The engine's main loop. Owns the per-network state and the
/// fan-in mpsc that consolidates signaling, transport, and
/// command events.
pub async fn run_driver(
    state: Arc<NetworkState>,
    mut signaling_inbound: mpsc::UnboundedReceiver<SignalingInbound>,
    mut cmd_rx: mpsc::UnboundedReceiver<NetworkCmd>,
) {
    state.log_diag(crate::events::DiagLevel::Info, "engine", "driver starting");
    // Settle the signed-eviction verdict from the persisted governance
    // state before anything announces or dials: a device evicted in a
    // previous run must come up stood-down (and re-emit the event so an
    // embedding app that missed it can clean up), not spend another
    // session redialing into denials.
    governance::refresh_self_evicted(&state);
    // Surface the ICE-server configuration so users can confirm at
    // a glance whether they have any relay coverage. Mirrors
    // MyOwnLLM's pattern: when peers get stuck at ICE-checking with
    // 0 relay candidates, this line is the first thing to point at.
    {
        let cfg = state.config.read();
        let stun_count: usize = cfg.stun_servers.iter().map(|s| s.urls.len()).sum();
        let turn_count: usize = cfg.turn_servers.iter().map(|s| s.urls.len()).sum();
        let turn_summary = if turn_count == 0 {
            "no TURN configured (CGNAT / phone-hotspot will fail to connect)".to_string()
        } else {
            format!("{turn_count} TURN URL(s)")
        };
        state.log_diag_with(
            crate::events::DiagLevel::Info,
            "engine",
            format!("ICE servers: {stun_count} STUN URL(s), {turn_summary}"),
            serde_json::json!({
                "stun_count": stun_count,
                "turn_count": turn_count,
                "auto_approve": cfg.auto_approve,
                "require_hybrid": cfg.require_hybrid,
            }),
        );
        drop(cfg);
    }

    // Top-level interval ticks. We hold them across the loop so
    // sleeping happens inside `tokio::select!` — no separate
    // task means a wake-event after a long-sleep tick gap is
    // observable here without coordination.
    let mut heartbeat =
        tokio::time::interval(Duration::from_millis(scheduler::HEARTBEAT_INTERVAL_MS));
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // One periodic pass replaces the old separate ICE-watchdog and
    // network-watch intervals. Recovery is event-driven first; this is the
    // secondary safety-net tick (see `scheduler::STATE_WATCH_INTERVAL_MS`)
    // that confirms state and handles the inherently time-based conditions.
    let mut state_watch =
        tokio::time::interval(Duration::from_millis(scheduler::STATE_WATCH_INTERVAL_MS));
    state_watch.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // The secondary control path: a registry of time-based subsystems run on
    // each state-watch tick. Events drive state; these confirm and repair the
    // conditions no event can signal. New network-intelligence systems plug in
    // here — see `engine::tick`.
    let mut tick_registry = tick::TickRegistry::new()
        .register(tick::IceWatchdogTicker)
        .register(tick::NetworkWatchTicker::new().await)
        .register(tick::ReconnectSupervisor)
        .register(tick::ReliableSendTicker)
        .register(tick::TopologyShapeTicker)
        .register(tick::MediaRenegotiationTicker);
    state.log_diag_with(
        crate::events::DiagLevel::Debug,
        "engine",
        format!("state-watch tick registry: {:?}", tick_registry.names()),
        serde_json::json!({ "tickers": tick_registry.names() }),
    );
    let mut wake_detector = wake::WakeDetector::new();
    // Phase-0 connection tracer. Observes per-peer connection-state
    // transitions after each driver-loop iteration. Zero cost unless a
    // `ctl trace` subscriber is attached or `MYOWNMESH_CONN_TRACE` is
    // set — see `engine::conn_trace`.
    let mut conn_tracer = conn_trace::ConnTracer::new();

    // Why the loop below exits — surfaced in the "driver stopping" line so a
    // restart's *cause* is greppable. A network re-join (leave + re-join) is
    // the only way a fresh `run_driver`/Nostr driver appears mid-run, and
    // chasing one in the field is otherwise guesswork: "shutdown command" is a
    // deliberate leave/`network_update`/`network_remove`, "command channel
    // closed" is the registry dropping us, "signaling channel closed" is the
    // relay/signaling feed dying.
    let stop_reason: &str = loop {
        tokio::select! {
            biased;

            cmd = cmd_rx.recv() => {
                let Some(cmd) = cmd else { break "command channel closed" };
                if !handle_command(&state, cmd).await {
                    break "shutdown command";
                }
            }

            sig = signaling_inbound.recv() => {
                let Some(sig) = sig else {
                    warn!(network = %state.network_id, "signaling channel closed");
                    break "signaling channel closed";
                };
                handle_signaling_inbound(&state, sig).await;
            }

            _ = heartbeat.tick() => {
                wake_detector.observe(Instant::now(), scheduler::HEARTBEAT_INTERVAL_MS);
                heartbeat::tick(&state).await;
                if wake_detector.take_wake_event() {
                    debug!(network = %state.network_id, "wake event observed");
                    wake::on_wake(&state).await;
                }
            }

            _ = state_watch.tick() => {
                // Secondary safety net only — events drive recovery. Each
                // registered ticker confirms its slice of state and repairs the
                // time-based conditions no event can signal. The trace doubles
                // as the driver's liveness heartbeat in debug captures: when
                // the driver wedges, this is the line that stops.
                trace!(network = %state.network_id, "driver: state-watch tick");
                tick_registry.run(&state).await;
            }
        }

        // Observe the post-event connection state. Cheap no-op unless
        // someone is watching; never holds a per-peer lock across an
        // await (the handler above has already returned).
        conn_tracer.sweep(&state);
    };

    state.log_diag_with(
        crate::events::DiagLevel::Info,
        "engine",
        format!("driver stopping ({stop_reason})"),
        serde_json::json!({ "reason": stop_reason }),
    );
    state.shutdown().await;
}

async fn handle_command(state: &Arc<NetworkState>, cmd: NetworkCmd) -> bool {
    match cmd {
        NetworkCmd::Shutdown => return false,
        NetworkCmd::SetTopology(mode) => {
            // Backstop for the control-path check: once a ratified
            // TopologyChange owns the shape, a local set must not
            // fork this device off the governed topology.
            if state.governance_state.read().topology.is_some() {
                tracing::warn!(
                    network = %state.network_id,
                    "ignoring local topology set — this network's topology \
                     is governed by a signed owner transition"
                );
            } else {
                *state.topology.write() = mode.clone();
                *state.topology_impl.write() = crate::topology::from_mode(&mode);
                ladder::reevaluate_topology(state).await;
            }
        }
        NetworkCmd::ApproveRoster {
            device_id,
            label,
            reply,
        } => {
            let blocked = {
                let gov = state.governance_state.read();
                gov.owner_policy().is_some()
                    && !gov
                        .roles
                        .contains_key(crate::signing::pubkey_part(&device_id))
            };
            let result = if blocked {
                Err(crate::error::Error::Protocol(
                    "change the protected signed roster first".into(),
                ))
            } else {
                state.approve_roster(&device_id, &label).await
            };
            // A successful approval changed our roster — advertise the new
            // membership so other members converge (the same path the
            // mutual-confirmation handshake takes, here for the explicit
            // user-approve case).
            if result.is_ok() {
                governance::broadcast_roster_summary(state).await;
            }
            let _ = reply.send(result);
        }
        NetworkCmd::RemoveRoster { device_id, reply } => {
            let blocked = {
                let gov = state.governance_state.read();
                gov.owner_policy().is_some()
                    && gov
                        .roles
                        .contains_key(crate::signing::pubkey_part(&device_id))
            };
            let result = if blocked {
                Err(crate::error::Error::Protocol(
                    "change the protected signed roster first".into(),
                ))
            } else {
                state.remove_roster(&device_id).await
            };
            let _ = reply.send(result);
        }
        NetworkCmd::DropPeer { device_id, reason } => {
            drop_peer(state, &device_id, reason).await;
        }
        NetworkCmd::Reconnect { peer } => match peer {
            Some(device_id) => network_watch::reconnect_peer_in_place(state, &device_id).await,
            None => network_watch::reconnect_all_in_place(state).await,
        },
        NetworkCmd::ConnectPeer {
            device_id,
            sticky,
            reply,
        } => connect_peer(state, &device_id, sticky, reply).await,
        NetworkCmd::MediaLaneOpen { peer, kind, reply } => {
            let session = state
                .peers
                .get(&peer)
                .filter(|p| p.state.read().is_admitted())
                .and_then(|p| p.session.lock().clone());
            let result = match session {
                Some(s) => s.open_media_lane(kind).await,
                None => Err(Error::Network(format!("peer not connected: {peer}"))),
            };
            let _ = reply.send(result);
        }
        NetworkCmd::MediaLaneClose {
            peer,
            kind,
            lane,
            reply,
        } => {
            let session = state
                .peers
                .get(&peer)
                .and_then(|p| p.session.lock().clone());
            let result = match session {
                Some(s) => s.close_media_lane(kind, lane).await,
                None => Ok(()), // no session, nothing open — close is idempotent
            };
            let _ = reply.send(result);
        }
        NetworkCmd::SendChannelReliable {
            peer,
            channel,
            payload,
            ttl_ms,
            reply,
        } => {
            reliable::enqueue(state, &peer, &channel, payload, ttl_ms, reply).await;
        }
        NetworkCmd::SendChannelFrame {
            peer,
            channel,
            payload,
            data,
            reply,
        } => {
            let mut reply = Some(reply);
            let result =
                send_channel_frame(state, &peer, &channel, payload, data, &mut reply).await;
            if let Some(reply) = reply {
                let _ = reply.send(result);
            }
        }
        NetworkCmd::BroadcastChannelFrame {
            channel,
            payload,
            reply,
        } => {
            let count = broadcast_channel_frame(state, &channel, payload).await;
            let _ = reply.send(count);
        }
        NetworkCmd::SendRpcRequest {
            peer,
            request,
            reply,
        } => {
            let result = send_rpc_request(state, &peer, request).await;
            let _ = reply.send(result);
        }
        NetworkCmd::BroadcastCapabilities { caps, reply } => {
            let _ = reply.send(broadcast_capabilities(state, caps).await);
        }
        NetworkCmd::TransportEvent {
            device_id,
            epoch,
            event,
        } => {
            handle_transport_event(state, device_id, epoch, event).await;
        }

        // ---- governance ops ----
        NetworkCmd::ProposeTransition {
            approval,
            variant,
            mfa_code,
            reply,
        } => {
            let result = match approval {
                Some(proof) => {
                    governance::propose_checked(state, variant, Some(proof), mfa_code.as_deref())
                        .await
                }
                None => governance::propose(state, variant, mfa_code.as_deref()).await,
            };
            let _ = reply.send(result);
        }
        NetworkCmd::SignProposal {
            proposal_id,
            mfa_code,
            reply,
        } => {
            let result = governance::sign_proposal(state, &proposal_id, mfa_code.as_deref()).await;
            let _ = reply.send(result);
        }
        NetworkCmd::DenyProposal { proposal_id, reply } => {
            let result = governance::deny_proposal(state, &proposal_id).await;
            let _ = reply.send(result);
        }
        NetworkCmd::WithdrawProposal { proposal_id, reply } => {
            let result = governance::withdraw_proposal(state, &proposal_id).await;
            let _ = reply.send(result);
        }
        NetworkCmd::SpawnSplit { proposal_id, reply } => {
            let result = governance::spawn_split(state, &proposal_id).await;
            let _ = reply.send(result);
        }
        NetworkCmd::GovernanceSnapshot { reply } => {
            let _ = reply.send(governance::snapshot(state));
        }
    }
    true
}

/// True when a session has been *connecting* (its data channel never
/// opened) for at least `grace_ms`. A fresh offer arriving on such a
/// session is better answered by a clean rebuild than by renegotiating
/// onto the stuck PC: re-applying `set_remote_description` only re-resets
/// ICE, and when both sides are stuck-and-re-offering it deadlocks (the
/// answerer keeps mis-applying the offerer's offers, the data channel
/// never opens — observed in the field as a peer pinned at Sighted over
/// TURN). The grace lets a legitimately-still-negotiating attempt finish
/// before a re-offer triggers a rebuild, so a burst of re-offers can't
/// churn it.
fn connecting_stuck_past_grace(data: &connection::PeerStateData, grace_ms: u64) -> bool {
    !data.data_channel_open
        && data
            .session_started_at
            .map(|t| t.elapsed() >= Duration::from_millis(grace_ms))
            .unwrap_or(false)
}

async fn handle_signaling_inbound(state: &Arc<NetworkState>, sig: SignalingInbound) {
    // Entry trace: signaling handlers run inline on the driver, so in a
    // debug capture the last of these lines names the message being handled
    // when the driver stopped.
    trace!(network = %state.network_id, kind = sig.kind_name(), "driver: signaling inbound");
    state
        .traffic
        .record_signaling_rx(matches!(sig, SignalingInbound::PeerAnnounced { .. }));
    match sig {
        SignalingInbound::PeerAnnounced { device_id } => {
            // A stood-down engine (this device is signed-evicted from the
            // network) ignores the mesh entirely: no reflect, no dial —
            // every member would deny us anyway, with proof.
            //
            // Deliberately NO symmetric gate for announces FROM an
            // evicted device: a session with it is the only channel the
            // eviction proof can travel down. One handshake → one deny
            // carrying the signed log → the device flips to stood-down
            // and stops announcing — the mesh converges to silence in a
            // single round trip, which no amount of ignoring achieves.
            if state.self_evicted.load(std::sync::atomic::Ordering::SeqCst) {
                return;
            }
            // Whoever holds the lex-lower id initiates so we don't
            // glare on simultaneous discovery. Symmetric across
            // peers because base32 ids sort the same on both ends.
            let me = state.identity.public_id().to_string();
            let role = if me < device_id {
                Role::Offerer
            } else {
                Role::Answerer
            };
            // Cross-relay dedup happens at the Nostr driver layer
            // (see `upstream.rs` item 6 + the driver's
            // `seen_event_ids`), so this fires once per actual
            // periodic re-announce — not once per relay-delivery
            // copy of the same announce. Every announce lands in
            // the log so the user can see signaling is alive even
            // for peers already in steady state; redundant work
            // (re-opening the peer slot) is short-circuited inside
            // `ensure_peer_session` without affecting the log.
            state.log_diag_with(
                crate::events::DiagLevel::Debug,
                "signaling",
                format!(
                    "peer announced: {} (we are {role:?})",
                    short_peer(&device_id)
                ),
                serde_json::json!({ "peer": device_id, "role": format!("{role:?}") }),
            );
            // Presence is a discovery signal, not evidence of SDP progress.
            // Still run the transport, replay and topology paths on refresh.
            if state.observe_presence(&device_id, Instant::now()) {
                state.traffic.record_discovery();
                if !state.config.read().signaling.listen_only {
                    reactive_announce(state, AnnounceTrigger::Discovery);
                }
            }
            if role == Role::Offerer || state.is_sticky(&device_id) {
                replay_initial_offer(state, &device_id).await;
            }
            // A live peer that re-announced while its ICE is down most
            // likely had its network move — the answerer side of a handoff
            // prods us this way (it re-gathered and can't send us a
            // competing offer). If we're its offerer, renegotiate now so it
            // recovers in place rather than waiting out our own consent
            // timer. Single-flighted inside `renegotiate_ice`.
            if role == Role::Offerer {
                let unhealthy = state
                    .peers
                    .get(&device_id)
                    .and_then(|p| {
                        let session = p.session.lock().clone()?;
                        let status = p.state.read().status;
                        Some(
                            matches!(status, PeerStatus::Active | PeerStatus::Shelved)
                                && !matches!(
                                    session.ice_connection_state(),
                                    RTCIceConnectionState::Connected
                                        | RTCIceConnectionState::Completed
                                ),
                        )
                    })
                    .unwrap_or(false);
                // A session silent past the stale-inbound window is a
                // wake/rebuild candidate, not a restart candidate: an ICE
                // restart at a peer that rebuilt its PeerConnection during
                // sleep can never converge, and its IceRestart tier
                // suppresses the fast confirm-rebuild below — turning an
                // instant wake reconnect into a 10-90s stall. Restart only
                // recently-alive sessions; leave corpses to the confirm
                // probe (~1.5s teardown + fresh dial).
                let recently_alive = state
                    .peers
                    .get(&device_id)
                    .and_then(|p| p.state.read().last_recv_at)
                    .is_some_and(|at| {
                        at.elapsed().as_millis() < scheduler::STALE_INBOUND_MS as u128
                    });
                if unhealthy && recently_alive {
                    renegotiate_ice(state, &device_id, false, "announce-unhealthy", None).await;
                }
            }
            clear_stale_session_if_zombie(state, &device_id).await;
            // `clear_stale_session_if_zombie` drops a stale session only when
            // ICE itself admits the link is dead; one whose ICE falsely
            // reports `Connected` survives it. Confirm *that* case with real
            // traffic so a peer that restarted without a `Leave` recovers
            // from its announce instead of stranding on the corpse.
            confirm_active_session_on_announce(state, &device_id).await;
            // On a Silent network the engine never dials just because a peer
            // announced — being co-present must not open a connection. Record
            // the peer as discovered (Sighted, no WebRTC session) so the app
            // can see it and later dial it deliberately via `connect_peer`;
            // everywhere else, auto-dial on presence exactly as before. An
            // inbound Offer is still honoured (that path is not gated), so a
            // peer someone deliberately dials still gets answered.
            if state.is_silent() {
                if state.is_sticky(&device_id) {
                    // The one exception to "Silent never auto-dials": a
                    // pinned peer (a standing support session) redials on
                    // its announce, always as the offerer — the far side
                    // has no pin and would wait forever on lex-order.
                    ensure_peer_session(state, device_id, Role::Offerer).await;
                } else {
                    note_sighted_without_dialing(state, &device_id, "silent network");
                }
            } else {
                // Under a shaped topology, dial only where the selector
                // says an edge exists — this is where ring/star/hubs stop
                // paying full-mesh connection costs. Non-edges are
                // recorded as Sighted so the member stays visible and a
                // later shape change (hub failover, ring re-sort) can
                // dial from the placeholder. Inbound offers are never
                // gated: if the other side computed an edge we didn't
                // (membership transient), answering keeps us connected
                // and the next reevaluation reconciles.
                // A pinned peer (a standing support session) outranks the
                // shape: under hubs a spoke↔spoke pin is a non-edge, and
                // gating its announce-dial parked wake reconnects forever
                // (the sticky reconnect intent parks after ~1 min and waits
                // for exactly this announce-dial). Pins dial as the offerer
                // — the far side has no pin and would wait on lex-order —
                // same rule as the Silent branch and the prune exemption.
                if state.is_sticky(&device_id) {
                    ensure_peer_session(state, device_id, Role::Offerer).await;
                    return;
                }
                // Presence alone cannot start an answerer negotiation. Keep
                // the device visible and wait for its directed offer before
                // allocating a transport or starting the connect watchdog.
                if role == Role::Answerer {
                    note_sighted_without_dialing(state, &device_id, "awaiting offer");
                    return;
                }
                let dial = {
                    let topo = state.topology_impl.read();
                    if topo.prunes() {
                        let me = state.identity.public_id().to_string();
                        let mut known: Vec<String> =
                            state.peers.iter().map(|e| e.key().clone()).collect();
                        if !known.iter().any(|k| k == &device_id) {
                            known.push(device_id.clone());
                        }
                        known.push(me.clone());
                        topo.edge(&me, &device_id, &known)
                    } else {
                        true
                    }
                };
                if dial {
                    ensure_peer_session(state, device_id, Role::Offerer).await;
                } else {
                    note_sighted_without_dialing(state, &device_id, "no topology edge");
                }
            }
        }
        SignalingInbound::Offer {
            device_id,
            offer_id,
            sdp,
        } => {
            // Do not let remote retry cadence bypass the network-scoped UDP
            // pressure circuit. The one recovery announce prompts a fresh
            // offer after local capacity has actually returned.
            if state.local_socket_recovery_active() || state.peer_is_closing(&device_id) {
                trace!(peer = %device_id, "deferring inbound offer during local socket recovery");
                return;
            }
            let already_answered = state.peers.get(&device_id).and_then(|peer| {
                if offer_id.is_empty()
                    || peer.state.read().last_answered_offer_id.as_deref() != Some(&offer_id)
                {
                    return None;
                }
                let session = peer.session.lock().clone()?;
                Some((session, peer.epoch))
            });
            if let Some((session, epoch)) = already_answered {
                if let Ok(Some(sdp)) = tokio::time::timeout(
                    Duration::from_millis(scheduler::ICE_INTROSPECT_TIMEOUT_MS),
                    session.answer_replayed_offer(&sdp, MAX_PENDING_REMOTE_CANDIDATES),
                )
                .await
                {
                    if peer_epoch_matches(state, &device_id, epoch)
                        && state
                            .signaling_tx
                            .send(SignalingOutbound::Answer {
                                device_id,
                                offer_id,
                                sdp,
                            })
                            .is_ok()
                    {
                        state.traffic.record_replayed_answer();
                    }
                }
                return;
            }
            // Both ends may dial on recovery (two pins, or an older Silent
            // answerer retrying by ID). Resolve only crossed initial offers.
            // The usual lower-ID offer wins. Never replace an established
            // transport, ICE restart or media negotiation for this reason.
            let crossed = state.peers.get(&device_id).map(|peer| {
                let data = peer.state.read();
                (
                    peer.epoch,
                    recovery::incoming_offer(
                        state.identity.public_id(),
                        &device_id,
                        data.pending_offer_id.is_some(),
                        data.remote_description_set,
                        data.data_channel_open,
                    ),
                )
            });
            match crossed {
                Some((_, recovery::InitialOffer::Ignore)) => return,
                Some((epoch, recovery::InitialOffer::Yield)) => {
                    if RTCSessionDescription::offer(sdp.clone()).is_err()
                        || !drop_peer_if_epoch(state, &device_id, epoch, DropReason::IceFailed)
                            .await
                    {
                        return;
                    }
                }
                _ => {}
            }
            // If we didn't already start an answerer, do so now.
            let role = Role::Answerer;
            state.log_diag_with(
                crate::events::DiagLevel::Debug,
                "signaling",
                format!("offer received from {}", short_peer(&device_id)),
                serde_json::json!({ "peer": device_id, "sdp_bytes": sdp.len() }),
            );
            clear_stale_session_if_zombie(state, &device_id).await;
            // A *rebuild* offer — one carrying a different DTLS fingerprint
            // than the remote description we last applied — means the peer tore
            // its peer connection down and built a fresh one. Renegotiating our
            // existing PC onto it applies the offer to a corpse: no candidates
            // ever cross and the link wedges (the "0 remote candidates" stall,
            // and the answerer half of the post-handoff deadlock). Drop our
            // side so the fresh answerer PC built below matches theirs. A
            // *restart* offer (same fingerprint, new ufrag) has a matching
            // fingerprint and is left to renegotiate in place. Read the
            // session out of the map first so no DashMap ref is held across the
            // await.
            let existing_session = state
                .peers
                .get(&device_id)
                .and_then(|p| p.session.lock().clone());
            let rebuilt = match existing_session {
                Some(session) => session.remote_rebuilt(&sdp).await,
                None => false,
            };
            // If our session for this peer has been stuck connecting (data
            // channel never opened) past the grace, this fresh offer is the
            // mutual-renegotiation deadlock: re-applying it onto the stuck
            // PC just re-resets ICE and the channel never opens. Drop the
            // corpse so the offer below builds a clean fresh PC whose data
            // channel — created by the offerer in this very offer — can
            // actually open, aligning our generation to theirs. The grace
            // (via `connecting_stuck_past_grace`) keeps a burst of
            // re-offers from churning a still-negotiating attempt.
            let stuck = state
                .peers
                .get(&device_id)
                .map(|p| {
                    connecting_stuck_past_grace(
                        &p.state.read(),
                        scheduler::RESTART_TRAFFIC_GRACE_MS,
                    )
                })
                .unwrap_or(false);
            if rebuilt || stuck {
                let reason = if rebuilt {
                    "peer rebuilt (new DTLS fingerprint)"
                } else {
                    "stuck connecting"
                };
                state.log_diag_with(
                    crate::events::DiagLevel::Info,
                    "signaling",
                    format!(
                        "fresh offer from {} ({reason}) — rebuilding to answer cleanly",
                        short_peer(&device_id)
                    ),
                    serde_json::json!({
                        "peer": device_id,
                        "reason": if rebuilt { "peer_rebuilt" } else { "stuck_connecting" },
                    }),
                );
                drop_peer(state, &device_id, DropReason::IceFailed).await;
            }
            ensure_peer_session(state, device_id.clone(), role).await;
            apply_remote_sdp(state, &device_id, RTCSdpType::Offer, sdp).await;
            // Build the answer. Extract the session under the lock,
            // drop everything, then await — guards across awaits
            // would make the future non-Send.
            let session = {
                let peer = state.peers.get(&device_id);
                peer.and_then(|p| p.session.lock().clone().map(|session| (session, p.epoch)))
            };
            if let Some((session, epoch)) = session {
                if state.local_socket_recovery_active() {
                    trace!(peer = %device_id, "deferring answer during local socket recovery");
                    drop_peer_if_epoch(state, &device_id, epoch, DropReason::IceFailed).await;
                    return;
                }
                match session.create_answer().await {
                    Ok(desc) => {
                        if !peer_epoch_matches(state, &device_id, epoch) {
                            return;
                        }
                        if state.local_socket_recovery_active() {
                            drop_peer_if_epoch(state, &device_id, epoch, DropReason::IceFailed)
                                .await;
                            return;
                        }
                        state.log_diag_with(
                            crate::events::DiagLevel::Debug,
                            "signaling",
                            format!("answer sent to {}", short_peer(&device_id)),
                            serde_json::json!({ "peer": device_id, "sdp_bytes": desc.sdp.len() }),
                        );
                        if let Some(peer) = state.peers.get(&device_id).filter(|p| p.epoch == epoch)
                        {
                            peer.state.write().last_answered_offer_id =
                                (!offer_id.is_empty()).then(|| offer_id.clone());
                        }
                        let _ = state.signaling_tx.send(SignalingOutbound::Answer {
                            device_id: device_id.clone(),
                            offer_id: offer_id.clone(),
                            sdp: desc.sdp,
                        });
                    }
                    Err(e) => {
                        state.log_diag_with(
                            crate::events::DiagLevel::Error,
                            "signaling",
                            format!("create_answer failed for {}: {e}", short_peer(&device_id)),
                            serde_json::json!({ "peer": device_id, "error": e.to_string() }),
                        );
                        warn!(peer = %device_id, "create_answer failed: {e}");
                    }
                }
            }
        }
        SignalingInbound::Answer {
            device_id,
            offer_id,
            sdp,
        } => {
            // Signaling state only proves that some offer is outstanding. If a
            // delayed answer to offer N arrives after offer N+1 was sent, both
            // observe HaveLocalOffer; correlate on the wire id before applying.
            // Empty ids remain accepted for pre-correlation peers.
            let correlated = if let Some(peer) = state.peers.get(&device_id) {
                let mut data = peer.state.write();
                if !offer_id.is_empty()
                    && data.pending_offer_id.as_deref() != Some(offer_id.as_str())
                {
                    state.log_diag_with(
                        crate::events::DiagLevel::Debug,
                        "signaling",
                        format!("superseded answer from {} ignored", short_peer(&device_id)),
                        serde_json::json!({
                            "peer": device_id,
                            "offer_id": offer_id,
                            "expected_offer_id": data.pending_offer_id,
                        }),
                    );
                    return;
                }
                data.pending_offer_id = None;
                drop(data);
                peer.session
                    .lock()
                    .clone()
                    .filter(|_| !offer_id.is_empty())
                    .map(|s| (s, peer.epoch))
            } else {
                None
            };
            // A restart answer from a new process cannot revive our old
            // DTLS/SCTP association. Untagged legacy replies and stale
            // answers must never trigger this destructive transition.
            if let Some((session, epoch)) = correlated {
                if session.awaiting_answer() && session.remote_rebuilt(&sdp).await {
                    if !session.awaiting_answer()
                        || state.peers.get(&device_id).is_none_or(|peer| {
                            peer.epoch != epoch || peer.state.read().pending_offer_id.is_some()
                        })
                    {
                        return;
                    }
                    state.log_diag_with(
                        crate::events::DiagLevel::Info,
                        "signaling",
                        format!(
                            "fresh answer from {} (new DTLS fingerprint) — rebuilding to re-offer",
                            short_peer(&device_id)
                        ),
                        serde_json::json!({ "peer": device_id, "reason": "peer_rebuilt" }),
                    );
                    if drop_peer_if_epoch(state, &device_id, epoch, DropReason::IceFailed).await
                        && state.has_reconnect_intent(&device_id)
                    {
                        reoffer_after_failed_answer(state, &device_id).await;
                    }
                    return;
                }
            }
            state.log_diag_with(
                crate::events::DiagLevel::Debug,
                "signaling",
                format!("answer received from {}", short_peer(&device_id)),
                serde_json::json!({ "peer": device_id, "sdp_bytes": sdp.len() }),
            );
            apply_remote_sdp(state, &device_id, RTCSdpType::Answer, sdp).await;
        }
        SignalingInbound::Candidate {
            device_id,
            candidate,
        } => {
            // This is the success criterion for the automatic relay rescue:
            // directed candidate traffic reached us through signaling. Record
            // it even if the session disappeared before this late candidate,
            // because receipt itself disproves a zombie relay socket.
            state.note_remote_candidate(&device_id);
            // Classify the inbound candidate so the no-TURN
            // diagnostic has accurate remote-side counts. Record
            // before adding to the session — recording is cheap and
            // the add_ice_candidate await must happen without the
            // peer lock held.
            let kind = crate::transport::classify_candidate_sdp(&candidate.candidate);
            // Decide under the lock whether to apply now or queue
            // for after `set_remote_description`. Trickle ICE
            // candidates routinely arrive a few hundred ms before
            // the answer on a fast network; if we just hand them
            // to webrtc-rs at that point, it rejects with "remote
            // description is not set" and the candidate is gone —
            // including the host candidate that would have closed
            // a LAN pair, leaving the agent to fall back to a
            // peer-reflexive pair and the GUI to mis-paint the
            // link as STUN instead of LAN.
            enum Action {
                Apply(Arc<crate::transport::PeerSession>, u64),
                Queued,
                NoPeer,
            }
            let action = if let Some(peer) = state.peers.get(&device_id) {
                let mut data = peer.state.write();
                data.diag.remote_candidates.record(kind);
                // A restart can deliver candidates ahead of its answer
                // while the *previous* remote description is still set.
                if !data.remote_description_set || data.pending_offer_id.is_some() {
                    if data.pending_remote_candidates.len() >= MAX_PENDING_REMOTE_CANDIDATES {
                        data.pending_remote_candidates.remove(0);
                    }
                    data.pending_remote_candidates.push(candidate.clone());
                    Action::Queued
                } else {
                    let session = peer.session.lock().clone();
                    let epoch = peer.epoch;
                    drop(data);
                    match session {
                        Some(s) => Action::Apply(s, epoch),
                        None => Action::NoPeer,
                    }
                }
            } else {
                Action::NoPeer
            };
            match action {
                Action::Apply(session, epoch) => {
                    let active_ufrags = session.remote_ice_ufrags().await;
                    if !peer_epoch_matches(state, &device_id, epoch) {
                        return;
                    }
                    if !crate::transport::webrtc::candidate_matches_ufrags(
                        &candidate,
                        &active_ufrags,
                    ) {
                        state.log_diag_with(
                            crate::events::DiagLevel::Debug,
                            "ice",
                            format!(
                                "stale remote {kind:?} candidate from {} ignored",
                                short_peer(&device_id)
                            ),
                            serde_json::json!({
                                "peer": device_id,
                                "kind": format!("{kind:?}"),
                                "candidate_ufrag": crate::transport::webrtc::candidate_ufrag(&candidate),
                                "active_ufrags": active_ufrags,
                            }),
                        );
                    } else if let Err(e) = session.add_ice_candidate(candidate).await {
                        state.log_diag_with(
                            crate::events::DiagLevel::Warn,
                            "ice",
                            format!(
                                "remote {kind:?} candidate rejected by {}: {e}",
                                short_peer(&device_id)
                            ),
                            serde_json::json!({
                                "peer": device_id,
                                "kind": format!("{kind:?}"),
                                "error": e.to_string(),
                            }),
                        );
                        warn!(peer = %device_id, "add_ice_candidate failed: {e}");
                    }
                }
                Action::Queued => {
                    state.log_diag_with(
                        crate::events::DiagLevel::Debug,
                        "ice",
                        format!(
                            "queued remote {kind:?} candidate from {} (awaiting remote SDP)",
                            short_peer(&device_id)
                        ),
                        serde_json::json!({ "peer": device_id, "kind": format!("{kind:?}") }),
                    );
                }
                Action::NoPeer => {}
            }
        }
        SignalingInbound::DiscoveryLost { device_id } => {
            state.discovery_lost(&device_id);
            state.log_diag_with(
                crate::events::DiagLevel::Debug,
                "signaling",
                format!(
                    "discovery lost; transport unchanged: {}",
                    short_peer(&device_id)
                ),
                serde_json::json!({ "peer": device_id, "action": "discovery_only" }),
            );
        }
        SignalingInbound::PeerLeft { device_id } => {
            state.discovery_lost(&device_id);
            state.log_diag_with(
                crate::events::DiagLevel::Info,
                "signaling",
                format!("peer left signaling: {}", short_peer(&device_id)),
                serde_json::json!({ "peer": device_id }),
            );
            drop_peer(state, &device_id, DropReason::UserLeft).await;
        }
    }
}

/// First-and-last-N chars of a peer pubkey for log readability. Long
/// base32 ids drown out the actual message; the prefix + suffix
/// preserves visual identity (same peer always renders the same
/// snippet) without taking up the entire line. `pub(crate)` so the
/// handshake / ladder / watchdog modules render peer IDs in their
/// diag entries the same way.
pub(crate) fn short_peer(id: &str) -> String {
    // A diagnostic may include input that has not yet been validated.
    if id.chars().take(13).count() <= 12 {
        return id.to_string();
    }
    let prefix: usize = id.chars().take(6).map(char::len_utf8).sum();
    let suffix: usize = id.chars().rev().take(4).map(char::len_utf8).sum();
    format!("{}…{}", &id[..prefix], &id[id.len() - suffix..])
}

#[derive(Default)]
pub(crate) struct ReactiveAnnounce {
    last_sent: Option<Instant>,
    discovery_pending: bool,
}

enum AnnounceTrigger {
    Discovery,
    Recovery,
    Flush,
}

/// Existing wake, network and transport recovery callers remain independent
/// of peer discovery. Any one broadcast also covers waiting late joiners.
pub(crate) fn maybe_reactive_announce(state: &Arc<NetworkState>) -> bool {
    reactive_announce(state, AnnounceTrigger::Recovery)
}

fn reactive_announce(state: &NetworkState, trigger: AnnounceTrigger) -> bool {
    let mut gate = state.reactive_announce.lock();
    match trigger {
        AnnounceTrigger::Discovery => gate.discovery_pending = true,
        AnnounceTrigger::Flush if !gate.discovery_pending => return false,
        _ => {}
    }
    if state.local_socket_recovery_active() {
        return false;
    }
    let now = Instant::now();
    let due = gate
        .last_sent
        .map(|prev| {
            now.duration_since(prev) >= Duration::from_millis(REACTIVE_ANNOUNCE_MIN_INTERVAL_MS)
        })
        .unwrap_or(true);
    if due {
        gate.last_sent = Some(now);
        gate.discovery_pending = false;
        drop(gate);
        let _ = state.signaling_tx.send(SignalingOutbound::Announce);
    }
    due
}

/// Shared by the supervisor, explicit refresh and relay-reconnect flush.
/// Leave existing sessions to their own lifecycle.
pub(crate) async fn try_reoffer(state: &Arc<NetworkState>, device_id: &str) {
    if state.is_offline()
        || state.local_socket_recovery_active()
        || state.peer_is_closing(device_id)
    {
        return;
    }
    if state.peers.contains_key(device_id) {
        return;
    }
    // Repeating a directed unanswered offer to a recently seen peer
    // needs no room-wide nudge (legacy peers echo each one).
    if !state.retrying_known_peer(device_id) {
        maybe_reactive_announce(state);
    }
    ensure_peer_session(state, device_id.to_string(), Role::Offerer).await;
}

/// Count engine submissions once, independently of relay/LAN fan-out.
fn queue_offer(
    state: &NetworkState,
    device_id: &str,
    offer_id: String,
    sdp: String,
    kind: OfferKind,
) {
    if state
        .signaling_tx
        .send(SignalingOutbound::Offer {
            device_id: device_id.to_owned(),
            offer_id,
            sdp,
        })
        .is_ok()
    {
        state.traffic.record_offer(kind);
    }
}

/// A relay or LAN exchange can lose the first offer, answer, or trickle frames.
/// Replay the same outstanding initial offer with the candidates gathered so
/// far. A fresh offer would supersede an answer still on its way and might
/// never emit the already-gathered candidates again.
async fn replay_initial_offer(state: &Arc<NetworkState>, device_id: &str) {
    if state.is_offline()
        || state.local_socket_recovery_active()
        || state.peer_is_closing(device_id)
    {
        return;
    }
    let pending = state.peers.get(device_id).and_then(|peer| {
        let session = peer.session.lock().clone()?;
        let mut data = peer.state.write();
        let offer_id = data.pending_offer_id.clone()?;
        let last_sent = data.last_offer_sent_at?;
        if !recovery::replay_due(
            last_sent.elapsed().as_millis() as u64,
            data.remote_description_set,
            data.data_channel_open,
        ) {
            return None;
        }
        data.last_offer_sent_at = Some(Instant::now());
        Some((session, peer.epoch, offer_id))
    });
    let Some((session, epoch, offer_id)) = pending else {
        return;
    };
    let Ok(Some(sdp)) = tokio::time::timeout(
        Duration::from_millis(scheduler::ICE_INTROSPECT_TIMEOUT_MS),
        session.local_sdp(RTCSdpType::Offer),
    )
    .await
    else {
        return;
    };
    let still_pending = state.peers.get(device_id).is_some_and(|peer| {
        peer.epoch == epoch && peer.state.read().pending_offer_id.as_deref() == Some(&offer_id)
    });
    if still_pending && !state.local_socket_recovery_active() {
        queue_offer(state, device_id, offer_id, sdp, OfferKind::Replay);
    }
}

/// Drive the media-lane renegotiations the transport flagged — OFF the
/// driver task. The tick only *selects* peers (pending flag, or drained
/// lanes due for reaping) and spawns one task per peer; the webrtc-rs
/// excursion (reap's remove_track, create_offer's ICE re-gather) runs
/// there, so the driver — and every input frame queued behind it —
/// never waits on SDP work. Glare-guarded: a peer whose signaling state
/// isn't Stable is skipped and retried next tick rather than wedging
/// webrtc-rs with a mid-negotiation offer. Single-flighted per peer via
/// `media_reneg_inflight`.
pub(crate) async fn service_media_renegotiations(state: &Arc<NetworkState>) {
    if state.is_offline() || state.local_socket_recovery_active() {
        return;
    }
    let candidates: Vec<String> = state
        .peers
        .iter()
        .filter(|e| {
            let d = e.value().state.read();
            !d.media_reneg_inflight
                && d.data_channel_open
                && matches!(d.status, PeerStatus::Active | PeerStatus::Shelved)
        })
        .map(|e| e.key().clone())
        .collect();
    for device_id in candidates {
        let Some(entry) = state.peers.get(&device_id) else {
            continue;
        };
        let epoch = entry.epoch;
        let Some(session) = entry.session.lock().clone() else {
            continue;
        };
        let pending = {
            let d = entry.state.read();
            d.media_reneg_pending
        };
        // Anything draining past the grace? (Cheap read; the actual
        // removal happens in the spawned task.)
        if !pending && !session.has_reapable_lanes(*crate::transport::webrtc::LANE_DRAIN_GRACE) {
            continue;
        }
        {
            let mut d = entry.state.write();
            d.media_reneg_inflight = true;
            d.media_reneg_pending = false;
        }
        drop(entry);
        let state = state.clone();
        tokio::spawn(async move {
            let outcome = if !peer_epoch_matches(&state, &device_id, epoch) {
                Err("peer generation changed".to_string())
            } else if state.local_socket_recovery_active() {
                Err("local socket recovery active".to_string())
            } else if session.signaling_state()
                != webrtc::peer_connection::signaling_state::RTCSignalingState::Stable
            {
                // Mid-negotiation (glare, or our own earlier offer still
                // settling) — don't stack an offer on it, and don't touch
                // the session either: unreaped drains keep the peer a
                // candidate, and the Err below re-arms the pending flag.
                Err("signaling not stable".to_string())
            } else {
                // Finalize due drains first so the offer below carries
                // the removals too — one renegotiation for the whole
                // delta.
                let reaped = session
                    .reap_drained_lanes(*crate::transport::webrtc::LANE_DRAIN_GRACE)
                    .await;
                if !peer_epoch_matches(&state, &device_id, epoch) {
                    Err("peer generation changed".to_string())
                } else if state.local_socket_recovery_active() {
                    Err("local socket recovery active".to_string())
                } else {
                    match session.create_offer().await {
                        Ok(desc) => {
                            if !peer_epoch_matches(&state, &device_id, epoch) {
                                return;
                            }
                            if state.local_socket_recovery_active() {
                                if let Some(peer) = state
                                    .peers
                                    .get(&device_id)
                                    .filter(|peer| peer.epoch == epoch)
                                {
                                    let mut data = peer.state.write();
                                    data.media_reneg_inflight = false;
                                    data.media_reneg_pending = true;
                                }
                                return;
                            }
                            state.log_diag_with(
                                crate::events::DiagLevel::Debug,
                                "media",
                                format!(
                                    "media renegotiation offer to {} (lane set changed{})",
                                    short_peer(&device_id),
                                    if reaped > 0 { ", drains reaped" } else { "" }
                                ),
                                serde_json::json!({
                                    "peer": device_id,
                                    "sdp_bytes": desc.sdp.len(),
                                    "reaped": reaped,
                                }),
                            );
                            if let Some(offer_id) = issue_offer_id(&state, &device_id, epoch) {
                                queue_offer(
                                    &state,
                                    &device_id,
                                    offer_id,
                                    desc.sdp,
                                    OfferKind::Media,
                                );
                                Ok(())
                            } else {
                                Err("peer generation changed".to_string())
                            }
                        }
                        Err(e) => Err(e.to_string()),
                    }
                }
            };
            if let Some(peer) = state
                .peers
                .get(&device_id)
                .filter(|peer| peer.epoch == epoch)
            {
                let mut d = peer.state.write();
                d.media_reneg_inflight = false;
                match outcome {
                    Ok(()) => {
                        d.last_offer_sent_at = Some(Instant::now());
                    }
                    Err(e) => {
                        // Leave the work owed: the flag re-arms the next
                        // tick's attempt instead of losing the lane change.
                        d.media_reneg_pending = true;
                        drop(d);
                        debug!(peer = %device_id, "media renegotiation deferred: {e}");
                    }
                }
            }
        });
    }
}

/// The state-watch tick's backstop for offerer-side reconnects. Events
/// re-offer immediately (a relay reconnect flushes every intent; an inbound
/// announce rebuilds); this re-offers any intent whose backoff has come due
/// and that no event has resolved, while `due_reconnect_intents` expires the
/// ones past the reconnecting grace.
async fn service_reconnect_intents(state: &Arc<NetworkState>) {
    state.prune_discovery(Instant::now());
    // Nothing to do while we have no interface — a re-offer can't bind a
    // socket, and burning the backoff schedule on no-op retries would leave
    // an intent over-backed-off when we return. The offline→online edge
    // flushes every intent at once (see `network_watch::fan_out_restart`).
    if state.is_offline() || state.local_socket_recovery_active() {
        return;
    }
    for device_id in state.due_reconnect_intents() {
        try_reoffer(state, &device_id).await;
    }
    // A peer that arrived just after the last broadcast may have missed
    // it. Coalesce the whole burst on the existing state-watch pass.
    reactive_announce(state, AnnounceTrigger::Flush);
}

/// Re-establish ICE on a *live* peer by renegotiating the SDP — the half
/// `restart_ice()` leaves undone.
///
/// `restart_ice()` rotates our local ICE ufrag/pwd and re-gathers *our*
/// candidates, but on its own it never tells the peer: no fresh offer
/// goes out, so the peer keeps the old credentials, never re-answers, and
/// never sends candidates of its own. The link then sits with our new
/// candidates and zero remote ones and can only recover by a full
/// teardown + rebuild (which lands on TURN). This does the missing half —
/// `restart_ice()` *then* a fresh offer — so both ends re-gather against
/// the new ufrag and reconnect in place, usually within a second or two.
///
/// Glare- and flood-safe:
///   * Only the deterministic *offerer* (lex-lower device id) emits the
///     restart offer, so the two ends can't offer at once. The answerer
///     re-gathers implicitly when the offer lands; meanwhile it nudges the
///     offerer with the (globally rate-limited) reactive announce rather
///     than sending a competing offer.
///   * Single-flighted on `last_offer_sent_at` (`REOFFER_MIN_INTERVAL_MS`)
///     so the network-change watcher, the ICE watchdog, and an inbound
///     announce collapse into one offer per window instead of a storm.
///   * Skipped while a renegotiation is already in flight (ICE
///     `Checking`) — re-issuing `restart_ice()` mid-gather just burns the
///     cycle ("ICE Agent can not be restarted when gathering").
///
/// `force` is set by the network-change watcher: right after the OS swaps
/// the primary interface, ICE still *reads* `Connected` (its
/// consent-freshness timer hasn't fired — that's the whole reason the
/// watcher exists), so we must renegotiate despite the stale "healthy"
/// state. The watchdog / announce callers pass `force = false` and skip a
/// genuinely-connected link.
pub(crate) fn peer_epoch_matches(
    state: &NetworkState,
    device_id: &str,
    expected_epoch: u64,
) -> bool {
    state
        .peers
        .get(device_id)
        .is_some_and(|peer| peer.epoch == expected_epoch)
}

fn issue_offer_id(state: &NetworkState, device_id: &str, expected_epoch: u64) -> Option<String> {
    use rand::Rng;

    let peer = state
        .peers
        .get(device_id)
        .filter(|peer| peer.epoch == expected_epoch)?;
    let id = data_encoding::BASE32_NOPAD
        .encode(&rand::thread_rng().gen::<[u8; 8]>())
        .to_lowercase();
    peer.state.write().pending_offer_id = Some(id.clone());
    Some(id)
}

pub(crate) async fn renegotiate_ice(
    state: &Arc<NetworkState>,
    device_id: &str,
    force: bool,
    trigger: &'static str,
    expected_epoch: Option<u64>,
) {
    // No primary interface → a `restart_ice()` here can't bind a socket
    // and only feeds the `Network is unreachable` gather spam. Hold off;
    // the network-change handler drives a fresh restart fan-out the
    // instant the interface returns.
    if state.is_offline() {
        return;
    }
    // ID-scoped requests (manual/recovery fan-out) remain meaningful even if
    // the peer has not been instantiated yet, so pressure may queue them by
    // id. Generation-scoped callbacks must validate their epoch first below;
    // otherwise stale work could be deferred onto a replacement session.
    if expected_epoch.is_none() && state.local_socket_recovery_active() {
        state.defer_ice_restart(device_id, force);
        return;
    }
    let (session, session_epoch) = {
        let Some(peer) = state.peers.get(device_id) else {
            return;
        };
        if expected_epoch.is_some_and(|expected| peer.epoch != expected) {
            return;
        }
        let epoch = peer.epoch;
        let s = peer.session.lock().clone();
        (s, epoch)
    };
    let Some(session) = session else { return };
    if state.local_socket_recovery_active() {
        state.defer_ice_restart(device_id, force);
        return;
    }

    // Snapshot the ICE state we're firing from — together with `trigger`
    // this is the instrumentation that answers "what kicked a link that
    // was fine?". A restart from `Connected` (consent-freshness still
    // green) attributed to `network-change` points at a spurious
    // primary-IP flip; one from `Disconnected` attributed to
    // `ice-disconnected-watchdog` is a genuine drop. Without the
    // attribution every restart looks the same in the log.
    let ice_before = session.ice_connection_state();

    match session.ice_connection_state() {
        // Leave a connected path alone. Only inbound traffic confirms
        // recovery and settles the tier back to Steady.
        RTCIceConnectionState::Connected | RTCIceConnectionState::Completed if !force => {
            return;
        }
        // A gather/connectivity check is already in flight — don't
        // interrupt it, even on a forced network-change pass.
        RTCIceConnectionState::Checking => {
            if trigger == "socket-recovery" {
                state.defer_ice_restart(device_id, force);
            }
            return;
        }
        _ => {}
    }

    // Single-flight: collapse overlapping triggers into one offer/window.
    let offerer = {
        let Some(peer) = state.peers.get(device_id) else {
            return;
        };
        if peer.epoch != session_epoch {
            return;
        }
        let mut data = peer.state.write();
        let due = data
            .last_offer_sent_at
            .map(|t| {
                Instant::now().duration_since(t) >= Duration::from_millis(REOFFER_MIN_INTERVAL_MS)
            })
            .unwrap_or(true);
        if !due {
            if trigger == "socket-recovery" {
                drop(data);
                state.defer_ice_restart(device_id, force);
            }
            return;
        }
        data.last_offer_sent_at = Some(Instant::now());
        data.tier = ConnectionTier::IceRestart {
            started: Instant::now(),
        };
        data.diag.ice_restarts += 1;
        state.identity.public_id() < device_id
    };

    // One line per *committed* restart (past single-flight), carrying the
    // trigger, the role, whether it was forced, the ICE state it fired
    // from, and the running restart count. This is the primary instrument
    // for the flapping investigation: tail the log and every renegotiation
    // names its cause. A burst of `trigger=network-change` from
    // `ice_before=Connected` on a healthy box is the signature of the
    // network watcher mis-firing on a multi-homed host.
    let restarts = state
        .peers
        .get(device_id)
        .filter(|peer| peer.epoch == session_epoch)
        .map(|peer| peer.state.read().diag.ice_restarts)
        .unwrap_or(0);
    if !peer_epoch_matches(state, device_id, session_epoch) {
        return;
    }
    state.log_diag_with(
        crate::events::DiagLevel::Debug,
        "ice",
        format!(
            "ICE renegotiation for {} — trigger={trigger}, role={}, forced={force}, from={ice_before:?} (#{restarts})",
            short_peer(device_id),
            if offerer { "offerer" } else { "answerer" },
        ),
        serde_json::json!({
            "peer": device_id,
            "trigger": trigger,
            "role": if offerer { "offerer" } else { "answerer" },
            "forced": force,
            "ice_before": format!("{ice_before:?}"),
            "ice_restarts": restarts,
        }),
    );

    if offerer {
        // Re-gather *our* candidates against a fresh ufrag, then offer them.
        // Only the offerer restarts ICE here. If the answerer also called
        // `restart_ice()` it would put its own agent into gathering, and
        // applying this restart offer on its side then fails with "ICE Agent
        // can not be restarted when gathering" — the glare both ends hit when
        // a network change fires `force_ice_restart_all` on each of them at
        // once. The answerer re-gathers implicitly when it applies this offer
        // (the design this function's header already describes).
        if !peer_epoch_matches(state, device_id, session_epoch) {
            return;
        }
        if state.local_socket_recovery_active() {
            state.defer_ice_restart(device_id, force);
            if let Some(peer) = state
                .peers
                .get(device_id)
                .filter(|peer| peer.epoch == session_epoch)
            {
                peer.state.write().last_offer_sent_at = None;
            }
            return;
        }
        if let Err(e) = session.restart_ice().await {
            // Benign when a gather from a previous trigger is still in flight;
            // the offer can still advertise that gather.
            debug!(peer = %device_id, "restart_ice during renegotiate: {e}");
        }
        // create_offer runs INLINE on the single driver task, so an unbounded
        // await here starves every command, timer, and other peer on this
        // network until it returns — the same NanoKVM single-slow-core wedge
        // the *initial* offer path is bounded against (see `ensure_peer_session`
        // and `OFFER_BUILD_TIMEOUT_MS`). A network change fans this out across
        // every peer at once, so a stuck offer must cost this one attempt (the
        // watchdog still verifies it), never the engine. This is the path that
        // froze the bridge's control socket for ~45 s when a USB gadget toggle
        // mis-fired a full network-change fan-out. (restart_ice above is a quick
        // ufrag/pwd flip, not a gather, so it isn't wrapped — and timing it out
        // would cancel it mid-flight, which we don't know to be safe.)
        if !peer_epoch_matches(state, device_id, session_epoch) {
            return;
        }
        if state.local_socket_recovery_active() {
            state.defer_ice_restart(device_id, force);
            if let Some(peer) = state
                .peers
                .get(device_id)
                .filter(|peer| peer.epoch == session_epoch)
            {
                peer.state.write().last_offer_sent_at = None;
            }
            return;
        }
        let built = tokio::time::timeout(
            Duration::from_millis(scheduler::OFFER_BUILD_TIMEOUT_MS),
            session.create_offer(),
        )
        .await;
        match built {
            Ok(Ok(desc)) => {
                if !peer_epoch_matches(state, device_id, session_epoch) {
                    return;
                }
                if state.local_socket_recovery_active() {
                    state.defer_ice_restart(device_id, force);
                    return;
                }
                // The single INFO line for this restart is the `trigger=…`
                // line above; the offer/nudge mechanics ride at DEBUG so a
                // renegotiation is one line in the default stream.
                state.log_diag_with(
                    crate::events::DiagLevel::Debug,
                    "ice",
                    format!(
                        "renegotiating ICE with {} — restart offer",
                        short_peer(device_id)
                    ),
                    serde_json::json!({
                        "peer": device_id,
                        "role": "offerer",
                        "sdp_bytes": desc.sdp.len(),
                    }),
                );
                let Some(offer_id) = issue_offer_id(state, device_id, session_epoch) else {
                    return;
                };
                queue_offer(state, device_id, offer_id, desc.sdp, OfferKind::Restart);
            }
            Ok(Err(e)) => warn!(peer = %device_id, "renegotiate create_offer failed: {e}"),
            Err(_) => warn!(
                peer = %device_id,
                "renegotiate create_offer timed out on the driver — awaiting restart verification"
            ),
        }
    } else {
        if !peer_epoch_matches(state, device_id, session_epoch) {
            return;
        }
        if state.local_socket_recovery_active() {
            state.defer_ice_restart(device_id, force);
            if let Some(peer) = state
                .peers
                .get(device_id)
                .filter(|peer| peer.epoch == session_epoch)
            {
                peer.state.write().last_offer_sent_at = None;
            }
            return;
        }
        // Answerer: avoid glare. Deliberately do NOT restart our own ICE —
        // applying the offerer's restart offer is what re-gathers us, and
        // self-gathering here is exactly what makes that offer bounce off our
        // side with "can not be restarted when gathering". Just nudge the
        // offerer to send the restart offer; the reactive announce is globally
        // rate-limited so this can't add signaling load.
        state.log_diag_with(
            crate::events::DiagLevel::Debug,
            "ice",
            format!(
                "ICE renegotiate with {} — nudging offerer",
                short_peer(device_id)
            ),
            serde_json::json!({ "peer": device_id, "role": "answerer" }),
        );
        maybe_reactive_announce(state);
    }
}

/// Record a signaling-discovered peer as `Sighted` **without** opening a
/// WebRTC session. Inserts a session-less
/// [`PeerConnection`] placeholder (default status `Sighted`) so the peer shows
/// up in [`NetworkState::peer_snapshot`] / `JoinedNetwork::peers()` and emits a
/// one-time [`PeerEvent::Sighted`], but no ICE/DTLS/handshake happens. The
/// placeholder is upgraded to a real session later by [`connect_peer`] or by
/// answering the peer's inbound offer (both go through `ensure_peer_session`,
/// which replaces the placeholder). Idempotent: a re-announce for an
/// already-tracked (or already-connected) peer is a no-op, so `Sighted` fires
/// once per discovery, not once per announce.
fn note_sighted_without_dialing(state: &Arc<NetworkState>, device_id: &str, why: &str) {
    if state.peers.contains_key(device_id) {
        return;
    }
    state.peers.insert(
        device_id.to_string(),
        Arc::new(PeerConnection::new(device_id.to_string(), None)),
    );
    state.emit(MeshEvent::Peer(PeerEvent::Sighted {
        network_id: state.network_id.clone(),
        device_id: device_id.to_string(),
    }));
    state.log_diag_with(
        crate::events::DiagLevel::Info,
        "peer",
        format!(
            "{} sighted on signaling ({why} — not dialing)",
            short_peer(device_id)
        ),
        serde_json::json!({ "peer": device_id, "reason": why }),
    );
    // Recompute the rollup so a network that has only discovered (but not
    // connected) peers reads as `Discovering`, not `Alone`.
    phase::recompute(state);
}

/// Deliberately dial exactly one peer as the offerer — the manual-connect
/// primitive behind [`crate::JoinedNetwork::connect_peer`] and the way a
/// `Silent` network ever opens a connection. Always initiates as the offerer
/// (rather than the lex-order role the announce path would pick) so the local
/// side sends the offer and a Silent peer — which never auto-dials — is reached
/// and answers via its (ungated) inbound-offer path. Idempotent: a no-op when a
/// live session already exists; otherwise `ensure_peer_session` builds the
/// session, upgrading any discovery-only `Sighted` placeholder in place.
async fn connect_peer(
    state: &Arc<NetworkState>,
    device_id: &str,
    sticky: bool,
    reply: Option<tokio::sync::oneshot::Sender<Result<()>>>,
) {
    if sticky {
        state.add_sticky(device_id);
    }
    if let Some(reply) = reply {
        // Already carrying app traffic? Resolve now — the waiter contract
        // is "the link is ACTIVE", not "a fresh dial happened".
        let already_active = state
            .peers
            .get(device_id)
            .map(|p| matches!(p.state.read().status, PeerStatus::Active))
            .unwrap_or(false);
        if already_active {
            let _ = reply.send(Ok(()));
        } else {
            state.register_connect_waiter(device_id, reply);
        }
    }
    state.allow_reconnect_now(device_id);
    if state.local_socket_recovery_active() || state.peer_is_closing(device_id) {
        // Preserve deliberate dials across the pause. Sticky support dials
        // remain pending indefinitely; ordinary connects retain the existing
        // reconnect grace rather than creating an unbounded retry source.
        state.record_reconnect_intent(device_id, sticky);
        return;
    }
    ensure_peer_session(state, device_id.to_string(), Role::Offerer).await;
    // Nudge presence so the relays are warm and the remote sees us promptly;
    // globally rate-limited, so this can't add signaling load.
    maybe_reactive_announce(state);
}

async fn ensure_peer_session(state: &Arc<NetworkState>, device_id: String, role: Role) {
    if state.is_offline()
        || state.local_socket_recovery_active()
        || state.peer_is_closing(&device_id)
    {
        return;
    }
    if role == Role::Offerer && state.unanswered_connect_delayed(&device_id, Instant::now()) {
        return;
    }
    // An existing transport is already handling this peer. A discovery
    // entry can be upgraded when we dial it or receive its offer.
    if state
        .peers
        .get(&device_id)
        .is_some_and(|p| p.session.lock().is_some())
    {
        return;
    }
    // Per-peer negotiation stage, same reasoning as the webrtc.rs stage logs:
    // one line per peer per attempt is fine when connects are rare and a flood
    // when they aren't. Restored by `MYOWNMESH_LOG_EXTRA=myownmesh_core=debug`.
    debug!(peer = %short_peer(&device_id), ?role, "ensure_peer_session: opening transport session");
    let cfg = state.config.read().clone();
    let (session, mut rx) = match state
        .transport
        .open_peer(role, &cfg.stun_servers, &cfg.turn_servers)
        .await
    {
        Ok(p) => p,
        Err(e) => {
            state.log_diag_with(
                crate::events::DiagLevel::Error,
                "transport",
                format!("open_peer failed for {}: {e}", short_peer(&device_id)),
                serde_json::json!({ "peer": device_id, "error": e.to_string() }),
            );
            warn!(peer = %device_id, "open_peer failed: {e}");
            return;
        }
    };
    // Pressure or teardown may have started while `open_peer` was awaiting.
    // Close this not-yet-published session instead of letting it become an
    // overlapping socket generation.
    if state.local_socket_recovery_active() || state.peer_is_closing(&device_id) {
        let mut close_task = tokio::spawn(async move { session.close().await });
        let _ = tokio::time::timeout(
            Duration::from_millis(scheduler::PEER_CLOSE_TIMEOUT_MS),
            &mut close_task,
        )
        .await;
        return;
    }
    let session = Arc::new(session);
    let peer = Arc::new(PeerConnection::new(
        device_id.clone(),
        Some(session.clone()),
    ));
    // Start the connect-timeout clock the moment the session exists: if the
    // data channel hasn't opened within DATA_CHANNEL_OPEN_TIMEOUT_MS of
    // now, the attempt is reclaimed and rebuilt (see
    // `ice_watchdog::poll_all`).
    let previous = state.peers.insert(device_id.clone(), peer.clone());
    {
        let mut data = peer.state.write();
        data.session_started_at = Some(Instant::now());
        state.traffic.record_start();
        if let Some(previous) = &previous {
            // ICE can arrive between discovery and SDP. Its username
            // fragment will be checked when the offer is applied.
            previous.retired.cancel();
            let mut discovered = previous.state.write();
            data.pending_remote_candidates =
                std::mem::take(&mut discovered.pending_remote_candidates);
            data.diag.remote_candidates = std::mem::take(&mut discovered.diag.remote_candidates);
        }
    }
    if previous.is_none() {
        state.emit(MeshEvent::Peer(PeerEvent::Sighted {
            network_id: state.network_id.clone(),
            device_id: device_id.clone(),
        }));
    }
    state.log_diag_with(
        crate::events::DiagLevel::Info,
        "peer",
        format!("{} connecting (we are {role:?})", short_peer(&device_id)),
        serde_json::json!({ "peer": device_id, "role": format!("{role:?}") }),
    );

    // For offerer, kick off SDP exchange immediately. The offer build is
    // bounded: it runs INLINE on the driver task, so if it never returned,
    // every command, timer, and other peer on this network would die with it
    // — exactly the wedge observed on the NanoKVM's single slow core, where
    // the daemon sat with one worker spinning and the driver parked here
    // forever while the control socket timed out op after op. A stuck offer
    // now costs this one attempt (the watchdog rebuilds it), not the engine.
    debug!(peer = %short_peer(&device_id), "ensure_peer_session: building offer");
    if role == Role::Offerer {
        if state.local_socket_recovery_active() {
            drop_peer_if_epoch(state, &device_id, peer.epoch, DropReason::IceFailed).await;
            return;
        }
        let built = tokio::time::timeout(
            Duration::from_millis(scheduler::OFFER_BUILD_TIMEOUT_MS),
            session.create_offer(),
        )
        .await;
        match built {
            Ok(Ok(desc)) => {
                if !peer_epoch_matches(state, &device_id, peer.epoch) {
                    return;
                }
                if state.local_socket_recovery_active() {
                    drop_peer_if_epoch(state, &device_id, peer.epoch, DropReason::IceFailed).await;
                    return;
                }
                state.log_diag_with(
                    crate::events::DiagLevel::Debug,
                    "signaling",
                    format!("offer sent to {}", short_peer(&device_id)),
                    serde_json::json!({ "peer": device_id, "sdp_bytes": desc.sdp.len() }),
                );
                let Some(offer_id) = issue_offer_id(state, &device_id, peer.epoch) else {
                    return;
                };
                let kind = if state.has_reconnect_intent(&device_id)
                    || state.retrying_known_peer(&device_id)
                {
                    OfferKind::Recovery
                } else {
                    OfferKind::Initial
                };
                queue_offer(state, &device_id, offer_id, desc.sdp, kind);
                if let Some(p) = state.peers.get(&device_id) {
                    p.state.write().last_offer_sent_at = Some(Instant::now());
                }
            }
            Ok(Err(e)) => {
                state.log_diag_with(
                    crate::events::DiagLevel::Error,
                    "signaling",
                    format!("create_offer failed for {}: {e}", short_peer(&device_id)),
                    serde_json::json!({ "peer": device_id, "error": e.to_string() }),
                );
                warn!(peer = %device_id, "create_offer failed: {e}");
            }
            Err(_) => {
                state.log_diag_with(
                    crate::events::DiagLevel::Error,
                    "signaling",
                    format!(
                        "create_offer for {} did not complete within {} ms — abandoning this attempt (the connect watchdog will rebuild it)",
                        short_peer(&device_id),
                        scheduler::OFFER_BUILD_TIMEOUT_MS
                    ),
                    serde_json::json!({ "peer": device_id }),
                );
                warn!(peer = %device_id, "create_offer timed out — engine driver kept alive");
            }
        }
    }

    // Per-peer transport-event pump. Forwards every event into
    // the main driver via the command queue so all per-peer state
    // mutation happens serially. Each event is stamped with this
    // session's epoch so the driver can drop events from a torn-down
    // session that's still draining (see `handle_transport_event`).
    let driver_tx = state.cmd_tx.clone();
    let peer_id_for_pump = device_id.clone();
    let session_epoch = peer.epoch;
    tokio::spawn(peer.retired.clone().run_until_cancelled_owned(async move {
        while let Some(ev) = rx.recv().await {
            if driver_tx
                .send(NetworkCmd::TransportEvent {
                    device_id: peer_id_for_pump.clone(),
                    epoch: session_epoch,
                    event: ev,
                })
                .is_err()
            {
                break;
            }
        }
    }));
}

async fn apply_remote_sdp(
    state: &Arc<NetworkState>,
    device_id: &str,
    sdp_type: RTCSdpType,
    sdp: String,
) {
    let remote_ufrags = crate::transport::webrtc::sdp_ice_ufrags(&sdp);
    let session = {
        let peer = state.peers.get(device_id);
        peer.and_then(|p| p.session.lock().clone().map(|session| (session, p.epoch)))
    };
    let Some((session, session_epoch)) = session else {
        state.log_diag_with(
            crate::events::DiagLevel::Warn,
            "signaling",
            format!(
                "remote {sdp_type:?} for {} ignored — no session",
                short_peer(device_id)
            ),
            serde_json::json!({ "peer": device_id, "sdp_type": format!("{sdp_type:?}") }),
        );
        // A late Answer that lost its session: drive a fresh offer instead
        // of waiting out the next announce-driven re-offer.
        if sdp_type == RTCSdpType::Answer {
            reoffer_after_failed_answer(state, device_id).await;
        }
        return;
    };
    // A stale Answer — one that arrives when we're not holding a local offer
    // (a duplicate from relay redundancy, or the answer to an offer we've since
    // superseded by a restart/rebuild) — can't be applied: webrtc-rs rejects it
    // ("invalid proposed signaling state transition from stable") and the failed
    // apply wedges the PC. Drop it and let a throttled re-offer re-open
    // negotiation cleanly instead of logging an error and churning.
    if sdp_type == RTCSdpType::Answer && !session.awaiting_answer() {
        state.log_diag_with(
            crate::events::DiagLevel::Debug,
            "signaling",
            format!(
                "stale answer from {} ignored — not awaiting one",
                short_peer(device_id)
            ),
            serde_json::json!({ "peer": device_id, "reason": "not_awaiting_answer" }),
        );
        reoffer_after_failed_answer(state, device_id).await;
        return;
    }
    let desc = match sdp_type {
        RTCSdpType::Offer => RTCSessionDescription::offer(sdp).ok(),
        RTCSdpType::Answer => RTCSessionDescription::answer(sdp).ok(),
        _ => None,
    };
    if let Some(desc) = desc {
        if let Err(e) = session.set_remote_description(desc).await {
            state.log_diag_with(
                crate::events::DiagLevel::Error,
                "signaling",
                format!(
                    "set_remote_description({sdp_type:?}) failed for {}: {e}",
                    short_peer(device_id)
                ),
                serde_json::json!({
                    "peer": device_id,
                    "sdp_type": format!("{sdp_type:?}"),
                    "error": e.to_string(),
                }),
            );
            warn!(peer = %device_id, "set_remote_description failed: {e}");
            // The common failure here is an Answer arriving when our
            // signaling state has already raced back to `stable` (no
            // pending local offer) — "invalid proposed signaling state
            // transition from stable". A fresh offer re-opens the
            // negotiation cleanly rather than leaving the link wedged
            // until the next announce.
            if sdp_type == RTCSdpType::Answer {
                reoffer_after_failed_answer(state, device_id).await;
            }
        } else {
            if !peer_epoch_matches(state, device_id, session_epoch) {
                return;
            }
            // Drain any ICE candidates that arrived ahead of the
            // SDP. The lock comes off before any await — we pull
            // the pending vec out, then apply each candidate
            // outside the guard so the per-peer state lock isn't
            // held across the webrtc-rs add_ice_candidate await.
            let pending = if let Some(peer) = state.peers.get(device_id) {
                let mut data = peer.state.write();
                data.remote_description_set = true;
                state.note_negotiation_progress(device_id);
                std::mem::take(&mut data.pending_remote_candidates)
            } else {
                Vec::new()
            };
            let (pending, stale): (Vec<_>, Vec<_>) = pending.into_iter().partition(|candidate| {
                crate::transport::webrtc::candidate_matches_ufrags(candidate, &remote_ufrags)
            });
            if !pending.is_empty() || !stale.is_empty() {
                state.log_diag_with(
                    crate::events::DiagLevel::Debug,
                    "ice",
                    format!(
                        "applying {} queued remote candidate(s) for {}; {} stale ignored",
                        pending.len(),
                        short_peer(device_id),
                        stale.len()
                    ),
                    serde_json::json!({
                        "peer": device_id,
                        "count": pending.len(),
                        "stale_count": stale.len(),
                        "active_ufrags": remote_ufrags,
                    }),
                );
                for cand in pending {
                    if !peer_epoch_matches(state, device_id, session_epoch) {
                        return;
                    }
                    if let Err(e) = session.add_ice_candidate(cand).await {
                        warn!(peer = %device_id, "queued add_ice_candidate failed: {e}");
                    }
                }
            }
        }
    } else {
        state.log_diag_with(
            crate::events::DiagLevel::Error,
            "signaling",
            format!(
                "remote SDP from {} unparseable as {sdp_type:?}",
                short_peer(device_id)
            ),
            serde_json::json!({ "peer": device_id, "sdp_type": format!("{sdp_type:?}") }),
        );
    }
}

/// An inbound Answer that can't be applied — it arrived after we tore the
/// session down ("no session"), or it raced our signaling state back to
/// `stable` ("invalid proposed signaling state transition from stable") —
/// means our last offer never completed the handshake. Discarding it and
/// waiting for the announce-driven "stuck at Sighted" re-offer costs a full
/// ~15-30 s lap; on a flapping wake that stacks into the multi-lap loop the
/// logs showed. Instead we drive a fresh offer right now: rebuild the
/// session if it's gone, otherwise re-offer in place. Only the offerer
/// sends offers (an Answer is addressed to us as the offerer, but we guard
/// on the same id comparison the rest of the engine uses), it's held off
/// while offline, and it's throttled by `last_offer_sent_at` so a burst of
/// stale answers collapses to a single offer.
async fn reoffer_after_failed_answer(state: &Arc<NetworkState>, device_id: &str) {
    if (state.identity.public_id() >= device_id && !state.is_sticky(device_id))
        || state.is_offline()
        || state.local_socket_recovery_active()
        || state.peer_is_closing(device_id)
    {
        return;
    }
    // Resolve the throttle + session under the peer lock, then act
    // outside it (the create_offer / open_peer awaits must not hold it).
    let session = match state.peers.get(device_id) {
        None => None,
        Some(peer) => {
            let due = {
                let mut data = peer.state.write();
                let due = data
                    .last_offer_sent_at
                    .map(|t| {
                        Instant::now().duration_since(t)
                            >= Duration::from_millis(REOFFER_MIN_INTERVAL_MS)
                    })
                    .unwrap_or(true);
                if due {
                    data.last_offer_sent_at = Some(Instant::now());
                }
                due
            };
            if !due {
                return;
            }
            peer.session
                .lock()
                .clone()
                .map(|session| (session, peer.epoch))
        }
    };
    if state.local_socket_recovery_active() {
        if let Some((_, epoch)) = session.as_ref() {
            if let Some(peer) = state
                .peers
                .get(device_id)
                .filter(|peer| peer.epoch == *epoch)
            {
                peer.state.write().last_offer_sent_at = None;
            }
        }
        return;
    }
    match session {
        Some((session, epoch)) => match session.create_offer().await {
            Ok(desc) => {
                if !peer_epoch_matches(state, device_id, epoch) {
                    return;
                }
                if state.local_socket_recovery_active() {
                    if let Some(peer) = state
                        .peers
                        .get(device_id)
                        .filter(|peer| peer.epoch == epoch)
                    {
                        peer.state.write().last_offer_sent_at = None;
                    }
                    return;
                }
                state.log_diag_with(
                    crate::events::DiagLevel::Debug,
                    "signaling",
                    format!(
                        "re-offer to {} (answer could not be applied)",
                        short_peer(device_id)
                    ),
                    serde_json::json!({
                        "peer": device_id,
                        "sdp_bytes": desc.sdp.len(),
                        "reason": "failed-answer",
                    }),
                );
                let Some(offer_id) = issue_offer_id(state, device_id, epoch) else {
                    return;
                };
                queue_offer(state, device_id, offer_id, desc.sdp, OfferKind::Recovery);
            }
            Err(e) => warn!(peer = %device_id, "re-offer create_offer failed: {e}"),
        },
        // Peer gone (or session-less) — rebuild as offerer; that path
        // sends a fresh offer as part of setup.
        None => ensure_peer_session(state, device_id.to_string(), Role::Offerer).await,
    }
}

async fn handle_transport_event(
    state: &Arc<NetworkState>,
    device_id: String,
    epoch: u64,
    event: TransportEvent,
) {
    // Drop events from a stale session. When a peer is rebuilt (drop +
    // re-open for the same device id), the old session's event pump keeps
    // draining for a moment; its trailing `DataChannelClosed` would
    // otherwise call `drop_peer` on the *replacement* session and force an
    // immediate, needless rebuild — the duplicate "data channel closed"
    // lines and the spurious post-HeartbeatTimeout `IceFailed` seen in the
    // field. If the peer is gone entirely, there's nothing to act on
    // either. Either way, ignore the event (TRACE so the drop is still
    // greppable when chasing a transport bug).
    match state.peers.get(&device_id) {
        Some(peer) if peer.epoch == epoch => {
            // SRTP media bypasses handle_inbound_frame, but it is still proof
            // this transport is carrying inbound traffic. Without this touch,
            // a video-only peer looks silent between data-channel messages and
            // an announce/wake probe can tear down a healthy running stream.
            // Keep the epoch guard and admission boundary: old-session or
            // pre-authentication media must never keep a replacement alive.
            if matches!(
                &event,
                TransportEvent::VideoSample(_)
                    | TransportEvent::AudioSample(_)
                    | TransportEvent::VideoDiscontinuity { .. }
            ) {
                let mut data = peer.state.write();
                if !data.is_admitted() {
                    return;
                }
                data.last_recv_at = Some(Instant::now());
            }
        }
        _ => {
            trace!(peer = %device_id, epoch, "ignoring transport event from stale/absent session");
            return;
        }
    }
    match event {
        TransportEvent::RenegotiationNeeded => {
            // A lane opened/closed. Don't offer inline — a burst of lane
            // changes (a screen share starting video + audio together)
            // must collapse into one offer, and glare with the remote's
            // own changes is least likely on the paced tick.
            if let Some(peer) = state.peers.get(&device_id) {
                peer.state.write().media_reneg_pending = true;
            }
        }
        TransportEvent::LocalIceCandidate(Some(mut cand)) => {
            // Classify before moving `cand` into the signaling
            // message so the no-TURN diagnostic
            // (`ice_watchdog::maybe_emit_no_turn_diag`) has accurate
            // host/srflx/relay counts to report.
            let kind = crate::transport::classify_candidate_sdp(&cand.candidate);
            if let Some(peer) = state
                .peers
                .get(&device_id)
                .filter(|peer| peer.epoch == epoch)
            {
                // The driver drains candidate events after applying the
                // local description, including gathers started by restart_ice.
                if let Some(session) = peer.session.lock().as_ref() {
                    session.tag_local_candidate(&mut cand);
                }
                peer.state.write().record_local_candidate(kind);
            } else {
                return;
            }
            // Debug-level: candidates are noisy (one per
            // host/srflx/relay), so the per-candidate detail lands
            // here and gets summarised when ICE eventually settles.
            // Surfacing them at info would drown out the higher-level
            // state transitions the user actually cares about.
            state.log_diag_with(
                crate::events::DiagLevel::Debug,
                "ice",
                format!(
                    "local {kind:?} candidate → {}: {}",
                    short_peer(&device_id),
                    cand.candidate
                ),
                serde_json::json!({ "peer": device_id, "kind": format!("{kind:?}") }),
            );
            let _ = state.signaling_tx.send(SignalingOutbound::Candidate {
                device_id: device_id.clone(),
                candidate: cand,
            });
        }
        TransportEvent::LocalIceCandidate(None) => {
            // Completion is handled from IceGatheringStateChanged(Complete),
            // which supplies a generation boundary and is idempotent. This
            // legacy sentinel can be duplicated by transports.
        }
        TransportEvent::IceGatheringStateChanged(RTCIceGathererState::Gathering) => {
            if let Some(peer) = state.peers.get(&device_id) {
                peer.state.write().begin_local_gather();
            }
        }
        TransportEvent::IceGatheringStateChanged(RTCIceGathererState::Complete) => {
            let completed = state
                .peers
                .get(&device_id)
                .and_then(|peer| peer.state.write().finish_local_gather());
            let Some(stats) = completed else {
                return;
            };
            state.log_diag_with(
                crate::events::DiagLevel::Debug,
                "ice",
                format!(
                    "local gathering complete for {} — {} host · {} srflx · {} relay",
                    short_peer(&device_id),
                    stats.host,
                    stats.server_reflexive,
                    stats.relay,
                ),
                serde_json::json!({
                    "peer": device_id,
                    "host": stats.host,
                    "srflx": stats.server_reflexive,
                    "relay": stats.relay,
                    "total": stats.total(),
                }),
            );
            if stats.total() == 0 {
                ice_watchdog::on_empty_local_gather(state, &device_id, epoch).await;
            }
        }
        TransportEvent::IceGatheringStateChanged(RTCIceGathererState::New) => {
            // New is the idle state before a generation; Gathering performs
            // the reset so duplicate New callbacks cannot erase candidates.
        }
        TransportEvent::IceGatheringStateChanged(
            RTCIceGathererState::Closed | RTCIceGathererState::Unspecified,
        ) => {}
        TransportEvent::IceConnectionStateChanged(ice_state) => {
            // Every ICE state lands in the log — these are the
            // single biggest signal of whether NAT traversal is
            // working. "checking → connected" is the happy path;
            // "checking → disconnected → failed" is the no-TURN
            // signature; "new" never advancing means the signaling
            // layer never delivered candidates.
            state.log_diag_with(
                crate::events::DiagLevel::Debug,
                "ice",
                format!("ICE → {ice_state:?} for {}", short_peer(&device_id)),
                serde_json::json!({ "peer": device_id, "state": format!("{ice_state:?}") }),
            );
            handle_ice_state_change(state, &device_id, epoch, ice_state).await;
        }
        TransportEvent::PeerConnectionStateChanged(pc_state) => {
            // Peer connection state is the higher-level view of the
            // same NAT traversal — useful when ICE reports Connected
            // but PC sticks at Connecting (DTLS handshake issue)
            // or vice versa.
            state.log_diag_with(
                crate::events::DiagLevel::Debug,
                "transport",
                format!("PC → {pc_state:?} for {}", short_peer(&device_id)),
                serde_json::json!({ "peer": device_id, "state": format!("{pc_state:?}") }),
            );
            handle_pc_state_change(state, &device_id, epoch, pc_state).await;
        }
        TransportEvent::DataChannelOpen => {
            // The reliable "transport is up" milestone — record it so the
            // connect-timeout watchdog knows this session made it, and stops
            // counting it as a connecting peer that might need rebuilding.
            let recovering = state.has_reconnect_intent(&device_id);
            if let Some(peer) = state.peers.get(&device_id) {
                if peer.epoch != epoch {
                    return;
                }
                let mut data = peer.state.write();
                if !data.data_channel_open {
                    data.data_channel_open = true;
                    if let Some(start) = data.session_started_at {
                        state.traffic.record_open(
                            start.elapsed().as_millis() as u64,
                            data.selected_pair,
                            recovering,
                        );
                    }
                }
            }
            // The link is back — retire any reconnect intent we were driving
            // for this peer so the tick stops re-offering it.
            state.clear_reconnect_intent(&device_id);
            state.clear_deferred_ice_restart(&device_id);
            state.log_diag_with(
                crate::events::DiagLevel::Debug,
                "transport",
                format!(
                    "data channel open with {} — starting handshake",
                    short_peer(&device_id)
                ),
                serde_json::json!({ "peer": device_id }),
            );
            handshake::initiate(state, &device_id).await;
        }
        TransportEvent::DataChannelClosed => {
            // A channel that closes right after we hand an evicted peer its
            // deny-with-proof is that device standing down, not an ICE failure.
            // Label it `Denied` so the diag reads truthfully (an evicted peer
            // dropping as "IceFailed" is exactly what made this loop hard to
            // read) and so it lands in the non-recoverable bucket — no redial.
            let reason = if governance::log_evicted(state, &device_id) {
                DropReason::Denied
            } else {
                DropReason::IceFailed
            };
            state.log_diag_with(
                crate::events::DiagLevel::Warn,
                "transport",
                format!(
                    "data channel closed with {} — dropping peer",
                    short_peer(&device_id)
                ),
                serde_json::json!({ "peer": device_id, "reason": format!("{reason:?}") }),
            );
            drop_peer_if_epoch(state, &device_id, epoch, reason).await;
        }
        TransportEvent::Message(bytes) => {
            handle_transport_frame(state, &device_id, epoch, bytes).await;
        }
        TransportEvent::VideoSample(sample) => {
            state.dispatch_video_cooperative(&device_id, sample).await;
        }
        TransportEvent::VideoDiscontinuity {
            lane,
            rtp_timestamp,
            sequence,
            diagnostic,
        } => {
            debug!(target: "myownmesh_core::video_recovery",
                network = %state.network_id, peer = %device_id,
                lane, rtp_timestamp, sequence,
                reason = diagnostic.reason,
                pending_samples = diagnostic.pending_samples,
                pending_frames = diagnostic.pending_frames,
                pending_packets = diagnostic.pending_packets,
                blocked_ms = diagnostic.blocked_ms,
                engine_event_age_ms = diagnostic.observed_at.elapsed().as_millis() as u64,
                "RTP video recovery abandoned a sample");
            state.dispatch_video_discontinuity(&device_id, lane, rtp_timestamp, sequence);
            tokio::task::yield_now().await;
        }
        TransportEvent::AudioSample(sample) => {
            state.dispatch_audio(&device_id, sample);
        }
    }
}

async fn handle_ice_state_change(
    state: &Arc<NetworkState>,
    device_id: &str,
    epoch: u64,
    ice: RTCIceConnectionState,
) {
    // Instrumentation: a breadcrumb on every ICE transition so the log
    // carries the full state trail per peer, not just the headline
    // "connected"/"stuck" lines. `Disconnected` is the one that was
    // invisible before and matters most — it's a consent-freshness drop on
    // a previously-live link (the trigger the disconnected-watchdog then
    // acts on), so it's logged at INFO. `Failed` is left at DEBUG here
    // because `ice_watchdog::on_failed` already emits a WARN for it — no
    // need for two lines on the same event. The other churn states stay at
    // DEBUG to keep the stream readable.
    let level = match ice {
        RTCIceConnectionState::Disconnected => crate::events::DiagLevel::Info,
        _ => crate::events::DiagLevel::Debug,
    };
    state.log_diag_with(
        level,
        "ice",
        format!("{} ICE → {ice:?}", short_peer(device_id)),
        serde_json::json!({ "peer": device_id, "ice_state": format!("{ice:?}") }),
    );

    // Resolve the state transition under the lock, return what the
    // caller should do, then drop the lock before any await.
    let mut confirm_ping = false;
    let escalate_failed = {
        let Some(peer) = state.peers.get(device_id) else {
            return;
        };
        if peer.epoch != epoch {
            return;
        }
        let mut data = peer.state.write();
        data.diag.ice_transitions += 1;
        // ICE state never tears a peer down — it only clears or schedules
        // the in-place restart. Teardown is the data channel's job: a
        // connecting peer whose channel never opens hits the
        // data-channel-open timeout; an open peer that goes silent is
        // reclaimed by the heartbeat; a real close fires DataChannelClosed.
        // We trust webrtc-rs's ICE state here only to *drive recovery*,
        // never to decide a link is dead — it has been observed reporting
        // Failed/Disconnected on links carrying traffic and Connected on
        // links whose channel never came up.
        match ice {
            RTCIceConnectionState::Connected | RTCIceConnectionState::Completed => {
                // ICE reaching Connected is NOT proof the link carries
                // traffic — webrtc-rs reports Connected on dead TURN paths
                // (a network handoff left three peers "Connected" with zero
                // frames for 90 s). So a peer recovering from a restart does
                // not go Steady here; it stays in the restart tier with the
                // clock re-stamped to now, and we fire one confirm-ping.
                // Only actual inbound traffic — the pong, or any app frame —
                // promotes it to Steady (see `handle_inbound_frame`); if
                // none arrives within the grace, the restart-verify watchdog
                // rebuilds it. Initial connects (tier already Steady) are
                // untouched — they confirm via the handshake.
                if matches!(
                    data.tier,
                    ConnectionTier::IceWatchdog { .. }
                        | ConnectionTier::IceRestart { .. }
                        | ConnectionTier::WakeProbe
                ) {
                    data.tier = ConnectionTier::IceRestart {
                        started: Instant::now(),
                    };
                    confirm_ping = true;
                }
                false
            }
            RTCIceConnectionState::Disconnected => {
                data.note_ice_disconnected(Instant::now());
                false
            }
            RTCIceConnectionState::Failed => {
                // webrtc-rs fires `Failed` even while a nominated candidate
                // pair is succeeding and the path is delivering frames — seen
                // in the field as "ICE failed: a pair is nominated and
                // succeeded — the path is up". Acting on that lie tears down a
                // working link: the renegotiate disrupts it, then the
                // restart-verify watchdog can't confirm traffic and rebuilds.
                // Trust inbound traffic over the ICE state — only escalate when
                // the path isn't actually carrying anything. The existing
                // watchdog rechecks Failed if that evidence goes stale.
                ice_watchdog::restart_due(&data, ice, Instant::now())
            }
            _ => false,
        }
    };
    if escalate_failed {
        // Dump the full connectivity-check snapshot *before* the ladder
        // tears the session down — this is the "why did it fail"
        // record: every candidate pair, every STUN check counter, and a
        // plain-language diagnosis the user can act on.
        log_ice_check_snapshot(state, device_id, "ICE failed", true).await;
        ice_watchdog::on_failed(state, device_id, epoch).await;
    }
    if confirm_ping {
        // Probe the restarted path with traffic right now instead of
        // waiting up to a heartbeat interval: a live path pongs within an
        // RTT and gets promoted to Steady; a dead one stays unconfirmed for
        // the restart-verify watchdog to rebuild.
        heartbeat::send_ping(state, device_id).await;
    }
    // Once ICE settles, ask the agent which candidate pair it
    // actually chose so the GUI can paint the link type from real
    // data instead of guessing from gathered-candidate counts. We
    // also clear it on Disconnected/Failed/Closed so a stale
    // selection doesn't claim "LAN" while the connection is dead.
    match ice {
        RTCIceConnectionState::Connected | RTCIceConnectionState::Completed => {
            record_selected_pair(state, device_id).await;
        }
        RTCIceConnectionState::Disconnected => {
            // A drop on a previously-checking/active pair: log a concise
            // breadcrumb of the check counters so a flap leaves a trail
            // (was the path ever two-way?) before we clear the pair.
            log_ice_check_snapshot(state, device_id, "ICE disconnected", false).await;
            if let Some(peer) = state.peers.get(device_id) {
                peer.state.write().selected_pair = None;
            }
        }
        RTCIceConnectionState::Failed | RTCIceConnectionState::Closed => {
            if let Some(peer) = state.peers.get(device_id) {
                peer.state.write().selected_pair = None;
            }
        }
        _ => {}
    }
}

/// Ask the peer's ICE agent for its nominated candidate pair and
/// stash it on the peer state. Quiet on `None` — the agent is
/// allowed not to know yet (renegotiation in flight, agent torn
/// down, etc.) and the next state change or the ICE poll will
/// re-query.
pub(crate) async fn record_selected_pair(state: &Arc<NetworkState>, device_id: &str) {
    // Same DashMap-Ref + MutexGuard scoping pattern as the watchdog:
    // pull the cloned `Arc<PeerSession>` into a named local before
    // the inner block returns so the guard drops before the `Ref`
    // does. Without the named binding Rust 2021's trailing-
    // expression scoping keeps the guard alive across the outer
    // borrow check.
    let session = {
        let Some(peer) = state.peers.get(device_id) else {
            return;
        };
        let session = peer.session.lock().clone();
        session
    };
    let Some(session) = session else { return };
    // Bounded: reading the selected pair contends with the ICE agent's own
    // lock, so on a single slow core mid-gather it can park the driver. This
    // is a GUI/diagnostic read that drives no recovery, so skip it this pass
    // rather than freeze command + signaling handling (see
    // `scheduler::ICE_INTROSPECT_TIMEOUT_MS`).
    let pair = match tokio::time::timeout(
        Duration::from_millis(scheduler::ICE_INTROSPECT_TIMEOUT_MS),
        session.selected_candidate_pair(),
    )
    .await
    {
        Ok(pair) => pair,
        Err(_) => {
            debug!(peer = %device_id, "selected_candidate_pair introspection timed out — skipping this tick");
            return;
        }
    };
    let Some(pair) = pair else { return };
    if let Some(peer) = state.peers.get(device_id) {
        peer.state.write().selected_pair = Some(pair);
    }
    // Summarize the chosen path as a transport word so a glance tells you
    // whether you're going direct or through STUN/TURN — the detail keeps
    // the raw candidate types for the GUI / DEBUG.
    let local = format!("{:?}", pair.local);
    let remote = format!("{:?}", pair.remote);
    let transport = if local.contains("Relay") || remote.contains("Relay") {
        "relayed (TURN)"
    } else if local.contains("Srflx")
        || local.contains("Prflx")
        || remote.contains("Srflx")
        || remote.contains("Prflx")
    {
        "reflexive (STUN)"
    } else {
        "direct"
    };
    state.log_diag_with(
        crate::events::DiagLevel::Info,
        "ice",
        format!("{} connected · {transport}", short_peer(device_id)),
        serde_json::json!({
            "peer": device_id,
            "local": local,
            "remote": remote,
            "transport": transport,
        }),
    );
}

/// Pull a live ICE connectivity-check snapshot for `device_id` and log
/// it. This is the core instrument for diagnosing why a peer won't
/// connect: it surfaces every candidate pair the agent formed and,
/// crucially, whether our STUN checks are getting responses — the
/// difference between "signaling never delivered candidates" and "the
/// network is silently dropping our UDP". `full` controls verbosity: a
/// terminal event (ICE failed) dumps every pair plus a plain-language
/// diagnosis at WARN; a periodic progress tick logs a single aggregate
/// line at INFO so it can be watched live without flooding the log.
///
/// The webrtc-rs sibling crates are silenced to ERROR in the default
/// log filter (see `myownmesh/src/main.rs`), so these counters would
/// otherwise be invisible. This lifts the load-bearing ones into our
/// own diag stream where the user — and the GUI Activity tab — see them
/// by default, no `MYOWNMESH_LOG` override required.
pub(crate) async fn log_ice_check_snapshot(
    state: &Arc<NetworkState>,
    device_id: &str,
    context: &str,
    full: bool,
) {
    // Same Ref + MutexGuard scoping dance as record_selected_pair:
    // clone the session out, drop every guard, then await.
    let session = {
        let Some(peer) = state.peers.get(device_id) else {
            return;
        };
        let session = peer.session.lock().clone();
        session
    };
    let Some(session) = session else { return };
    // Bounded for the same reason as `record_selected_pair`: the snapshot walks
    // the agent's candidate pairs under its lock, which a mid-gather agent on a
    // single slow core can hold long enough to wedge the driver. Diagnostic
    // only, so a timed-out pass just drops one log line (see
    // `scheduler::ICE_INTROSPECT_TIMEOUT_MS`).
    let snap = match tokio::time::timeout(
        Duration::from_millis(scheduler::ICE_INTROSPECT_TIMEOUT_MS),
        session.ice_check_snapshot(),
    )
    .await
    {
        Ok(snap) => snap,
        Err(_) => {
            debug!(peer = %device_id, "ice_check_snapshot introspection timed out — skipping this tick");
            return;
        }
    };
    if snap.is_empty() {
        return;
    }
    let detail = serde_json::json!({
        "peer": device_id,
        "context": context,
        "snapshot": snap,
    });
    if full {
        // Concise one-liner at WARN — counts plus the plain-language
        // diagnosis (e.g. "no remote candidates arrived"). This is the part
        // worth seeing on the default stream; the per-candidate / per-pair
        // dump below is deep instrumentation kept behind debug.
        let header = format!(
            "ICE check for {} ({context}): {} local · {} remote · {} pairs · {} succeeded — {}",
            short_peer(device_id),
            snap.local_candidates.len(),
            snap.remote_candidates.len(),
            snap.pairs.len(),
            snap.succeeded_pairs(),
            snap.diagnosis(),
        );
        state.log_diag_with(
            crate::events::DiagLevel::Warn,
            "ice",
            header,
            detail.clone(),
        );

        // Skip building the (potentially long) candidate/pair dump unless
        // debug logging is actually on — it only ever rendered at debug now.
        if tracing::enabled!(tracing::Level::DEBUG) {
            let mut msg = format!(
                "ICE detail for {} ({context}):\n  local : {}\n  remote: {}",
                short_peer(device_id),
                render_candidate_list(&snap.local_candidates),
                render_candidate_list(&snap.remote_candidates),
            );
            // Per-pair: only `state` and `nominated` are real — webrtc-ice
            // 0.13 leaves the STUN/byte counters at zero (see
            // `diag::IcePairSnapshot`), so printing them was pure noise. Cap
            // the dump: a churning agent can form 150+ pairs. The pairs are
            // pre-sorted nominated→succeeded→active, so the capped head is the
            // informative part; the tail is summarized.
            const MAX_PAIRS_LOGGED: usize = 12;
            for p in snap.pairs.iter().take(MAX_PAIRS_LOGGED) {
                msg.push_str(&format!(
                    "\n  {} ⇄ {} [{}{}]",
                    p.local,
                    p.remote,
                    p.state,
                    if p.nominated { " NOMINATED" } else { "" },
                ));
            }
            if snap.pairs.len() > MAX_PAIRS_LOGGED {
                let hidden = snap.pairs.len() - MAX_PAIRS_LOGGED;
                let failed = snap.pairs.iter().filter(|p| p.state == "failed").count();
                msg.push_str(&format!(
                    "\n  (… and {hidden} more pairs not shown · {failed} failed of {} total)",
                    snap.pairs.len(),
                ));
            }
            state.log_diag_with(crate::events::DiagLevel::Debug, "ice", msg, detail);
        }
    } else {
        let msg = format!(
            "ICE checking {} — {}/{} pairs succeeded · {}",
            short_peer(device_id),
            snap.succeeded_pairs(),
            snap.pairs.len(),
            snap.diagnosis(),
        );
        state.log_diag_with(crate::events::DiagLevel::Debug, "ice", msg, detail);
    }
}

/// Comma-join a candidate list for the snapshot log, or `(none)` when
/// empty so an absent side reads unambiguously rather than as a blank.
fn render_candidate_list(items: &[String]) -> String {
    if items.is_empty() {
        "(none)".to_string()
    } else {
        items.join(", ")
    }
}

async fn handle_pc_state_change(
    state: &Arc<NetworkState>,
    device_id: &str,
    epoch: u64,
    pc: RTCPeerConnectionState,
) {
    // A closed connection is a real teardown — drop and let discovery
    // rebuild. Every other PC state, `Failed` included, is a no-op:
    // ICE-`Failed` (`handle_ice_state_change`) already kicks the in-place
    // restart, and teardown of a still-connecting peer comes from the
    // data-channel-open timeout while an already-open peer is reclaimed by
    // inbound silence. (`Failed` used to arm the old checking-timeout; that
    // machinery is gone — ICE/PC state no longer tears anyone down.)
    if pc == RTCPeerConnectionState::Closed {
        drop_peer_if_epoch(state, device_id, epoch, DropReason::IceFailed).await;
    }
}

/// The largest inbound frame we'll even attempt to decode (MOM-04). A peer
/// can't drive memory growth by sending a giant JSON frame: anything past this
/// is dropped *before* `serde_json` allocates the (potentially far larger)
/// parsed value — the opaque user-channel payloads are `serde_json::Value`,
/// which a crafted frame can amplify well beyond its wire size. Generous — far
/// above any real handshake / roster / governance / RPC / user-channel frame —
/// so it only ever bites a pathological one. (Per-peer byte-rate budgets are a
/// deeper follow-up; this is the hard per-frame ceiling.)
const MAX_INBOUND_FRAME_BYTES: usize = crate::transport::hybrid::MAX_FRAME;

/// Whether an inbound frame is small enough to decode. Split out so the
/// [`MAX_INBOUND_FRAME_BYTES`] boundary is unit-tested.
fn frame_within_cap(len: usize) -> bool {
    len <= MAX_INBOUND_FRAME_BYTES
}

/// Which admission phase an inbound frame requires before it may move peer
/// state or reach a handler. Enforced by the gate in [`handle_inbound_frame`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum Admission {
    /// Handshake + approval protocol frames (`Hello`, `AuthResponse`,
    /// `Approve`, `Deny`). Always processed: they only advance or tear down the
    /// handshake and grant no application access. Reaching `Active` still
    /// requires `authenticated` (see [`handshake::on_approve`]), so an early
    /// `Approve` cannot promote an unauthenticated peer.
    Protocol,
    /// Application, RPC, reliable, governance/roster, capabilities, shelve, and
    /// keepalive traffic — processed only once the peer is admitted.
    Application,
}

/// Classify an inbound frame's admission phase. Only the four handshake/
/// approval frames are `Protocol`; everything else — including any future
/// variant — is `Application` and requires an admitted peer (fail closed).
fn inbound_admission(msg: &MeshMessage) -> Admission {
    match msg {
        MeshMessage::Hello(_)
        | MeshMessage::AuthResponse(_)
        | MeshMessage::Approve(_)
        | MeshMessage::Deny(_) => Admission::Protocol,
        _ => Admission::Application,
    }
}

fn is_bootstrap_frame(msg: &MeshMessage) -> bool {
    matches!(msg, MeshMessage::Hello(_) | MeshMessage::AuthResponse(_))
}

// TLS verification errors invalidate the handshake. Transport interruption
// instead reuses the engine's reconnect and reliable replay rules.
async fn hybrid_io<T>(
    state: &Arc<NetworkState>,
    device_id: &str,
    epoch: u64,
    io: impl std::future::Future<Output = Result<T>>,
) -> Option<T> {
    let reason = match tokio::time::timeout(
        Duration::from_millis(scheduler::PEER_SEND_TIMEOUT_MS),
        io,
    )
    .await
    {
        Ok(Ok(value)) => return peer_epoch_matches(state, device_id, epoch).then_some(value),
        Ok(Err(Error::Verification(message))) => {
            warn!(peer = %device_id, %message, "hybrid verification failed");
            DropReason::AuthFailed
        }
        Ok(Err(err)) => DropReason::TransportError {
            message: err.to_string(),
        },
        Err(_) => DropReason::TransportError {
            message: "hybrid I/O timed out".into(),
        },
    };
    drop_peer_if_epoch(state, device_id, epoch, reason).await;
    None
}

async fn handle_transport_frame(
    state: &Arc<NetworkState>,
    device_id: &str,
    epoch: u64,
    bytes: Bytes,
) {
    let Some(records) = bytes.strip_prefix(crate::transport::hybrid::PREFIX) else {
        handle_inbound_frame(state, device_id, bytes).await;
        return;
    };
    let Some(session) = state
        .peers
        .get(device_id)
        .filter(|peer| {
            peer.epoch == epoch
                && matches!(
                    peer.state.read().handshake,
                    connection::Handshake::NegotiatingHybrid | connection::Handshake::Hybrid
                )
        })
        .and_then(|peer| peer.session.lock().clone())
    else {
        return;
    };
    let Some((completed, payload)) =
        hybrid_io(state, device_id, epoch, session.receive_hybrid(records)).await
    else {
        return;
    };
    if completed {
        handshake::advance_authentication(state, device_id, handshake::Exchange::TlsEstablished)
            .await;
    }
    if let Some(payload) = payload {
        dispatch_inbound_frame(state, device_id, payload, true).await;
    }
}

async fn handle_inbound_frame(state: &Arc<NetworkState>, device_id: &str, bytes: Bytes) {
    dispatch_inbound_frame(state, device_id, bytes, false).await;
}

async fn dispatch_inbound_frame(
    state: &Arc<NetworkState>,
    device_id: &str,
    bytes: Bytes,
    hybrid: bool,
) {
    // Reject an oversize frame before the deserializer allocates for it.
    if !frame_within_cap(bytes.len()) {
        warn!(
            peer = %device_id,
            len = bytes.len(),
            "dropping oversize inbound frame (> {MAX_INBOUND_FRAME_BYTES} bytes)"
        );
        return;
    }
    let (msg, attachment) = match channel_bytes::decode(&bytes) {
        Ok(m) => m,
        Err(e) => {
            warn!(peer = %device_id, "discarding undeserializable frame: {e}");
            return;
        }
    };
    // Admission gate, folded into the per-frame liveness touch below so it
    // costs no extra lookup or lock. Admission is a per-connection property
    // that flips only at the handshake/approval (and topology-shelve)
    // transitions — each frame just reads it. An endpoint with a live data
    // channel but an unfinished handshake + approval may drive only the
    // handshake protocol itself (`Hello`/`AuthResponse`/`Approve`/`Deny`);
    // application, RPC, reliable, governance/roster, capabilities, shelve, and
    // keepalive frames are dropped here — before liveness, recovery-tier, or
    // traffic state moves — so a pre-admission frame is a true no-op it can't
    // use to fake liveness, clear a recovery, or reach a handler. Reaching
    // `Active` itself additionally requires `authenticated` (see
    // `handshake::on_approve`). This check is synchronous, not swept: a
    // never-admitted peer must get *zero* application processing, so there is
    // no grace window a periodic revalidation could open.
    let application = matches!(inbound_admission(&msg), Admission::Application);
    if let Some(peer) = state.peers.get(device_id) {
        let mut data = peer.state.write();
        if data.handshake == connection::Handshake::Closing
            || (attachment.is_some() && !channel_bytes::supported(&data.features))
            || (hybrid && is_bootstrap_frame(&msg))
            || (!hybrid
                && matches!(
                    data.handshake.protection(),
                    Some(DataProtection::NegotiatingHybrid | DataProtection::HybridTls)
                ))
        {
            return;
        }
        if application && !data.is_admitted() {
            data.admission_rejected = data.admission_rejected.saturating_add(1);
            let count = data.admission_rejected;
            drop(data);
            // Power-of-two throttle so a pre-admission flood can't be turned
            // into a log-amplification primitive; the running total stays
            // visible for diagnostics.
            if count.is_power_of_two() {
                warn!(
                    peer = %device_id,
                    class = ?traffic::class_of(&msg),
                    count,
                    "dropping pre-admission frame from a peer that has not finished authenticating and approving"
                );
            }
            return;
        }
        data.last_recv_at = Some(Instant::now());
        data.diag.bytes_in += bytes.len() as u64;
        data.diag.frames_in += 1;
        // Inbound traffic is the proof a restart actually worked — ICE
        // state isn't (see `handle_ice_state_change`). A frame here
        // promotes a recovering peer back to Steady, retiring either
        // the disconnect watchdog or restart verification.
        if matches!(
            data.tier,
            ConnectionTier::IceWatchdog { .. }
                | ConnectionTier::IceRestart { .. }
                | ConnectionTier::WakeProbe
        ) {
            data.tier = ConnectionTier::Steady;
        }
    } else if application {
        // No peer entry means nothing can admit an application frame — drop it.
        // Protocol frames fall through; their handlers look the peer up and
        // handle its absence themselves.
        return;
    }
    state
        .traffic
        .record_rx(traffic::class_of(&msg), bytes.len());
    match msg {
        MeshMessage::Hello(hello) => handshake::on_hello(state, device_id, hello).await,
        MeshMessage::AuthResponse(resp) => {
            handshake::on_auth_response(state, device_id, resp).await
        }
        MeshMessage::Approve(_) => handshake::on_approve(state, device_id).await,
        MeshMessage::Deny(d) => handshake::on_deny(state, device_id, d).await,
        MeshMessage::Ping(p) => heartbeat::on_ping(state, device_id, p).await,
        MeshMessage::Pong(p) => heartbeat::on_pong(state, device_id, p).await,
        MeshMessage::Shelve(s) => on_shelve(state, device_id, s).await,
        MeshMessage::Unshelve(_) => on_unshelve(state, device_id).await,
        MeshMessage::CapabilitiesUpdate(u) => on_capabilities_update(state, device_id, u).await,
        MeshMessage::RpcRequest(req) => on_rpc_request(state, device_id, req).await,
        MeshMessage::RpcResponse(resp) => on_rpc_response(state, device_id, resp).await,
        MeshMessage::RpcStreamChunk(c) => on_rpc_stream_chunk(state, device_id, c).await,
        MeshMessage::RpcStreamEnd(e) => on_rpc_stream_end(state, device_id, e).await,
        MeshMessage::Channel { channel, payload } => {
            on_channel_frame(state, device_id, channel, payload, attachment).await
        }
        MeshMessage::ChannelSeq {
            stream,
            seq,
            channel,
            payload,
        } => reliable::on_channel_seq(state, device_id, stream, seq, channel, payload).await,
        MeshMessage::ChannelAck { stream, up_to } => {
            reliable::on_channel_ack(state, device_id, stream, up_to)
        }
        MeshMessage::NetworkState(b) => governance::on_state_broadcast(state, device_id, b).await,
        MeshMessage::NetworkStatePropose(m) => governance::on_propose(state, device_id, m).await,
        MeshMessage::NetworkStateAck(m) => governance::on_ack(state, device_id, m).await,
        MeshMessage::NetworkStateSplit(m) => governance::on_split(state, device_id, m).await,
        MeshMessage::RosterSummary(m) => governance::on_roster_summary(state, device_id, m).await,
        MeshMessage::RosterRequest(m) => governance::on_roster_request(state, device_id, m).await,
        MeshMessage::RosterEntries(m) => governance::on_roster_entries(state, device_id, m).await,
        MeshMessage::Unknown => {
            trace!(peer = %device_id, "discarding unknown frame variant");
        }
    }
}

async fn on_shelve(state: &Arc<NetworkState>, device_id: &str, msg: ShelveMessage) {
    if let Some(peer) = state.peers.get(device_id) {
        let mut data = peer.state.write();
        if !data.remote_shelved {
            data.remote_shelved = true;
            state.emit(MeshEvent::Peer(PeerEvent::Shelved {
                network_id: state.network_id.clone(),
                device_id: device_id.to_string(),
                reason: msg.reason,
                by_us: false,
            }));
        }
    }
}

async fn on_unshelve(state: &Arc<NetworkState>, device_id: &str) {
    if let Some(peer) = state.peers.get(device_id) {
        let mut data = peer.state.write();
        if data.remote_shelved {
            data.remote_shelved = false;
            state.emit(MeshEvent::Peer(PeerEvent::Unshelved {
                network_id: state.network_id.clone(),
                device_id: device_id.to_string(),
                by_us: false,
            }));
        }
    }
}

async fn on_capabilities_update(
    state: &Arc<NetworkState>,
    device_id: &str,
    msg: CapabilitiesUpdateMessage,
) {
    if let Some(peer) = state.peers.get(device_id) {
        peer.state.write().capabilities = Some(msg.capabilities.clone());
    }
    state.emit(MeshEvent::Peer(PeerEvent::CapabilitiesChanged {
        network_id: state.network_id.clone(),
        device_id: device_id.to_string(),
        capabilities: msg.capabilities,
    }));
}

async fn on_rpc_request(state: &Arc<NetworkState>, device_id: &str, req: RpcRequestMessage) {
    let Some(rpc) = state.rpc.read().clone() else {
        // No RPC bound yet — send a transient error so the peer
        // doesn't hang on the oneshot.
        let _ = send_to_peer(
            state,
            device_id,
            &MeshMessage::RpcResponse(RpcResponseMessage {
                request_id: req.request_id,
                ok: None,
                error: Some("rpc not bound".into()),
            }),
        )
        .await;
        return;
    };
    let call = crate::rpc::RpcCall {
        from: device_id.to_string(),
        request_id: req.request_id.clone(),
        method: req.method.clone(),
        payload: req.payload.clone(),
        streaming: req.streaming,
    };
    let handler = rpc.handlers.get(&req.method);
    let Some(handler) = handler else {
        let _ = send_to_peer(
            state,
            device_id,
            &MeshMessage::RpcResponse(RpcResponseMessage {
                request_id: req.request_id,
                ok: None,
                error: Some(format!("no handler for '{}'", req.method)),
            }),
        )
        .await;
        return;
    };
    let Some((epoch, retired)) = state
        .peers
        .get(device_id)
        .map(|p| (p.epoch, p.retired.clone()))
    else {
        return;
    };
    match &*handler {
        crate::rpc::HandlerEntry::Single(h) => {
            let fut = (h.clone())(call);
            let state = state.clone();
            let device_id = device_id.to_string();
            let request_id = req.request_id;
            drop(handler);
            tokio::spawn(retired.run_until_cancelled_owned(async move {
                let resp = fut.await;
                let frame = match resp {
                    Ok(r) => RpcResponseMessage {
                        request_id,
                        ok: Some(r.body),
                        error: None,
                    },
                    Err(e) => RpcResponseMessage {
                        request_id,
                        ok: None,
                        error: Some(e),
                    },
                };
                let _ = send_on_epoch(
                    &state,
                    &device_id,
                    &MeshMessage::RpcResponse(frame),
                    Some(epoch),
                )
                .await;
            }));
        }
        crate::rpc::HandlerEntry::Stream(h) => {
            let fut = (h.clone())(call);
            let state = state.clone();
            let device_id = device_id.to_string();
            let request_id = req.request_id;
            drop(handler);
            tokio::spawn(retired.run_until_cancelled_owned(async move {
                let mut rx = match fut.await {
                    Ok(rx) => rx,
                    Err(e) => {
                        let _ = send_on_epoch(
                            &state,
                            &device_id,
                            &MeshMessage::RpcStreamEnd(RpcStreamEndMessage {
                                request_id,
                                error: Some(e),
                            }),
                            Some(epoch),
                        )
                        .await;
                        return;
                    }
                };
                let mut seq = 0u64;
                let mut error = None;
                while let Some(payload) = rx.recv().await {
                    seq += 1;
                    if send_on_epoch(
                        &state,
                        &device_id,
                        &MeshMessage::RpcStreamChunk(RpcStreamChunkMessage {
                            request_id: request_id.clone(),
                            seq,
                            payload,
                        }),
                        Some(epoch),
                    )
                    .await
                    .is_err()
                    {
                        error = Some("RPC stream chunk could not be delivered".into());
                        break;
                    }
                }
                let _ = send_on_epoch(
                    &state,
                    &device_id,
                    &MeshMessage::RpcStreamEnd(RpcStreamEndMessage { request_id, error }),
                    Some(epoch),
                )
                .await;
            }));
        }
    }
}

async fn on_rpc_response(state: &Arc<NetworkState>, device_id: &str, resp: RpcResponseMessage) {
    let rpc = match state.rpc.read().clone() {
        Some(r) => r,
        None => return,
    };
    use crate::rpc::PendingEntry;
    // Older peers can return an ordinary RPC error for a streaming
    // request rejected before the handler starts (e.g. unknown method).
    let Some((_, call)) = rpc.pending.remove_if(&resp.request_id, |_, call| {
        call.peer == device_id
            && (resp.error.is_some() || matches!(call.entry, PendingEntry::Single(_)))
    }) else {
        return;
    };
    match call.entry {
        PendingEntry::Single(tx) => {
            let result = match resp.error {
                Some(error) => Err(error),
                None => Ok(crate::rpc::RpcResponse {
                    body: resp.ok.unwrap_or(serde_json::Value::Null),
                }),
            };
            let _ = tx.send(result);
        }
        PendingEntry::Stream(tx) => {
            if let Some(error) = resp.error {
                let _ = tx.send(Err(error));
            }
        }
    }
}

async fn on_rpc_stream_chunk(
    state: &Arc<NetworkState>,
    device_id: &str,
    chunk: RpcStreamChunkMessage,
) {
    let rpc = match state.rpc.read().clone() {
        Some(r) => r,
        None => return,
    };
    // Pull the sender out under the DashMap shard lock, drop the
    // ref, then send — sender clone is cheap and avoids holding
    // the ref across the send.
    let sender = rpc
        .pending
        .get(&chunk.request_id)
        .filter(|call| call.peer == device_id)
        .and_then(|call| match &call.entry {
            crate::rpc::PendingEntry::Stream(tx) => Some(tx.clone()),
            crate::rpc::PendingEntry::Single(_) => None,
        });
    if let Some(tx) = sender {
        let _ = tx.send(Ok(chunk.payload));
    }
}

async fn on_rpc_stream_end(state: &Arc<NetworkState>, device_id: &str, end: RpcStreamEndMessage) {
    let rpc = match state.rpc.read().clone() {
        Some(r) => r,
        None => return,
    };
    if let Some((
        _,
        crate::rpc::PendingCall {
            entry: crate::rpc::PendingEntry::Stream(tx),
            ..
        },
    )) = rpc.pending.remove_if(&end.request_id, |_, call| {
        call.peer == device_id && matches!(call.entry, crate::rpc::PendingEntry::Stream(_))
    }) {
        if let Some(err) = end.error {
            let _ = tx.send(Err(err));
        }
        // Drop the sender so the receiver's loop exits.
        drop(tx);
    }
}

async fn on_channel_frame(
    state: &Arc<NetworkState>,
    device_id: &str,
    channel: String,
    payload: serde_json::Value,
    attachment: Option<crate::channels::ChannelBytes>,
) {
    // Routed envelopes ride the reserved relay channel; the router
    // consumes the wrapper-shaped ones (delivering / forwarding across
    // the topology) and leaves legacy RelayService envelopes to the
    // ordinary subscriber path below.
    if channel == crate::services::relay::RELAY_CHANNEL
        && Box::pin(routing::on_relay_frame(state, device_id, &payload)).await
    {
        return;
    }
    state.dispatch_channel_parts(&channel, device_id, payload, attachment);
}

/// Gate every outbound frame at the same session boundary as inbound delivery.
fn can_send(data: &connection::PeerStateData, msg: &MeshMessage) -> bool {
    match msg {
        MeshMessage::Hello(_) | MeshMessage::AuthResponse(_) => {
            data.handshake.exchanging() || data.handshake == connection::Handshake::Classical
        }
        MeshMessage::Approve(_) => data.handshake.authenticated(),
        MeshMessage::Deny(_) => {
            data.handshake.authenticated() || data.handshake == connection::Handshake::Closing
        }
        _ => data.is_admitted(),
    }
}

pub(crate) async fn send_to_peer(
    state: &Arc<NetworkState>,
    device_id: &str,
    msg: &MeshMessage,
) -> Result<()> {
    send_on_epoch(state, device_id, msg, None).await
}

async fn send_on_epoch(
    state: &Arc<NetworkState>,
    device_id: &str,
    msg: &MeshMessage,
    expected_epoch: Option<u64>,
) -> Result<()> {
    send_frame(state, device_id, msg, expected_epoch, None).await
}

async fn send_frame(
    state: &Arc<NetworkState>,
    device_id: &str,
    msg: &MeshMessage,
    expected_epoch: Option<u64>,
    attachment: Option<&crate::channels::ChannelBytes>,
) -> Result<()> {
    let (session, epoch, binary) = {
        let Some(peer) = state.peers.get(device_id) else {
            return Err(Error::Network(format!("peer not found: {device_id}")));
        };
        let guard = peer.state.read();
        if expected_epoch.is_some_and(|expected| expected != peer.epoch) || !can_send(&guard, msg) {
            return Err(Error::Network(format!(
                "peer not found in admitted set: {device_id}"
            )));
        }
        let binary = attachment.is_some() && channel_bytes::supported(&guard.features);
        drop(guard);
        let session = peer.session.lock().clone();
        (session, peer.epoch, binary)
    };
    let session = session.ok_or_else(|| Error::Transport("session not yet established".into()))?;
    let serialized = channel_bytes::encode(msg, attachment, binary)?;
    // Count serialized mesh bytes in both directions. TLS overhead belongs
    // to the transport, just like SCTP and DTLS overhead.
    let n = serialized.len();
    let class = traffic::class_of(msg);
    tokio::time::timeout(
        Duration::from_millis(scheduler::PEER_SEND_TIMEOUT_MS),
        async {
            let payload = Bytes::from(serialized);
            if is_bootstrap_frame(msg) {
                session.send_bootstrap(payload).await
            } else {
                session.send(payload).await
            }
        },
    )
    .await
    .map_err(|_| Error::Transport("peer send timed out".into()))??;
    state.traffic.record_tx(class, n);
    if let Some(peer) = state
        .peers
        .get(device_id)
        .filter(|peer| peer.epoch == epoch)
    {
        let mut data = peer.state.write();
        data.diag.bytes_out += n as u64;
        data.diag.frames_out += 1;
    }
    Ok(())
}

async fn send_channel_frame(
    state: &Arc<NetworkState>,
    peer: &str,
    channel: &str,
    payload: serde_json::Value,
    data: Option<crate::channels::ChannelBytes>,
    reply: &mut Option<private_route::Reply>,
) -> Result<()> {
    let msg = MeshMessage::Channel {
        channel: channel.to_string(),
        payload,
    };
    match send_frame(state, peer, &msg, None, data.as_ref()).await {
        Err(e @ Error::FrameTooLarge { .. }) => Err(e),
        Err(_) if state.topology_impl.read().prunes() => {
            // A forwarder cannot negotiate the final recipient's capabilities.
            let MeshMessage::Channel { mut payload, .. } = msg else {
                unreachable!()
            };
            if let Some(data) = data {
                data.restore(&mut payload);
            }
            if private_route::is_private(channel) {
                private_route::send(
                    state,
                    peer,
                    channel,
                    payload,
                    reply.take().expect("channel reply"),
                )
                .await;
                return Ok(());
            }
            routing::send_routed(state, peer, channel, &payload).await
        }
        result => result,
    }
}

async fn broadcast_channel_frame(
    state: &Arc<NetworkState>,
    channel: &str,
    payload: serde_json::Value,
) -> usize {
    if private_route::is_private(channel) {
        return 0;
    }
    // A shaped topology reaches members we hold no connection to —
    // flood one wrapped envelope per connected edge and let the
    // forwarders re-fan it (per-node dedup keeps delivery exactly
    // once). Full mesh keeps the plain per-peer send.
    if state.topology_impl.read().prunes() {
        return routing::broadcast_flood(state, channel, &payload).await;
    }
    let peers: Vec<String> = state
        .peers
        .iter()
        .filter(|e| {
            let s = e.value().state.read();
            matches!(s.status, PeerStatus::Active) && !s.local_shelved && !s.remote_shelved
        })
        .map(|e| e.key().clone())
        .collect();
    let mut delivered = 0usize;
    for peer in peers {
        if send_to_peer(
            state,
            &peer,
            &MeshMessage::Channel {
                channel: channel.to_string(),
                payload: payload.clone(),
            },
        )
        .await
        .is_ok()
        {
            delivered += 1;
        }
    }
    delivered
}

async fn send_rpc_request(
    state: &Arc<NetworkState>,
    peer: &str,
    request: RpcRequestMessage,
) -> Result<()> {
    send_to_peer(state, peer, &MeshMessage::RpcRequest(request)).await
}

async fn broadcast_capabilities(state: &Arc<NetworkState>, caps: CapabilityAdvert) -> usize {
    let peers: Vec<String> = state
        .peers
        .iter()
        .filter(|e| matches!(e.value().state.read().status, PeerStatus::Active))
        .map(|e| e.key().clone())
        .collect();
    let mut delivered = 0usize;
    for peer in peers {
        if send_to_peer(
            state,
            &peer,
            &MeshMessage::CapabilitiesUpdate(CapabilitiesUpdateMessage {
                capabilities: caps.clone(),
            }),
        )
        .await
        .is_ok()
        {
            delivered += 1;
        }
    }
    delivered
}

/// Engine-side wiring of the documented inbound-recency zombie
/// clearing (`STALE_INBOUND_MS`). When a fresh announce/offer arrives
/// from a peer we still hold but haven't received anything from in
/// longer than the threshold, the existing peer connection is a
/// zombie: applying the new SDP onto it would wedge WebRTC, and
/// `ensure_peer_session` would short-circuit on the stale entry. Drop
/// it first so the inbound signal drives a clean rebuild.
///
/// This is the path that lets a node which was frozen (and torn down
/// by its peers) recover in seconds: once it re-announces on wake and
/// a neighbor's offer comes back, the woken node clears its own stale
/// session here instead of waiting for the next scheduled announce.
///
/// A peer with no recorded inbound yet (`last_recv_at == None`, e.g.
/// mid-first-handshake or stuck at `Sighted`) is left untouched — only
/// a peer that was receiving and then went silent is a zombie; the
/// Sighted-stuck case is handled by the re-offer path instead.
async fn clear_stale_session_if_zombie(state: &Arc<NetworkState>, device_id: &str) {
    let is_zombie = match state.peers.get(device_id) {
        Some(peer) => {
            let stale = match peer.state.read().last_recv_at {
                Some(last) => last.elapsed().as_millis() as u64 > scheduler::STALE_INBOUND_MS,
                None => false,
            };
            if !stale {
                false
            } else {
                // Stale inbound is necessary but not sufficient. A session
                // whose ICE is actively checking or connected — or that we
                // kicked an in-place restart on within the last checking
                // window — is mid-recovery, not a wedged zombie. Dropping it
                // here is exactly what guillotined the restart-before-drop
                // path after a wake: the restart had already re-gathered, but
                // inbound was still pre-wake-stale, so the next announce tore
                // it down and forced a full rebuild storm. Give recovery a
                // full window before the zombie path can reclaim the peer; a
                // genuinely dead session (Failed/Disconnected/New with no
                // restart in flight) still gets cleared as before.
                let recovering = {
                    let restart_in_flight = {
                        let data = peer.state.read();
                        match data.tier {
                            ConnectionTier::IceRestart { started } => {
                                started.elapsed()
                                    < Duration::from_millis(scheduler::DATA_CHANNEL_OPEN_TIMEOUT_MS)
                            }
                            ConnectionTier::IceWatchdog { since } => {
                                since.elapsed()
                                    < Duration::from_millis(scheduler::DATA_CHANNEL_OPEN_TIMEOUT_MS)
                            }
                            _ => false,
                        }
                    };
                    let ice_live = peer
                        .session
                        .lock()
                        .as_ref()
                        .map(|s| {
                            matches!(
                                s.ice_connection_state(),
                                RTCIceConnectionState::Checking
                                    | RTCIceConnectionState::Connected
                                    | RTCIceConnectionState::Completed
                            )
                        })
                        .unwrap_or(false);
                    restart_in_flight || ice_live
                };
                !recovering
            }
        }
        None => false,
    };
    if is_zombie {
        state.log_diag_with(
            crate::events::DiagLevel::Info,
            "signaling",
            format!(
                "clearing stale session for {} before rebuild (no inbound > {} ms)",
                short_peer(device_id),
                scheduler::STALE_INBOUND_MS
            ),
            serde_json::json!({
                "peer": device_id,
                "stale_inbound_ms": scheduler::STALE_INBOUND_MS,
            }),
        );
        drop_peer(state, device_id, DropReason::HeartbeatTimeout).await;
    }
}

/// Confirm an *established* peer session is really carrying traffic when the
/// peer re-announces — instead of trusting webrtc-rs's ICE state, which the
/// engine elsewhere treats as a liar. The announce path otherwise takes an
/// `Active`/`Shelved` session at face value: the re-offer only fires for a
/// `Sighted` session, the in-place renegotiate only fires when ICE reports
/// *not* connected, and `clear_stale_session_if_zombie` bails the moment ICE
/// claims `Connected`. So a session whose ICE falsely reports `Connected`
/// while it carries no frames — exactly the corpse a peer that restarted (or
/// crashed, or lost power) leaves on the other end — is invisible to all of
/// them, and only the ~90 s heartbeat backstop ever reclaims it. That
/// backstop is unreliable here: the rejoiner re-announces (so it *looks*
/// online) but, where it's the answerer, it waits for an offer its offerer —
/// still believing the link is up — never sends, a standoff that strands it
/// indefinitely. This is the "appears online, no connections, and even the
/// 90 s heartbeat doesn't fix it" report.
///
/// Drive recovery from the announce itself: if we hold the peer Active or
/// Shelved but haven't received a frame in `ANNOUNCE_LIVENESS_IDLE_MS`, ping it and,
/// after `WAKE_PROBE_DELAY_MS`, rebuild it if it's still silent — the same
/// traffic-confirmed probe [`wake::on_wake`] runs, here triggered by the
/// peer's presence rather than an OS resume. The rebuild drops as
/// `HeartbeatTimeout` (a *recoverable* reason), so the offerer re-offers and
/// the answerer accepts a fresh offer and both ends realign — without
/// depending on the departing peer having managed to send a `Leave`. (The
/// `Leave` stays the instant fast-path for a *deliberate* exit; this is the
/// backstop that also covers crashes, power loss, and a lost `Leave`.)
///
/// Gated so a steady-state announce cadence can't churn healthy peers: only
/// established sessions, only past the inbound-silence threshold (a live
/// link's heartbeat pong keeps `last_recv_at` fresh), single-flighted via
/// `last_liveness_probe_at`, and skipped while an in-place restart owns the
/// recovery window. The teardown is still keyed off inbound traffic, never
/// ICE — the probe only decides *whether to ask*.
async fn confirm_active_session_on_announce(state: &Arc<NetworkState>, device_id: &str) {
    // Decide under the peer lock, stamping the single-flight marker so a
    // burst of announces produces at most one probe.
    let probe = match state.peers.get(device_id) {
        Some(peer) => {
            let mut data = peer.state.write();
            let established = matches!(data.status, PeerStatus::Active | PeerStatus::Shelved);
            let silent = data
                .last_recv_at
                .map(|t| t.elapsed() > Duration::from_millis(scheduler::ANNOUNCE_LIVENESS_IDLE_MS))
                .unwrap_or(false);
            // An in-flight in-place restart is mid-recovery; let it own its
            // window rather than racing a rebuild against it (the same guard
            // the zombie clear uses).
            let restart_in_flight = match data.tier {
                ConnectionTier::IceRestart { started } => {
                    started.elapsed()
                        < Duration::from_millis(scheduler::DATA_CHANNEL_OPEN_TIMEOUT_MS)
                }
                ConnectionTier::IceWatchdog { since } => {
                    since.elapsed() < Duration::from_millis(scheduler::DATA_CHANNEL_OPEN_TIMEOUT_MS)
                }
                _ => false,
            };
            let probed_recently = data
                .last_liveness_probe_at
                .map(|t| {
                    t.elapsed() < Duration::from_millis(scheduler::LIVENESS_PROBE_MIN_INTERVAL_MS)
                })
                .unwrap_or(false);
            if established && silent && !restart_in_flight && !probed_recently {
                let started_at = Instant::now();
                data.last_liveness_probe_at = Some(started_at);
                Some((peer.epoch, started_at))
            } else {
                None
            }
        }
        None => None,
    };
    let Some((probe_epoch, probe_started_at)) = probe else {
        return;
    };

    state.log_diag_with(
        // This is a routine liveness check and can recur for a sleeping peer.
        // Keep the actual failed-probe/rebuild warning visible below, but do
        // not fill normal logs with the probe preamble every backoff window.
        crate::events::DiagLevel::Debug,
        "signaling",
        format!(
            "{} re-announced but its session has been silent > {} ms — probing before trusting ICE",
            short_peer(device_id),
            scheduler::ANNOUNCE_LIVENESS_IDLE_MS,
        ),
        serde_json::json!({
            "peer": device_id,
            "stale_inbound_ms": scheduler::ANNOUNCE_LIVENESS_IDLE_MS,
        }),
    );
    heartbeat::send_ping(state, device_id).await;

    // Give the peer time to respond and count any frame received since the
    // probe began, even if the timer wakes late. The epoch guard
    // makes sure we only reclaim the *same* session we probed — a rebuild
    // that happened during the grace (a fresh offer landed, say) carries a
    // new epoch and is left alone.
    let state = state.clone();
    let device_id = device_id.to_string();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(scheduler::WAKE_PROBE_DELAY_MS)).await;
        let still_silent = match state.peers.get(&device_id) {
            Some(peer) if peer.epoch == probe_epoch => peer
                .state
                .read()
                .last_recv_at
                .is_none_or(|received_at| received_at < probe_started_at),
            // Gone, or already rebuilt to a newer session — nothing to do.
            _ => false,
        };
        if still_silent {
            state.log_diag_with(
                crate::events::DiagLevel::Warn,
                "signaling",
                format!(
                    "{} didn't answer the announce-driven probe — rebuilding",
                    short_peer(&device_id)
                ),
                serde_json::json!({ "peer": device_id }),
            );
            drop_peer_if_epoch(
                &state,
                &device_id,
                probe_epoch,
                crate::events::DropReason::HeartbeatTimeout,
            )
            .await;
            // Re-seed discovery so the rebuilt peer reconnects on the next
            // round-trip rather than waiting for its own announce schedule.
            maybe_reactive_announce(&state);
        }
    });
}

pub(crate) async fn drop_peer(state: &Arc<NetworkState>, device_id: &str, reason: DropReason) {
    let _ = drop_peer_inner(state, device_id, None, reason).await;
}

pub(crate) async fn drop_peer_if_epoch(
    state: &Arc<NetworkState>,
    device_id: &str,
    epoch: u64,
    reason: DropReason,
) -> bool {
    drop_peer_inner(state, device_id, Some(epoch), reason).await
}

async fn drop_peer_inner(
    state: &Arc<NetworkState>,
    device_id: &str,
    expected_epoch: Option<u64>,
    reason: DropReason,
) -> bool {
    if !state.begin_peer_close(device_id) {
        return false;
    }
    let removed = match expected_epoch {
        Some(epoch) => state
            .peers
            .remove_if(device_id, |_, peer| peer.epoch == epoch),
        None => state.peers.remove(device_id),
    };
    if removed.is_none() {
        state.finish_peer_close(device_id);
        return false;
    }
    let mut release_close_gate = true;
    if let Some((_, peer)) = removed {
        peer.retired.cancel();
        if let Some(rpc) = state.rpc.read().as_ref() {
            // RPCs carry no replay contract. Only reliable outboxes
            // survive a transport rebuild.
            rpc.interrupt(Some(device_id));
        }
        state.clear_deferred_ice_restart(device_id);
        let session = peer.session.lock().clone();
        // A Silent answerer has no standing dial just because its ID is
        // lower. The deliberate caller (or a pin on either side) owns
        // recovery. Ordinary meshes retain their deterministic ID order.
        let we_offer = if state.is_silent() {
            session.as_ref().is_some_and(|s| s.role() == Role::Offerer)
        } else {
            state.identity.public_id() < device_id
        };
        if let Some(session) = session {
            // Release the old socket generation before any replacement can
            // open. This is bounded so a broken WebRTC teardown cannot wedge
            // the driver; the normal close path completes quickly.
            let mut close_task = tokio::spawn(async move { session.close().await });
            match tokio::time::timeout(
                Duration::from_millis(scheduler::PEER_CLOSE_TIMEOUT_MS),
                &mut close_task,
            )
            .await
            {
                Ok(Ok(Ok(()))) => {}
                Ok(Ok(Err(error))) => warn!(
                    peer = %device_id,
                    "peer session close failed before replacement: {error}"
                ),
                Ok(Err(error)) => warn!(
                    peer = %device_id,
                    "peer session close task failed before replacement: {error}"
                ),
                Err(_) => {
                    warn!(
                        peer = %device_id,
                        timeout_ms = scheduler::PEER_CLOSE_TIMEOUT_MS,
                        "peer session close timed out; replacement remains quarantined until cleanup finishes"
                    );
                    release_close_gate = false;
                    let state = Arc::clone(state);
                    let device_id = device_id.to_string();
                    tokio::spawn(async move {
                        let _ = close_task.await;
                        state.finish_peer_close(&device_id);
                    });
                }
            }
        }
        state.emit(MeshEvent::Peer(PeerEvent::Dropped {
            network_id: state.network_id.clone(),
            device_id: device_id.to_string(),
            reason: reason.clone(),
            grace_window_ms: scheduler::RECONNECTING_GRACE_MS,
        }));
        state.log_diag_with(
            crate::events::DiagLevel::Warn,
            "peer",
            format!("{} dropped ({reason:?})", short_peer(device_id)),
            serde_json::json!({ "peer": device_id, "reason": format!("{reason:?}") }),
        );

        // Self-drive the reconnect for any peer we are the *offerer* for that
        // we lost to a recoverable transport failure — whether it was fully
        // connected (a network shift tore it down) or never completed its
        // first connect (a signaling race delivered zero remote candidates).
        // Either way the *answerer* side waits for our offer and won't
        // re-initiate, so without this an offerer-role peer only comes back on
        // its slow (~120 s) steady-state announce. Events drive the actual
        // re-offer (a relay reconnect flushes intents, an inbound announce
        // rebuilds); the reconnect-supervisor ticker is the backstop. The
        // intent is bounded by the reconnecting grace and is NOT extended by
        // repeated failed rebuilds (see `record_reconnect_intent`), so a peer
        // that genuinely went away ages out instead of spinning. Intentional
        // teardown (UserLeft / Denied / AuthFailed) must never be retried.
        let sticky = state.is_sticky(device_id);
        // A peer our own signed state has evicted is never reconnected back,
        // whatever the drop reason: the deny-with-proof exchange is a one-shot
        // handoff, not a session to keep alive. Its post-deny channel close
        // arrives as a "recoverable" IceFailed, and because we hold the
        // lex-lower id (so `we_offer`) that would re-arm a reconnect intent —
        // the 2 s connect/deny/drop/redial hot loop that never converges. Fold
        // eviction into the intentional-teardown bucket so we stop self-driving
        // the dial; the evicted device's own periodic announce is still
        // answered and re-denied with proof, so convergence keeps its channel
        // without the spin. Mirror of the `self_evicted` announce gate, which
        // already stands a stood-down engine down from dialing.
        let evicted = governance::log_evicted(state, device_id);
        let recoverable = !evicted
            && matches!(
                reason,
                DropReason::IceFailed
                    | DropReason::HeartbeatTimeout
                    | DropReason::TransportError { .. }
            );
        if recoverable && (we_offer || sticky) {
            state.record_reconnect_intent(device_id, sticky);
            // Whatever was on the wire for the dead session may or may not
            // have landed — queue it all for retransmit on the next ACTIVE;
            // the receiver's high-water mark absorbs any double.
            reliable::mark_unsent(state, device_id);
        } else if recoverable {
            reliable::mark_unsent(state, device_id);
        } else {
            // Intentional removal / leave / auth failure — stop retrying,
            // and tell every parked caller the truth rather than letting
            // them wait out a TTL on a peer that was deliberately ended.
            state.clear_reconnect_intent(device_id);
            let why = format!("{reason:?}");
            reliable::fail_peer(state, device_id, &why);
            state.resolve_connect_waiters(device_id, Some(&why));
        }
    }
    if release_close_gate {
        state.finish_peer_close(device_id);
    }
    phase::recompute(state);
    ladder::reevaluate_topology(state).await;
    true
}

/// Build a minimal `NetworkState` for unit tests. One process-wide
/// `MYOWNMESH_HOME` is set once (so parallel unit tests don't clobber
/// each other's env var) and each caller passes a unique suffix so
/// their on-disk roster / state files don't collide.
#[cfg(test)]
pub(crate) fn build_test_state(network_id_suffix: &str) -> Arc<NetworkState> {
    use std::sync::OnceLock;
    static HOME: OnceLock<tempfile::TempDir> = OnceLock::new();
    let _ = HOME.get_or_init(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        std::env::set_var("MYOWNMESH_HOME", dir.path());
        dir
    });

    let network_id = format!("unit-test-{network_id_suffix}");
    let config = crate::config::NetworkConfig {
        id: network_id.clone(),
        network_id,
        label: "test".into(),
        kind: Default::default(),
        topology: crate::config::TopologyMode::FullMesh,
        signaling: crate::config::SignalingConfig::default(),
        stun_servers: Vec::new(),
        turn_servers: Vec::new(),
        roster_path: None,
        pinned_peers: Vec::new(),
        auto_approve: true,
        require_hybrid: false,
    };
    let identity = Arc::new(crate::identity::Identity::ephemeral());
    let transport = crate::transport::Transport::new().expect("transport");
    let (state, _signaling_in_rx, _cmd_rx) =
        NetworkState::new(config, identity, transport).expect("network state");
    state
}

/// Insert a peer with no WebRTC session and a chosen `last_recv_at`,
/// so a test can exercise the staleness predicate without standing up
/// a real transport.
#[cfg(test)]
pub(crate) fn insert_session_less_peer(
    state: &Arc<NetworkState>,
    device_id: &str,
    last_recv_at: Option<Instant>,
) {
    let peer = Arc::new(PeerConnection::new(device_id.to_string(), None));
    peer.state.write().last_recv_at = last_recv_at;
    state.peers.insert(device_id.to_string(), peer);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn peer_diagnostics_bound_unvalidated_unicode_and_keep_ascii_format() {
        assert_eq!(short_peer("abcdefghijkl"), "abcdefghijkl");
        assert_eq!(short_peer("abcdefghijklm"), "abcdef…jklm");
        assert_eq!(short_peer("abcdeé0123456789éabc"), "abcdeé…éabc");
        assert!(short_peer(&"界".repeat(1024)).len() <= 48);
    }

    #[tokio::test]
    async fn only_expected_peer_and_reply_type_can_finish_a_call() {
        use crate::rpc::{PendingCall, PendingEntry, Rpc};
        let state = build_test_state("rpc-peer");
        let rpc = Rpc::attach(&state);
        let (tx, rx) = tokio::sync::oneshot::channel();
        rpc.inner.pending.insert(
            "request".into(),
            PendingCall {
                peer: "alice".into(),
                entry: PendingEntry::Single(tx),
            },
        );
        let response = || RpcResponseMessage {
            request_id: "request".into(),
            ok: Some(42.into()),
            error: None,
        };
        on_rpc_response(&state, "bob", response()).await;
        on_rpc_stream_end(
            &state,
            "alice",
            RpcStreamEndMessage {
                request_id: "request".into(),
                error: None,
            },
        )
        .await;
        assert_eq!(state.traffic_snapshot().rpc_pending, 1);
        on_rpc_response(&state, "alice", response()).await;
        assert_eq!(rx.await.unwrap().unwrap().body, 42);

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        rpc.inner.pending.insert(
            "request".into(),
            PendingCall {
                peer: "alice".into(),
                entry: PendingEntry::Stream(tx),
            },
        );
        on_rpc_response(&state, "alice", response()).await;
        assert!(!rx.is_closed());
        on_rpc_response(
            &state,
            "alice",
            RpcResponseMessage {
                request_id: "request".into(),
                ok: None,
                error: Some("unknown method".into()),
            },
        )
        .await;
        assert_eq!(rx.try_recv().unwrap().unwrap_err(), "unknown method");
        assert!(rx.is_closed());
        state.shutdown().await;
    }

    #[tokio::test]
    async fn retired_peer_cancels_blocked_rpc_handler() {
        use crate::rpc::Rpc;
        let state = build_test_state("rpc-retire");
        insert_session_less_peer(&state, "alice", None);
        let rpc = Rpc::attach(&state);
        let (tx, mut rx) = tokio::sync::mpsc::channel::<()>(1);
        rpc.serve("hold", move |_| {
            let tx = tx.clone();
            async move {
                tx.send(()).await.unwrap();
                std::future::pending().await
            }
        });
        on_rpc_request(
            &state,
            "alice",
            RpcRequestMessage {
                request_id: "q".into(),
                method: "hold".into(),
                payload: serde_json::Value::Null,
                streaming: false,
            },
        )
        .await;
        rpc.forget("hold");
        assert_eq!(rx.recv().await, Some(()));
        let old = state.peers.get("alice").unwrap().clone();
        assert!(drop_peer_if_epoch(&state, "alice", old.epoch, DropReason::HeartbeatTimeout).await);
        insert_session_less_peer(&state, "alice", None);
        assert!(old.retired.is_cancelled());
        assert!(!state.peers.get("alice").unwrap().retired.is_cancelled());
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), rx.recv())
                .await
                .unwrap(),
            None
        );
        state.shutdown().await;
    }

    fn stale_instant() -> Instant {
        Instant::now()
            .checked_sub(Duration::from_millis(scheduler::STALE_INBOUND_MS + 5_000))
            .expect("test host monotonic clock has enough headroom")
    }

    fn past_announce_liveness_window() -> Instant {
        Instant::now()
            .checked_sub(Duration::from_millis(
                scheduler::ANNOUNCE_LIVENESS_IDLE_MS + 5_000,
            ))
            .expect("test host monotonic clock has enough headroom")
    }

    fn pre_connect_timeout_instant() -> Instant {
        Instant::now()
            .checked_sub(Duration::from_millis(
                scheduler::DATA_CHANNEL_OPEN_TIMEOUT_MS + 5_000,
            ))
            .expect("test host monotonic clock has enough headroom")
    }

    #[tokio::test]
    async fn automatic_answerer_waits_for_an_offer_and_preserves_early_ice() {
        let state = build_test_state("answerer-waits-for-offer");
        let peer = "2".repeat(52);
        assert!(peer.as_str() < state.identity.public_id());

        for _ in 0..2 {
            handle_signaling_inbound(
                &state,
                SignalingInbound::PeerAnnounced {
                    device_id: peer.clone(),
                },
            )
            .await;
            ice_watchdog::poll_all(&state).await;
            let entry = state.peers.get(&peer).expect("peer remains visible");
            assert_eq!(entry.state.read().status, PeerStatus::Sighted);
            assert!(entry.state.read().session_started_at.is_none());
            assert!(entry.session.lock().is_none());
        }

        handle_signaling_inbound(
            &state,
            SignalingInbound::Candidate {
                device_id: peer.clone(),
                candidate: crate::transport::LocalIceCandidate {
                    candidate: "candidate:1 1 udp 2122260223 192.0.2.1 42000 typ host".into(),
                    sdp_mid: None,
                    sdp_mline_index: None,
                    username_fragment: Some("early".into()),
                },
            },
        )
        .await;

        // The inbound offer handler opens an answerer before applying SDP.
        ensure_peer_session(&state, peer.clone(), Role::Answerer).await;
        let entry = state.peers.get(&peer).expect("answerer exists");
        let data = entry.state.read();
        assert!(entry.session.lock().is_some());
        assert!(data.session_started_at.is_some());
        assert_eq!(data.pending_remote_candidates.len(), 1);
        assert_eq!(
            data.pending_remote_candidates[0]
                .username_fragment
                .as_deref(),
            Some("early")
        );
    }

    async fn announce(state: &Arc<NetworkState>, peer: &str) {
        handle_signaling_inbound(
            state,
            SignalingInbound::PeerAnnounced {
                device_id: peer.into(),
            },
        )
        .await;
    }

    #[tokio::test]
    async fn directory_discovers_a_burst_then_stops_reflecting_legacy_echoes() {
        let state = build_test_state("quiet-directory");
        state.governance_state.write().kind = crate::network_state::NetworkKind::Silent;
        let mut out = state.take_signaling_outbound_rx().unwrap();
        for i in 0..28 {
            announce(&state, &format!("member-{i}")).await;
        }
        assert_eq!(state.peers.len(), 28);
        assert!(matches!(out.try_recv(), Ok(SignalingOutbound::Announce)));
        assert!(out.is_empty());
        // A late member may have subscribed just after the first reply.
        state.reactive_announce.lock().last_sent = None;
        service_reconnect_intents(&state).await;
        assert!(matches!(out.try_recv(), Ok(SignalingOutbound::Announce)));
        for _ in 0..3 {
            // Model a pre-update peer echoing every reply, outside the floor.
            state.reactive_announce.lock().last_sent = None;
            for i in 0..28 {
                announce(&state, &format!("member-{i}")).await;
            }
            service_reconnect_intents(&state).await;
            assert!(out.is_empty(), "refreshes must not sustain a reply loop");
        }
        assert!(state.peers.iter().all(|p| p.session.lock().is_none()));
    }

    #[tokio::test]
    async fn discovery_return_replies_once_without_touching_a_live_transport() {
        let state = build_test_state("return-preserves-transport");
        let mut out = state.take_signaling_outbound_rx().unwrap();
        let peer = "0-active";
        let received = Instant::now();
        insert_session_less_peer(&state, peer, Some(received));
        set_admission(&state, peer, true, PeerStatus::Active);
        let epoch = state.peers.get(peer).unwrap().epoch;
        assert!(state.observe_presence(peer, Instant::now()));
        announce(&state, peer).await;
        assert!(out.is_empty());
        handle_signaling_inbound(
            &state,
            SignalingInbound::DiscoveryLost {
                device_id: peer.into(),
            },
        )
        .await;
        announce(&state, peer).await;
        assert!(matches!(out.try_recv(), Ok(SignalingOutbound::Announce)));
        state.reactive_announce.lock().last_sent = None;
        announce(&state, peer).await;
        assert!(out.is_empty());
        let entry = state.peers.get(peer).unwrap();
        assert_eq!(entry.epoch, epoch);
        assert!(entry.state.read().is_admitted());
        assert_eq!(entry.state.read().last_recv_at, Some(received));
    }

    #[tokio::test]
    async fn a_missing_departure_rearms_discovery_only_after_a_gap() {
        let state = build_test_state("missed-departure");
        let peer = "returning";
        insert_session_less_peer(&state, peer, None);
        let period = Duration::from_millis(myownmesh_signaling::upstream::ANNOUNCE_STEADY_MS);
        let mut now = Instant::now();
        assert!(state.observe_presence(peer, now));
        for _ in 0..4 {
            now += period + period / 5;
            assert!(!state.observe_presence(peer, now));
        }
        now += 2 * period;
        assert!(state.observe_presence(peer, now));
        assert!(!state.observe_presence(peer, now));
    }

    #[tokio::test]
    async fn recovery_broadcast_also_satisfies_late_discovery() {
        let state = build_test_state("discovery-and-recovery");
        let mut out = state.take_signaling_outbound_rx().unwrap();
        assert!(maybe_reactive_announce(&state));
        announce(&state, "0-late").await;
        assert!(state.reactive_announce.lock().discovery_pending);
        state.reactive_announce.lock().last_sent = None;
        assert!(maybe_reactive_announce(&state));
        state.reactive_announce.lock().last_sent = None;
        service_reconnect_intents(&state).await;
        assert_eq!(out.len(), 2);
        assert!(matches!(out.try_recv(), Ok(SignalingOutbound::Announce)));
        assert!(matches!(out.try_recv(), Ok(SignalingOutbound::Announce)));
    }

    async fn time_out_initial_offer(state: &Arc<NetworkState>, peer: &str) {
        state
            .peers
            .get(peer)
            .unwrap()
            .state
            .write()
            .session_started_at = Some(
            Instant::now() - Duration::from_millis(scheduler::DATA_CHANNEL_OPEN_TIMEOUT_MS + 1),
        );
        ice_watchdog::poll_all(state).await;
        assert!(!state.peers.contains_key(peer));
        assert!(state.unanswered_connect_delayed(peer, Instant::now()));
    }

    #[tokio::test]
    async fn unanswered_refresh_does_not_erase_history_or_bypass_recovery() {
        let state = build_test_state("unanswered-refresh");
        let mut out = state.take_signaling_outbound_rx().unwrap();
        let peer = "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz";
        announce(&state, peer).await;
        assert!(matches!(out.try_recv(), Ok(SignalingOutbound::Announce)));
        assert!(matches!(
            out.try_recv(),
            Ok(SignalingOutbound::Offer { .. })
        ));
        time_out_initial_offer(&state, peer).await;
        state.reactive_announce.lock().last_sent = None;
        for _ in 0..8 {
            announce(&state, peer).await;
        }
        service_reconnect_intents(&state).await;
        assert!(state.unanswered_connect_delayed(peer, Instant::now()));
        assert!(!state.peers.contains_key(peer));
        assert!(
            out.is_empty(),
            "no reflected presence or new offers on echoes"
        );
        let stats = state.traffic_snapshot().recovery;
        assert_eq!(stats.discoveries, 1);
        assert_eq!(stats.initial_offers, 1);
        assert_eq!(stats.unanswered_timeouts, 1);
        assert_eq!(stats.recovery_offers, 0);

        // Missing transport and a real discovery departure are different events.
        handle_signaling_inbound(
            &state,
            SignalingInbound::DiscoveryLost {
                device_id: peer.into(),
            },
        )
        .await;
        announce(&state, peer).await;
        assert!(matches!(out.try_recv(), Ok(SignalingOutbound::Announce)));
        assert!(matches!(
            out.try_recv(),
            Ok(SignalingOutbound::Offer { .. })
        ));
        assert!(!state.unanswered_connect_delayed(peer, Instant::now()));
        let stats = state.traffic_snapshot().recovery;
        assert_eq!(stats.discoveries, 2);
        assert_eq!(stats.recovery_offers, 1);
    }

    #[tokio::test]
    async fn unanswered_support_pin_honors_cooldown_and_explicit_dial() {
        let state = build_test_state("support-recovery");
        state.governance_state.write().kind = crate::network_state::NetworkKind::Silent;
        let peer = "0-pinned";
        assert!(state.identity.public_id() > peer);
        announce(&state, peer).await;
        connect_peer(&state, peer, true, None).await;
        time_out_initial_offer(&state, peer).await;
        announce(&state, peer).await;
        assert!(!state.peers.contains_key(peer));
        assert!(state.is_sticky(peer));
        connect_peer(&state, peer, true, None).await;
        assert!(state
            .peers
            .get(peer)
            .unwrap()
            .state
            .read()
            .pending_offer_id
            .is_some());
        assert_eq!(state.config.read().pinned_peers, [peer]);
    }

    #[tokio::test]
    async fn simultaneous_support_offers_converge_on_the_lower_id_offer() {
        let mut low = build_test_state("crossed-a");
        let mut high = build_test_state("crossed-b");
        if low.identity.public_id() > high.identity.public_id() {
            std::mem::swap(&mut low, &mut high);
        }
        let low_id = low.identity.public_id();
        let high_id = high.identity.public_id();
        let mut from_low = low.take_signaling_outbound_rx().unwrap();
        let mut from_high = high.take_signaling_outbound_rx().unwrap();
        for state in [&low, &high] {
            state.governance_state.write().kind = crate::network_state::NetworkKind::Silent;
        }
        // A legacy low-ID answerer may re-offer while the pinned caller is dialing.
        ensure_peer_session(&low, high_id.into(), Role::Offerer).await;
        high.add_sticky(low_id);
        ensure_peer_session(&high, low_id.into(), Role::Offerer).await;
        let SignalingOutbound::Offer { offer_id, sdp, .. } = from_high.try_recv().unwrap() else {
            panic!("expected pinned offer");
        };
        let low_epoch = low.peers.get(high_id).unwrap().epoch;
        handle_signaling_inbound(
            &low,
            SignalingInbound::Offer {
                device_id: high_id.into(),
                offer_id,
                sdp,
            },
        )
        .await;
        assert_eq!(low.peers.get(high_id).unwrap().epoch, low_epoch);
        let SignalingOutbound::Offer { offer_id, sdp, .. } = from_low.try_recv().unwrap() else {
            panic!("expected competing offer");
        };
        handle_signaling_inbound(
            &high,
            SignalingInbound::Offer {
                device_id: low_id.into(),
                offer_id: offer_id.clone(),
                sdp,
            },
        )
        .await;
        let SignalingOutbound::Answer {
            offer_id: answer_id,
            sdp,
            ..
        } = from_high.try_recv().unwrap()
        else {
            panic!("expected higher ID to answer");
        };
        assert_eq!(offer_id, answer_id);
        handle_signaling_inbound(
            &low,
            SignalingInbound::Answer {
                device_id: high_id.into(),
                offer_id,
                sdp,
            },
        )
        .await;
        assert!(
            low.peers
                .get(high_id)
                .unwrap()
                .state
                .read()
                .remote_description_set
        );
        assert!(high.is_sticky(low_id));
        assert!(from_low.is_empty());
        assert!(from_high.is_empty());
        low.shutdown().await;
        high.shutdown().await;
    }

    #[tokio::test]
    async fn known_silent_pin_can_redial_on_a_quiet_refresh() {
        let state = build_test_state("quiet-pinned-wake");
        state.governance_state.write().kind = crate::network_state::NetworkKind::Silent;
        let peer = "0-pinned";
        insert_session_less_peer(&state, peer, None);
        state.add_sticky(peer);
        state.record_reconnect_intent(peer, true);
        assert!(state.observe_presence(peer, Instant::now()));
        state.back_off_unanswered_connect(peer, Instant::now() - Duration::from_secs(3));
        announce(&state, peer).await;
        assert!(!state.unanswered_connect_delayed(peer, Instant::now()));
        assert!(state.peers.get(peer).unwrap().session.lock().is_some());
        assert!(state.reactive_announce.lock().last_sent.is_none());
    }

    #[tokio::test]
    async fn silent_network_records_sighted_without_opening_a_session() {
        // The load-bearing Silent behaviour: a peer announcing on signaling
        // must be surfaced as discovered (Sighted, visible in `peers()`) but
        // must NOT cause the engine to open a WebRTC session on its own.
        let state = build_test_state("silent-no-autodial");
        state.governance_state.write().kind = crate::network_state::NetworkKind::Silent;
        assert!(state.is_silent());

        let peer = "peerpubkeyzzz-customer";
        handle_signaling_inbound(
            &state,
            SignalingInbound::PeerAnnounced {
                device_id: peer.to_string(),
            },
        )
        .await;

        let entry = state
            .peers
            .get(peer)
            .expect("a Silent network must still record the announced peer as discovered");
        assert!(
            entry.session.lock().is_none(),
            "Silent must not open a WebRTC session just because a peer announced"
        );
        assert_eq!(entry.state.read().status, connection::PeerStatus::Sighted);
        assert!(
            !entry.state.read().handshake.authenticated(),
            "no handshake should have run"
        );

        // A re-announce is idempotent — still no session, still Sighted.
        drop(entry);
        handle_signaling_inbound(
            &state,
            SignalingInbound::PeerAnnounced {
                device_id: peer.to_string(),
            },
        )
        .await;
        assert!(state.peers.get(peer).unwrap().session.lock().is_none());
    }

    #[tokio::test]
    async fn connect_peer_upgrades_a_silent_sighted_placeholder_to_a_session() {
        // The explicit dial: `connect_peer` opens the WebRTC session the Silent
        // announce path deliberately skipped, upgrading the discovery-only
        // placeholder in place (rather than short-circuiting on the stub).
        let state = build_test_state("silent-connect-peer");
        state.governance_state.write().kind = crate::network_state::NetworkKind::Silent;

        let peer = "peerpubkeyzzz-tech";
        // Discover first (session-less placeholder), as an announce would.
        note_sighted_without_dialing(&state, peer, "silent network");
        assert!(state.peers.get(peer).unwrap().session.lock().is_none());

        // Deliberate dial opens a real session on the same entry.
        connect_peer(&state, peer, false, None).await;
        assert!(
            state.peers.get(peer).unwrap().session.lock().is_some(),
            "connect_peer must open a session, upgrading the Sighted placeholder"
        );
    }

    #[tokio::test]
    async fn silent_network_suppresses_roster_gossip_predicate() {
        // The gossip gate: `broadcast_roster_summary` / `on_roster_request`
        // early-return on `!gossip_roster_enabled()`, which is exactly
        // "is this network Silent?".
        let state = build_test_state("silent-gossip-gate");
        assert!(
            state.gossip_roster_enabled(),
            "a non-silent network gossips its roster as before"
        );
        state.governance_state.write().kind = crate::network_state::NetworkKind::Silent;
        assert!(
            !state.gossip_roster_enabled(),
            "a silent network must suppress roster gossip"
        );
    }

    #[test]
    fn frame_cap_rejects_oversize_inbound_frames() {
        assert!(frame_within_cap(0));
        assert!(frame_within_cap(MAX_INBOUND_FRAME_BYTES));
        assert!(!frame_within_cap(MAX_INBOUND_FRAME_BYTES + 1));
        // The ceiling is generous (far above any real control frame) but
        // bounded — a regression that zeroed or ballooned it would trip here.
        assert!((1 << 20..=1 << 26).contains(&MAX_INBOUND_FRAME_BYTES));
    }

    #[tokio::test]
    async fn handle_inbound_frame_drops_an_oversize_frame() {
        // MOM-04: a giant frame short-circuits before the deserializer — no
        // parse attempt, no panic, and the peer's frame counter doesn't move.
        let state = build_test_state("oversize-frame");
        insert_session_less_peer(&state, "flooder", None);
        let huge = Bytes::from(vec![b' '; MAX_INBOUND_FRAME_BYTES + 1]);
        handle_inbound_frame(&state, "flooder", huge).await;
        let peer = state.peers.get("flooder").expect("peer present");
        assert_eq!(
            peer.state.read().diag.frames_in,
            0,
            "an oversize frame must be dropped before it counts as received"
        );
    }

    // ---- admission gate: pre-authentication application dispatch ----
    //
    // The bug these guard: an endpoint with a live DTLS data channel but an
    // unfinished ed25519 handshake + approval could drive application, RPC,
    // reliable, governance, and media handlers. The gate admits only handshake
    // protocol frames until the peer is authenticated + Active/Shelved.

    fn frame_bytes(msg: &MeshMessage) -> Bytes {
        Bytes::from(serde_json::to_vec(msg).expect("serialize test frame"))
    }

    fn set_admission(state: &NetworkState, peer: &str, authenticated: bool, status: PeerStatus) {
        let p = state.peers.get(peer).expect("peer present");
        let mut d = p.state.write();
        d.handshake = if authenticated {
            connection::Handshake::Classical
        } else {
            connection::Handshake::Waiting
        };
        d.status = status;
    }

    #[test]
    fn is_admitted_only_authenticated_active_or_shelved() {
        use PeerStatus::*;
        for status in [
            Sighted,
            Handshaking,
            PendingApproval,
            Reconnecting,
            Offline,
            Error,
        ] {
            let d = connection::PeerStateData {
                handshake: connection::Handshake::Classical,
                status,
                ..Default::default()
            };
            assert!(!d.is_admitted(), "{status:?} is not an admitted status");
        }
        for status in [Active, Shelved] {
            let ok = connection::PeerStateData {
                handshake: connection::Handshake::Classical,
                status,
                ..Default::default()
            };
            assert!(
                ok.is_admitted(),
                "authenticated {status:?} must be admitted"
            );
            let no_auth = connection::PeerStateData {
                handshake: connection::Handshake::Waiting,
                status,
                ..Default::default()
            };
            assert!(
                !no_auth.is_admitted(),
                "{status:?} without authentication is never admitted"
            );
        }
    }

    #[test]
    fn only_an_admitted_session_can_send_application_data() {
        use connection::{Handshake, PeerStateData};
        let frame = MeshMessage::Channel {
            channel: "test".into(),
            payload: serde_json::Value::Null,
        };
        for handshake in [
            Handshake::Waiting,
            Handshake::ResponseSent,
            Handshake::ProofVerified { hybrid: true },
            Handshake::NegotiatingHybrid,
            Handshake::Closing,
            Handshake::Classical,
            Handshake::Hybrid,
        ] {
            for status in [
                PeerStatus::Handshaking,
                PeerStatus::PendingApproval,
                PeerStatus::Active,
                PeerStatus::Shelved,
            ] {
                let data = PeerStateData {
                    handshake,
                    status,
                    ..Default::default()
                };
                assert_eq!(
                    can_send(&data, &frame),
                    matches!(handshake, Handshake::Hybrid | Handshake::Classical)
                        && matches!(status, PeerStatus::Active | PeerStatus::Shelved)
                );
            }
        }
    }

    #[tokio::test]
    async fn admission_gate_drops_application_traffic_before_authentication() {
        // Report cases 1,2,5,6: a Handshaking peer's application / reliable /
        // RPC / governance frame is dropped before it counts as received,
        // refreshes liveness, or reaches a handler.
        use crate::protocol::RosterRequestMessage;
        let cases: Vec<(&str, MeshMessage)> = vec![
            (
                "channel",
                MeshMessage::Channel {
                    channel: "secret".into(),
                    payload: serde_json::json!({ "steal": true }),
                },
            ),
            (
                "reliable",
                MeshMessage::ChannelSeq {
                    stream: 1,
                    seq: 1,
                    channel: "secret".into(),
                    payload: serde_json::json!(1),
                },
            ),
            (
                "rpc",
                MeshMessage::RpcRequest(RpcRequestMessage {
                    request_id: "r1".into(),
                    method: "drain".into(),
                    payload: serde_json::json!(1),
                    streaming: false,
                }),
            ),
            (
                "governance",
                MeshMessage::RosterRequest(RosterRequestMessage::default()),
            ),
        ];
        for (name, msg) in cases {
            let state = build_test_state(&format!("admit-drop-{name}"));
            insert_session_less_peer(&state, "attacker", None);
            set_admission(&state, "attacker", false, PeerStatus::Handshaking);

            handle_inbound_frame(&state, "attacker", frame_bytes(&msg)).await;

            let p = state.peers.get("attacker").expect("peer present");
            let d = p.state.read();
            assert_eq!(
                d.diag.frames_in, 0,
                "{name}: a pre-admission frame must not count as received"
            );
            assert!(
                d.last_recv_at.is_none(),
                "{name}: a pre-admission frame must not refresh liveness"
            );
            assert_eq!(
                d.admission_rejected, 1,
                "{name}: the pre-admission drop must be recorded"
            );
        }
    }

    #[tokio::test]
    async fn admission_gate_admits_application_traffic_from_active_peer() {
        // Report case 9: an admitted peer's application frame flows normally —
        // the gate must not break legitimate traffic.
        let state = build_test_state("admit-active-ok");
        insert_session_less_peer(&state, "member", None);
        set_admission(&state, "member", true, PeerStatus::Active);

        handle_inbound_frame(
            &state,
            "member",
            frame_bytes(&MeshMessage::Channel {
                channel: "chat".into(),
                payload: serde_json::json!("hi"),
            }),
        )
        .await;

        let p = state.peers.get("member").expect("peer present");
        let d = p.state.read();
        assert_eq!(d.diag.frames_in, 1, "an admitted peer's frame is processed");
        assert_eq!(d.admission_rejected, 0);
        assert!(d.last_recv_at.is_some());
    }

    #[tokio::test]
    async fn admission_gate_lets_protocol_frames_through_while_handshaking() {
        // Report case 4: handshake/approval frames pass even while the peer is
        // unauthenticated, so the handshake can actually complete.
        use crate::protocol::ApproveMessage;
        let state = build_test_state("admit-protocol-pass");
        insert_session_less_peer(&state, "peer", None);
        set_admission(&state, "peer", false, PeerStatus::Handshaking);

        handle_inbound_frame(
            &state,
            "peer",
            frame_bytes(&MeshMessage::Approve(ApproveMessage {})),
        )
        .await;

        let p = state.peers.get("peer").expect("peer present");
        assert_eq!(
            p.state.read().admission_rejected,
            0,
            "a handshake/approval frame must not be gated"
        );
    }

    #[tokio::test]
    async fn early_approve_cannot_activate_unauthenticated_peer() {
        // Report case 7: an `Approve` that arrives before authentication (and a
        // `roster_approve` that latched `local_approve_sent`) must NOT promote
        // the peer to Active. The latch is harmless; the transition now requires
        // `authenticated` (the full handshake→Active path is covered by the
        // two_peer_handshake / governance integration tests).
        let state = build_test_state("admit-early-approve");
        insert_session_less_peer(&state, "peer", None);
        set_admission(&state, "peer", false, PeerStatus::Handshaking);
        {
            let p = state.peers.get("peer").expect("peer present");
            p.state.write().local_approve_sent = true;
        }

        handshake::on_approve(&state, "peer").await;

        let p = state.peers.get("peer").expect("peer present");
        let d = p.state.read();
        assert!(d.remote_approve_seen, "the approve is recorded");
        assert!(
            !matches!(d.status, PeerStatus::Active),
            "an unauthenticated peer must never reach Active"
        );
    }

    #[tokio::test]
    async fn failed_approve_send_unlatches_so_a_later_trigger_can_resend() {
        // The one-way trust wedge: a roster-driven approve can fire before
        // the peer's data channel opens, and the send fails. Leaving
        // `local_approve_sent` latched true meant every later call
        // short-circuited on "already sent" — the peer never received our
        // approve and sat in PendingApproval refusing our app traffic,
        // while we went Active the moment theirs landed. A failed send
        // must reset the latch so the handshake that starts when the
        // channel opens re-runs auto-approve and actually delivers it.
        let state = build_test_state("approve-unlatch");
        insert_session_less_peer(&state, "early-peer", None); // no session → the send fails
        handshake::send_local_approve(&state, "early-peer").await;
        let peer = state.peers.get("early-peer").expect("peer present");
        assert!(
            !peer.state.read().local_approve_sent,
            "a failed approve send must not read as delivered"
        );
    }

    #[tokio::test]
    async fn connect_timeout_reclaims_a_peer_whose_data_channel_never_opened() {
        // A session created long ago whose data channel never opened is a
        // failed attempt — the connect-timeout watchdog must reclaim it so
        // discovery rebuilds. This is the teardown authority that replaced
        // the ICE-checking timeout; it keys off the reliable milestone.
        let state = build_test_state("connect-timeout-drop");
        insert_session_less_peer(&state, "stuck-peer", None);
        {
            let peer = state.peers.get("stuck-peer").expect("peer present");
            let mut d = peer.state.write();
            d.session_started_at = Some(pre_connect_timeout_instant());
            d.data_channel_open = false;
        }
        ice_watchdog::poll_all(&state).await;
        assert!(
            !state.peers.contains_key("stuck-peer"),
            "a session whose data channel never opened past the deadline must be reclaimed"
        );
    }

    #[test]
    fn connecting_stuck_detection_keys_off_data_channel_and_age() {
        let grace = scheduler::RESTART_TRAFFIC_GRACE_MS;
        let old = Instant::now()
            .checked_sub(Duration::from_millis(grace + 1_000))
            .expect("clock headroom");

        // Fresh session, channel not open yet → still legitimately
        // negotiating, NOT stuck (don't churn a new attempt).
        let fresh = connection::PeerStateData {
            session_started_at: Some(Instant::now()),
            data_channel_open: false,
            ..Default::default()
        };
        assert!(!connecting_stuck_past_grace(&fresh, grace));

        // Old session, channel still never opened → stuck; a fresh offer
        // should rebuild rather than renegotiate onto the corpse.
        let stuck = connection::PeerStateData {
            session_started_at: Some(old),
            data_channel_open: false,
            ..Default::default()
        };
        assert!(connecting_stuck_past_grace(&stuck, grace));

        // Channel opened → never "stuck" regardless of age; liveness is the
        // heartbeat's job from here, and an offer is a real renegotiation.
        let open = connection::PeerStateData {
            session_started_at: Some(old),
            data_channel_open: true,
            ..Default::default()
        };
        assert!(!connecting_stuck_past_grace(&open, grace));
    }

    #[tokio::test]
    async fn restart_verify_rebuilds_a_restart_that_never_carried_traffic() {
        // A peer stuck in IceRestart whose clock is older than the deadline,
        // with no session (so it reads as "ICE not up" → the connect-timeout
        // deadline applies): the restart never confirmed via traffic, so it
        // must be rebuilt. data_channel_open=true keeps the connect-timeout
        // watchdog out of it, isolating the restart-verify path.
        let state = build_test_state("restart-verify-drop");
        insert_session_less_peer(&state, "dead-restart", None);
        {
            let peer = state.peers.get("dead-restart").expect("peer present");
            let mut d = peer.state.write();
            d.data_channel_open = true;
            d.session_started_at = None;
            d.tier = ConnectionTier::IceRestart {
                started: pre_connect_timeout_instant(),
            };
        }
        ice_watchdog::poll_all(&state).await;
        assert!(
            !state.peers.contains_key("dead-restart"),
            "a restart that never confirmed via traffic past the deadline must be rebuilt"
        );
    }

    #[tokio::test]
    async fn restart_verify_spares_a_fresh_restart() {
        // A just-kicked restart must be given time to confirm, not rebuilt
        // on the first poll.
        let state = build_test_state("restart-verify-keep");
        insert_session_less_peer(&state, "fresh-restart", None);
        {
            let peer = state.peers.get("fresh-restart").expect("peer present");
            let mut d = peer.state.write();
            d.data_channel_open = true;
            d.session_started_at = None;
            d.tier = ConnectionTier::IceRestart {
                started: Instant::now(),
            };
        }
        ice_watchdog::poll_all(&state).await;
        assert!(
            state.peers.contains_key("fresh-restart"),
            "a just-kicked restart must be given its grace, not rebuilt immediately"
        );
    }

    #[tokio::test]
    async fn connect_timeout_spares_a_peer_whose_data_channel_opened() {
        // Same old session clock, but the data channel opened — so liveness
        // is the heartbeat's job now, not the connect-timeout's. ICE state
        // could say anything; once the channel is up this watchdog must
        // never touch the peer.
        let state = build_test_state("connect-timeout-keep");
        insert_session_less_peer(&state, "live-peer", None);
        {
            let peer = state.peers.get("live-peer").expect("peer present");
            let mut d = peer.state.write();
            d.session_started_at = Some(pre_connect_timeout_instant());
            d.data_channel_open = true;
        }
        ice_watchdog::poll_all(&state).await;
        assert!(
            state.peers.contains_key("live-peer"),
            "once the data channel has opened, the connect-timeout must never reclaim the peer"
        );
    }

    #[tokio::test]
    async fn reconnect_intent_is_due_once_then_backs_off() {
        // A freshly recorded intent is due immediately (so the next tick
        // re-offers it), then the backoff pushes it out — it must NOT come due
        // on every tick (that would publish an offer per tick).
        let state = build_test_state("reconnect-intent-due");
        state.record_reconnect_intent("peer-x", false);
        assert_eq!(
            state.due_reconnect_intents(),
            vec!["peer-x".to_string()],
            "a fresh intent is due immediately"
        );
        assert!(
            state.due_reconnect_intents().is_empty(),
            "after servicing, the intent backs off and isn't due again on the very next tick"
        );
        assert!(
            state.has_reconnect_intent("peer-x"),
            "backing off keeps the intent — it's retried later, not dropped"
        );
    }

    #[tokio::test]
    async fn unanswered_rebuilds_back_off_until_peer_returns() {
        let state = build_test_state("unanswered-rebuilds");
        let peer = "unanswered-peer";
        let mut now = Instant::now();
        for delay in [2, 8, 30, 60, 120, 120] {
            state.record_reconnect_intent(peer, false);
            state.back_off_unanswered_connect(peer, now);
            assert!(state.unanswered_connect_delayed(peer, now + Duration::from_secs(delay - 1)));
            assert!(!state.unanswered_connect_delayed(peer, now + Duration::from_secs(delay)));
            now += Duration::from_secs(delay + 30);
        }
        assert!(
            state.flush_reconnect_intents().is_empty(),
            "relay reconnect must not bypass backoff"
        );
        ensure_peer_session(&state, peer.into(), Role::Offerer).await;
        assert!(
            !state.peers.contains_key(peer),
            "discovery must not bypass backoff"
        );
        state.allow_reconnect_now(peer);
        assert!(!state.unanswered_connect_delayed(peer, Instant::now()));
        state.clear_reconnect_intent(peer);
        assert!(!state.has_reconnect_intent(peer));
    }

    #[tokio::test]
    async fn only_a_current_answer_can_signal_a_rebuilt_remote() {
        if cfg!(windows) && std::env::var("MYOWNMESH_RUN_LAN_TESTS").as_deref() != Ok("1") {
            return;
        }
        let state = build_test_state("rebuilt-answer");
        // Sort after the local identity so we are the deterministic offerer.
        let id = format!("{}z", state.identity.public_id());
        let mut outbound = state.take_signaling_outbound_rx().unwrap();
        ensure_peer_session(&state, id.clone(), Role::Offerer).await;
        let SignalingOutbound::Offer { offer_id, sdp, .. } = outbound.try_recv().unwrap() else {
            panic!("expected an initial offer");
        };
        let (session, epoch) = {
            let peer = state.peers.get(&id).unwrap();
            let session = peer.session.lock().clone().unwrap();
            (session, peer.epoch)
        };
        let answer = |offer_id, sdp| SignalingInbound::Answer {
            device_id: id.clone(),
            offer_id,
            sdp,
        };
        let (first, _rx) = state
            .transport
            .open_peer(Role::Answerer, &[], &[])
            .await
            .unwrap();
        first
            .set_remote_description(RTCSessionDescription::offer(sdp).unwrap())
            .await
            .unwrap();
        let initial = first.create_answer().await.unwrap();
        handle_signaling_inbound(&state, answer(offer_id.clone(), initial.sdp.clone())).await;
        assert_eq!(
            session.remote_fingerprint().await,
            first.local_fingerprint().await
        );
        assert!(!session.remote_rebuilt(&initial.sdp).await);
        assert!(!session.remote_rebuilt("v=0\r\n").await);

        // A fresh peer answers a re-offer on the old session. Deliver the
        // changed fingerprint with a superseded id first, then the right id.
        let (next, _rx2) = state
            .transport
            .open_peer(Role::Answerer, &[], &[])
            .await
            .unwrap();
        next.set_remote_description(session.create_offer().await.unwrap())
            .await
            .unwrap();
        let current = issue_offer_id(&state, &id, epoch).unwrap();
        let changed = next.create_answer().await.unwrap().sdp;
        // A late trickle from the previous answer must be distinguishable
        // from an early trickle for the current one, even on the same host.
        let mut old = crate::transport::LocalIceCandidate {
            candidate: "candidate:1 1 udp 2122260223 192.0.2.1 42000 typ host".into(),
            sdp_mid: None,
            sdp_mline_index: None,
            username_fragment: None,
        };
        let mut early = old.clone();
        first.tag_local_candidate(&mut old);
        next.tag_local_candidate(&mut early);
        let expected = crate::transport::webrtc::sdp_ice_ufrags(&changed);
        assert!(!crate::transport::webrtc::candidate_matches_ufrags(
            &old, &expected
        ));
        assert!(crate::transport::webrtc::candidate_matches_ufrags(
            &early, &expected
        ));
        handle_signaling_inbound(
            &state,
            SignalingInbound::Candidate {
                device_id: id.clone(),
                candidate: early,
            },
        )
        .await;
        assert_eq!(
            state
                .peers
                .get(&id)
                .unwrap()
                .state
                .read()
                .pending_remote_candidates
                .len(),
            1
        );
        handle_signaling_inbound(&state, answer(offer_id, changed.clone())).await;
        assert!(peer_epoch_matches(&state, &id, epoch));
        assert!(session.awaiting_answer());
        handle_signaling_inbound(&state, answer(current, changed)).await;
        assert_ne!(state.peers.get(&id).unwrap().epoch, epoch);
        assert!(state
            .peers
            .get(&id)
            .unwrap()
            .state
            .read()
            .pending_remote_candidates
            .is_empty());
        assert!(matches!(
            outbound.try_recv(),
            Ok(SignalingOutbound::Offer { .. })
        ));
        first.close().await.unwrap();
        next.close().await.unwrap();
    }

    #[tokio::test]
    async fn replayed_offer_recovers_a_lost_answer_and_trickle_candidates() {
        if cfg!(windows) && std::env::var("MYOWNMESH_RUN_LAN_TESTS").as_deref() != Ok("1") {
            return;
        }
        let offerer = build_test_state("offer-replay-offerer");
        let answerer = build_test_state("offer-replay-answerer");
        let from = offerer.identity.public_id().to_string();
        let to = answerer.identity.public_id().to_string();
        let mut offers = offerer.take_signaling_outbound_rx().unwrap();
        let mut answers = answerer.take_signaling_outbound_rx().unwrap();

        ensure_peer_session(&offerer, to.clone(), Role::Offerer).await;
        let SignalingOutbound::Offer {
            offer_id: id, sdp, ..
        } = offers.try_recv().unwrap()
        else {
            panic!("expected initial offer");
        };
        handle_signaling_inbound(
            &answerer,
            SignalingInbound::Offer {
                device_id: from.clone(),
                offer_id: id.clone(),
                sdp,
            },
        )
        .await;
        assert!(matches!(
            answers.try_recv().unwrap(),
            SignalingOutbound::Answer { .. }
        ));
        // Drop that answer. These test states have no transport-event pump on
        // the engine side, so both sides' trickle candidates are also lost.
        let (receiver, epoch) = {
            let peer = answerer.peers.get(&from).unwrap();
            let session = peer.session.lock().clone().unwrap();
            (session, peer.epoch)
        };
        let sender = offerer
            .peers
            .get(&to)
            .unwrap()
            .session
            .lock()
            .clone()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(6), async {
            loop {
                let offer = sender.local_sdp(RTCSdpType::Offer).await.unwrap();
                let answer = receiver.local_sdp(RTCSdpType::Answer).await.unwrap();
                if offer.contains("a=candidate:") && answer.contains("a=candidate:") {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("both peers gathered candidates");
        offerer
            .peers
            .get(&to)
            .unwrap()
            .state
            .write()
            .last_offer_sent_at =
            Some(Instant::now() - Duration::from_millis(scheduler::INITIAL_OFFER_REPLAY_MS));
        replay_initial_offer(&offerer, &to).await;
        let stats = offerer.traffic_snapshot().recovery;
        assert_eq!(stats.initial_offers, 1);
        assert_eq!(stats.replayed_offers, 1);
        assert_eq!(stats.recovery_offers, 0);
        let SignalingOutbound::Offer { offer_id, sdp, .. } = offers.try_recv().unwrap() else {
            panic!("expected replayed offer");
        };
        assert_eq!(offer_id, id);
        assert!(sdp.contains("a=candidate:"));
        handle_signaling_inbound(
            &answerer,
            SignalingInbound::Offer {
                device_id: from.clone(),
                offer_id,
                sdp,
            },
        )
        .await;
        assert_eq!(answerer.peers.get(&from).unwrap().epoch, epoch);
        let SignalingOutbound::Answer { offer_id, sdp, .. } = answers.try_recv().unwrap() else {
            panic!("expected replayed answer");
        };
        assert_eq!(offer_id, id);
        assert!(sdp.contains("a=candidate:"));
        handle_signaling_inbound(
            &offerer,
            SignalingInbound::Answer {
                device_id: to,
                offer_id,
                sdp,
            },
        )
        .await;
        tokio::time::timeout(Duration::from_secs(8), async {
            while !receiver.has_data_channel().await {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("data channel recovered using the replayed SDP");
        sender.close().await.unwrap();
        receiver.close().await.unwrap();
    }

    #[tokio::test]
    async fn socket_pressure_does_not_announce_or_burn_reconnect_backoff() {
        let state = build_test_state("socket-pressure-pauses-reconnect");
        let mut outbound = state
            .take_signaling_outbound_rx()
            .expect("outbound receiver");
        assert!(state.note_local_socket_pressure());
        state.record_reconnect_intent("peer-pressure", false);

        assert!(!maybe_reactive_announce(&state));
        service_reconnect_intents(&state).await;
        assert!(
            matches!(
                outbound.try_recv(),
                Err(tokio::sync::mpsc::error::TryRecvError::Empty)
            ),
            "pressure must not emit an announce or offer"
        );
        assert_eq!(
            state.due_reconnect_intents(),
            vec!["peer-pressure".to_string()],
            "the due intent proves the paused supervisor did not advance its backoff"
        );
    }

    #[tokio::test]
    async fn socket_pressure_blocks_announce_driven_reoffer_without_stamping_throttle() {
        let state = build_test_state("pressure-blocks-announce-reoffer");
        let peer_id = "z".repeat(60);
        assert!(state.identity.public_id() < peer_id.as_str());
        insert_session_less_peer(&state, &peer_id, None);
        assert!(state.note_local_socket_pressure());

        handle_signaling_inbound(
            &state,
            SignalingInbound::PeerAnnounced {
                device_id: peer_id.clone(),
            },
        )
        .await;

        let peer = state.peers.get(&peer_id).expect("peer remains tracked");
        assert!(
            peer.state.read().last_offer_sent_at.is_none(),
            "a suppressed reoffer must not consume its per-peer throttle"
        );
    }

    #[tokio::test]
    async fn pressure_deferred_renegotiation_is_coalesced_for_recovery() {
        let state = build_test_state("pressure-defers-renegotiation");
        assert!(state.note_local_socket_pressure());

        renegotiate_ice(&state, "peer-a", false, "test", None).await;
        renegotiate_ice(&state, "peer-a", true, "test", None).await;

        assert_eq!(
            state.take_deferred_ice_restarts(),
            vec![("peer-a".to_string(), true)]
        );
    }

    #[tokio::test]
    async fn hybrid_io_only_replays_reliable_traffic_after_transport_failure() {
        for (error, retry) in [
            (Error::Transport("interrupted write".into()), true),
            (Error::Verification("invalid TLS proof".into()), false),
        ] {
            let state = build_test_state("hybrid-io");
            let id = "peer-io";
            insert_session_less_peer(&state, id, None);
            let epoch = state.peers.get(id).unwrap().epoch;
            let (tx, mut rx) = tokio::sync::oneshot::channel();
            reliable::enqueue(&state, id, "test", serde_json::json!(1), None, tx).await;
            assert_eq!(reliable::pending_total(&state), 1);
            // A late error on a prior session cannot consume this outbox.
            hybrid_io(&state, id, epoch.wrapping_add(1), async {
                Err::<(), _>(Error::Verification("stale proof".into()))
            })
            .await;
            assert!(state.peers.contains_key(id));
            assert_eq!(reliable::pending_total(&state), 1);
            hybrid_io(&state, id, epoch, async { Err::<(), _>(error) }).await;
            assert!(!state.peers.contains_key(id));
            assert_eq!(reliable::pending_total(&state), usize::from(retry));
            if !retry {
                assert!(rx.try_recv().unwrap().is_err());
            }
        }
    }

    #[tokio::test]
    async fn epoch_guarded_drop_cannot_remove_a_replacement_generation() {
        let state = build_test_state("epoch-guarded-drop");
        insert_session_less_peer(&state, "peer-epoch-drop", None);
        let current_epoch = state
            .peers
            .get("peer-epoch-drop")
            .expect("peer present")
            .epoch;

        assert!(
            !drop_peer_if_epoch(
                &state,
                "peer-epoch-drop",
                current_epoch.wrapping_add(1),
                DropReason::HeartbeatTimeout,
            )
            .await
        );
        assert!(state.peers.contains_key("peer-epoch-drop"));
        assert!(!state.peer_is_closing("peer-epoch-drop"));
    }

    #[tokio::test]
    async fn reconnect_intent_cleared_on_success() {
        let state = build_test_state("reconnect-intent-clear");
        state.record_reconnect_intent("peer-y", false);
        assert!(state.has_reconnect_intent("peer-y"));
        state.clear_reconnect_intent("peer-y");
        assert!(!state.has_reconnect_intent("peer-y"));
        assert!(state.due_reconnect_intents().is_empty());
    }

    #[test]
    fn relay_rescue_redials_immediately_then_requires_confirmation_or_backoff() {
        let state = build_test_state("relay-rescue-watch");
        let (signal, generation) = tokio::sync::watch::channel(0u64);
        state.set_relay_reconnect(Arc::new(signal));

        assert_eq!(state.request_relay_reconnect_throttled("peer-a"), Some(1));
        assert_eq!(*generation.borrow(), 1, "the first rescue redials now");
        assert_eq!(
            state.request_relay_reconnect_throttled("peer-b"),
            None,
            "another dead peer cannot bypass the network-global backoff"
        );
        assert_eq!(*generation.borrow(), 1);

        state.note_remote_candidate("peer-b");
        assert_eq!(
            state.request_relay_reconnect_throttled("peer-a"),
            None,
            "a different peer cannot falsely confirm the attempted rescue"
        );
        state.note_remote_candidate("peer-a");
        assert_eq!(state.request_relay_reconnect_throttled("peer-a"), Some(1));
        assert_eq!(
            *generation.borrow(),
            2,
            "confirmed candidate delivery resets the rescue state"
        );
    }

    #[tokio::test]
    async fn reconnect_intent_expires_after_grace() {
        // Past the reconnecting grace, an intent is given up — dropped, never
        // retried — so a peer that genuinely went away can't spin forever.
        let state = build_test_state("reconnect-intent-expire");
        state.record_reconnect_intent("peer-z", false);
        let deadline = state.reconnect_intents.lock()["peer-z"].give_up_at;
        for _ in 0..5 {
            state.back_off_unanswered_connect("peer-z", deadline);
            assert_eq!(
                state.reconnect_intents.lock()["peer-z"].give_up_at,
                deadline
            );
        }
        {
            let mut map = state.reconnect_intents.lock();
            let intent = map.get_mut("peer-z").expect("intent present");
            intent.give_up_at = std::time::Instant::now() - std::time::Duration::from_millis(1);
        }
        state.begin_peer_close("peer-z");
        assert!(state.flush_reconnect_intents().is_empty());
        assert!(state.has_reconnect_intent("peer-z"));
        state.record_reconnect_intent("peer-z", false);
        state.finish_peer_close("peer-z");
        assert!(
            state.due_reconnect_intents().is_empty(),
            "an intent past its grace is given up, not retried"
        );
        assert!(!state.has_reconnect_intent("peer-z"));
    }

    #[tokio::test]
    async fn evicted_peer_drop_never_rearms_reconnect() {
        // The evicted-peer loop guard. A device our own signed state has
        // evicted must not be self-dialed back: its post-deny channel close
        // arrives as a "recoverable" IceFailed, and since we hold the lex-lower
        // id we're its offerer — so without the guard `drop_peer` re-arms a
        // reconnect intent, the 2 s tick reconnects, the handshake re-denies,
        // the channel closes, and it drops again, forever. Dropping an evicted
        // peer is intentional teardown, so no intent is left behind; the peer's
        // own announce (answered + re-denied with proof) is the only thing that
        // re-opens a session, so convergence keeps its channel without the spin.
        use crate::network_state::{
            transition_payload, NetworkState as GovState, Transition, TransitionVariant,
        };
        use crate::{NetworkKind, Role};

        let state = build_test_state("evicted-no-reconnect");
        let net = state.network_id.clone();

        // Both must sort lex-greater than any base32 identity so `we_offer`
        // holds (we're the offerer) and dash-free so `pubkey_part` leaves the id
        // whole and the evict target matches. base32-lowercase tops out at 'z' in
        // a 52-char id, so any all-'z' string longer than 52 chars clears every
        // identity deterministically — a plain "y"*60 did not (a ~3 % of ephemeral
        // identities that happen to start with 'z' sort above it, flaking the
        // precondition assert). Distinct lengths keep the two ids distinct.
        let evicted = "z".repeat(60);
        let live = "z".repeat(61);
        assert!(
            state.identity.public_id() < evicted.as_str()
                && state.identity.public_id() < live.as_str(),
            "test ids must sort above our identity so we're their offerer"
        );

        // Seed a Closed governance whose signed member log evicts `evicted`.
        let owner = crate::identity::Identity::ephemeral();
        let owner_pk = owner.public_id().to_string();
        {
            let mut gov = state.governance_state.write();
            *gov = GovState::empty_for(&net);
            gov.kind = NetworkKind::Closed;
            gov.roles.insert(owner_pk.clone(), Role::Owner);
            let signed = |variant: TransitionVariant, at: u64| {
                let payload = transition_payload(&net, &variant);
                Transition {
                    witness: None,
                    at,
                    signatures: vec![crate::signing::sign_with(owner.signing_key(), &payload)],
                    signers: vec![owner_pk.clone()],
                    variant,
                }
            };
            gov.member_log = vec![
                signed(
                    TransitionVariant::RoleGrant {
                        target: evicted.clone(),
                        role: Role::Member,
                    },
                    1,
                ),
                signed(
                    TransitionVariant::Evict {
                        target: evicted.clone(),
                    },
                    2,
                ),
            ];
        }
        assert!(
            governance::log_evicted(&state, &evicted),
            "seed must make the target read as evicted"
        );
        assert!(
            !governance::log_evicted(&state, &live),
            "the control peer must not read as evicted"
        );

        // The evicted peer: its IceFailed drop must leave no reconnect intent.
        insert_session_less_peer(&state, &evicted, None);
        drop_peer(&state, &evicted, DropReason::IceFailed).await;
        assert!(
            !state.has_reconnect_intent(&evicted),
            "an evicted peer's drop must not arm a reconnect intent"
        );

        // Control: a non-evicted offerer-role peer with the identical drop DOES
        // self-reconnect — proving the guard, not the plumbing, suppresses the
        // evicted one.
        insert_session_less_peer(&state, &live, None);
        drop_peer(&state, &live, DropReason::IceFailed).await;
        assert!(
            state.has_reconnect_intent(&live),
            "a non-evicted offerer-role peer still self-reconnects on IceFailed"
        );
    }

    #[tokio::test]
    async fn flush_reconnect_intents_returns_all_and_backs_off() {
        // The relay-reconnect event flushes every owed intent at once; flushing
        // advances each backoff so the tick doesn't immediately re-offer them.
        let state = build_test_state("reconnect-intent-flush");
        state.record_reconnect_intent("a", false);
        state.record_reconnect_intent("b", false);
        let mut flushed = state.flush_reconnect_intents();
        flushed.sort();
        assert_eq!(flushed, vec!["a".to_string(), "b".to_string()]);
        assert!(
            state.due_reconnect_intents().is_empty(),
            "flushing advanced the backoff, so the tick won't double-offer the same intents"
        );
    }

    #[tokio::test]
    async fn zombie_session_cleared_on_stale_inbound() {
        let state = build_test_state("zombie-clear");
        insert_session_less_peer(&state, "peer-zombie", Some(stale_instant()));
        assert!(state.peers.contains_key("peer-zombie"));
        clear_stale_session_if_zombie(&state, "peer-zombie").await;
        assert!(
            !state.peers.contains_key("peer-zombie"),
            "a peer silent past STALE_INBOUND_MS must be dropped so the inbound announce/offer rebuilds it"
        );
    }

    #[tokio::test]
    async fn recently_active_peer_not_cleared() {
        let state = build_test_state("fresh-keep");
        insert_session_less_peer(&state, "peer-fresh", Some(Instant::now()));
        clear_stale_session_if_zombie(&state, "peer-fresh").await;
        assert!(
            state.peers.contains_key("peer-fresh"),
            "a peer that received recently must be kept — in-place ICE recovery, not a full rebuild"
        );
    }

    #[tokio::test]
    async fn peer_without_inbound_not_cleared() {
        let state = build_test_state("none-keep");
        insert_session_less_peer(&state, "peer-handshaking", None);
        clear_stale_session_if_zombie(&state, "peer-handshaking").await;
        assert!(
            state.peers.contains_key("peer-handshaking"),
            "a peer with no inbound yet (mid-handshake / Sighted) must be left for the re-offer path"
        );
    }

    #[tokio::test]
    async fn stale_session_transport_event_is_ignored() {
        let state = build_test_state("epoch-guard");
        insert_session_less_peer(&state, "peer-epoch", Some(Instant::now()));
        let epoch = state.peers.get("peer-epoch").expect("peer present").epoch;

        // A DataChannelClosed pumped in from a torn-down session (epoch no
        // longer current) must not drop the live replacement peer — this is
        // the spurious post-rebuild `IceFailed` we saw amplifying the flap.
        handle_transport_event(
            &state,
            "peer-epoch".to_string(),
            epoch.wrapping_add(1),
            TransportEvent::DataChannelClosed,
        )
        .await;
        assert!(
            state.peers.contains_key("peer-epoch"),
            "a DataChannelClosed from a stale session epoch must be ignored, not drop the live peer"
        );

        // The current session's close is still honored.
        handle_transport_event(
            &state,
            "peer-epoch".to_string(),
            epoch,
            TransportEvent::DataChannelClosed,
        )
        .await;
        assert!(
            !state.peers.contains_key("peer-epoch"),
            "a DataChannelClosed from the current session epoch drops the peer as before"
        );
    }

    #[tokio::test]
    async fn offline_flag_round_trips_and_reports_edges() {
        let state = build_test_state("offline-flag");
        assert!(!state.is_offline(), "a fresh state is online");
        // online → offline: swap returns the previous value (false).
        assert!(!state.set_offline(true));
        assert!(state.is_offline());
        // offline → offline: previous value is true (no edge).
        assert!(state.set_offline(true));
        // offline → online: previous value is true (the returning edge).
        assert!(state.set_offline(false));
        assert!(!state.is_offline());
    }

    #[tokio::test]
    async fn renegotiate_ice_is_a_noop_while_offline() {
        let state = build_test_state("offline-reneg");
        state.set_offline(true);
        // The offline guard sits ahead of every peer-map / session access,
        // so a renegotiation request while offline simply returns — no
        // gather attempt, no panic on a peer that isn't there.
        renegotiate_ice(&state, "ghost-peer", true, "test", None).await;
        assert!(
            state.peers.is_empty(),
            "renegotiate_ice must not touch state while offline"
        );
    }

    #[tokio::test]
    async fn reoffer_after_failed_answer_is_a_noop_while_offline() {
        let state = build_test_state("offline-reoffer");
        state.set_offline(true);
        // Same guard: a late/stale answer that can't apply must not kick a
        // rebuild while the interface is down.
        reoffer_after_failed_answer(&state, "ghost-peer").await;
        assert!(state.peers.is_empty());
    }

    #[tokio::test]
    async fn stale_peer_mid_ice_restart_is_not_cleared() {
        let state = build_test_state("restart-keep");
        // Inbound is pre-wake-stale (the condition that fires the zombie
        // clear), but an in-place ICE restart is in flight — the session is
        // recovering, not wedged. It must survive: dropping it here is what
        // guillotined the restart-before-drop path after a wake.
        insert_session_less_peer(&state, "peer-restarting", Some(stale_instant()));
        {
            let peer = state.peers.get("peer-restarting").expect("peer present");
            peer.state.write().tier = ConnectionTier::IceRestart {
                started: Instant::now(),
            };
        }
        clear_stale_session_if_zombie(&state, "peer-restarting").await;
        assert!(
            state.peers.contains_key("peer-restarting"),
            "a peer with an in-flight ICE restart must survive the stale-inbound zombie check"
        );
    }

    /// The headline case: an Active session that's gone silent (its ICE
    /// would falsely read `Connected`, so the zombie clear leaves it) is
    /// confirmed by traffic on the peer's re-announce and rebuilt when no
    /// frame answers — recovery driven by presence, not by a `Leave`.
    #[tokio::test]
    async fn silent_active_session_rebuilt_on_reannounce() {
        let state = build_test_state("announce-probe-drop");
        insert_session_less_peer(&state, "peer-silent", Some(past_announce_liveness_window()));
        state
            .peers
            .get("peer-silent")
            .expect("peer present")
            .state
            .write()
            .status = PeerStatus::Active;

        confirm_active_session_on_announce(&state, "peer-silent").await;

        // The probe pinged (no session, so the ping no-ops) and scheduled a
        // confirm sweep; with nothing answering, the silent session is
        // reclaimed within the probe delay.
        let deadline = Instant::now() + Duration::from_secs(5);
        while state.peers.contains_key("peer-silent") {
            if Instant::now() > deadline {
                panic!("a silent Active session must be rebuilt after the announce-driven probe");
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    #[tokio::test]
    async fn probe_answered_by_traffic_keeps_the_session() {
        // The teardown is keyed off inbound traffic, never a timer or ICE
        // state: if a frame arrives during the confirm window — a pong
        // answering the probe — the session is genuinely alive and must
        // survive, even though `last_recv_at` looked stale when we pinged.
        let state = build_test_state("announce-probe-answered");
        insert_session_less_peer(
            &state,
            "peer-answers",
            Some(past_announce_liveness_window()),
        );
        state
            .peers
            .get("peer-answers")
            .expect("peer present")
            .state
            .write()
            .status = PeerStatus::Active;

        confirm_active_session_on_announce(&state, "peer-answers").await;
        // Inbound traffic answers the probe partway through the confirm
        // window — a real pong refreshes `last_recv_at` exactly this way,
        // landing well before the sweep at `WAKE_PROBE_DELAY_MS`.
        tokio::time::sleep(Duration::from_millis(scheduler::WAKE_PROBE_DELAY_MS / 3)).await;
        state
            .peers
            .get("peer-answers")
            .expect("peer present")
            .state
            .write()
            .last_recv_at = Some(Instant::now());

        // Wait past the sweep; the session must survive because traffic
        // confirmed it, even though it looked stale when we pinged.
        tokio::time::sleep(Duration::from_millis(scheduler::WAKE_PROBE_DELAY_MS)).await;
        assert!(
            state.peers.contains_key("peer-answers"),
            "a probe answered by inbound traffic must not rebuild the session"
        );
    }

    #[tokio::test]
    async fn fresh_active_session_not_probed_on_reannounce() {
        // A peer we've heard from within the staleness window is healthy —
        // its heartbeat pong keeps `last_recv_at` fresh — so a routine
        // re-announce must not probe (let alone rebuild) it.
        let state = build_test_state("announce-probe-fresh");
        insert_session_less_peer(&state, "peer-fresh", Some(Instant::now()));
        state
            .peers
            .get("peer-fresh")
            .expect("peer present")
            .state
            .write()
            .status = PeerStatus::Active;

        confirm_active_session_on_announce(&state, "peer-fresh").await;

        let peer = state
            .peers
            .get("peer-fresh")
            .expect("fresh peer must survive");
        assert!(
            peer.state.read().last_liveness_probe_at.is_none(),
            "a peer we've heard from recently must not be probed"
        );
    }

    #[tokio::test]
    async fn routine_heartbeat_gap_does_not_arm_announce_probe() {
        let state = build_test_state("announce-probe-within-heartbeat");
        let last_rx =
            Instant::now() - Duration::from_millis(scheduler::HEARTBEAT_INTERVAL_MS - 1_000);
        insert_session_less_peer(&state, "idle-peer", Some(last_rx));
        set_admission(&state, "idle-peer", true, PeerStatus::Active);

        confirm_active_session_on_announce(&state, "idle-peer").await;

        let peer = state
            .peers
            .get("idle-peer")
            .expect("idle peer remains visible");
        assert!(peer.state.read().last_liveness_probe_at.is_none());
    }

    fn media_liveness_events() -> Vec<TransportEvent> {
        use crate::transport::webrtc::{AudioSample, VideoSample};
        vec![
            TransportEvent::VideoSample(VideoSample {
                rtp_timestamp: 90_000,
                key: true,
                lane: 0,
                sequence: 1,
                data: bytes::Bytes::from_static(&[0, 0, 0, 1, 0x65, 1]),
            }),
            TransportEvent::AudioSample(AudioSample {
                rtp_timestamp: 48_000,
                lane: 0,
                data: bytes::Bytes::from_static(&[0xf8, 0xff, 0xfe]),
            }),
        ]
    }

    #[tokio::test]
    async fn discovery_departure_preserves_fresh_media_but_explicit_leave_drops_it() {
        let state = build_test_state("diagnostic-discovery-departure");
        let peer_id = "streamer";
        insert_session_less_peer(&state, peer_id, None);
        set_admission(&state, peer_id, true, PeerStatus::Active);
        let epoch = state.peers.get(peer_id).unwrap().epoch;
        handle_transport_event(
            &state,
            peer_id.into(),
            epoch,
            media_liveness_events().remove(0),
        )
        .await;
        assert!(state
            .peers
            .get(peer_id)
            .unwrap()
            .state
            .read()
            .last_recv_at
            .is_some());
        let mut events = state.events_tx.subscribe();
        handle_signaling_inbound(
            &state,
            SignalingInbound::DiscoveryLost {
                device_id: peer_id.into(),
            },
        )
        .await;
        assert!(
            state.peers.contains_key(peer_id),
            "discovery removal must not remove a receiving peer"
        );
        while let Ok(event) = events.try_recv() {
            assert!(!matches!(event, MeshEvent::Peer(PeerEvent::Dropped { .. })));
        }
        assert_eq!(state.peers.get(peer_id).unwrap().epoch, epoch);
        handle_signaling_inbound(
            &state,
            SignalingInbound::PeerLeft {
                device_id: peer_id.into(),
            },
        )
        .await;
        assert!(!state.peers.contains_key(peer_id));
        let mut observed_user_left = false;
        while let Ok(event) = events.try_recv() {
            observed_user_left |= matches!(
                event,
                MeshEvent::Peer(PeerEvent::Dropped {
                    reason: DropReason::UserLeft,
                    ..
                })
            );
        }
        assert!(observed_user_left);
    }

    #[tokio::test]
    async fn media_liveness_prevents_reannounce_rebuilding_a_streaming_peer() {
        for event in media_liveness_events() {
            let state = build_test_state("media-liveness-fresh");
            let old = past_announce_liveness_window();
            insert_session_less_peer(&state, "streamer", Some(old));
            set_admission(&state, "streamer", true, PeerStatus::Active);
            let epoch = state.peers.get("streamer").unwrap().epoch;
            handle_transport_event(&state, "streamer".into(), epoch, event).await;
            assert!(
                state
                    .peers
                    .get("streamer")
                    .unwrap()
                    .state
                    .read()
                    .last_recv_at
                    > Some(old),
                "authenticated RTP must count as inbound traffic, not just data-channel frames"
            );
            confirm_active_session_on_announce(&state, "streamer").await;
            assert!(state
                .peers
                .get("streamer")
                .unwrap()
                .state
                .read()
                .last_liveness_probe_at
                .is_none());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn media_liveness_answers_an_already_armed_announce_probe() {
        let state = build_test_state("media-liveness-probe");
        insert_session_less_peer(&state, "streamer", Some(past_announce_liveness_window()));
        set_admission(&state, "streamer", true, PeerStatus::Active);
        let epoch = state.peers.get("streamer").unwrap().epoch;
        confirm_active_session_on_announce(&state, "streamer").await;
        assert!(state
            .peers
            .get("streamer")
            .unwrap()
            .state
            .read()
            .last_liveness_probe_at
            .is_some());
        tokio::task::yield_now().await;
        handle_transport_event(
            &state,
            "streamer".into(),
            epoch,
            media_liveness_events().remove(0),
        )
        .await;
        tokio::time::sleep(Duration::from_millis(scheduler::WAKE_PROBE_DELAY_MS + 1)).await;
        tokio::task::yield_now().await;
        assert!(
            state.peers.contains_key("streamer"),
            "live video must answer the silence probe"
        );
    }

    #[tokio::test]
    async fn media_liveness_ignores_unadmitted_and_previous_session_media() {
        for (authenticated, status, stale_epoch) in [
            (false, PeerStatus::Active, false),
            (true, PeerStatus::Handshaking, false),
            (true, PeerStatus::Active, true),
        ] {
            let state = build_test_state("media-liveness-gated");
            let old = stale_instant();
            insert_session_less_peer(&state, "streamer", Some(old));
            set_admission(&state, "streamer", authenticated, status);
            let epoch = state.peers.get("streamer").unwrap().epoch + u64::from(stale_epoch);
            for event in media_liveness_events() {
                handle_transport_event(&state, "streamer".into(), epoch, event).await;
            }
            assert_eq!(
                state
                    .peers
                    .get("streamer")
                    .unwrap()
                    .state
                    .read()
                    .last_recv_at,
                Some(old)
            );
        }
    }

    #[tokio::test]
    async fn non_established_session_not_probed_on_reannounce() {
        // Only Active/Shelved sessions are probed — a still-connecting
        // (Sighted) peer is handled by the re-offer / connect-timeout paths,
        // not by an inbound-silence rebuild.
        let state = build_test_state("announce-probe-sighted");
        insert_session_less_peer(
            &state,
            "peer-sighted",
            Some(past_announce_liveness_window()),
        );
        // Default status is Sighted.

        confirm_active_session_on_announce(&state, "peer-sighted").await;

        let peer = state
            .peers
            .get("peer-sighted")
            .expect("sighted peer must survive the probe gate");
        assert!(
            peer.state.read().last_liveness_probe_at.is_none(),
            "only established (Active/Shelved) sessions are probed"
        );
    }

    #[tokio::test]
    async fn restarting_active_session_not_probed_on_reannounce() {
        // A session mid in-place ICE restart is recovering, not wedged; the
        // probe must leave it alone so it owns its window (the same guard the
        // zombie clear honours).
        let state = build_test_state("announce-probe-restart");
        insert_session_less_peer(
            &state,
            "peer-restarting",
            Some(past_announce_liveness_window()),
        );
        {
            let peer = state.peers.get("peer-restarting").expect("peer present");
            let mut d = peer.state.write();
            d.status = PeerStatus::Active;
            d.tier = ConnectionTier::IceRestart {
                started: Instant::now(),
            };
        }

        confirm_active_session_on_announce(&state, "peer-restarting").await;

        let peer = state
            .peers
            .get("peer-restarting")
            .expect("recovering peer must survive");
        assert!(
            peer.state.read().last_liveness_probe_at.is_none(),
            "a session mid in-place restart owns its recovery window"
        );
    }
}
