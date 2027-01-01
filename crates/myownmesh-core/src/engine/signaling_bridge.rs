//! Adapter that connects an [`crate::engine::state::NetworkState`]
//! to one or more signaling drivers. The signaling crate emits its
//! own generic [`myownmesh_signaling::SignalingMessage`] type; this
//! module translates between that shape and the engine's
//! `SignalingInbound` / `SignalingOutbound` enums.
//!
//! Entry points:
//!
//! - [`attach_signaling`] — the production path: reads the network's
//!   `SignalingConfig` and attaches the remote strategy (`"nostr"` /
//!   `"none"`) plus, when `mdns` is on (the default), the LAN mDNS
//!   driver. With both attached, a fan-out task clones each engine
//!   emission to every driver (the engine's outbound receiver is
//!   single-consumer) and an [`InboundGate`] drops the cross-driver
//!   duplicate Offer/Answer/Candidate deliveries — applying the same
//!   remote description twice wedges WebRTC permanently, the exact
//!   failure the Nostr driver's per-event dedup guards against
//!   within one transport.
//! - [`attach_nostr`] / [`attach_mdns`] — single-driver attaches for
//!   embedders that pick a transport directly.
//! - [`attach_local`] — an in-process
//!   [`myownmesh_signaling::local::LocalBroker`] (tests and
//!   single-process apps).

use std::collections::VecDeque;
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::time::{Duration, Instant};

use myownmesh_signaling::local::{LocalBroker, LocalInbound, LocalOutbound};
use myownmesh_signaling::mdns::{
    self as mdns_driver, MdnsDriverConfig, MdnsDriverHandle, MdnsInbound, MdnsOutbound,
};
use myownmesh_signaling::nostr::driver::{
    self as nostr_driver, NostrDriverConfig, NostrDriverHandle, NostrInbound, NostrOutbound,
};
use myownmesh_signaling::SignalingMessage;
use parking_lot::Mutex;
use tokio::sync::mpsc;
use tracing::{trace, warn};

use crate::transport::LocalIceCandidate;

use super::state::{NetworkState, SignalingInbound, SignalingOutbound};

/// Attach an existing [`NetworkState`] to a [`LocalBroker`] room.
/// Spawns two pump tasks (outbound engine → broker, inbound
/// broker → engine) that live until either side closes its
/// queue. Returns once both pumps are spawned.
pub fn attach_local(state: &Arc<NetworkState>, broker: &LocalBroker) {
    let room = myownmesh_signaling::nostr::handle::derive_room_handle(
        &resolve_app_id(),
        &state.network_id,
    );
    let device_id = state.identity.public_id().to_string();
    let listen_only = state.config.read().signaling.listen_only;
    let (out_tx, mut in_rx) = broker.join_with(&room, &device_id, !listen_only);

    // Outbound: engine → broker.
    let Some(mut outbound_rx) = DriverOutbound::take(state) else {
        // Only one consumer is allowed; if someone else already
        // attached, the second attach is a no-op.
        return;
    };
    let device_id_for_out = device_id.clone();
    tokio::spawn(async move {
        // Announce ourselves on join so peers learn we're here
        // even if the engine doesn't emit anything immediately.
        // A listen-only join never advertises — see
        // `SignalingConfig::listen_only` (the broker still registers us
        // for *inbound* delivery; register-without-announce is exactly
        // the lurk shape).
        if !listen_only {
            let _ = out_tx.send(LocalOutbound::Announce {
                device_id: device_id_for_out.clone(),
            });
        }
        while let Some(outbound) = outbound_rx.recv().await {
            let msg = match outbound {
                SignalingOutbound::Announce => LocalOutbound::Announce {
                    device_id: device_id_for_out.clone(),
                },
                SignalingOutbound::Leave => LocalOutbound::Leave {
                    device_id: device_id_for_out.clone(),
                },
                SignalingOutbound::Offer {
                    device_id: to,
                    offer_id,
                    sdp,
                } => LocalOutbound::DirectedToPeer {
                    to,
                    msg: SignalingMessage::Offer {
                        peer_id: device_id_for_out.clone(),
                        offer_id,
                        sdp,
                    },
                },
                SignalingOutbound::Answer {
                    device_id: to,
                    offer_id,
                    sdp,
                } => LocalOutbound::DirectedToPeer {
                    to,
                    msg: SignalingMessage::Answer {
                        peer_id: device_id_for_out.clone(),
                        offer_id,
                        sdp,
                    },
                },
                SignalingOutbound::Candidate {
                    device_id: to,
                    candidate,
                } => LocalOutbound::DirectedToPeer {
                    to,
                    msg: SignalingMessage::Candidate {
                        peer_id: device_id_for_out.clone(),
                        candidate: candidate.candidate,
                        sdp_mid: candidate.sdp_mid,
                        sdp_mline_index: candidate.sdp_mline_index,
                        username_fragment: candidate.username_fragment,
                    },
                },
            };
            if out_tx.send(msg).is_err() {
                break;
            }
        }
        trace!("outbound pump exiting");
    });

    // Inbound: broker → engine.
    let inbound_tx = state.signaling_inbound_tx.clone();
    tokio::spawn(async move {
        while let Some(inbound) = in_rx.recv().await {
            let translated = match inbound {
                LocalInbound::PeerAnnounced { device_id } => canonical_wire_device_id(device_id)
                    .map(|device_id| SignalingInbound::PeerAnnounced { device_id }),
                LocalInbound::PeerLeft { device_id } => canonical_wire_device_id(device_id)
                    .map(|device_id| SignalingInbound::PeerLeft { device_id }),
                LocalInbound::Message { from, msg } => translate_message(from, msg),
            };
            let Some(translated) = translated else {
                continue;
            };
            if inbound_tx.send(translated).is_err() {
                break;
            }
        }
        trace!("inbound pump exiting");
    });
}

pub(super) fn resolve_app_id() -> String {
    std::env::var("MYOWNMESH_TRYSTERO_APP_ID")
        .unwrap_or_else(|_| crate::TRYSTERO_APP_ID.to_string())
}

/// Window of the cross-driver dedup ring. Same order of magnitude as
/// the Nostr driver's per-event ring — comfortably covers the
/// busiest realistic mesh without unbounded growth.
const GATE_SEEN_CAPACITY: usize = 2048;
const OFFER_DUPLICATE_WINDOW: Duration = Duration::from_secs(3);

/// Engine-facing delivery gate shared by every driver pump attached
/// to one network. Announces and departures pass through untouched
/// (the engine is idempotent on those — repeats are its retry
/// pacing). Offer/Answer/Candidate are deduped **by content**: with
/// Nostr and mDNS attached concurrently, one engine emission fans
/// out to both transports and arrives twice at the peer, and each
/// driver stamps its own envelope (different Nostr event id,
/// different offer_id) — so only the payload identifies the
/// duplicate, and applying it twice via `set_remote_description`
/// wedges WebRTC permanently.
struct InboundGate {
    tx: mpsc::UnboundedSender<SignalingInbound>,
    seen: Mutex<VecDeque<(u64, Instant)>>,
}

impl InboundGate {
    fn new(tx: mpsc::UnboundedSender<SignalingInbound>) -> Arc<Self> {
        Arc::new(Self {
            tx,
            seen: Mutex::new(VecDeque::with_capacity(GATE_SEEN_CAPACITY)),
        })
    }

    /// Deliver to the engine unless it's a cross-driver duplicate.
    /// Returns `false` once the engine side is gone (pump exits).
    fn deliver(&self, msg: SignalingInbound) -> bool {
        self.deliver_at(msg, Instant::now())
    }

    fn deliver_at(&self, msg: SignalingInbound, now: Instant) -> bool {
        if let Some(key) = dedup_key(&msg) {
            let mut seen = self.seen.lock();
            if let Some(index) = seen.iter().position(|(old, _)| *old == key) {
                // An identified offer can be retried if its answer was lost.
                // The engine handles that idempotently. Keep collapsing the
                // mDNS/Nostr copies from each transmission.
                let retryable = matches!(&msg, SignalingInbound::Offer { offer_id, .. } if !offer_id.is_empty());
                if !retryable
                    || now.saturating_duration_since(seen[index].1) < OFFER_DUPLICATE_WINDOW
                {
                    trace!(kind = msg.kind_name(), "cross-driver duplicate dropped");
                    return true;
                }
                seen.remove(index);
            }
            if seen.len() >= GATE_SEEN_CAPACITY {
                seen.pop_front();
            }
            seen.push_back((key, now));
        }
        self.tx.send(msg).is_ok()
    }
}

/// Content key for the gate. `None` = never deduped.
fn dedup_key(msg: &SignalingInbound) -> Option<u64> {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    match msg {
        SignalingInbound::Offer {
            device_id,
            offer_id,
            sdp,
        } => {
            (1u8, device_id, offer_id, sdp).hash(&mut h);
        }
        SignalingInbound::Answer {
            device_id,
            offer_id,
            sdp,
        } => {
            (2u8, device_id, offer_id, sdp).hash(&mut h);
        }
        SignalingInbound::Candidate {
            device_id,
            candidate,
        } => {
            (
                3u8,
                device_id,
                &candidate.candidate,
                &candidate.sdp_mid,
                &candidate.sdp_mline_index,
                &candidate.username_fragment,
            )
                .hash(&mut h);
        }
        SignalingInbound::PeerAnnounced { .. }
        | SignalingInbound::DiscoveryLost { .. }
        | SignalingInbound::PeerLeft { .. } => return None,
    }
    Some(h.finish())
}

fn translate_nostr(inbound: NostrInbound) -> Option<SignalingInbound> {
    match inbound {
        NostrInbound::PeerAnnounced { device_id } => canonical_wire_device_id(device_id)
            .map(|device_id| SignalingInbound::PeerAnnounced { device_id }),
        // A relay synthesizes the very same event on socket loss
        // as a voluntary leave. It cannot speak for an authenticated
        // WebRTC session. The data channel and heartbeat own liveness.
        NostrInbound::PeerLeft { device_id } => canonical_wire_device_id(device_id)
            .map(|device_id| SignalingInbound::DiscoveryLost { device_id }),
        NostrInbound::Message { from, msg } => translate_message(from, msg),
    }
}

/// Translate one driver-level directed message into the engine's
/// inbound shape — shared by every driver pump so the transports
/// can't drift.
fn translate_message(from: String, msg: SignalingMessage) -> Option<SignalingInbound> {
    if msg.peer_id() != from {
        warn!(
            envelope_from = %from,
            claimed_peer = %msg.peer_id(),
            "signaling sender mismatch dropped"
        );
        return None;
    }
    let from = canonical_wire_device_id(from)?;
    match msg {
        SignalingMessage::Announce { .. } => {
            Some(SignalingInbound::PeerAnnounced { device_id: from })
        }
        SignalingMessage::Leave { .. } => Some(SignalingInbound::PeerLeft { device_id: from }),
        SignalingMessage::Offer { offer_id, sdp, .. } => Some(SignalingInbound::Offer {
            device_id: from,
            offer_id,
            sdp,
        }),
        SignalingMessage::Answer { offer_id, sdp, .. } => Some(SignalingInbound::Answer {
            device_id: from,
            offer_id,
            sdp,
        }),
        SignalingMessage::Candidate {
            candidate,
            sdp_mid,
            sdp_mline_index,
            username_fragment,
            ..
        } => Some(SignalingInbound::Candidate {
            device_id: from,
            candidate: LocalIceCandidate {
                candidate,
                sdp_mid,
                sdp_mline_index,
                username_fragment,
            },
        }),
    }
}

/// Wire traffic is stricter than the public API: peers always publish the raw
/// base32-lowercase key, never a display suffix or alternate casing. Rejecting
/// noncanonical forms here prevents role-order asymmetry and duplicate peer-map
/// entries even though user-facing methods deliberately normalize those forms.
fn canonical_wire_device_id(device_id: String) -> Option<String> {
    match crate::identity::normalize_device_id(&device_id) {
        Ok(canonical) if canonical == device_id => Some(canonical),
        Ok(canonical) => {
            warn!(
                supplied = %device_id,
                canonical = %canonical,
                "noncanonical signaling device id dropped"
            );
            None
        }
        Err(error) => {
            warn!(supplied = %device_id, %error, "invalid signaling device id dropped");
            None
        }
    }
}

/// Attach the engine to the production Nostr signaling driver.
/// Returns the driver handle — drop or call `.stop()` to detach.
/// Prefer [`attach_signaling`] unless you specifically want Nostr
/// regardless of the network's configured strategy.
pub fn attach_nostr(state: &Arc<NetworkState>) -> Option<NostrDriverHandle> {
    let outbound_rx = DriverOutbound::take(state)?;
    let gate = InboundGate::new(state.signaling_inbound_tx.clone());
    Some(attach_nostr_with(state, outbound_rx, gate))
}

/// [`attach_nostr`] with an explicit outbound receiver + delivery
/// gate, so [`attach_signaling`]'s fan-out can feed several drivers
/// from the one engine receiver.
fn attach_nostr_with(
    state: &Arc<NetworkState>,
    mut outbound_rx: DriverOutbound,
    gate: Arc<InboundGate>,
) -> NostrDriverHandle {
    let cfg = state.config.read();
    let nostr_cfg = NostrDriverConfig {
        app_id: resolve_app_id(),
        network_id: cfg.network_id.clone(),
        device_id: state.identity.public_id().to_string(),
        servers: cfg.signaling.servers.clone(),
        denylist: cfg.signaling.denylist.clone(),
        redundancy: cfg.signaling.redundancy as usize,
        public_fallback: cfg.signaling.public_fallback,
        // A listen-only member subscribes but never advertises — the
        // driver skips its join announce, periodic announcer, and
        // per-relay open-announce. (The fan-out drops engine-originated
        // announces too; this covers the driver's own.)
        announce: !cfg.signaling.listen_only,
    };
    let redundancy = nostr_cfg.redundancy;
    drop(cfg);

    let room_handle = myownmesh_signaling::nostr::handle::derive_room_handle(
        &nostr_cfg.app_id,
        &nostr_cfg.network_id,
    );
    state.log_diag(
        crate::events::DiagLevel::Info,
        "signaling",
        format!(
            "online — listening for peers in room {}… ({} relays)",
            &room_handle[..room_handle.len().min(12)],
            redundancy,
        ),
    );

    let (out_tx, out_rx) = mpsc::unbounded_channel::<NostrOutbound>();
    let (in_tx, mut in_rx) = mpsc::unbounded_channel::<NostrInbound>();

    let device_id = state.identity.public_id().to_string();

    // Outbound pump: engine SignalingOutbound → NostrOutbound.
    let device_id_for_out = device_id.clone();
    tokio::spawn(async move {
        // No explicit startup announce here — the Nostr driver's
        // `run_announcer` fires immediately at t=0 and then follows
        // the adaptive backoff schedule (see
        // `upstream.rs` item 7). A second announce from the bridge
        // would just publish a duplicate event (different timestamp
        // → distinct sha256 id, so receiver-side dedup wouldn't
        // collapse it) — wasted relay bandwidth for no benefit.
        while let Some(outbound) = outbound_rx.recv().await {
            let translated = match outbound {
                SignalingOutbound::Announce => NostrOutbound::Announce,
                SignalingOutbound::Leave => NostrOutbound::Leave,
                SignalingOutbound::Offer {
                    device_id: to,
                    offer_id,
                    sdp,
                } => NostrOutbound::DirectedToPeer {
                    to,
                    msg: SignalingMessage::Offer {
                        peer_id: device_id_for_out.clone(),
                        offer_id,
                        sdp,
                    },
                },
                SignalingOutbound::Answer {
                    device_id: to,
                    offer_id,
                    sdp,
                } => NostrOutbound::DirectedToPeer {
                    to,
                    msg: SignalingMessage::Answer {
                        peer_id: device_id_for_out.clone(),
                        offer_id,
                        sdp,
                    },
                },
                SignalingOutbound::Candidate {
                    device_id: to,
                    candidate,
                } => NostrOutbound::DirectedToPeer {
                    to,
                    msg: SignalingMessage::Candidate {
                        peer_id: device_id_for_out.clone(),
                        candidate: candidate.candidate,
                        sdp_mid: candidate.sdp_mid,
                        sdp_mline_index: candidate.sdp_mline_index,
                        username_fragment: candidate.username_fragment,
                    },
                },
            };
            if out_tx.send(translated).is_err() {
                break;
            }
        }
        trace!("nostr outbound pump exiting");
    });

    // Inbound pump: NostrInbound → engine SignalingInbound, through
    // the shared gate (cross-driver dedup when mDNS is also attached).
    tokio::spawn(async move {
        while let Some(inbound) = in_rx.recv().await {
            let Some(translated) = translate_nostr(inbound) else {
                continue;
            };
            if !gate.deliver(translated) {
                break;
            }
        }
        trace!("nostr inbound pump exiting");
    });

    let handle = nostr_driver::start(nostr_cfg, out_rx, in_tx);
    // Hand the engine the force-reconnect signal so resume-from-sleep
    // (and any other recovery path) can make every relay redial at
    // once instead of waiting out a zombie socket. See
    // `wake::on_wake` and `NetworkState::request_relay_reconnect`.
    state.set_relay_reconnect(handle.reconnect_signal());
    // …and the relay-connected signal, so a network-change renegotiation can
    // wait for signaling to actually come back before it offers (see
    // `network_watch::on_network_change`).
    state.set_relay_connected_signal(handle.connected_signal());
    state.traffic.attach_venues(handle.venue_stats());
    handle
}

/// Attach the engine to the LAN mDNS signaling driver. Returns the
/// driver handle — drop or call `.stop()` to withdraw the DNS-SD
/// advertisement and detach. `None` if another consumer already took
/// the engine's outbound receiver, or if the mDNS daemon / exchange
/// listener couldn't come up (no usable socket, no multicast).
/// Prefer [`attach_signaling`] unless you specifically want mDNS
/// regardless of the network's configured strategy.
pub fn attach_mdns(state: &Arc<NetworkState>) -> Option<MdnsDriverHandle> {
    let outbound_rx = DriverOutbound::take(state)?;
    let gate = InboundGate::new(state.signaling_inbound_tx.clone());
    attach_mdns_with(state, outbound_rx, gate)
}

/// [`attach_mdns`] with an explicit outbound receiver + delivery
/// gate — the fan-out building block. On driver-start failure the
/// receiver is dropped (a fan-out sender to it becomes a no-op) and
/// a warning names the network.
fn attach_mdns_with(
    state: &Arc<NetworkState>,
    mut outbound_rx: DriverOutbound,
    gate: Arc<InboundGate>,
) -> Option<MdnsDriverHandle> {
    let mdns_cfg = MdnsDriverConfig {
        app_id: resolve_app_id(),
        network_id: state.config.read().network_id.clone(),
        device_id: state.identity.public_id().to_string(),
        service_port: 0,
    };

    let (out_tx, out_rx) = mpsc::unbounded_channel::<MdnsOutbound>();
    let (in_tx, mut in_rx) = mpsc::unbounded_channel::<MdnsInbound>();

    // Start the driver before consuming anything else — its setup is
    // synchronously fallible (mDNS daemon, TCP listener), unlike
    // Nostr's lazy socket dials.
    let handle = match mdns_driver::start(mdns_cfg, out_rx, in_tx) {
        Ok(h) => h,
        Err(e) => {
            warn!(network = %state.network_id, "mdns signaling unavailable: {e}");
            return None;
        }
    };

    state.log_diag(
        crate::events::DiagLevel::Info,
        "signaling",
        "LAN signaling online — advertising on this network via mDNS".to_string(),
    );

    let device_id = state.identity.public_id().to_string();

    // Outbound pump: engine SignalingOutbound → MdnsOutbound. The
    // driver's registration doubles as the announce, so Announce is
    // a cheap idempotent nudge.
    tokio::spawn(async move {
        while let Some(outbound) = outbound_rx.recv().await {
            let translated = match outbound {
                SignalingOutbound::Announce => MdnsOutbound::Announce,
                SignalingOutbound::Leave => MdnsOutbound::Leave,
                SignalingOutbound::Offer {
                    device_id: to,
                    offer_id,
                    sdp,
                } => MdnsOutbound::DirectedToPeer {
                    to,
                    msg: SignalingMessage::Offer {
                        peer_id: device_id.clone(),
                        offer_id,
                        sdp,
                    },
                },
                SignalingOutbound::Answer {
                    device_id: to,
                    offer_id,
                    sdp,
                } => MdnsOutbound::DirectedToPeer {
                    to,
                    msg: SignalingMessage::Answer {
                        peer_id: device_id.clone(),
                        offer_id,
                        sdp,
                    },
                },
                SignalingOutbound::Candidate {
                    device_id: to,
                    candidate,
                } => MdnsOutbound::DirectedToPeer {
                    to,
                    msg: SignalingMessage::Candidate {
                        peer_id: device_id.clone(),
                        candidate: candidate.candidate,
                        sdp_mid: candidate.sdp_mid,
                        sdp_mline_index: candidate.sdp_mline_index,
                        username_fragment: candidate.username_fragment,
                    },
                },
            };
            if out_tx.send(translated).is_err() {
                break;
            }
        }
        trace!("mdns outbound pump exiting");
    });

    // Inbound pump: MdnsInbound → engine, through the shared gate.
    tokio::spawn(async move {
        while let Some(inbound) = in_rx.recv().await {
            let translated = match inbound {
                MdnsInbound::PeerAnnounced { device_id } => canonical_wire_device_id(device_id)
                    .map(|device_id| SignalingInbound::PeerAnnounced { device_id }),
                MdnsInbound::PeerLeft { device_id } => canonical_wire_device_id(device_id)
                    .map(|device_id| SignalingInbound::PeerLeft { device_id }),
                MdnsInbound::DiscoveryLost { device_id } => canonical_wire_device_id(device_id)
                    .map(|device_id| SignalingInbound::DiscoveryLost { device_id }),
                MdnsInbound::Message { from, msg } => translate_message(from, msg),
            };
            let Some(translated) = translated else {
                continue;
            };
            if !gate.deliver(translated) {
                break;
            }
        }
        trace!("mdns inbound pump exiting");
    });

    Some(handle)
}

/// Every signaling driver attached to one network, plus the fan-out
/// task feeding them. Stop-on-drop: the fan-out is aborted and each
/// driver handle's own `Drop` detaches it — so the registry tears
/// signaling down for a network by dropping this value, exactly as
/// it did with the bare Nostr handle before mDNS existed.
pub struct SignalingDrivers {
    nostr: Option<NostrDriverHandle>,
    mdns: Option<MdnsDriverHandle>,
    fanout: Option<tokio::task::JoinHandle<()>>,
}

impl SignalingDrivers {
    /// Which drivers are live — for logs/diagnostics.
    pub fn describe(&self) -> String {
        match (&self.nostr, &self.mdns) {
            (Some(_), Some(_)) => "nostr+mdns".into(),
            (Some(_), None) => "nostr".into(),
            (None, Some(_)) => "mdns".into(),
            (None, None) => "none".into(),
        }
    }
}

impl Drop for SignalingDrivers {
    fn drop(&mut self) {
        if let Some(fanout) = self.fanout.take() {
            fanout.abort();
        }
        // nostr / mdns handles stop via their own Drop impls.
    }
}

/// Attach the signaling driver(s) a network's `SignalingConfig`
/// selects — the production entry point used by the daemon:
///
/// - `strategy`: `""`/`"nostr"` → the Nostr relay driver; `"none"` →
///   no remote driver; anything else → **no remote driver, loudly**
///   (never a silent Nostr fallback).
/// - `mdns: true` (default) additionally attaches the LAN mDNS
///   driver.
///
/// With two drivers, a fan-out task clones each engine emission to
/// both (the engine's outbound receiver is single-consumer) and the
/// shared [`InboundGate`] drops cross-driver duplicate deliveries.
///
/// Returns `None` when the outbound receiver was already taken by an
/// earlier attach. A `Some` whose every driver failed (e.g. mdns-only
/// config in a multicast-less environment) still drains the engine's
/// outbound queue so it can't grow unboundedly — the network is
/// simply unreachable, and warnings say so.
pub fn attach_signaling(state: &Arc<NetworkState>) -> Option<SignalingDrivers> {
    let (strategy, mut mdns_on, listen_only) = {
        let cfg = state.config.read();
        (
            cfg.signaling.strategy.clone(),
            cfg.signaling.mdns,
            cfg.signaling.listen_only,
        )
    };
    // mDNS-SD has no listen-only mode — its browse/advertise handshake is
    // inherently two-way, so attaching it would advertise the very
    // presence `listen_only` promises to withhold. Skip it, loudly.
    if listen_only && mdns_on {
        state.log_diag(
            crate::events::DiagLevel::Info,
            "signaling",
            "listen-only join — mDNS driver not attached (mDNS cannot lurk)".to_string(),
        );
        mdns_on = false;
    }
    let want_nostr = match strategy.as_str() {
        "" | "nostr" => true,
        "none" => false,
        other => {
            warn!(
                network = %state.network_id,
                strategy = %other,
                "unknown signaling strategy — attaching NO remote driver \
                 (no silent Nostr fallback); check the network's signaling config"
            );
            false
        }
    };

    let outbound_rx = DriverOutbound::take(state)?;
    let gate = InboundGate::new(state.signaling_inbound_tx.clone());

    let drivers = match (want_nostr, mdns_on) {
        (true, true) => {
            let (nostr_tx, nostr_rx) = mpsc::unbounded_channel::<SignalingOutbound>();
            let (mdns_tx, mdns_rx) = mpsc::unbounded_channel::<SignalingOutbound>();
            let fanout = spawn_fanout(outbound_rx, vec![nostr_tx, mdns_tx]);
            let nostr = attach_nostr_with(state, DriverOutbound::forwarded(nostr_rx), gate.clone());
            let mdns = attach_mdns_with(state, DriverOutbound::forwarded(mdns_rx), gate);
            SignalingDrivers {
                nostr: Some(nostr),
                mdns,
                fanout: Some(fanout),
            }
        }
        (true, false) => SignalingDrivers {
            nostr: Some(attach_nostr_with(state, outbound_rx, gate)),
            mdns: None,
            fanout: None,
        },
        (false, true) => {
            let mdns = attach_mdns_with(state, outbound_rx, gate);
            if mdns.is_none() {
                warn!(
                    network = %state.network_id,
                    "mdns-only signaling failed to start — this network has NO signaling \
                     and is invisible to peers until it is re-joined"
                );
            }
            SignalingDrivers {
                nostr: None,
                mdns,
                fanout: None,
            }
        }
        (false, false) => {
            warn!(
                network = %state.network_id,
                "signaling fully disabled (strategy off and mdns off) — \
                 this network is invisible to peers"
            );
            // Drain the engine's outbound queue so it can't grow
            // unboundedly against a receiver nobody holds.
            SignalingDrivers {
                nostr: None,
                mdns: None,
                fanout: Some(spawn_fanout(outbound_rx, Vec::new())),
            }
        }
    };
    Some(drivers)
}

/// Apply outbound policy and account once where the engine queue is read.
/// A single driver consumes it directly. With multiple drivers the fan-out
/// consumes it and each driver gets an already-filtered, already-counted copy.
/// Keep only a weak reference so a waiting pump cannot hold its own sender.
struct DriverOutbound {
    rx: mpsc::UnboundedReceiver<SignalingOutbound>,
    owner: std::sync::Weak<NetworkState>,
    listen_only: bool,
    last_evicted_probe: Option<Instant>,
}

impl DriverOutbound {
    fn take(state: &Arc<NetworkState>) -> Option<Self> {
        Some(Self {
            rx: state.take_signaling_outbound_rx()?,
            owner: Arc::downgrade(state),
            // Changing listen_only requires a fresh driver attachment.
            listen_only: state.config.read().signaling.listen_only,
            last_evicted_probe: None,
        })
    }

    fn forwarded(rx: mpsc::UnboundedReceiver<SignalingOutbound>) -> Self {
        Self {
            rx,
            owner: std::sync::Weak::new(),
            listen_only: false,
            last_evicted_probe: None,
        }
    }

    async fn recv(&mut self) -> Option<SignalingOutbound> {
        while let Some(msg) = self.rx.recv().await {
            // A watcher never advertises itself or broadcasts a departure.
            if self.listen_only
                && matches!(msg, SignalingOutbound::Announce | SignalingOutbound::Leave)
            {
                continue;
            }
            let Some(state) = self.owner.upgrade() else {
                // Forwarded copy, or a final queued departure after shutdown.
                return Some(msg);
            };
            let announce = matches!(msg, SignalingOutbound::Announce);
            // An evicted member can still discover a signed re-admission.
            // Only its slow re-admit probe is allowed to advertise presence.
            const EVICTED_PROBE_INTERVAL: Duration = Duration::from_secs(600);
            if announce && state.self_evicted.load(std::sync::atomic::Ordering::SeqCst) {
                if self
                    .last_evicted_probe
                    .is_some_and(|at| at.elapsed() < EVICTED_PROBE_INTERVAL)
                {
                    continue;
                }
                self.last_evicted_probe = Some(Instant::now());
            }
            state.traffic.record_signaling_tx(announce);
            return Some(msg);
        }
        None
    }
}

fn spawn_fanout(
    mut outbound_rx: DriverOutbound,
    driver_txs: Vec<mpsc::UnboundedSender<SignalingOutbound>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(msg) = outbound_rx.recv().await {
            for tx in &driver_txs {
                let _ = tx.send(msg.clone());
            }
        }
        trace!("signaling fan-out exiting");
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn direct_and_fanned_out_publications_count_once() {
        let state = super::super::build_test_state("single-driver");
        let mut direct = DriverOutbound::take(&state).unwrap();
        state
            .signaling_tx
            .send(SignalingOutbound::Announce)
            .unwrap();
        assert!(matches!(
            direct.recv().await,
            Some(SignalingOutbound::Announce)
        ));
        assert_eq!(state.traffic_snapshot().announces_tx, 1);

        let (a, first) = mpsc::unbounded_channel();
        let (b, second) = mpsc::unbounded_channel();
        let task = spawn_fanout(direct, vec![a, b]);
        state
            .signaling_tx
            .send(SignalingOutbound::Announce)
            .unwrap();
        for copy in [first, second] {
            let mut driver = DriverOutbound::forwarded(copy);
            assert!(matches!(
                driver.recv().await,
                Some(SignalingOutbound::Announce)
            ));
        }
        assert_eq!(state.traffic_snapshot().announces_tx, 2);
        task.abort();
    }

    #[tokio::test]
    async fn watcher_counts_only_the_directed_message() {
        let state = super::super::build_test_state("watch-only");
        state.config.write().signaling.listen_only = true;
        let mut driver = DriverOutbound::take(&state).unwrap();
        for msg in [
            SignalingOutbound::Announce,
            SignalingOutbound::Leave,
            SignalingOutbound::Offer {
                device_id: "peer".into(),
                offer_id: "test".into(),
                sdp: "test".into(),
            },
        ] {
            state.signaling_tx.send(msg).unwrap();
        }
        assert!(matches!(
            driver.recv().await,
            Some(SignalingOutbound::Offer { .. })
        ));
        let counts = state.traffic_snapshot();
        assert_eq!((counts.announces_tx, counts.negotiation_tx), (0, 1));
    }

    #[test]
    fn relay_departure_only_invalidates_discovery() {
        let id = crate::identity::Identity::ephemeral()
            .public_id()
            .to_owned();
        let message = NostrInbound::PeerLeft {
            device_id: id.clone(),
        };
        assert!(matches!(translate_nostr(message),
            Some(SignalingInbound::DiscoveryLost { device_id }) if device_id == id));
    }

    fn gate_with_rx() -> (Arc<InboundGate>, mpsc::UnboundedReceiver<SignalingInbound>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (InboundGate::new(tx), rx)
    }

    fn offer(from: &str, sdp: &str) -> SignalingInbound {
        SignalingInbound::Offer {
            device_id: from.into(),
            offer_id: "offer-1".into(),
            sdp: sdp.into(),
        }
    }

    /// The cross-driver wedge case: the same offer content delivered
    /// once per transport must reach the engine exactly once —
    /// applying it twice via `set_remote_description` wedges WebRTC.
    #[test]
    fn duplicate_offer_content_is_delivered_once() {
        let (gate, mut rx) = gate_with_rx();
        assert!(gate.deliver(offer("peer-a", "sdp-1")));
        assert!(gate.deliver(offer("peer-a", "sdp-1"))); // via the other driver
        assert!(rx.try_recv().is_ok(), "first delivery lands");
        assert!(rx.try_recv().is_err(), "duplicate swallowed");
    }

    #[test]
    fn offer_replay_passes_after_the_cross_driver_duplicate_window() {
        let (gate, mut rx) = gate_with_rx();
        let now = Instant::now();
        assert!(gate.deliver_at(offer("peer-a", "sdp-1"), now));
        assert!(gate.deliver_at(offer("peer-a", "sdp-1"), now));
        assert!(gate.deliver_at(offer("peer-a", "sdp-1"), now + OFFER_DUPLICATE_WINDOW));
        assert!(rx.try_recv().is_ok(), "original offer delivered");
        assert!(rx.try_recv().is_ok(), "retransmission delivered");
        assert!(
            rx.try_recv().is_err(),
            "cross-driver copy still deduplicated"
        );
    }

    /// Distinct negotiations (different SDP — every ICE restart or
    /// renegotiation changes it) must all pass.
    #[test]
    fn distinct_offers_all_pass() {
        let (gate, mut rx) = gate_with_rx();
        assert!(gate.deliver(offer("peer-a", "sdp-1")));
        assert!(gate.deliver(offer("peer-a", "sdp-2")));
        assert!(gate.deliver(offer("peer-b", "sdp-1"))); // same sdp, other peer
        for _ in 0..3 {
            rx.try_recv().expect("each distinct offer delivered");
        }
    }

    /// Announces and departures are the engine's retry pacing —
    /// repeats must never be swallowed.
    #[test]
    fn announces_and_leaves_are_never_deduped() {
        let (gate, mut rx) = gate_with_rx();
        for _ in 0..3 {
            assert!(gate.deliver(SignalingInbound::PeerAnnounced {
                device_id: "peer-a".into(),
            }));
        }
        assert!(gate.deliver(SignalingInbound::PeerLeft {
            device_id: "peer-a".into(),
        }));
        for _ in 0..4 {
            rx.try_recv().expect("every announce/leave delivered");
        }
    }

    /// Candidates dedup on their full content, not just the string.
    #[test]
    fn candidate_dedup_keys_on_full_content() {
        let (gate, mut rx) = gate_with_rx();
        let cand = |mid: Option<&str>| SignalingInbound::Candidate {
            device_id: "peer-a".into(),
            candidate: LocalIceCandidate {
                candidate: "candidate:1 1 UDP 1 10.0.0.1 5000 typ host".into(),
                sdp_mid: mid.map(str::to_string),
                sdp_mline_index: Some(0),
                username_fragment: None,
            },
        };
        assert!(gate.deliver(cand(Some("0"))));
        assert!(gate.deliver(cand(Some("0")))); // exact duplicate — dropped
        assert!(gate.deliver(cand(Some("1")))); // differing mid — passes
        assert!(rx.try_recv().is_ok());
        assert!(rx.try_recv().is_ok());
        assert!(rx.try_recv().is_err());
    }

    /// The seen-ring is bounded; ancient entries roll off and may
    /// legitimately re-deliver.
    #[test]
    fn gate_ring_is_bounded() {
        let (gate, _rx) = gate_with_rx();
        for i in 0..(GATE_SEEN_CAPACITY + 10) {
            gate.deliver(offer("peer-a", &format!("sdp-{i}")));
        }
        assert_eq!(gate.seen.lock().len(), GATE_SEEN_CAPACITY);
    }
}
