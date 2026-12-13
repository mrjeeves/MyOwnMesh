//! Hello → auth_response state machine.
//!
//! On data channel open:
//!   - Local generates nonce + verification code.
//!   - Sends `hello { device_id, label, nonce, verification_code,
//!     capabilities, app_version, features }`.
//!   - Watchdog scheduled at `HANDSHAKE_TIMEOUT_MS`; up to three
//!     hello retries on the [`HANDSHAKE_HELLO_RETRY_SCHEDULE_MS`].
//!
//! On inbound hello:
//!   - Record peer's nonce + verification code.
//!   - Build the payload (`SIGN_DOMAIN_TAG || nonce || my_id ||
//!     their_id`) and ed25519-sign it.
//!   - Reply with `auth_response { signature }`.
//!
//! On inbound auth_response:
//!   - Verify the signature against the peer's claimed device id
//!     using the nonce *we* sent in our hello.
//!   - On success: emit `PeerAuthenticated`, decide approval
//!     (roster auto-approve or wait for user), send `approve`
//!     when cleared.
//!
//! On inbound approve:
//!   - If we've also sent ours, transition to `Active` and emit
//!     `PeerApproved`.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tracing::{debug, warn};

use crate::events::{DropReason, MeshEvent, PeerEvent};
use crate::protocol::{
    features::{peer_supports, Feature, ADVERTISED_FEATURES},
    handshake::{ApproveMessage, AuthResponseMessage, DenyMessage, HelloMessage},
    MeshMessage,
};
use crate::signing;
use crate::verification;
use crate::PROTOCOL_VERSION;

use super::connection::{Handshake, PeerStatus};
use super::ladder::ConnectionTier;
use super::scheduler::{HANDSHAKE_HELLO_RETRY_SCHEDULE_MS, HANDSHAKE_TIMEOUT_MS};
use super::state::NetworkState;
use super::{phase, send_to_peer};

/// Generate a fresh nonce: 32 random bytes, base32-lowercase.
fn fresh_nonce() -> String {
    use rand::Rng;
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill(&mut bytes[..]);
    data_encoding::BASE32_NOPAD.encode(&bytes).to_lowercase()
}

fn hybrid_offer_payload(classical: &[u8]) -> Vec<u8> {
    [b"myownmesh-hybrid-tls-v1:".as_slice(), classical].concat()
}

/// Kick off the handshake — called once the data channel opens.
/// Sends the first hello and schedules the timeout watchdog.
pub async fn initiate(state: &Arc<NetworkState>, device_id: &str) {
    let nonce = fresh_nonce();
    let code = verification::generate_code();
    let caps = state
        .rpc
        .read()
        .as_ref()
        .map(|r| r.capability.lock().clone())
        .unwrap_or_default();
    let hello = HelloMessage {
        protocol: PROTOCOL_VERSION,
        device_id: state.identity.public_id().to_string(),
        label: state.identity.label().to_string(),
        nonce: nonce.clone(),
        verification_code: code.clone(),
        capabilities: Some(caps),
        max_connections: None,
        features: ADVERTISED_FEATURES.iter().map(|s| s.to_string()).collect(),
        app_version: Some(env!("CARGO_PKG_VERSION").to_string()),
    };
    let epoch = {
        let Some(peer) = state.peers.get(device_id) else {
            return;
        };
        let mut data = peer.state.write();
        if data.handshake_started_at.is_some() {
            return;
        }
        data.status = PeerStatus::Handshaking;
        data.nonce_sent = Some(nonce);
        data.verification_code_sent = Some(code.clone());
        data.handshake_started_at = Some(Instant::now());
        data.hello_attempt = 1;
        data.diag.hellos_sent += 1;
        peer.epoch
    };
    state.log_diag_with(
        crate::events::DiagLevel::Debug,
        "handshake",
        format!(
            "sending hello to {} (code: {code})",
            super::short_peer(device_id)
        ),
        serde_json::json!({ "peer": device_id, "code": code }),
    );
    let hello_msg = MeshMessage::Hello(hello);
    if let Err(e) = send_to_peer(state, device_id, &hello_msg).await {
        state.log_diag_with(
            crate::events::DiagLevel::Error,
            "handshake",
            format!("send hello to {} failed: {e}", super::short_peer(device_id)),
            serde_json::json!({ "peer": device_id, "error": e.to_string() }),
        );
        warn!(peer = %device_id, "send hello failed: {e}");
    }
    schedule_hello_retries(state.clone(), device_id.to_string(), epoch, hello_msg);
    schedule_watchdog(state.clone(), device_id.to_string(), epoch);
}

/// Re-send the same hello at each tick of
/// [`HANDSHAKE_HELLO_RETRY_SCHEDULE_MS`] until the peer authenticates
/// or the watchdog tears down. Replaying the hello is safe: the
/// receiver overwrites its `nonce_received` slot unconditionally and
/// the signature in `auth_response` is deterministic, so a duplicate
/// just yields a duplicate (idempotent) reply.
fn schedule_hello_retries(
    state: Arc<NetworkState>,
    device_id: String,
    epoch: u64,
    hello: MeshMessage,
) {
    tokio::spawn(async move {
        for &delay_ms in HANDSHAKE_HELLO_RETRY_SCHEDULE_MS {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            let still_handshaking = {
                let Some(peer) = state.peers.get(&device_id) else {
                    return;
                };
                let data = peer.state.read();
                peer.epoch == epoch && data.handshake.exchanging()
            };
            if !still_handshaking {
                return;
            }
            if let Err(e) = super::send_on_epoch(&state, &device_id, &hello, Some(epoch)).await {
                debug!(peer = %device_id, "hello retry send failed: {e}");
            }
            if let Some(peer) = state.peers.get(&device_id) {
                let mut data = peer.state.write();
                data.hello_attempt = data.hello_attempt.saturating_add(1);
                data.diag.hellos_sent = data.diag.hellos_sent.saturating_add(1);
            }
        }
    });
}

fn schedule_watchdog(state: Arc<NetworkState>, device_id: String, epoch: u64) {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(HANDSHAKE_TIMEOUT_MS)).await;
        let should_fail = {
            let Some(peer) = state.peers.get(&device_id) else {
                return;
            };
            let data = peer.state.read();
            peer.epoch == epoch
                && !data.handshake.authenticated()
                && matches!(data.status, PeerStatus::Handshaking)
                && data
                    .handshake_started_at
                    .map(|t| t.elapsed().as_millis() as u64 >= HANDSHAKE_TIMEOUT_MS)
                    .unwrap_or(false)
        };
        if should_fail {
            state.log_diag_with(
                crate::events::DiagLevel::Warn,
                "handshake",
                format!("handshake watchdog fired for {device_id} — tearing down"),
                serde_json::json!({ "peer": device_id }),
            );
            super::drop_peer_if_epoch(&state, &device_id, epoch, DropReason::HeartbeatTimeout)
                .await;
        }
    });
}

pub async fn on_hello(state: &Arc<NetworkState>, device_id: &str, hello: HelloMessage) {
    // Sanity-check: the device id the peer claimed in the hello
    // must match the connection id we're using to route this
    // frame. If a peer claims to be someone else, refuse — the
    // signature check would catch this anyway, but failing early
    // surfaces a clearer diagnostic.
    if signing::pubkey_part(&hello.device_id) != signing::pubkey_part(device_id) {
        state.log_diag_with(
            crate::events::DiagLevel::Error,
            "handshake",
            format!(
                "hello from {} claimed a different id ({}) — dropping",
                super::short_peer(device_id),
                super::short_peer(&hello.device_id)
            ),
            serde_json::json!({
                "connection_peer": device_id,
                "claimed_peer": hello.device_id,
            }),
        );
        warn!(
            peer = %device_id,
            claimed = %hello.device_id,
            "hello claimed a different device id than the connection — dropping"
        );
        super::drop_peer(state, device_id, DropReason::AuthFailed).await;
        return;
    }

    // Record the peer's nonce / verification code and capabilities.
    if let Some(peer) = state.peers.get(device_id) {
        let mut data = peer.state.write();
        data.nonce_received = Some(hello.nonce.clone());
        data.verification_code_received = Some(hello.verification_code.clone());
        data.label = hello.label.clone();
        // The advertised feature set is the sender-side gate for every
        // optional frame kind (acked channel delivery, governance wire,
        // …) — record it, or `peer_supports` has nothing to consult.
        data.features = hello.features.clone();
        if let Some(caps) = &hello.capabilities {
            data.capabilities = Some(caps.clone());
        }
    }

    state.log_diag_with(
        crate::events::DiagLevel::Debug,
        "handshake",
        format!(
            "hello received from {} (label: {:?}, code: {})",
            super::short_peer(device_id),
            hello.label,
            hello.verification_code,
        ),
        serde_json::json!({
            "peer": device_id,
            "label": hello.label,
            "code": hello.verification_code,
        }),
    );

    // Bind the signed handshake to this DTLS channel: fold in the fingerprint
    // of the certificate we present here. The initiator verifies it against
    // the fingerprint it observes on its end of the channel, so a
    // signaling-path MITM that terminates DTLS on each leg (presenting its own
    // cert) makes the two disagree and the signature fails. Fail closed if the
    // transport can't surface it — dropping is safer than sending an unbound
    // signature an interceptor could relay unmodified.
    let Some(session) = state
        .peers
        .get(device_id)
        .and_then(|p| p.session.lock().clone())
    else {
        warn!(peer = %device_id, "no transport session at hello — cannot channel-bind, dropping");
        super::drop_peer(state, device_id, DropReason::AuthFailed).await;
        return;
    };
    let Some(channel_binding) = session.local_fingerprint().await else {
        warn!(peer = %device_id, "no local DTLS fingerprint — refusing to send an unbound auth response");
        super::drop_peer(state, device_id, DropReason::AuthFailed).await;
        return;
    };

    // Build the signed payload and reply.
    let payload = signing::handshake_payload(
        &hello.nonce,
        state.identity.public_id(),
        signing::pubkey_part(device_id),
        &channel_binding,
    );
    let signature = signing::sign_with(state.identity.signing_key(), &payload);
    let hybrid_signature = signing::sign_with(
        state.identity.signing_key(),
        &hybrid_offer_payload(&payload),
    );
    if let Err(e) = send_to_peer(
        state,
        device_id,
        &MeshMessage::AuthResponse(AuthResponseMessage {
            signature,
            hybrid_signature: Some(hybrid_signature),
        }),
    )
    .await
    {
        state.log_diag_with(
            crate::events::DiagLevel::Error,
            "handshake",
            format!(
                "send auth_response to {} failed: {e}",
                super::short_peer(device_id)
            ),
            serde_json::json!({ "peer": device_id, "error": e.to_string() }),
        );
        warn!(peer = %device_id, "send auth_response failed: {e}");
        return;
    }
    debug!(peer = %device_id, "responded to hello");
    advance_authentication(state, device_id, Exchange::Responded).await;
}

pub async fn on_auth_response(
    state: &Arc<NetworkState>,
    device_id: &str,
    resp: AuthResponseMessage,
) {
    // Verify the signature against the nonce we sent. The peer's
    // signature covers `SIGN_DOMAIN_TAG || nonce_we_sent ||
    // peer_id || my_id` — peer is the signer, so the order is
    // their-id-first from their perspective. Match that exactly.
    let my_nonce = {
        let Some(peer) = state.peers.get(device_id) else {
            return;
        };
        let data = peer.state.read();
        if !matches!(data.handshake, Handshake::Waiting | Handshake::ResponseSent) {
            return;
        }
        data.nonce_sent.clone()
    };
    let Some(my_nonce) = my_nonce else {
        warn!(peer = %device_id, "received auth_response without having sent hello");
        return;
    };
    // Reconstruct the peer's channel binding: the DTLS fingerprint we observe
    // on our end of the channel. The peer signed the fingerprint of the cert
    // it presented; WebRTC guarantees that equals what we observe here unless
    // DTLS was re-terminated in the middle — in which case the fingerprints
    // differ and the signature won't verify below. Fail closed if the
    // transport can't surface it.
    let Some(session) = state
        .peers
        .get(device_id)
        .and_then(|p| p.session.lock().clone())
    else {
        warn!(peer = %device_id, "no transport session at auth_response — cannot verify channel binding, dropping");
        super::drop_peer(state, device_id, DropReason::AuthFailed).await;
        return;
    };
    let Some(channel_binding) = session.remote_fingerprint().await else {
        warn!(peer = %device_id, "no remote DTLS fingerprint — cannot verify channel binding, dropping");
        super::drop_peer(state, device_id, DropReason::AuthFailed).await;
        return;
    };
    let payload = signing::handshake_payload(
        &my_nonce,
        signing::pubkey_part(device_id),
        state.identity.public_id(),
        &channel_binding,
    );
    let ok = match signing::verify(device_id, &payload, &resp.signature) {
        Ok(v) => v,
        Err(e) => {
            warn!(peer = %device_id, "verify failed: {e}");
            false
        }
    };
    if !ok {
        warn!(peer = %device_id, "auth_response signature did not verify");
        super::drop_peer(state, device_id, DropReason::AuthFailed).await;
        return;
    }

    let hybrid = match resp.hybrid_signature.as_deref() {
        None => false,
        Some(signature)
            if signing::verify(device_id, &hybrid_offer_payload(&payload), signature)
                .unwrap_or(false) =>
        {
            true
        }
        _ => {
            warn!(peer = %device_id, "hybrid capability proof did not verify");
            super::drop_peer(state, device_id, DropReason::AuthFailed).await;
            return;
        }
    };
    advance_authentication(state, device_id, Exchange::Verified { hybrid }).await;
}

pub(super) enum Exchange {
    TlsEstablished,
    Responded,
    Verified { hybrid: bool },
}

// Both halves of the signed exchange must be on the ordered channel before
// TLS can start. Duplicate Hellos are harmless, including during retries.
fn next_handshake(
    current: Handshake,
    event: Exchange,
    require_hybrid: bool,
) -> Result<Handshake, ()> {
    use Handshake::*;
    let hybrid = match (current, event) {
        (NegotiatingHybrid, Exchange::TlsEstablished) => return Ok(Hybrid),
        (Waiting, Exchange::Responded) => return Ok(ResponseSent),
        (Waiting, Exchange::Verified { hybrid }) => return Ok(ProofVerified { hybrid }),
        (ResponseSent, Exchange::Verified { hybrid })
        | (ProofVerified { hybrid }, Exchange::Responded) => hybrid,
        _ => return Ok(current),
    };
    match (hybrid, require_hybrid) {
        (true, _) => Ok(NegotiatingHybrid),
        (false, false) => Ok(Classical),
        (false, true) => Err(()),
    }
}

pub(super) async fn advance_authentication(
    state: &Arc<NetworkState>,
    device_id: &str,
    event: Exchange,
) {
    let (next, session, epoch) = {
        let Some(peer) = state.peers.get(device_id) else {
            return;
        };
        let mut data = peer.state.write();
        let required = state.config.read().require_hybrid
            || peer_supports(&data.features, Feature::HYBRID_TLS_V1);
        let next = next_handshake(data.handshake, event, required);
        if let Ok(stage) = next {
            if stage == data.handshake {
                return;
            }
            if stage == Handshake::NegotiatingHybrid {
                // Only approval delivered inside TLS counts on a hybrid link.
                data.remote_approve_seen = false;
            }
            data.handshake = stage;
        }
        drop(data);
        let session = peer.session.lock().clone();
        (next, session, peer.epoch)
    };
    match next {
        Err(()) => {
            warn!(peer = %device_id, "required hybrid proof missing");
            super::drop_peer(state, device_id, DropReason::AuthFailed).await;
            return;
        }
        Ok(Handshake::Classical | Handshake::Hybrid) => {
            complete_authentication(state, device_id).await;
            return;
        }
        Ok(Handshake::NegotiatingHybrid) => {}
        _ => return,
    }
    let Some(session) = session else {
        super::drop_peer(state, device_id, DropReason::AuthFailed).await;
        return;
    };
    super::hybrid_io(
        state,
        device_id,
        epoch,
        session.begin_hybrid(
            state.identity.signing_key(),
            signing::pubkey_part(device_id),
        ),
    )
    .await;
}

async fn complete_authentication(state: &Arc<NetworkState>, device_id: &str) {
    // Authentication succeeded.
    //
    // Before ANY admission path runs, the signed-eviction gate: a device
    // this network's governance has evicted is denied here — with the
    // signed log attached as proof so it can verify its own removal and
    // stand down. Without this gate an evicted device that missed the
    // news redialed forever and the flow below RESURRECTED it: pending-
    // approval nudges at best, and on an auto-approve network (every
    // fleet mesh) auto-approve → mutual ACTIVE → `approve_roster` put it
    // straight back into the roster and gossiped it fleet-wide.
    if super::governance::deny_if_evicted(state, device_id).await {
        return;
    }
    let (auto_approve, rostered, caps, peer_label, verification_code, protection) = {
        let Some(peer) = state.peers.get(device_id) else {
            return;
        };
        let mut data = peer.state.write();
        if !data.handshake.authenticated() {
            return;
        }
        data.status = PeerStatus::PendingApproval;
        let rostered = state.is_rostered(device_id);
        let cfg = state.config.read();
        let auto = cfg.auto_approve || rostered;
        (
            auto,
            rostered,
            data.capabilities.clone().unwrap_or_default(),
            data.label.clone(),
            data.verification_code_received.clone().unwrap_or_default(),
            data.handshake.protection(),
        )
    };

    state.log_diag_with(
        crate::events::DiagLevel::Debug,
        "handshake",
        format!(
            "auth ok with {} ({})",
            super::short_peer(device_id),
            if auto_approve {
                if rostered {
                    "rostered → auto-approve"
                } else {
                    "auto-approve enabled"
                }
            } else {
                "awaiting user approval"
            }
        ),
        serde_json::json!({
            "peer": device_id,
            "rostered": rostered,
            "auto_approve": auto_approve,
            "data_protection": protection,
        }),
    );

    state.emit(MeshEvent::Peer(PeerEvent::Authenticated {
        network_id: state.network_id.clone(),
        device_id: device_id.to_string(),
        label: peer_label.clone(),
        verification_code,
        capabilities: caps,
        rostered,
    }));

    if auto_approve {
        send_local_approve(state, device_id).await;
    }
}

/// The peer's `Approve` landed: latch it, then settle the transition.
///
/// The latch lives HERE and nowhere else. Setting `remote_approve_seen` is an
/// assertion about the *peer* — "they told us we're in" — and only an inbound
/// Approve is evidence of that. [`send_local_approve`] used to reach this
/// function directly after emitting our own approve, which meant approving a
/// peer also recorded that they had approved us: a node went ACTIVE on the
/// strength of its own half of a handshake that is meant to be bilateral.
///
/// That turned a one-way failure into a silent one. A device the peer hasn't
/// rostered (fleet meshes are closed, `auto_approve` false) never approves
/// back, so it sits at PendingApproval dropping every application frame at the
/// admission gate — while we report the link ACTIVE, gossip to it, and accept
/// `channel_send_to` for it all day. The operator sees a healthy peer and a
/// tunnel that answers nothing, with no error on either end. Latching only on
/// the real frame makes the two ends agree, and leaves the stuck side visible
/// as what it is: awaiting approval.
pub async fn on_approve(state: &Arc<NetworkState>, device_id: &str) {
    if let Some(peer) = state.peers.get(device_id) {
        peer.state.write().remote_approve_seen = true;
    }
    settle_activation(state, device_id).await;
}

/// Re-evaluate whether the link is now ACTIVE, asserting nothing new about
/// either side — both approvals must already be recorded. Safe to call from
/// any edge that changes one of the three conjuncts.
pub(super) async fn settle_activation(state: &Arc<NetworkState>, device_id: &str) {
    let (became_active, label) = {
        let Some(peer) = state.peers.get(device_id) else {
            return;
        };
        let mut data = peer.state.write();
        // Guard the transition edge: a peer that re-sends Approve after
        // we're already ACTIVE shouldn't re-fire the on-active side
        // effects (roster persist, gossip, Approved event).
        let was_active = matches!(data.status, PeerStatus::Active);
        // A remote approval may arrive early, but neither approval proves identity.
        let active =
            data.handshake.authenticated() && data.local_approve_sent && data.remote_approve_seen;
        if active && !was_active {
            data.status = PeerStatus::Active;
            data.tier = ConnectionTier::Steady;
            // Successful Active reset: clear the no-TURN diagnostic
            // guards so a future failure cycle gets a fresh chance
            // to emit (and so the failure count doesn't carry over
            // from a previous bad spell).
            data.ice_failed_count = 0;
            data.no_turn_diag_emitted = false;
        }
        (active && !was_active, data.label.clone())
    };
    if became_active {
        // Both sides have now approved — the bilateral double handshake is
        // complete and the link is ACTIVE. THIS is the moment a peer
        // becomes a confirmed member, so persist them into the roster
        // (idempotent: the manual-approve path already added them; the
        // auto-approve path had not) and gossip the new membership so the
        // rest of the network converges. Without this an auto-approved
        // peer would reach ACTIVE but never be remembered, and no member
        // beyond the two endpoints would ever learn the peer exists —
        // exactly the "we keep losing our roster" symptom.
        if let Err(e) = state.approve_roster(device_id, &label).await {
            state.log_diag(
                crate::events::DiagLevel::Warn,
                "roster",
                format!(
                    "persist {} after mutual approve failed: {e}",
                    super::short_peer(device_id)
                ),
            );
        }
        state.log_diag_with(
            crate::events::DiagLevel::Info,
            "peer",
            format!("{} ACTIVE", super::short_peer(device_id)),
            serde_json::json!({ "peer": device_id }),
        );
        state.emit(MeshEvent::Peer(PeerEvent::Approved {
            network_id: state.network_id.clone(),
            device_id: device_id.to_string(),
            label,
        }));
        phase::recompute(state);
        super::ladder::reevaluate_topology(state).await;
        // The link is up for app traffic — settle everything that was
        // waiting on exactly this moment: parked `connect_peer_wait`
        // callers, the peer's queued reliable sends, and any standing
        // reconnect intent (the link is back; stop retrying it).
        state.resolve_connect_waiters(device_id, None);
        state.clear_reconnect_intent(device_id);
        super::reliable::flush_peer(state, device_id).await;
        // Advertise both anti-entropy channels to the freshly-active link.
        // The roster summary carries only the *membership* root, which is blind
        // to role changes by design — so a peer that missed a promote/demote or
        // any other governance transition while offline wouldn't detect it from
        // the summary alone. Also emitting the governance snapshot (transition +
        // member-log counts) lets `on_state_broadcast` notice the divergence and
        // pull the log, so roles converge on reconnect, not just membership.
        super::governance::broadcast_roster_summary(state).await;
        super::governance::broadcast_state(state).await;
    }
}

pub async fn on_deny(state: &Arc<NetworkState>, device_id: &str, deny: DenyMessage) {
    state.log_diag_with(
        crate::events::DiagLevel::Warn,
        "auth",
        format!("peer denied us: {device_id} (reason: {:?})", deny.reason),
        serde_json::json!({ "peer": device_id, "reason": format!("{:?}", deny.reason) }),
    );
    // An eviction denial carries the network's signed logs as proof.
    // Nothing about the DENIER is trusted: the logs go through the same
    // strict-extension verification every adoption takes, so a forged or
    // foreign log changes nothing — but a genuine one finally teaches a
    // device that was evicted while offline that it is out, flipping it
    // to stood-down (and letting the embedding app clear its fleet
    // state) instead of redialing into denials forever.
    if !deny.transitions.is_empty() || !deny.member_log.is_empty() {
        super::governance::adopt_deny_proof(state, device_id, &deny.transitions, &deny.member_log)
            .await;
    }
    super::drop_peer(state, device_id, DropReason::Denied).await;
}

/// Send the local approve frame for a peer. Called from the
/// auto-approve path and from the user-facing
/// [`crate::MeshHandle::approve_peer`] action.
pub async fn send_local_approve(state: &Arc<NetworkState>, device_id: &str) {
    let already = {
        let Some(peer) = state.peers.get(device_id) else {
            return;
        };
        let mut data = peer.state.write();
        if !data.handshake.authenticated() {
            return;
        }
        if data.local_approve_sent {
            true
        } else {
            data.local_approve_sent = true;
            false
        }
    };
    if already {
        return;
    }
    if let Err(e) = send_to_peer(state, device_id, &MeshMessage::Approve(ApproveMessage {})).await {
        warn!(peer = %device_id, "send approve failed: {e}");
        // Un-latch: the frame never left. Leaving `local_approve_sent` true
        // here was a one-way trust wedge — every later call short-circuited
        // on "already sent", the peer never received our approve and sat in
        // PendingApproval refusing our app traffic, while *we* went Active
        // the moment their approve landed (the flag said we'd answered).
        // Reset the latch so a later approval request can retry the send.
        if let Some(peer) = state.peers.get(device_id) {
            peer.state.write().local_approve_sent = false;
        }
        return;
    }
    // If the peer already sent us their approve, that latch is set and this
    // completes the transition; otherwise we just wait for their frame. NOT
    // `on_approve` — that would record their approval on the strength of ours
    // (see its doc comment) and take us ACTIVE against a peer still refusing
    // our traffic.
    settle_activation(state, device_id).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_exchange_orders_and_retries_respect_the_protection_policy() {
        use Exchange::*;
        use Handshake::*;
        for hybrid in [true, false] {
            for strict in [true, false] {
                let expected = match (hybrid, strict) {
                    (true, _) => Ok(NegotiatingHybrid),
                    (false, true) => Err(()),
                    _ => Ok(Classical),
                };
                let proof = next_handshake(Waiting, Verified { hybrid }, strict).unwrap();
                assert_eq!(proof, ProofVerified { hybrid });
                assert_eq!(next_handshake(proof, Responded, strict), expected);
                let sent = next_handshake(Waiting, Responded, strict).unwrap();
                assert_eq!(next_handshake(sent, Responded, strict), Ok(sent));
                assert_eq!(next_handshake(sent, Verified { hybrid }, strict), expected);
            }
        }
        assert_eq!(
            next_handshake(NegotiatingHybrid, TlsEstablished, true),
            Ok(Hybrid)
        );
        for stage in [Waiting, ResponseSent, Classical, Hybrid, Closing] {
            assert_eq!(next_handshake(stage, TlsEstablished, false), Ok(stage));
        }
        for stage in [NegotiatingHybrid, Hybrid, Closing] {
            assert_eq!(next_handshake(stage, Responded, false), Ok(stage));
        }
    }
}
