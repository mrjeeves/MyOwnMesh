//! Engine half of closed-network governance.
//!
//! Owns the proposal lifecycle:
//!
//!   1. **Propose** — the local device floats a transition. The
//!      engine signs the canonical payload with the local identity,
//!      appends a `Proposal` to the persisted state's pending list,
//!      and broadcasts a `NetworkStatePropose` to every active peer.
//!
//!   2. **Inbound propose** — a peer's signed proposal arrives. The
//!      engine verifies the signature (and rejects the frame if it
//!      fails), then records the proposal in pending. The local
//!      user surfaces it via the GUI's Approvals tab and chooses
//!      sign / deny.
//!
//!   3. **Sign / deny** — the local device authors an
//!      `NetworkStateAck`. Sign signatures accumulate; deny is a
//!      single-shot kill switch. When the accumulated signer set
//!      satisfies the quorum table for the variant (see
//!      [`crate::network_state::verify_quorum`]), the engine
//!      builds the final `Transition`, applies it to the state via
//!      `apply_transition`, persists, and emits an authoritative
//!      `NetworkState` broadcast so peers learn the new shape.
//!
//!   4. **Withdraw / split** — the proposer can withdraw before
//!      ratification or, after `STATE_PROPOSAL_TIMEOUT_S`, fire a
//!      proposer-initiated split that spawns a derived closed
//!      network from the signers it has.
//!
//! All mutations go through here (rather than directly into
//! `NetworkState.governance_state`) so persistence + ack-emission
//! stay co-located with the state mutation that motivates them.

use std::sync::Arc;

use rand::Rng;

use crate::error::{Error, Result};
use crate::events::DropReason;
use crate::network_state::{self, NetworkKind, Proposal, Role, Transition, TransitionVariant};
use crate::protocol::{
    AckDecision, MeshMessage, NetworkStateAckMessage, NetworkStateBroadcast,
    NetworkStateProposeMessage, NetworkStateSplitMessage, RosterEntriesMessage, RosterEntry,
    RosterRequestMessage, RosterSummaryMessage,
};

use super::connection::PeerStatus;
use super::state::NetworkState as EngineState;

// ---- helpers --------------------------------------------------------

fn now_unix() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn new_proposal_id() -> String {
    // 16 hex chars of entropy ≈ 64 bits. Collisions across a single
    // network would require ~2^32 proposals, which the engine
    // doesn't admit; sufficient.
    let suffix: u64 = rand::thread_rng().gen();
    format!("prop_{suffix:016x}")
}

/// Strip the display suffix (`-XXXXX`) from a Device ID. The
/// governance store keys everything on the bare pubkey.
fn pk(device_id: &str) -> String {
    crate::signing::pubkey_part(device_id).to_string()
}

/// Legacy CEC clients and current clients deliberately use the same network
/// id but disagree on its original kind (`Open/0` vs `Silent/0`). With no
/// signed transitions on either side this is a stable compatibility fact, not
/// convergence progress, so it should be reported once rather than on every
/// signaling heartbeat.
fn stable_open_silent_drift(
    local_kind: NetworkKind,
    local_count: u32,
    remote_kind: NetworkKind,
    remote_count: u32,
) -> bool {
    local_count == 0
        && remote_count == 0
        && matches!(
            (local_kind, remote_kind),
            (NetworkKind::Open, NetworkKind::Silent) | (NetworkKind::Silent, NetworkKind::Open)
        )
}

/// Iterate active peers — those whose data channel is ACTIVE +
/// authenticated. Used to broadcast governance frames.
fn active_peer_ids(state: &Arc<EngineState>) -> Vec<String> {
    state
        .peers
        .iter()
        .filter_map(|entry| {
            let peer = entry.value();
            let data = peer.state.read();
            if data.is_admitted() {
                Some(entry.key().clone())
            } else {
                None
            }
        })
        .collect()
}

async fn broadcast(state: &Arc<EngineState>, msg: MeshMessage) {
    for peer_id in active_peer_ids(state) {
        // Best-effort: a failure to send to one peer doesn't block
        // delivery to the others. The next peer's `NetworkState`
        // broadcast on its own ACTIVE transition will catch them up.
        if let Err(e) = super::send_to_peer(state, &peer_id, &msg).await {
            tracing::debug!(peer = %peer_id, err = %e, "governance broadcast send failed");
        }
    }
}

fn diag(state: &Arc<EngineState>, level: crate::events::DiagLevel, msg: impl Into<String>) {
    state.log_diag(level, "governance", msg);
}

// ---- snapshot -------------------------------------------------------

/// Read-only copy of the current governance state — kind, roles,
/// transitions, pending proposals, splits. Used by the control
/// protocol to surface live state to clients.
pub fn snapshot(state: &Arc<EngineState>) -> network_state::NetworkState {
    state.governance_state.read().clone()
}

// ---- local proposals ------------------------------------------------

/// Float a new signed transition from this device. Signs with the
/// local identity, persists to pending, broadcasts to peers.
pub async fn propose(
    state: &Arc<EngineState>,
    variant: TransitionVariant,
    mfa_code: Option<&str>,
) -> Result<String> {
    propose_checked(state, variant, None, mfa_code).await
}
pub(super) async fn propose_checked(
    state: &Arc<EngineState>,
    variant: TransitionVariant,
    approval: Option<(u64, network_state::OwnerSeal)>,
    mfa_code: Option<&str>,
) -> Result<String> {
    // Idempotency short-circuit — placed *before* the custody gate, because
    // re-asserting an already-applied grant authorizes nothing and must never
    // spend an MFA code. A `RoleGrant` whose target already sits at that exact
    // role in the signed state is a no-op: signing it again would append a
    // redundant transition and grow the log on every re-assertion. (The owner
    // re-signs its fleet members on each startup to keep the signed roster
    // authoritative; with closed-network membership now riding the log, that
    // re-assertion has to be free.) We check the *explicit* role map, not
    // `role_of` — an absent target reads as the default `Member` there but is
    // NOT yet signed into the log, so granting it Member is meaningful and must
    // proceed (this is exactly how a not-yet-signed member gets admitted).
    if let TransitionVariant::RoleGrant { target, role } = &variant {
        if state.governance_state.read().roles.get(target).copied() == Some(*role) {
            return Ok(String::new());
        }
    }
    // Custody lock: authoring a governance transition is a custody-affecting
    // act. If this device enrolled a second factor for this network, a fresh
    // code is required here; otherwise this is a no-op. Composes with — does
    // not replace — the cryptographic owner-quorum checked at ratification.
    let self_pubkey = state.identity.public_id().to_string();
    let id = new_proposal_id();
    // A member change is identified in part by its timestamp. Send exactly
    // what we persist, even when the clock advances during the save or the
    // preceding change forced the next timestamp past the wall clock.
    let (created_at, witness) = {
        let gov = state.governance_state.read();
        let now = now_unix();
        let verified = network_state::verify_log(&state.network_id, &gov.transitions)?;
        let members = verified.verified_members(&gov.member_log, &[], now);
        let at = if let Some((at, _)) = &approval {
            if *at > now || now - *at > 120 {
                return Err(Error::Protocol("owner approval expired".into()));
            }
            *at
        } else {
            network_state::proposal_timestamp(now, &variant, &verified.roles, &members)?
        };
        let mut witness = verified.witness_role_change(
            &members,
            &variant,
            at,
            &self_pubkey,
            state.identity.signing_key(),
        );
        if let (Some(w), Some((_, seal))) = (&mut witness, approval) {
            w.approval = Some(seal);
            w.signature = crate::signing::sign_with(
                state.identity.signing_key(),
                &w.payload(&state.network_id, &variant, at),
            );
        }
        verified.check_owner_approval(&Transition {
            at,
            variant: variant.clone(),
            witness: witness.clone(),
            signers: vec![self_pubkey.clone()],
            signatures: vec![],
        })?;
        (at, witness)
    };
    crate::custody::require(&state.network_id, mfa_code)?;
    let signature =
        network_state::sign_transition(&state.network_id, &variant, state.identity.signing_key());
    let proposal = Proposal {
        witness: witness.clone(),
        id: id.clone(),
        created_at,
        proposer: self_pubkey.clone(),
        variant: variant.clone(),
        signers: vec![self_pubkey.clone()],
        signatures: vec![signature.clone()],
        deniers: Vec::new(),
        split_spawned: false,
    };

    {
        let mut gov = state.governance_state.write();
        gov.pending.push(proposal);
        network_state::save(&gov)?;
    }

    let msg = MeshMessage::NetworkStatePropose(NetworkStateProposeMessage {
        witness,
        proposal_id: id.clone(),
        variant,
        proposer: self_pubkey,
        created_at,
        signature,
    });
    broadcast(state, msg).await;

    // After every governance-mutating step that wrote to pending or
    // transitions, broadcast a fresh state snapshot so peers
    // catch up without waiting for their own ACTIVE transition.
    broadcast_state(state).await;

    // The proposer may have all the signatures they need already
    // (e.g. a single-signer founder self-election on an empty
    // network, or a sole-owner closed→open transition). Try to
    // ratify immediately.
    let _ = try_ratify(state, &id).await;

    Ok(id)
}

/// Sign an existing pending proposal authored elsewhere (or
/// re-sign — a no-op if the local pubkey is already in the signer
/// list). Broadcasts the signed ack. If the signature satisfies the
/// quorum, ratifies the transition in the same step.
pub async fn sign_proposal(
    state: &Arc<EngineState>,
    proposal_id: &str,
    mfa_code: Option<&str>,
) -> Result<()> {
    let self_pubkey = state.identity.public_id().to_string();
    let (witness, signature) = {
        let mut gov = state.governance_state.write();
        let idx = gov
            .pending
            .iter()
            .position(|p| p.id == proposal_id)
            .ok_or_else(|| Error::Other(format!("proposal not found: {proposal_id}")))?;
        if !gov.pending[idx].deniers.is_empty() {
            return Err(Error::Other("proposal has been denied".into()));
        }
        if gov.pending[idx].signers.iter().any(|s| s == &self_pubkey) {
            return Err(Error::Other("already signed".into()));
        }
        // Custody lock: co-signing is authoring. Gate here — after the
        // proposal is known valid and unsigned by us — so a one-time recovery
        // code is never spent on a sign that wouldn't have happened anyway.
        let p = &gov.pending[idx];
        gov.check_owner_approval(&Transition {
            at: p.created_at,
            variant: p.variant.clone(),
            witness: p.witness.clone(),
            signers: p.signers.clone(),
            signatures: p.signatures.clone(),
        })?;
        crate::custody::require(&state.network_id, mfa_code)?;
        let variant = gov.pending[idx].variant.clone();
        let signature = network_state::sign_transition(
            &state.network_id,
            &variant,
            state.identity.signing_key(),
        );
        if gov.pending[idx].witness.is_none() {
            gov.pending[idx].witness = gov.witness_role_change(
                &gov.member_log,
                &variant,
                gov.pending[idx].created_at,
                &self_pubkey,
                state.identity.signing_key(),
            );
        }
        gov.pending[idx].signers.push(self_pubkey.clone());
        gov.pending[idx].signatures.push(signature.clone());
        network_state::save(&gov)?;
        (gov.pending[idx].witness.clone(), signature)
    };

    let msg = MeshMessage::NetworkStateAck(NetworkStateAckMessage {
        proposal_id: proposal_id.to_string(),
        signer: self_pubkey,
        decision: AckDecision::Sign,
        witness,
        at: now_unix(),
        signature,
    });
    broadcast(state, msg).await;

    let _ = try_ratify(state, proposal_id).await;
    Ok(())
}

/// Deny a pending proposal. Signs a deny payload (so a deny can't
/// be forged) and broadcasts. Any single deny invalidates the
/// proposal.
pub async fn deny_proposal(state: &Arc<EngineState>, proposal_id: &str) -> Result<()> {
    let self_pubkey = state.identity.public_id().to_string();
    let signature = {
        let mut gov = state.governance_state.write();
        let idx = gov
            .pending
            .iter()
            .position(|p| p.id == proposal_id)
            .ok_or_else(|| Error::Other(format!("proposal not found: {proposal_id}")))?;
        if gov.pending[idx].deniers.iter().any(|s| s == &self_pubkey) {
            return Err(Error::Other("already denied".into()));
        }
        // Deny payload is a distinct byte string so a sign signature
        // can't be repurposed as a deny. We bind to (network_id,
        // proposal_id, signer) — the proposal id is unique within
        // the network so this is replay-safe.
        let payload = format!(
            "{}deny|{}|{}|{}",
            network_state::SIGN_DOMAIN_TAG_STATE,
            state.network_id,
            proposal_id,
            self_pubkey
        );
        let sig = crate::signing::sign_with(state.identity.signing_key(), payload.as_bytes());
        gov.pending[idx].deniers.push(self_pubkey.clone());
        network_state::save(&gov)?;
        sig
    };

    let msg = MeshMessage::NetworkStateAck(NetworkStateAckMessage {
        proposal_id: proposal_id.to_string(),
        signer: self_pubkey,
        decision: AckDecision::Deny,
        witness: None,
        at: now_unix(),
        signature,
    });
    broadcast(state, msg).await;
    // Symmetric with `sign_proposal`: call try_ratify so the
    // denier's own pending list drops the proposal right away
    // (the inbound ack handler does this for receivers, but the
    // denier herself wouldn't otherwise clean up until the next
    // mutation).
    let _ = try_ratify(state, proposal_id).await;
    broadcast_state(state).await;
    diag(
        state,
        crate::events::DiagLevel::Info,
        format!("proposal {proposal_id} denied"),
    );
    Ok(())
}

/// Withdraw a proposal authored by the local device. No broadcast —
/// peers see the proposal disappear via the next state snapshot.
pub async fn withdraw_proposal(state: &Arc<EngineState>, proposal_id: &str) -> Result<()> {
    let self_pubkey = state.identity.public_id().to_string();
    {
        let mut gov = state.governance_state.write();
        let idx = gov
            .pending
            .iter()
            .position(|p| p.id == proposal_id)
            .ok_or_else(|| Error::Other(format!("proposal not found: {proposal_id}")))?;
        if gov.pending[idx].proposer != self_pubkey {
            return Err(Error::Other(
                "only the proposer can withdraw a proposal".into(),
            ));
        }
        gov.pending.remove(idx);
        network_state::save(&gov)?;
    }
    broadcast_state(state).await;
    Ok(())
}

/// Fire the proposer-initiated split fallback. Spawns a derived
/// closed network from the signers the proposal has so far; the
/// local device becomes founder-owner of the new network.
pub async fn spawn_split(state: &Arc<EngineState>, proposal_id: &str) -> Result<String> {
    let self_pubkey = state.identity.public_id().to_string();
    let (new_network_id, signers, split_signature) = {
        let mut gov = state.governance_state.write();
        let idx = gov
            .pending
            .iter()
            .position(|p| p.id == proposal_id)
            .ok_or_else(|| Error::Other(format!("proposal not found: {proposal_id}")))?;
        let p = &gov.pending[idx];
        if p.proposer != self_pubkey {
            return Err(Error::Other("only the proposer can spawn a split".into()));
        }
        if p.split_spawned {
            return Err(Error::Other("split already spawned".into()));
        }
        if !matches!(
            &p.variant,
            TransitionVariant::KindChange {
                to: NetworkKind::Closed
            }
        ) {
            return Err(Error::Other(
                "splits only apply to stuck open→closed proposals".into(),
            ));
        }

        // Derived network id is deterministic from the parent + signer
        // set, so the same signers always land in the same network
        // (idempotent retry-safe). The signed payload binds the new
        // network's id + members; the proposer is the lone signer
        // since the split's quorum is single-signer (the would-be
        // founder owner).
        let signers = p.signers.clone();
        let new_network_id = network_state::derive_split_network_id(&state.network_id, &signers);
        let split_variant = TransitionVariant::Split {
            new_network_id: new_network_id.clone(),
            members: signers.clone(),
        };
        let split_signature = network_state::sign_transition(
            &state.network_id,
            &split_variant,
            state.identity.signing_key(),
        );

        // Record the split on the parent's transition log + splits
        // index. The parent's kind stays Open — the split is
        // additive, not a kind change on the parent.
        let transition = Transition {
            witness: None,
            at: now_unix(),
            variant: split_variant,
            signers: vec![self_pubkey.clone()],
            signatures: vec![split_signature.clone()],
        };
        let after = network_state::apply_transition(gov.clone(), &transition);
        *gov = after;
        gov.pending[idx].split_spawned = true;
        network_state::save(&gov)?;

        (new_network_id, signers, split_signature)
    };

    let msg = MeshMessage::NetworkStateSplit(NetworkStateSplitMessage {
        parent_proposal_id: proposal_id.to_string(),
        new_network_id: new_network_id.clone(),
        members: signers,
        proposer: self_pubkey,
        at: now_unix(),
        signature: split_signature,
    });
    broadcast(state, msg).await;
    broadcast_state(state).await;
    diag(
        state,
        crate::events::DiagLevel::Info,
        format!("spawned split → {new_network_id}"),
    );
    Ok(new_network_id)
}

// ---- inbound dispatch -----------------------------------------------

/// A peer asks us to consider their proposal. Verify the proposer's
/// signature; if valid + not already known, add to pending so the
/// local user can sign or deny.
pub async fn on_propose(state: &Arc<EngineState>, peer_id: &str, msg: NetworkStateProposeMessage) {
    if !network_state::timestamp_allowed(msg.created_at, now_unix()) {
        return;
    }
    // Reject if the claimed proposer's pubkey isn't the one that
    // actually owns the data channel. A peer can't author a
    // proposal "as" someone else.
    let peer_pubkey = pk(peer_id);
    if msg.proposer != peer_pubkey {
        diag(
            state,
            crate::events::DiagLevel::Warn,
            format!(
                "rejecting proposal claiming proposer={} from peer={}",
                &msg.proposer[..msg.proposer.len().min(12)],
                &peer_pubkey[..peer_pubkey.len().min(12)]
            ),
        );
        return;
    }
    // Verify the proposer actually signed the canonical payload.
    let candidate = Transition {
        at: msg.created_at,
        variant: msg.variant.clone(),
        signers: vec![msg.proposer.clone()],
        signatures: vec![msg.signature.clone()],
        witness: msg.witness.clone(),
    };
    if network_state::verify_transition_signatures(&state.network_id, &candidate).is_err() {
        diag(
            state,
            crate::events::DiagLevel::Warn,
            "rejecting unverified proposal",
        );
        return;
    }
    // A member may request a co-signature. Only try_ratify can move a
    // proposal out of pending and into the authoritative state.
    let added = {
        let mut gov = state.governance_state.write();
        if gov.check_owner_approval(&candidate).is_err()
            || candidate.witness.is_some() && gov.check_authority(&candidate).is_err()
        {
            return;
        }
        if gov.pending.iter().any(|p| p.id == msg.proposal_id) {
            false
        } else {
            gov.pending.push(Proposal {
                witness: msg.witness.clone(),
                id: msg.proposal_id.clone(),
                created_at: msg.created_at,
                proposer: msg.proposer.clone(),
                variant: msg.variant.clone(),
                signers: vec![msg.proposer.clone()],
                signatures: vec![msg.signature.clone()],
                deniers: Vec::new(),
                split_spawned: false,
            });
            if let Err(e) = network_state::save(&gov) {
                diag(
                    state,
                    crate::events::DiagLevel::Warn,
                    format!("persist after inbound propose failed: {e}"),
                );
            }
            true
        }
    };
    if added {
        diag(
            state,
            crate::events::DiagLevel::Info,
            format!(
                "inbound proposal {} from {}",
                msg.proposal_id,
                &msg.proposer[..msg.proposer.len().min(12)]
            ),
        );
    }
    let _ = try_ratify(state, &msg.proposal_id).await;
}

/// A peer's sign or deny response to a proposal we already have.
/// Verify the ack-signature, fold the decision into the pending
/// record, ratify if the new signer set satisfies the quorum.
pub async fn on_ack(state: &Arc<EngineState>, peer_id: &str, msg: NetworkStateAckMessage) {
    let peer_pubkey = pk(peer_id);
    if msg.signer != peer_pubkey {
        diag(
            state,
            crate::events::DiagLevel::Warn,
            format!(
                "rejecting ack claiming signer={} from peer={}",
                &msg.signer[..msg.signer.len().min(12)],
                &peer_pubkey[..peer_pubkey.len().min(12)]
            ),
        );
        return;
    }

    let variant = {
        let gov = state.governance_state.read();
        match gov.pending.iter().find(|p| p.id == msg.proposal_id) {
            Some(p) => p.variant.clone(),
            None => {
                diag(
                    state,
                    crate::events::DiagLevel::Debug,
                    format!("ack for unknown proposal {}", msg.proposal_id),
                );
                return;
            }
        }
    };

    let payload = match msg.decision {
        AckDecision::Sign => network_state::transition_payload(&state.network_id, &variant),
        AckDecision::Deny => format!(
            "{}deny|{}|{}|{}",
            network_state::SIGN_DOMAIN_TAG_STATE,
            state.network_id,
            msg.proposal_id,
            msg.signer
        )
        .into_bytes(),
    };
    let ok = crate::signing::verify(&msg.signer, &payload, &msg.signature).unwrap_or(false);
    if !ok {
        diag(
            state,
            crate::events::DiagLevel::Warn,
            format!("rejecting forged ack on {}", msg.proposal_id),
        );
        return;
    }

    {
        let mut gov = state.governance_state.write();
        let Some(idx) = gov.pending.iter().position(|p| p.id == msg.proposal_id) else {
            return;
        };
        match msg.decision {
            AckDecision::Sign => {
                if !gov.pending[idx].signers.iter().any(|s| s == &msg.signer) {
                    if gov.pending[idx].witness.is_none() && msg.witness.is_some() {
                        let candidate = Transition {
                            at: gov.pending[idx].created_at,
                            variant: gov.pending[idx].variant.clone(),
                            witness: msg.witness.clone(),
                            signers: vec![msg.signer.clone()],
                            signatures: vec![msg.signature.clone()],
                        };
                        if network_state::verify_transition_signatures(
                            &state.network_id,
                            &candidate,
                        )
                        .is_err()
                            || gov.check_authority(&candidate).is_err()
                        {
                            return;
                        }
                        gov.pending[idx].witness = msg.witness.clone();
                    }
                    gov.pending[idx].signers.push(msg.signer.clone());
                    gov.pending[idx].signatures.push(msg.signature.clone());
                }
            }
            AckDecision::Deny => {
                if !gov.pending[idx].deniers.iter().any(|s| s == &msg.signer) {
                    gov.pending[idx].deniers.push(msg.signer.clone());
                }
            }
        }
        if let Err(e) = network_state::save(&gov) {
            diag(
                state,
                crate::events::DiagLevel::Warn,
                format!("persist after ack failed: {e}"),
            );
        }
    }

    let _ = try_ratify(state, &msg.proposal_id).await;
}

/// A peer spawned a split from a proposal we were tracking. Verify
/// the proposer's signature over the new network's `Split`
/// payload, then record the split in our parent network's state.
pub async fn on_split(state: &Arc<EngineState>, peer_id: &str, msg: NetworkStateSplitMessage) {
    if !network_state::timestamp_allowed(msg.at, now_unix()) {
        return;
    }
    let peer_pubkey = pk(peer_id);
    if msg.proposer != peer_pubkey {
        diag(
            state,
            crate::events::DiagLevel::Warn,
            "rejecting split with mismatched proposer",
        );
        return;
    }
    let split_variant = TransitionVariant::Split {
        new_network_id: msg.new_network_id.clone(),
        members: msg.members.clone(),
    };
    let payload = network_state::transition_payload(&state.network_id, &split_variant);
    let ok = crate::signing::verify(&msg.proposer, &payload, &msg.signature).unwrap_or(false);
    if !ok {
        diag(
            state,
            crate::events::DiagLevel::Warn,
            "rejecting unsigned split",
        );
        return;
    }

    // Idempotency: if we already have this exact split recorded,
    // skip — a redelivered frame shouldn't append twice.
    {
        let mut gov = state.governance_state.write();
        if gov
            .splits
            .iter()
            .any(|s| s.new_network_id == msg.new_network_id)
        {
            return;
        }
        let transition = Transition {
            witness: None,
            at: msg.at,
            variant: split_variant,
            signers: vec![msg.proposer.clone()],
            signatures: vec![msg.signature.clone()],
        };
        let after = network_state::apply_transition(gov.clone(), &transition);
        *gov = after;
        // Mark the parent proposal as split-spawned if we still
        // have it in pending.
        if let Some(p) = gov
            .pending
            .iter_mut()
            .find(|p| p.id == msg.parent_proposal_id)
        {
            p.split_spawned = true;
        }
        if let Err(e) = network_state::save(&gov) {
            diag(
                state,
                crate::events::DiagLevel::Warn,
                format!("persist after split failed: {e}"),
            );
        }
    }
    diag(
        state,
        crate::events::DiagLevel::Info,
        format!(
            "split → {} spawned by {}",
            msg.new_network_id,
            &msg.proposer[..msg.proposer.len().min(12)]
        ),
    );
}

/// A peer broadcasts their view of the network's governance state.
/// We diag-log governance drift, and — because the broadcast carries the
/// sender's roster membership root — drive roster convergence off it too:
/// if their roster membership differs from ours, pull the delta. This
/// makes the post-mutation `NetworkState` broadcast double as a roster
/// summary, so a peer learns of new members the moment any governance
/// frame lands, not just on its own ACTIVE transition.
pub async fn on_state_broadcast(
    state: &Arc<EngineState>,
    peer_id: &str,
    msg: NetworkStateBroadcast,
) {
    let (local_kind, local_count, local_member_count, histories_differ) = {
        let gov = state.governance_state.read();
        (
            gov.kind,
            gov.transitions.len() as u32,
            gov.member_log.len() as u32,
            msg.history_root.as_ref().is_some_and(|root| {
                *root != network_state::history_root(&gov.transitions, &gov.member_log)
            }),
        )
    };
    if local_kind != msg.kind || local_count != msg.transitions_count {
        let stable_legacy =
            stable_open_silent_drift(local_kind, local_count, msg.kind, msg.transitions_count);
        let first = !stable_legacy
            || state.stable_governance_drifts.lock().insert((
                peer_id.to_string(),
                local_kind,
                msg.kind,
            ));
        if first {
            diag(
                state,
                crate::events::DiagLevel::Info,
                format!(
                    "governance drift with {}: local {:?}/{} vs theirs {:?}/{}",
                    &peer_id[..peer_id.len().min(12)],
                    local_kind,
                    local_count,
                    msg.kind,
                    msg.transitions_count
                ),
            );
        }
    }
    // Pull the peer's roster — which now carries the signed governance log —
    // when *either* our membership root differs or the peer's log is ahead of
    // ours. The log half is what converges roles (who the owner is) fleet-wide:
    // a role grant (or the founder election) bumps `transitions_count` without
    // necessarily changing membership, so a membership-only check would miss it.
    let membership_differs =
        crate::roster::membership_root(&state.roster.read()) != msg.roster_root;
    super::security::observe(
        state,
        peer_id,
        local_kind == msg.kind
            && !membership_differs
            && !histories_differ
            && local_count == msg.transitions_count
            && local_member_count == msg.member_log_count
            && (local_kind.is_open_governance() || msg.history_root.is_some()),
    );
    if membership_differs
        || histories_differ
        || msg.transitions_count > local_count
        || msg.member_log_count > local_member_count
    {
        request_roster(state, peer_id).await;
    }
}

// ---- roster gossip --------------------------------------------------
//
// Anti-entropy over the per-network roster. The contract (see
// `docs/NETWORK-TYPES.md`): once a peer is *mutually* confirmed (the
// bilateral approve handshake completes and the link goes ACTIVE) it is
// persisted into the local roster and advertised to the rest of the
// network so every member converges on the same membership.
//
// "Advertise, don't flood": we broadcast a compact membership *summary*
// (a 52-char root, not the entries) to active peers. A peer whose root
// disagrees pulls the full roster with one targeted `RosterRequest`; the
// responder replies peer-to-peer with `RosterEntries`. Each node that
// learns a new member re-summarises to ITS active peers, so an update
// ripples hop-by-hop along whatever shape the network actually has — a
// ring forwards it neighbour-to-neighbour, a star through the hub —
// reaching members we have no direct link to, instead of every node
// blasting its whole roster at every other node.
//
// Merges are additive and idempotent: gossip only ever *adds* members it
// was missing, never rewrites or removes existing entries. That is the
// correct membership model for an `open` network (a member is anyone any
// current member has vouched for) and keeps the protocol convergent —
// removals on an open network are local, and authority changes on a
// `closed` network ride the signed transition log, not roster gossip.

/// Broadcast our roster membership summary to every active peer. Cheap —
/// one small frame per peer carrying a root, not the roster itself.
/// Called when our roster changes (a peer is confirmed / approved) and on
/// each ACTIVE transition so a freshly-connected peer reconciles at once.
pub async fn broadcast_roster_summary(state: &Arc<EngineState>) {
    // Silent networks never gossip membership — every connection is
    // deliberate, so there is nothing to converge. Presence and the per-peer
    // handshake are unaffected; only this anti-entropy advertise is suppressed.
    if !state.gossip_roster_enabled() {
        return;
    }
    let summary = crate::roster::summary(&state.roster.read());
    broadcast(state, MeshMessage::RosterSummary(summary)).await;
}

/// Inbound roster summary. If the sender's membership root differs from
/// ours, ask for their full roster so we can merge what we're missing.
pub async fn on_roster_summary(state: &Arc<EngineState>, peer_id: &str, msg: RosterSummaryMessage) {
    if state.governance_state.read().kind.is_open_governance() {
        let matches = crate::roster::membership_root(&state.roster.read()) == msg.root;
        super::security::observe(state, peer_id, matches);
    }
    maybe_request_roster(state, peer_id, &msg.root).await;
}

/// Inbound roster request. Reply peer-to-peer (not broadcast) with our
/// full roster as entries. v1 always sends everything (`include_all`); a
/// subtree-walk can ship later without changing the frame kind.
pub async fn on_roster_request(
    state: &Arc<EngineState>,
    peer_id: &str,
    _msg: RosterRequestMessage,
) {
    // A Silent network never emits roster entries — membership is not gossiped
    // in either direction. (It also never sends summaries, so a well-behaved
    // peer won't request; this guards the unsolicited case.)
    if !state.gossip_roster_enabled() {
        return;
    }
    let entries: Vec<RosterEntry> = state
        .roster
        .read()
        .authorized_devices
        .iter()
        .map(RosterEntry::from)
        .collect();
    // Carry the signed governance log with the roster so roles converge with
    // membership: the requester verifies it from genesis and re-derives who is
    // owner/controller, instead of trusting a gossiped role tag. Empty on an
    // open network (no signed log).
    let (transitions, member_log) = {
        let gov = state.governance_state.read();
        (gov.transitions.clone(), gov.member_log.clone())
    };
    let msg = MeshMessage::RosterEntries(RosterEntriesMessage {
        entries,
        transitions,
        member_log,
    });
    if let Err(e) = super::send_to_peer(state, peer_id, &msg).await {
        tracing::debug!(peer = %peer_id, err = %e, "roster entries reply send failed");
    }
}

/// Inbound roster entries. Additively merge any members we were missing,
/// persist if the roster changed, and — if it did — re-summarise to our
/// peers so the new member propagates onward (gossip convergence).
pub async fn on_roster_entries(state: &Arc<EngineState>, peer_id: &str, msg: RosterEntriesMessage) {
    // Membership trust is split by network kind:
    //
    //   * `open` network — permissionless gossip: "a member is anyone any
    //     current member has vouched for" (see the module note). The unsigned
    //     `entries` are merged additively.
    //   * `closed` network — owner-**signed** only. Membership rides the signed
    //     transition log (a ratified `RoleGrant`) and is derived from the
    //     verified log in `adopt_transition_log` below. The unsigned `entries`
    //     are NOT a trust input here — not even from a Controller/Owner. The
    //     stance is deliberately the strong form of MOM-01: the *data* must be
    //     signed by an authority, not merely vouched for by an authenticated
    //     sender. An authenticated peer (a freshly-approved Member, or an
    //     attacker who cleared one approval) gossiping `entries` can no longer
    //     conscript anyone into a closed network — there is simply no unsigned
    //     path in. A closed network's roster is exactly the verified,
    //     owner-signed log: complete, self-sufficient, and identical on every
    //     member that has adopted the log.
    let kind = { state.governance_state.read().kind };
    // Silent is governance-identical to Open (permissionless, additive merge).
    // In practice a Silent network suppresses outbound gossip so this rarely
    // fires, but if a peer does send entries we merge them the open way rather
    // than treating Silent like a signed-authority closed network.
    if kind.is_open_governance() {
        let self_pk = state.identity.public_id().to_string();
        let added = {
            let mut roster = state.roster.write();
            let mut added = 0usize;
            for entry in &msg.entries {
                let pubkey = crate::signing::pubkey_part(&entry.device_id).to_string();
                // Our own entry is locally authoritative; never let a peer's
                // gossip rewrite how we see ourselves.
                if pubkey == self_pk {
                    continue;
                }
                // Additive only — skip members we already hold so a stale
                // label / timestamp from a peer can't clobber ours and a local
                // removal can't be undone by a no-op rewrite.
                if crate::roster::is_authorized(&roster, &pubkey) {
                    continue;
                }
                crate::roster::add_peer_in(&mut roster, &pubkey, &entry.label);
                // On an open network the role tag is cosmetic; adopt whatever
                // the gossip carried.
                if entry.role != Role::Member {
                    crate::roster::set_role_in(&mut roster, &pubkey, entry.role);
                }
                added += 1;
            }
            if added > 0 {
                if let Err(e) = crate::roster::save(&roster) {
                    diag(
                        state,
                        crate::events::DiagLevel::Warn,
                        format!("persist after roster merge failed: {e}"),
                    );
                }
            }
            added
        };
        if added > 0 {
            diag(
                state,
                crate::events::DiagLevel::Info,
                format!(
                    "roster: merged {added} member(s) from {}",
                    &peer_id[..peer_id.len().min(12)]
                ),
            );
            broadcast_roster_summary(state).await;
        }
    } else if !msg.entries.is_empty() {
        // A closed network ignores unsigned membership gossip outright. Surface
        // it at debug so a pre-signed-membership peer (or a probe) is visible
        // without alarming — any legitimate membership it carries arrives
        // signed in the log below.
        diag(
            state,
            crate::events::DiagLevel::Debug,
            format!(
                "roster: ignored {} unsigned entry(ies) on a closed network from {} \
                 (membership is owner-signed; deriving from the log)",
                msg.entries.len(),
                &peer_id[..peer_id.len().min(12)]
            ),
        );
    }
    // Roles AND closed-network membership ride the signed log: verify the
    // peer's log, adopt it when it extends ours, and re-derive the roster from
    // it. On a closed network this is the *only* membership source — every
    // member is a ratified `RoleGrant` authored by an owner/controller.
    adopt_transition_log(state, peer_id, &msg.transitions, &msg.member_log).await;
}

// ---- eviction enforcement -------------------------------------------
//
// The signed log is a closed network's tombstone: an `Evict` in the
// member tier is the durable, verifiable "this device is OUT." What was
// missing was ENFORCEMENT at the boundary — an evicted device that never
// heard the news (offline during the evict) redialed forever, and the
// handshake treated it as a fresh face: pending-approval nudges at best,
// and on an auto-approve network (every fleet mesh) it was re-approved,
// re-rostered on mutual ACTIVE, and re-gossiped — resurrection on a loop.
// The three pieces below close that loop: the verdict helpers, the
// deny-with-proof at the handshake, and the self-evicted quiescence.

/// Whether `device_id`'s pubkey is explicitly evicted by this network's
/// signed state. Only meaningful on closed governance (open networks
/// have no signed membership); false there. The verdict is the same
/// [`network_state::member_log_removed`] the roster mirror prunes by,
/// with a guard: a pubkey the governance log currently seats as
/// owner/controller is never "evicted" (a stale member-tier entry can't
/// outrank the governance tier).
pub(super) fn log_evicted(state: &Arc<EngineState>, device_id: &str) -> bool {
    let pubkey = pk(device_id);
    let gov = state.governance_state.read();
    if gov.kind.is_open_governance() {
        return false;
    }
    if matches!(
        gov.roles.get(&pubkey),
        Some(Role::Owner) | Some(Role::Controller)
    ) {
        return false;
    }
    network_state::member_log_removed(&gov, &gov.member_log, &state.network_id).contains(&pubkey)
}

/// Recompute and cache whether the signed state has evicted THIS device
/// (see [`EngineState::self_evicted`]). Called at driver startup and
/// after every log adoption/ratification, so the verdict tracks the
/// signed state in both directions: an eviction stands the engine down
/// (announce/dial gates read the flag), and a later re-admit — the
/// owner re-claiming the device signs a fresh member grant — clears it
/// and the network comes back to life without a restart.
///
/// On the false→true edge this also clears every standing dial
/// (reconnect intents, sticky dials) and emits the `governance` /
/// `self_evicted` diag event — the signal an embedding app (AllMyStuff)
/// uses to tear down its fleet state cleanly.
pub(crate) fn refresh_self_evicted(state: &Arc<EngineState>) {
    use std::sync::atomic::Ordering;
    let verdict = log_evicted(state, state.identity.public_id());
    let was = state.self_evicted.swap(verdict, Ordering::SeqCst);
    if verdict && !was {
        state.reconnect_intents.lock().clear();
        state.sticky_peers.lock().clear();
        state.log_diag_with(
            crate::events::DiagLevel::Warn,
            "governance",
            "this device was EVICTED from the network by its signed governance — standing down \
             (no more announces or dials here; a re-admit revives it)",
            serde_json::json!({
                "hint": "self_evicted",
                "network": state.network_id.clone(),
            }),
        );
    } else if !verdict && was {
        state.log_diag(
            crate::events::DiagLevel::Info,
            "governance",
            "re-admitted by the signed governance — this network is live again",
        );
    }
}

/// The handshake gate: if the authenticated `device_id` is evicted by
/// our signed state, deny it WITH PROOF (the signed logs ride the deny)
/// and drop the session. Returns true when eviction blocks admission — the
/// caller must stop the admission flow (no pending-approval, no
/// auto-approve; those were exactly the resurrection engine). The proof
/// costs nothing to trust: the denied device verifies it independently
/// through strict-extension adoption, so a spoofed deny changes nothing.
pub(super) async fn deny_if_evicted(state: &Arc<EngineState>, device_id: &str) -> bool {
    if !log_evicted(state, device_id) {
        return false;
    }
    let epoch = {
        let Some(peer) = state.peers.get(device_id) else {
            return true;
        };
        // Wait until the link can carry proof. On an existing active link
        // revoke admission *before* the buffered denial or any other await.
        let mut data = peer.state.write();
        if !data.handshake.authenticated() {
            return true;
        }
        data.handshake = super::connection::Handshake::Closing;
        data.status = PeerStatus::Offline;
        peer.epoch
    };
    let (transitions, member_log) = {
        let gov = state.governance_state.read();
        (gov.transitions.clone(), gov.member_log.clone())
    };
    state.log_diag_with(
        crate::events::DiagLevel::Info,
        "governance",
        format!(
            "denied {} — evicted by the signed state (proof attached so it can stand down)",
            &device_id[..device_id.len().min(12)]
        ),
        serde_json::json!({ "peer": device_id, "reason": "evicted" }),
    );
    let deny = MeshMessage::Deny(crate::protocol::DenyMessage {
        reason: Some(crate::protocol::DENY_REASON_EVICTED.to_string()),
        transitions,
        member_log,
    });
    if let Err(e) = super::send_on_epoch(state, device_id, &deny, Some(epoch)).await {
        tracing::debug!(peer = %device_id, err = %e, "eviction deny send failed");
    }
    // Do NOT tear the session down in the same breath: the data channel's
    // send is buffered, and closing the connection here reliably discards
    // the deny before it flushes — the device never gets its proof and
    // redials forever (observed: every retry denied, zero adoptions). The
    // receiving side drops the link itself the moment the deny lands
    // (`on_deny`); this delayed drop is only the janitor for a peer that
    // never processes it. Closing already revoked application admission.
    let janitor = state.clone();
    let dev = device_id.to_string();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        super::drop_peer_if_epoch(&janitor, &dev, epoch, DropReason::Denied).await;
    });
    true
}

/// Feed a deny's attached logs through the standard strict-extension
/// adoption. Nothing about the *sender* is trusted: a forged or foreign
/// log fails verification inside [`adopt_transition_log`] and changes
/// nothing; a genuine one converges our state, and the adoption tail's
/// [`refresh_self_evicted`] flips this engine to stood-down if the
/// verified verdict really does evict us.
pub(super) async fn adopt_deny_proof(
    state: &Arc<EngineState>,
    peer_id: &str,
    transitions: &[Transition],
    member_log: &[Transition],
) {
    adopt_transition_log(state, peer_id, transitions, member_log).await;
    // The adoption tail refreshes only when something changed; a repeat
    // deny carrying a log we already hold must still settle the verdict
    // (e.g. first boot after the log was persisted by a previous run).
    refresh_self_evicted(state);
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct RosterProjectionRepair {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub roles_updated: Vec<String>,
    pub governance_updated: bool,
}

impl RosterProjectionRepair {
    pub fn roster_changed(&self) -> bool {
        !self.added.is_empty() || !self.removed.is_empty() || !self.roles_updated.is_empty()
    }
}

pub(super) fn signed_projection_contains(
    network_id: &str,
    governance: &network_state::NetworkState,
    device_id: &str,
) -> Result<bool> {
    let mut verified = network_state::verify_log(network_id, &governance.transitions)?;
    verified.project_members(&governance.member_log, &[], now_unix());
    // Removal strips even legacy display suffixes. Guard the exact storage
    // key it would delete, independently of stricter requester validation.
    Ok(verified.roles.contains_key(&pk(device_id)))
}

/// Session keys may carry a display suffix while signed membership always uses
/// the bare public key. Keep the live-session projection on that same identity
/// surface so a tombstoned device cannot survive merely because its connection
/// key is decorated for display.
fn matches_tombstone(removed: &std::collections::BTreeSet<String>, device_id: &str) -> bool {
    removed.contains(&pk(device_id))
}

/// Apply the same signed eviction whether we ratified it here or learned
/// it from another device. Live IDs may have display suffixes and a stale
/// local roster may already be missing the removed device.
async fn deny_removed_sessions(
    state: &Arc<EngineState>,
    removed: &std::collections::BTreeSet<String>,
) {
    if removed.is_empty() {
        return;
    }
    let sessions: Vec<_> = state
        .peers
        .iter()
        .filter(|entry| matches_tombstone(removed, entry.key()))
        .map(|entry| entry.key().clone())
        .collect();
    for device_id in sessions {
        deny_if_evicted(state, &device_id).await;
    }
}

/// Rebuild the derived governance-role and operative-roster projections from
/// the signed logs. Verification happens before either cache is touched: an
/// invalid log can never add, remove, or re-role a roster entry.
pub(super) fn reconcile_signed_projection(
    network_id: &str,
    governance: &mut network_state::NetworkState,
    roster: &mut crate::roster::Roster,
    self_pubkey: &str,
) -> Result<RosterProjectionRepair> {
    let mut verified = network_state::verify_log(network_id, &governance.transitions)?;
    let now = now_unix();
    let removed = verified.project_members(&governance.member_log, &[], now);
    let mut repair = mirror_roles_to_roster(&verified.roles, roster, &removed, self_pubkey);
    let pending = governance.pending.len();
    governance
        .pending
        .retain(|p| network_state::timestamp_allowed(p.created_at, now));
    repair.governance_updated = governance.roles != verified.roles
        || governance.member_log != verified.member_log
        || pending != governance.pending.len();
    governance.roles = verified.roles;
    governance.member_log = verified.member_log;
    Ok(repair)
}

/// Verify both histories under a shared founder, reconcile concurrent role
/// decisions and derive the roster from the combined evidence. A peer's
/// unsigned roster never grants membership on a closed network.
async fn adopt_transition_log(
    state: &Arc<EngineState>,
    peer_id: &str,
    incoming_gov: &[Transition],
    incoming_members: &[Transition],
) {
    let (changed, roles, removed, adopted_topology) = {
        // Verify and apply against the same snapshot. A concurrent local
        // ratification must never be overwritten by a stale prefix check.
        let mut gov = state.governance_state.write();
        let mut verified = match network_state::merge_governance(
            &state.network_id,
            &gov.transitions,
            incoming_gov,
        ) {
            Ok(verified) => verified,
            Err(e) => {
                drop(gov);
                diag(
                    state,
                    crate::events::DiagLevel::Warn,
                    format!("rejecting incompatible governance history: {e}"),
                );
                return;
            }
        };
        let removed = verified.project_members(&gov.member_log, incoming_members, now_unix());
        let changed =
            gov.transitions != verified.transitions || gov.member_log != verified.member_log;
        let roles_changed = gov.roles != verified.roles;
        let mut adopted_topology = None;
        if !verified.transitions.is_empty() {
            gov.kind = verified.kind;
            gov.transitions = verified.transitions;
            gov.splits = verified.splits;
            if verified.topology != gov.topology {
                adopted_topology = verified.topology.clone();
            }
            gov.topology = verified.topology;
        }
        gov.member_log = verified.member_log;
        gov.roles = verified.roles;
        if changed || roles_changed {
            if let Err(e) = network_state::save(&gov) {
                diag(
                    state,
                    crate::events::DiagLevel::Warn,
                    format!("persist after adopting logs failed: {e}"),
                );
            }
        }
        (changed, gov.roles.clone(), removed, adopted_topology)
    };

    if let Some(mode) = adopted_topology {
        // Governance carried a topology this node hadn't applied yet —
        // follow it live, exactly like a local ratification does.
        *state.topology.write() = mode.clone();
        *state.topology_impl.write() = crate::topology::from_mode(&mode);
        super::ladder::reevaluate_topology(state).await;
        diag(
            state,
            crate::events::DiagLevel::Info,
            format!("governed topology adopted: {mode:?}"),
        );
    }

    // Mirror the converged roles into the roster: add role-bearers, update tags,
    // and delete only the devices the signed log explicitly evicted/revoked
    // (`removed`). This is how an eviction learned via gossip de-authorises the
    // target on this node, matching the local-ratify path — without over-pruning
    // devices that are simply not (yet) in the signed projection.
    let repair = {
        let mut roster = state.roster.write();
        let self_pk = state.identity.public_id().to_string();
        let repair = mirror_roles_to_roster(&roles, &mut roster, &removed, &self_pk);
        if repair.roster_changed() {
            if let Err(e) = crate::roster::save(&roster) {
                diag(
                    state,
                    crate::events::DiagLevel::Warn,
                    format!("persist roster after role mirror failed: {e}"),
                );
            }
        }
        repair
    };
    if repair.roster_changed() {
        diag(
            state,
            crate::events::DiagLevel::Info,
            format!(
                "repaired signed roster projection: added={} removed={} roles_updated={}",
                repair.added.len(),
                repair.removed.len(),
                repair.roles_updated.len()
            ),
        );
    }
    if changed || repair.roster_changed() {
        deny_removed_sessions(state, &removed).await;
    }
    // A valid signed member may already be authenticated and waiting only for
    // our approval. Complete the existing bilateral handshake in place; the
    // send path is idempotent, so active or disconnected members are no-ops.
    for device_id in roles.keys() {
        super::handshake::send_local_approve(state, device_id).await;
    }
    if changed {
        diag(
            state,
            crate::events::DiagLevel::Info,
            format!(
                "adopted converged logs from {}",
                &peer_id[..peer_id.len().min(12)]
            ),
        );
    }
    // The adopted logs may have evicted (or re-admitted) THIS device —
    // settle the cached verdict before telling anyone anything.
    refresh_self_evicted(state);
    // Tell our own peers — both the new membership and the new governance
    // counts — so it ripples on.
    if changed || repair.roster_changed() {
        broadcast_roster_summary(state).await;
    }
    if changed {
        broadcast_state(state).await;
    }
}

/// Mirror the converged signed state into the roster. Role-bearing pubkeys
/// missing from the roster are added (so the owner shows up even before
/// membership gossip reaches us) and role tags are updated. Returns whether the
/// roster changed (to gate the disk write).
///
/// `removed` is the set of devices the signed member log has **explicitly
/// tombstoned** (an `Evict`/`RoleRevoke`). Those — and only those — are deleted
/// from the roster (never this device, `self_pubkey`), so an eviction learned
/// only through gossip actually de-authorises the target, matching the
/// local-ratify path. Crucially we do **not** prune "anyone not in the signed
/// projection": a device added by `roster_approve` (or one whose signed admit
/// this node can't verify yet) is left in place rather than silently dropped —
/// that over-pruning is what made members vanish and re-appear.
fn mirror_roles_to_roster(
    roles: &std::collections::BTreeMap<String, Role>,
    roster: &mut crate::roster::Roster,
    removed: &std::collections::BTreeSet<String>,
    self_pubkey: &str,
) -> RosterProjectionRepair {
    let mut repair = RosterProjectionRepair::default();
    for (pubkey, role) in roles {
        if !crate::roster::is_authorized(roster, pubkey) {
            crate::roster::add_peer_in(roster, pubkey, "");
            repair.added.push(pubkey.clone());
        }
        if crate::roster::set_role_in(roster, pubkey, *role) {
            repair.roles_updated.push(pubkey.clone());
        }
    }
    // Drop only the explicitly-evicted, and never ourselves.
    let self_pk = crate::signing::pubkey_part(self_pubkey);
    repair.removed.extend(
        roster
            .authorized_devices
            .iter()
            .filter(|entry| entry.device_id != self_pk && removed.contains(&entry.device_id))
            .map(|entry| entry.device_id.clone()),
    );
    roster
        .authorized_devices
        .retain(|e| e.device_id == self_pk || !removed.contains(&e.device_id));
    // Clear a stale role tag on any entry the signed roles no longer cover.
    for entry in roster.authorized_devices.iter_mut() {
        if !roles.contains_key(&entry.device_id) && entry.role != Role::Member {
            entry.role = Role::Member;
            repair.roles_updated.push(entry.device_id.clone());
        }
    }
    repair
}

/// If `their_root` (a membership root) differs from ours, send a targeted
/// request for the peer's full roster. We only ever *pull* on a mismatch —
/// the side that's behind asks — so two peers don't both dump their whole
/// rosters at each other. Idempotent and convergent: once memberships
/// agree the roots match and no request fires.
async fn maybe_request_roster(state: &Arc<EngineState>, peer_id: &str, their_root: &str) {
    let our_root = crate::roster::membership_root(&state.roster.read());
    if our_root == their_root {
        return;
    }
    request_roster(state, peer_id).await;
}

/// Send a targeted full-roster request to one peer. The reply
/// ([`on_roster_request`]) carries both the membership entries and the signed
/// governance log, so this is the single pull that converges *both* membership
/// and roles.
async fn request_roster(state: &Arc<EngineState>, peer_id: &str) {
    let msg = MeshMessage::RosterRequest(RosterRequestMessage {
        include_all: true,
        subtree_hashes: Vec::new(),
    });
    if let Err(e) = super::send_to_peer(state, peer_id, &msg).await {
        tracing::debug!(peer = %peer_id, err = %e, "roster request send failed");
    }
}

// ---- ratification ---------------------------------------------------

/// Reorder a transition's `(signer, signature)` pairs into a canonical,
/// peer-independent order: the proposer first, then every other signer sorted
/// by pubkey, each signature carried with its signer. Signatures are matched to
/// signers positionally by [`network_state::verify_transition_signatures`], so
/// the two vectors are permuted together.
///
/// Ratification runs the assembled transition through this so that two peers
/// which gathered the same co-signatures in different ack-arrival orders record
/// the *byte-identical* entry. The history digest and common-prefix
/// check in [`adopt_transition_log`] both rely on this.
/// ed25519 signatures are deterministic, so once the signer order agrees the
/// whole entry agrees. Keeping the proposer first preserves the
/// `signers.first() == founder/proposer` convention `apply_transition` relies
/// on (genesis and splits are single-signer, so this is a no-op for them).
fn canonicalize_signers(
    proposer: &str,
    signers: &[String],
    signatures: &[String],
) -> (Vec<String>, Vec<String>) {
    // A malformed pending record with mismatched lengths is left as-is so the
    // downstream signature check rejects it cleanly rather than mis-pairing.
    if signers.len() != signatures.len() {
        return (signers.to_vec(), signatures.to_vec());
    }
    let mut pairs: Vec<(&String, &String)> = signers.iter().zip(signatures.iter()).collect();
    pairs.sort_by(|a, b| {
        let ka = (if a.0 == proposer { 0 } else { 1 }, a.0);
        let kb = (if b.0 == proposer { 0 } else { 1 }, b.0);
        ka.cmp(&kb)
    });
    pairs
        .into_iter()
        .map(|(s, g)| (s.clone(), g.clone()))
        .unzip()
}

/// Apply a signed and authorized proposal to the appropriate tier.
async fn try_ratify(state: &Arc<EngineState>, proposal_id: &str) -> Result<()> {
    let (transition, removed) = {
        let mut gov = state.governance_state.write();
        let Some(idx) = gov.pending.iter().position(|p| p.id == proposal_id) else {
            return Ok(());
        };
        if !gov.pending[idx].deniers.is_empty() {
            // Denied — drop from pending and bail.
            gov.pending.remove(idx);
            network_state::save(&gov)?;
            return Ok(());
        }
        let p = &gov.pending[idx];

        // Fold the (signer, signature) pairs into a canonical order —
        // proposer first, then the rest sorted by signer pubkey — so that two
        // peers who collected the same co-signatures in different ack-arrival
        // orders record the *byte-identical* transition. Without this, the
        // shared-prefix fork guard in `adopt_transition_log` would see two
        // orderings of the same multi-signer transition as divergent logs and
        // refuse to converge. ed25519 signatures are deterministic, so once the
        // signer order agrees the whole entry agrees. Genesis and splits are
        // single-signer, so `first()` still resolves to the founder/proposer
        // (canonicalisation is a no-op there).
        let (signers, signatures) = canonicalize_signers(&p.proposer, &p.signers, &p.signatures);
        let candidate = Transition {
            witness: p.witness.clone(),
            at: p.created_at,
            variant: p.variant.clone(),
            signers,
            signatures,
        };
        if !network_state::timestamp_allowed(candidate.at, now_unix())
            || network_state::verify_transition_signatures(&state.network_id, &candidate).is_err()
        {
            return Ok(());
        }

        // Quorum check. Authority is read entirely off the signed state
        // (`gov.roles`), reconstructed from the log — no external roster is
        // consulted, so this matches what a converging peer's `verify_log`
        // will re-derive.
        if network_state::verify_quorum(&gov, &candidate).is_err()
            || gov.check_authority(&candidate).is_err()
        {
            return Ok(());
        }

        let transition = candidate;
        // Route by tier: a member admit/removal rides the union-merged member
        // log (so two managers' concurrent offline admissions don't fork);
        // everything else (kind change, owner/manager grant or removal, split)
        // extends the strict governance log. A removal is member-tier iff its
        // target is currently a plain member.
        let member_tier = match &transition.variant {
            TransitionVariant::RoleGrant {
                role: Role::Member, ..
            } => true,
            TransitionVariant::RoleRevoke { target } | TransitionVariant::Evict { target } => {
                gov.role_of(target) == Role::Member
            }
            _ => false,
        };
        let mut next = if member_tier {
            gov.clone()
        } else {
            network_state::apply_transition(gov.clone(), &transition)
        };
        let mut removed = std::collections::BTreeSet::new();
        if !next.kind.is_open_governance() {
            let incoming =
                if member_tier || matches!(transition.variant, TransitionVariant::Evict { .. }) {
                    std::slice::from_ref(&transition)
                } else {
                    &[]
                };
            let mut verified = network_state::verify_log(&state.network_id, &next.transitions)?;
            removed = verified.project_members(&gov.member_log, incoming, now_unix());
            next.member_log = verified.member_log;
            next.roles = verified.roles;
        }
        next.pending.retain(|p| p.id != proposal_id);
        network_state::save(&next)?;
        *gov = next;
        (transition, removed)
    };

    {
        if let TransitionVariant::KindChange {
            to: NetworkKind::Closed,
        } = &transition.variant
        {
            // Only the elected founder gets the local owner label.
            let self_pk = state.identity.public_id().to_string();
            if transition.signers.first() == Some(&self_pk) {
                let mut roster = state.roster.write();
                if !crate::roster::is_authorized(&roster, &self_pk) {
                    crate::roster::add_peer_in(&mut roster, &self_pk, &state.identity.label());
                }
                crate::roster::set_role_in(&mut roster, &self_pk, Role::Owner);
                crate::roster::save(&roster)?;
            }
        }
        if !removed.is_empty() {
            deny_removed_sessions(state, &removed).await;
        }
        {
            let gov = state.governance_state.read();
            let mut roster = state.roster.write();
            let repair = mirror_roles_to_roster(
                &gov.roles,
                &mut roster,
                &removed,
                state.identity.public_id(),
            );
            if repair.roster_changed() {
                crate::roster::save(&roster)?;
            }
        }
        if let TransitionVariant::TopologyChange { to } = &transition.variant {
            // The governed shape goes live the moment it ratifies —
            // the same effect as `NetworkCmd::SetTopology`, run inline
            // since ratification already happens on the driver.
            *state.topology.write() = to.clone();
            *state.topology_impl.write() = crate::topology::from_mode(to);
            super::ladder::reevaluate_topology(state).await;
        }

        diag(
            state,
            crate::events::DiagLevel::Info,
            format!("ratified transition: {:?}", transition.variant),
        );
        // A ratified Evict may target THIS device (the online-eviction
        // case: we hold the network's log and just applied our own
        // removal), and a ratified member grant may be our re-admit —
        // settle the cached verdict either way.
        refresh_self_evicted(state);
        // Membership/roles may have changed — summarise so peers reconcile (a
        // member admit shows up as a roster-root + member-log-count bump).
        broadcast_roster_summary(state).await;
        broadcast_state(state).await;
    }

    Ok(())
}

// ---- state broadcast ------------------------------------------------

/// Emit a `NetworkState` snapshot to every active peer. Called
/// after every mutation to keep peers in sync without waiting on
/// the next ACTIVE transition.
pub async fn broadcast_state(state: &Arc<EngineState>) {
    let (kind, transitions_count, member_log_count, history_root) = {
        let gov = state.governance_state.read();
        (
            gov.kind,
            gov.transitions.len() as u32,
            gov.member_log.len() as u32,
            Some(network_state::history_root(
                &gov.transitions,
                &gov.member_log,
            )),
        )
    };
    // Membership root (not the full merkle root) so peers reconcile on
    // *who is in the network*, not on per-node label / timestamp churn —
    // see `roster::membership_root`.
    let roster_root = crate::roster::membership_root(&state.roster.read());
    let msg = MeshMessage::NetworkState(NetworkStateBroadcast {
        kind,
        transitions_count,
        member_log_count,
        roster_root,
        history_root,
    });
    broadcast(state, msg).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test(start_paused = true)]
    async fn owner_gate_rejects_unapproved_daemon_operations_and_accepts_a_bound_receipt() {
        use data_encoding::BASE64;
        use network_state::{ApprovalAction, ApprovalMode, OwnerKey, OwnerPolicy, OwnerSeal};
        use ring::rand::SystemRandom;
        use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
        let state = crate::engine::build_test_state("owner-consent");
        let actor = state.identity.public_id().to_string();
        let target = crate::identity::Identity::ephemeral()
            .public_id()
            .to_string();
        propose(
            &state,
            TransitionVariant::KindChange {
                to: NetworkKind::Closed,
            },
            None,
        )
        .await
        .unwrap();
        let rng = SystemRandom::new();
        let alg = &ECDSA_P256_SHA256_FIXED_SIGNING;
        let bytes = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(alg, bytes.as_ref(), &rng).unwrap();
        let policy = OwnerPolicy {
            manager_keys: Default::default(),
            keys: [(
                actor.clone(),
                OwnerKey {
                    key: BASE64.encode(key.public_key().as_ref()),
                    code: true,
                },
            )]
            .into(),
            managers: ApprovalMode::Approval,
            add: ApprovalMode::Allow,
            remove: ApprovalMode::Code,
        };
        let seal = |action| {
            let (mut t, r) = snapshot(&state)
                .prepare_approval(&actor, &action, now_unix())
                .unwrap();
            let seal = OwnerSeal {
                signer: actor.clone(),
                signature: BASE64.encode(key.sign(&rng, r.payload.as_bytes()).unwrap().as_ref()),
            };
            if let TransitionVariant::OwnerPolicy { change } = &mut t.variant {
                change.seal = seal.clone()
            }
            (t.variant, Some((r.at, seal)))
        };
        let (change, proof) = seal(ApprovalAction::SetPolicy { policy });
        propose_checked(&state, change, proof, None).await.unwrap();
        assert!(snapshot(&state).owner_policy().is_some());
        propose(
            &state,
            TransitionVariant::RoleGrant {
                target: target.clone(),
                role: Role::Member,
            },
            None,
        )
        .await
        .unwrap();
        assert!(propose(
            &state,
            TransitionVariant::RoleGrant {
                target: target.clone(),
                role: Role::Controller
            },
            None
        )
        .await
        .is_err());
        assert!(propose(
            &state,
            TransitionVariant::Evict {
                target: target.clone()
            },
            None
        )
        .await
        .is_err());
        let (evict, proof) = seal(ApprovalAction::Evict {
            target: target.clone(),
        });
        assert!(propose_checked(
            &state,
            TransitionVariant::Evict {
                target: "other".into()
            },
            proof.clone(),
            None
        )
        .await
        .is_err());
        propose_checked(&state, evict, proof, None).await.unwrap();
        assert!(log_evicted(&state, &target));
        let (disable, proof) = seal(ApprovalAction::DisablePolicy);
        propose_checked(&state, disable, proof, None).await.unwrap();
        assert!(snapshot(&state).owner_policy().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn eviction_does_not_close_a_link_before_it_can_carry_the_signed_proof() {
        let state = crate::engine::build_test_state("eviction-proof-waits-for-auth");
        let member = crate::identity::Identity::ephemeral();
        let device_id = member.public_id();
        for variant in [
            TransitionVariant::KindChange {
                to: NetworkKind::Closed,
            },
            TransitionVariant::RoleGrant {
                target: device_id.to_string(),
                role: Role::Member,
            },
            TransitionVariant::Evict {
                target: device_id.to_string(),
            },
        ] {
            propose(&state, variant, None).await.unwrap();
        }
        crate::engine::insert_session_less_peer(&state, device_id, None);

        use super::super::connection::Handshake;
        for stage in [Handshake::Waiting, Handshake::NegotiatingHybrid] {
            state.peers.get(device_id).unwrap().state.write().handshake = stage;
            assert!(deny_if_evicted(&state, device_id).await);
            tokio::time::sleep(std::time::Duration::from_millis(450)).await;
            assert!(state.peers.contains_key(device_id));
        }

        {
            let peer = state.peers.get(device_id).unwrap();
            let mut data = peer.state.write();
            data.handshake = Handshake::Hybrid;
            data.status = PeerStatus::Active;
            assert!(data.is_admitted());
        }
        assert!(deny_if_evicted(&state, device_id).await);
        assert!(!state
            .peers
            .get(device_id)
            .unwrap()
            .state
            .read()
            .is_admitted());
        super::super::handshake::on_approve(&state, device_id).await;
        assert!(!state
            .peers
            .get(device_id)
            .unwrap()
            .state
            .read()
            .is_admitted());
        tokio::time::sleep(std::time::Duration::from_millis(450)).await;
        assert!(!state.peers.contains_key(device_id));
    }

    #[test]
    fn roster_projection_repairs_only_verified_requirements_and_tombstones() {
        let mut roster = crate::roster::empty_for("projection-repair");
        crate::roster::add_peer_in(&mut roster, "owner", "Owner label");
        crate::roster::add_peer_in(&mut roster, "manual", "Manual approval");
        crate::roster::add_peer_in(&mut roster, "removed", "Removed member");
        let owner_approved_at = roster.authorized_devices[0].approved_at;

        let roles = std::collections::BTreeMap::from([
            ("owner".to_string(), Role::Owner),
            ("signed-member".to_string(), Role::Member),
        ]);
        let removed = std::collections::BTreeSet::from(["removed".to_string()]);

        assert!(matches_tombstone(&removed, "removed-A1234"));
        assert!(!matches_tombstone(&removed, "another-A1234"));

        let repair = mirror_roles_to_roster(&roles, &mut roster, &removed, "owner-A1234");

        assert_eq!(repair.added, vec!["signed-member"]);
        assert_eq!(repair.removed, vec!["removed"]);
        assert_eq!(repair.roles_updated, vec!["owner"]);
        assert!(crate::roster::is_authorized(&roster, "signed-member-Z9999"));
        assert!(crate::roster::is_authorized(&roster, "manual"));
        assert!(!crate::roster::is_authorized(&roster, "removed"));
        let owner = roster
            .authorized_devices
            .iter()
            .find(|entry| entry.device_id == "owner")
            .expect("owner preserved");
        assert_eq!(owner.label, "Owner label");
        assert_eq!(owner.approved_at, owner_approved_at);
        assert_eq!(owner.role, Role::Owner);

        let second = mirror_roles_to_roster(&roles, &mut roster, &removed, "owner-A1234");
        assert!(
            !second.roster_changed(),
            "a converged projection must not write or gossip again"
        );
    }

    #[tokio::test]
    async fn startup_persists_deduplication_even_when_roles_are_current() {
        let name = "deduplicate-stored-members";
        let state = crate::engine::build_test_state(name);
        let member = crate::identity::Identity::ephemeral();
        for variant in [
            TransitionVariant::KindChange {
                to: NetworkKind::Closed,
            },
            TransitionVariant::RoleGrant {
                target: member.public_id().to_owned(),
                role: Role::Member,
            },
        ] {
            propose(&state, variant, None).await.unwrap();
        }
        let mut stored = state.governance_state.read().clone();
        let grant = stored.member_log[0].clone();
        assert!(!stored.merge_members(std::slice::from_ref(&grant)));
        stored.member_log.push(grant.clone());
        network_state::save(&stored).unwrap();
        drop(state);

        let restarted = crate::engine::build_test_state(name);
        assert!(restarted.is_rostered(member.public_id()));
        let repaired = network_state::load(&restarted.network_id).unwrap();
        assert_eq!(repaired.member_log, vec![grant]);
        assert_eq!(repaired.roles, stored.roles);
        assert_eq!(repaired.transitions, stored.transitions);
        assert_eq!(
            restarted.governance_state.read().member_log,
            repaired.member_log
        );
    }

    #[tokio::test]
    async fn old_member_records_are_scrubbed_before_the_next_eviction() {
        let name = "membership-repair-on-restore";
        let state = crate::engine::build_test_state(name);
        let owner = state.identity.clone();
        let target = crate::identity::Identity::ephemeral()
            .public_id()
            .to_owned();
        propose(
            &state,
            TransitionVariant::KindChange {
                to: NetworkKind::Closed,
            },
            None,
        )
        .await
        .unwrap();
        propose(
            &state,
            TransitionVariant::RoleGrant {
                target: target.clone(),
                role: Role::Member,
            },
            None,
        )
        .await
        .unwrap();
        let mut old = snapshot(&state);
        let mut invalid = old.member_log[0].clone();
        invalid.signatures.clear();
        invalid.at = u64::MAX;
        adopt_transition_log(&state, "test-peer", &[], std::slice::from_ref(&invalid)).await;
        assert_eq!(snapshot(&state).member_log, old.member_log);
        assert_eq!(snapshot(&state).roles, old.roles);
        old.member_log.push(invalid);
        network_state::save(&old).unwrap();
        drop(state);

        let config = crate::config::NetworkConfig::from_network_id(name, &old.network_id);
        let (restarted, _, _) =
            EngineState::new(config, owner, crate::transport::Transport::new().unwrap()).unwrap();
        assert_eq!(
            network_state::load(&old.network_id)
                .unwrap()
                .member_log
                .len(),
            1
        );
        propose(
            &restarted,
            TransitionVariant::Evict {
                target: target.clone(),
            },
            None,
        )
        .await
        .unwrap();
        assert!(log_evicted(&restarted, &target));
        assert!(!restarted.is_rostered(&target));
        let saved = network_state::load(&old.network_id).unwrap();
        assert_eq!(saved.member_log.len(), 2);
        assert!(saved.member_log.iter().all(|t| t.at < u64::MAX));
    }

    #[tokio::test]
    async fn disconnected_owners_rejoin_without_restoring_the_removed_manager() {
        let name = "disconnected-owner-role-merge";
        let a = crate::engine::build_test_state(name);
        let second = Arc::new(crate::identity::Identity::ephemeral());
        let manager = Arc::new(crate::identity::Identity::ephemeral());
        let other = crate::identity::Identity::ephemeral()
            .public_id()
            .to_owned();
        let target = manager.public_id().to_owned();
        for action in [
            TransitionVariant::KindChange {
                to: NetworkKind::Closed,
            },
            TransitionVariant::RoleGrant {
                target: second.public_id().to_owned(),
                role: Role::Owner,
            },
            TransitionVariant::RoleGrant {
                target: target.clone(),
                role: Role::Member,
            },
            TransitionVariant::RoleGrant {
                target: target.clone(),
                role: Role::Controller,
            },
        ] {
            propose(&a, action, None).await.unwrap();
        }
        let offline_peer = |identity| {
            let config = crate::config::NetworkConfig::from_network_id(name, &a.network_id);
            EngineState::new(
                config,
                identity,
                crate::transport::Transport::new().unwrap(),
            )
            .unwrap()
            .0
        };
        let b = offline_peer(second);
        let m = offline_peer(manager);
        propose(
            &a,
            TransitionVariant::Evict {
                target: target.clone(),
            },
            None,
        )
        .await
        .unwrap();
        propose(
            &b,
            TransitionVariant::RoleGrant {
                target: other.clone(),
                role: Role::Controller,
            },
            None,
        )
        .await
        .unwrap();
        propose(
            &m,
            TransitionVariant::RoleGrant {
                target: target.clone(),
                role: Role::Member,
            },
            None,
        )
        .await
        .unwrap();
        let stale = snapshot(&m);
        adopt_transition_log(&b, "manager", &stale.transitions, &stale.member_log).await;
        let left = snapshot(&a);
        let right = snapshot(&b);
        assert_eq!(left.transitions.len(), right.transitions.len());
        adopt_transition_log(&a, "owner-b", &right.transitions, &right.member_log).await;
        adopt_transition_log(&b, "owner-a", &left.transitions, &left.member_log).await;
        for peer in [&a, &b] {
            adopt_transition_log(peer, "stale", &stale.transitions, &stale.member_log).await;
            assert!(log_evicted(peer, &target));
            assert!(!peer.is_rostered(&target));
            assert_eq!(snapshot(peer).role_of(&other), Role::Controller);
        }
        assert_eq!(snapshot(&a).transitions, snapshot(&b).transitions);
        assert_eq!(snapshot(&a).member_log, snapshot(&b).member_log);
        let merged = snapshot(&a);
        adopt_deny_proof(&m, "owner-a", &merged.transitions, &merged.member_log).await;
        assert!(log_evicted(&m, &target));
    }

    #[tokio::test]
    async fn duplicate_cannot_mask_a_missing_grant_or_eviction() {
        let state = crate::engine::build_test_state("duplicate-member-union");
        let first = crate::identity::Identity::ephemeral();
        let second = crate::identity::Identity::ephemeral();
        let grant = |id: &str| TransitionVariant::RoleGrant {
            target: id.to_owned(),
            role: Role::Member,
        };
        for variant in [
            TransitionVariant::KindChange {
                to: NetworkKind::Closed,
            },
            grant(first.public_id()),
        ] {
            propose(&state, variant, None).await.unwrap();
        }

        for (change, admitted) in [
            (grant(second.public_id()), true),
            (
                TransitionVariant::Evict {
                    target: second.public_id().to_owned(),
                },
                false,
            ),
        ] {
            // Start both histories at the same signed prefix. One copy has
            // a repeated event where the other has a new signed decision.
            let mut stale = state.governance_state.read().clone();
            let roster = state.roster.read().clone();
            stale.member_log.push(stale.member_log[0].clone());
            propose(&state, change, None).await.unwrap();
            let remote = state.governance_state.read().clone();
            assert_eq!(stale.member_log.len(), remote.member_log.len());
            *state.governance_state.write() = stale;
            *state.roster.write() = roster;
            assert_ne!(state.is_rostered(second.public_id()), admitted);

            adopt_transition_log(&state, "co-owner", &remote.transitions, &remote.member_log).await;
            assert_eq!(state.is_rostered(second.public_id()), admitted);
            assert!(state.is_rostered(first.public_id()));
            let persisted = network_state::load(&state.network_id).unwrap();
            assert_eq!(persisted.roles.contains_key(second.public_id()), admitted);
            assert_eq!(
                persisted.member_log,
                network_state::merge_member_logs(&remote.member_log, &[])
            );
            assert_eq!(
                crate::roster::is_authorized(
                    &crate::roster::load(&state.network_id).unwrap(),
                    second.public_id()
                ),
                admitted
            );
        }
    }

    #[tokio::test]
    async fn unchanged_signed_snapshot_repairs_a_divergent_live_roster() {
        let state = crate::engine::build_test_state("unchanged-roster-repair");
        let member = crate::identity::Identity::ephemeral();

        propose(
            &state,
            TransitionVariant::KindChange {
                to: NetworkKind::Closed,
            },
            None,
        )
        .await
        .expect("found closed network");
        propose(
            &state,
            TransitionVariant::RoleGrant {
                target: member.public_id().to_string(),
                role: Role::Member,
            },
            None,
        )
        .await
        .expect("sign member grant");

        {
            let mut roster = state.roster.write();
            crate::roster::remove_peer_in(&mut roster, member.public_id());
            crate::roster::save(&roster).expect("persist intentionally stale roster");
        }
        assert!(!state.is_rostered(member.public_id()));

        let (transitions, member_log) = {
            let governance = state.governance_state.read();
            (
                governance.transitions.clone(),
                governance.member_log.clone(),
            )
        };
        adopt_transition_log(&state, "already-converged-peer", &transitions, &member_log).await;

        assert!(
            state.is_rostered(member.public_id()),
            "an identical signed snapshot must still repair its derived roster"
        );
    }

    #[tokio::test]
    async fn local_remove_cannot_override_signed_closed_membership() {
        let state = crate::engine::build_test_state("signed-roster-remove-guard");
        let member = crate::identity::Identity::ephemeral();

        propose(
            &state,
            TransitionVariant::KindChange {
                to: NetworkKind::Closed,
            },
            None,
        )
        .await
        .expect("found closed network");
        propose(
            &state,
            TransitionVariant::RoleGrant {
                target: member.public_id().to_string(),
                role: Role::Member,
            },
            None,
        )
        .await
        .expect("sign member grant");

        let display_id = format!("{}-ABCDE", member.public_id());
        let error = state
            .remove_roster(&display_id)
            .await
            .expect_err("local removal must not subtract signed membership");
        assert!(
            error.to_string().contains("active signed member"),
            "the refusal should identify the source-of-truth collision: {error}"
        );
        assert!(
            state.is_rostered(member.public_id()),
            "the signed member must remain authorized"
        );

        // A local/manual approval is outside the signed projection and remains
        // locally removable. The guard protects authority without turning the
        // roster cache into an append-only store.
        let manual = crate::identity::Identity::ephemeral();
        {
            let mut roster = state.roster.write();
            crate::roster::add_peer_in(&mut roster, manual.public_id(), "manual");
        }
        state
            .remove_roster(manual.public_id())
            .await
            .expect("manual approval remains locally removable");
        assert!(!state.is_rostered(manual.public_id()));
    }

    #[test]
    fn only_zero_transition_open_silent_drift_is_stable() {
        assert!(stable_open_silent_drift(
            NetworkKind::Silent,
            0,
            NetworkKind::Open,
            0
        ));
        assert!(stable_open_silent_drift(
            NetworkKind::Open,
            0,
            NetworkKind::Silent,
            0
        ));
        assert!(!stable_open_silent_drift(
            NetworkKind::Closed,
            4,
            NetworkKind::Closed,
            3
        ));
        assert!(!stable_open_silent_drift(
            NetworkKind::Silent,
            1,
            NetworkKind::Open,
            0
        ));
    }
}
