//! Evidence for closed-network decisions. An old signature identifies
//! an action but does not attest to the time or the signer's term of office.
//! Never authorize a former controller by comparing two wall-clock times.
use super::*;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoleWitness {
    /// A member can propose a change for a manager to authorize.
    pub author: String,
    /// The founder election or grant under which the proposer acted.
    pub authority: String,
    /// Removals the proposer actually saw before granting access again.
    #[serde(default)]
    pub replaces: BTreeSet<String>,
    /// Exact leaf decisions endorsed when changing a manager's authority.
    #[serde(default)]
    pub confirmed: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<OwnerSeal>,
    pub signature: String,
}

fn digest<T: Serialize>(value: &T) -> String {
    let bytes = serde_json::to_vec(value).expect("serializable governance record");
    data_encoding::BASE32_NOPAD.encode(&Sha256::digest(bytes))
}

fn decision_id(t: &Transition) -> String {
    // A relay cannot create a second decision by adding acknowledgements.
    let author = t
        .witness
        .as_ref()
        .map(|w| &w.author)
        .or_else(|| t.signers.first());
    digest(&(&t.variant, t.at, author, &t.witness))
}

fn is_removal(t: &Transition) -> bool {
    is_authority_removal(&t.variant)
}

fn is_authority_removal(variant: &TransitionVariant) -> bool {
    matches!(
        variant,
        TransitionVariant::Evict { .. } | TransitionVariant::RoleRevoke { .. }
    )
}

impl RoleWitness {
    /// Canonical bytes for embedders that keep the signing key in a platform keystore.
    pub fn payload(&self, network: &str, variant: &TransitionVariant, at: u64) -> Vec<u8> {
        if let Some(seal) = &self.approval {
            return serde_json::to_vec(&(
                "myownmesh-role-witness-v2",
                network,
                variant,
                at,
                &self.authority,
                &self.replaces,
                &self.confirmed,
                seal,
            ))
            .expect("serializable role witness");
        }
        serde_json::to_vec(&(
            "myownmesh-role-witness-v1",
            network,
            variant,
            at,
            &self.authority,
            &self.replaces,
            &self.confirmed,
        ))
        .expect("serializable role witness")
    }

    pub(super) fn verify(&self, network: &str, t: &Transition) -> Result<()> {
        let author = &self.author;
        if !t.signers.contains(author) {
            return Err(Error::SignatureInvalid);
        }
        if member_entry_target(t).is_none()
            || !crate::signing::verify(
                author,
                &self.payload(network, &t.variant, t.at),
                &self.signature,
            )?
        {
            return Err(Error::SignatureInvalid);
        }
        Ok(())
    }
}

impl NetworkState {
    fn authority(&self, signer: &str) -> Option<String> {
        if !matches!(self.role_of(signer), Role::Controller | Role::Owner) {
            return None;
        }
        // Changing between owner and manager does not interrupt the
        // authority to admit members. Only loss of authority ends a term.
        let mut elected = None;
        for t in &self.transitions {
            match &t.variant {
                TransitionVariant::KindChange {
                    to: NetworkKind::Closed,
                } if t.signers.first().is_some_and(|key| key == signer) => elected = Some(t),
                TransitionVariant::RoleGrant { target, .. } if target == signer => {
                    elected.get_or_insert(t);
                }
                TransitionVariant::RoleRevoke { target } | TransitionVariant::Evict { target }
                    if target == signer =>
                {
                    elected = None
                }
                _ => {}
            }
        }
        let elected = elected?;
        Some(decision_id(elected))
    }

    /// Keep the v1 action signature for existing readers. The extra signature
    /// authenticates causality and the timestamp for upgraded readers.
    pub fn witness_role_change(
        &self,
        members: &[Transition],
        variant: &TransitionVariant,
        at: u64,
        signer: &str,
        key: &SigningKey,
    ) -> Option<RoleWitness> {
        let mut witness = self.role_witness(members, variant, signer)?;
        witness.signature =
            crate::signing::sign_with(key, &witness.payload(&self.network_id, variant, at));
        Some(witness)
    }

    /// Construct evidence from a verified snapshot. External signers sign
    /// [`RoleWitness::payload`] and populate `signature` before sending it.
    pub fn role_witness(
        &self,
        members: &[Transition],
        variant: &TransitionVariant,
        signer: &str,
    ) -> Option<RoleWitness> {
        let target = action_target(variant)?;
        let mut witness = RoleWitness {
            author: signer.to_owned(),
            authority: self.authority(signer)?,
            replaces: BTreeSet::new(),
            confirmed: BTreeSet::new(),
            approval: None,
            signature: String::new(),
        };
        if matches!(variant, TransitionVariant::RoleGrant { .. }) {
            for entry in self.transitions.iter().chain(members) {
                if is_removal(entry) && member_entry_target(entry) == Some(target) {
                    witness.replaces.insert(decision_id(entry));
                }
            }
        }
        if is_authority_removal(variant) && self.role_of(target) != Role::Member {
            for entry in members {
                if entry.witness.as_ref().map_or_else(
                    || entry.signers.iter().any(|k| k == target),
                    |w| w.author == target,
                ) {
                    witness.confirmed.insert(decision_id(entry));
                }
            }
        }
        Some(witness)
    }

    /// Derive the membership cache and removals in a single pass on the
    /// verified governance snapshot. No caller needs to trust cached roles.
    pub fn project_members(
        &mut self,
        local: &[Transition],
        incoming: &[Transition],
        now: u64,
    ) -> BTreeSet<String> {
        self.roles.retain(|_, role| *role != Role::Member);
        self.member_log = self.verified_members(local, incoming, now);
        let mut removed = BTreeSet::new();
        for (device, present) in self.verified_verdict(&self.member_log) {
            if present {
                self.roles.entry(device).or_insert(Role::Member);
            } else if !self.roles.contains_key(&device) {
                removed.insert(device);
            }
        }
        removed
    }

    /// Verify the role at the authority step, independently of clock skew.
    pub fn check_authority(&self, t: &Transition) -> Result<()> {
        if let TransitionVariant::RoleGrant {
            target,
            role: Role::Controller | Role::Limited,
        } = &t.variant
        {
            if self.role_of(target) == Role::Owner
                && !t.signers.iter().any(|key| self.role_of(key) == Role::Owner)
            {
                return Err(Error::Protocol(
                    "changing an owner requires an owner".into(),
                ));
            }
        }
        if let Some(proof) = &t.witness {
            let signer = &proof.author;
            if !proof.confirmed.is_empty()
                && (!is_removal(t)
                    || action_target(&t.variant).is_none_or(|target| {
                        // Two owners can independently confirm the same
                        // manager's decisions. The second removal still
                        // refers to an actual, previously granted role.
                        !self.transitions.iter().any(|prior| match &prior.variant {
                            TransitionVariant::RoleGrant {
                                target: elected, ..
                            } => elected == target,
                            TransitionVariant::KindChange {
                                to: NetworkKind::Closed,
                            } => prior.signers.first().is_some_and(|k| k == target),
                            _ => false,
                        })
                    }))
            {
                return Err(Error::Protocol(
                    "confirmation requires a prior authority".into(),
                ));
            }
            if self.authority(signer).as_ref() != Some(&proof.authority) {
                return Err(Error::Protocol(
                    "role witness belongs to a different authority term".into(),
                ));
            }
        }
        if let TransitionVariant::RoleGrant {
            target,
            role: Role::Controller | Role::Owner | Role::Limited,
        } = &t.variant
        {
            if self.transitions.iter().any(|previous| {
                is_removal(previous)
                    && member_entry_target(previous) == Some(target)
                    && !acknowledges(t, previous)
            }) {
                return Err(Error::Protocol(
                    "role grant does not acknowledge removal".into(),
                ));
            }
        }
        Ok(())
    }

    pub(super) fn accepts_member(&self, entry: &Transition, now: u64) -> bool {
        if self.kind != NetworkKind::Closed
            || !timestamp_allowed(entry.at, now)
            || !is_member_tier(&entry.variant, Role::Member)
            || entry.signers.is_empty()
        {
            return false;
        }
        let authorized = if entry.witness.is_some() {
            self.check_authority(entry).is_ok()
        } else {
            entry
                .signers
                .iter()
                .any(|k| matches!(self.role_of(k), Role::Owner | Role::Controller))
        };
        // A removal witnessed by an owner survives a later demotion. A
        // former manager's new or backdated statement has no such receipt.
        let confirmed = !authorized
            && self.transitions.iter().any(|event| {
                // In a legacy co-signed proposal, the requester can be first.
                // Match the actual authority who confirmed the decision.
                member_entry_target(event).is_some_and(|changed| {
                    entry.witness.as_ref().map_or_else(
                        || entry.signers.iter().any(|key| key == changed),
                        |proof| proof.author == changed,
                    )
                }) && event
                    .witness
                    .as_ref()
                    .is_some_and(|w| w.confirmed.contains(&decision_id(entry)))
            });
        (authorized || confirmed)
            && self.accepts_protected_member(entry)
            && verify_transition_signatures(&self.network_id, entry).is_ok()
    }

    /// Project once after admission. A concurrent removal wins over a grant
    /// that did not observe it. Retain v1's equal-second re-admission rule
    /// only for pairs of legacy events.
    pub(super) fn verified_verdict(&self, entries: &[Transition]) -> BTreeMap<String, bool> {
        let mut by_target: BTreeMap<&str, Vec<&Transition>> = BTreeMap::new();
        for entry in entries.iter().chain(
            self.transitions
                .iter()
                .filter(|t| matches!(t.variant, TransitionVariant::Evict { .. })),
        ) {
            if let Some(target) = member_entry_target(entry) {
                by_target.entry(target).or_default().push(entry);
            }
        }
        by_target
            .into_iter()
            .map(|(target, events)| {
                // Compute each receipt once, even after many cycles of
                // removal and re-admission for the same device.
                let removals: BTreeSet<_> = events
                    .iter()
                    .filter(|e| is_removal(e))
                    .map(|e| decision_id(e))
                    .collect();
                let latest_legacy = events
                    .iter()
                    .filter(|e| is_removal(e))
                    .try_fold(0, |at, e| e.witness.is_none().then_some(at.max(e.at)));
                let granted = events.iter().filter(|g| !is_removal(g)).any(|grant| {
                    if removals.is_empty() {
                        return true;
                    }
                    if let Some(proof) = &grant.witness {
                        return removals.is_subset(&proof.replaces);
                    }
                    latest_legacy.is_some_and(|at| grant.at >= at)
                });
                (target.to_owned(), granted)
            })
            .collect()
    }
}

fn acknowledges(grant: &Transition, removal: &Transition) -> bool {
    match &grant.witness {
        Some(witness) => witness.replaces.contains(&decision_id(removal)),
        None => removal.witness.is_none() && grant.at >= removal.at,
    }
}

/// Compare actual signed decisions, even when counts and roster IDs agree.
pub fn history_root(transitions: &[Transition], members: &[Transition]) -> String {
    digest(&(transitions, members))
}

/// Combine two independently verified histories under the same trust root.
/// The normal path remains a prefix extension. For concurrent role changes
/// replay a canonical union, deferring dependent changes until their authority
/// exists. Never reinterpret a fork of the founding, kind or topology policy.
pub fn merge_governance(
    network: &str,
    local: &[Transition],
    incoming: &[Transition],
) -> Result<NetworkState> {
    let ours = verify_log(network, local)?;
    if local.starts_with(incoming) {
        return Ok(ours);
    }
    let theirs = verify_log(network, incoming)?;
    if incoming.starts_with(local) {
        return Ok(theirs);
    }
    // Older readers echo the v1 fields but omit witnesses. Do not let an
    // otherwise identical copy replace or duplicate stronger evidence.
    let mut left = local.to_vec();
    let mut right = incoming.to_vec();
    for (a, b) in left.iter_mut().zip(&mut right) {
        if a.variant != b.variant
            || a.at != b.at
            || a.signers != b.signers
            || a.signatures != b.signatures
        {
            break;
        }
        if a.witness.is_none() {
            a.witness.clone_from(&b.witness);
        } else if b.witness.is_none() {
            b.witness.clone_from(&a.witness);
        }
    }
    let local = left.as_slice();
    let incoming = right.as_slice();
    if local.starts_with(incoming) {
        return verify_log(network, local);
    }
    if incoming.starts_with(local) {
        return verify_log(network, incoming);
    }
    let shared = local
        .iter()
        .zip(incoming)
        .take_while(|(a, b)| a == b)
        .count();
    let mut state = verify_log(network, &local[..shared])?;
    if state.kind != NetworkKind::Closed {
        return Err(Error::Protocol("no shared closed governance root".into()));
    }
    // A protected branch may never silently discard an owner approval,
    // re-order it against a different parent, or downgrade to legacy rules.
    if ours.owner_policy().is_some() || theirs.owner_policy().is_some() {
        return Err(Error::Protocol(
            "divergent protected governance history".into(),
        ));
    }
    let mut pending = BTreeMap::new();
    for action in local[shared..].iter().chain(&incoming[shared..]) {
        if !matches!(
            action.variant,
            TransitionVariant::RoleGrant {
                role: Role::Owner | Role::Controller | Role::Limited,
                ..
            } | TransitionVariant::RoleRevoke { .. }
                | TransitionVariant::Evict { .. }
        ) {
            return Err(Error::Protocol(
                "incompatible governance policy fork".into(),
            ));
        }
        let priority = match action.variant {
            TransitionVariant::RoleGrant { .. } => 0,
            TransitionVariant::RoleRevoke { .. } => 1,
            _ => 2,
        };
        pending.insert((priority, action.at, member_entry_key(action)), action);
    }

    // Concurrent grants are considered before removals. An explicit regrant
    // naming a removal must instead wait for that removal. Each emitted
    // action must be independently replayable under the resulting prefix.
    while !pending.is_empty() {
        let next = pending
            .iter()
            .find(|(_, t)| {
                let waits = t.witness.as_ref().is_some_and(|proof| {
                    !proof.replaces.is_empty()
                        && pending.values().any(|other| {
                            is_removal(other) && proof.replaces.contains(&decision_id(other))
                        })
                });
                !waits && verify_quorum(&state, t).is_ok() && state.check_authority(t).is_ok()
            })
            .map(|(key, _)| key.clone());
        let Some(key) = next else {
            // A removal that cannot be replayed must never silently disappear.
            if pending.values().any(|t| is_removal(t)) {
                return Err(Error::Protocol("incompatible authority removals".into()));
            }
            break;
        };
        state = apply_transition(state, pending.remove(&key).expect("selected change exists"));
    }
    Ok(state)
}
