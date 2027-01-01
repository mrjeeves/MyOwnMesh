//! Optional additional authorization for a closed network. The log is the
//! source of truth. No PIN, reusable code or private key enters this crate.
use super::*;
use data_encoding::BASE64;
use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_FIXED};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalMode {
    Allow,
    Approval,
    Manager,
    Code,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerKey {
    /// Base64 uncompressed P-256 public key.
    pub key: String,
    pub code: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerPolicy {
    pub keys: BTreeMap<String, OwnerKey>,
    /// Only registered controllers can sign their own Manager-mode actions.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub manager_keys: BTreeMap<String, String>,
    pub add: ApprovalMode,
    pub remove: ApprovalMode,
    pub managers: ApprovalMode,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerSeal {
    pub signer: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyChange {
    pub parent: String,
    /// Exact existing member entries approved at the policy boundary. The
    /// member log is unordered, so a timestamp cannot establish prior admission.
    pub retained: BTreeSet<String>,
    /// None is an explicit, signed opt-out.
    pub policy: Option<OwnerPolicy>,
    pub seal: OwnerSeal,
}

/// Two-step, stateless interface used by both the daemon and browser signers.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ApprovalAction {
    SetPolicy { policy: OwnerPolicy },
    DisablePolicy,
    RoleGrant { target: String, role: Role },
    RoleRevoke { target: String },
    Evict { target: String },
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub at: u64,
    pub mode: ApprovalMode,
    /// Sign these exact UTF-8 bytes using WebCrypto ECDSA / SHA-256.
    pub payload: String,
}

fn denied() -> Error {
    Error::Protocol("owner approval required or stale".into())
}
fn encode<T: Serialize>(value: T) -> String {
    serde_json::to_string(&value).expect("serializable approval")
}
fn public_key(k: &str) -> Result<Vec<u8>> {
    let bytes = BASE64.decode(k.as_bytes()).map_err(|_| denied())?;
    if bytes.len() != 65 || bytes[0] != 4 {
        return Err(denied());
    }
    Ok(bytes)
}
impl OwnerPolicy {
    fn validate(&self, state: &NetworkState) -> Result<()> {
        if self.keys.is_empty()
            || self.keys.len() > 32
            || ([self.add, self.remove, self.managers].contains(&ApprovalMode::Code)
                && !self.keys.values().any(|k| k.code))
        {
            return Err(denied());
        }
        let mut unique = BTreeSet::new();
        for (owner, k) in &self.keys {
            if !state.signed_access(owner).is_owner() || !unique.insert(public_key(&k.key)?) {
                return Err(denied());
            }
        }
        if self.manager_keys.len() > 32 {
            return Err(denied());
        }
        for (manager, key) in &self.manager_keys {
            if state.signed_access(manager).role() != Some(Role::Controller)
                || !unique.insert(public_key(key)?)
            {
                return Err(denied());
            }
        }
        Ok(())
    }
    fn verify(
        &self,
        state: &NetworkState,
        mode: ApprovalMode,
        actor: &str,
        seal: &OwnerSeal,
        payload: &str,
    ) -> Result<()> {
        let k = if mode == ApprovalMode::Manager
            && state.signed_access(actor).role() == Some(Role::Controller)
        {
            if seal.signer != actor {
                return Err(denied());
            }
            self.manager_keys.get(actor).ok_or_else(denied)?
        } else {
            let k = self.keys.get(&seal.signer).ok_or_else(denied)?;
            if !state.signed_access(&seal.signer).is_owner()
                || (mode == ApprovalMode::Code && !k.code)
            {
                return Err(denied());
            }
            &k.key
        };
        let sig = BASE64
            .decode(seal.signature.as_bytes())
            .map_err(|_| denied())?;
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, public_key(k)?)
            .verify(payload.as_bytes(), &sig)
            .map_err(|_| denied())
    }
}
impl PolicyChange {
    fn payload(&self, network: &str, actor: &str, at: u64) -> String {
        encode((
            "mom-owner-policy-v1",
            network,
            actor,
            at,
            &self.parent,
            &self.retained,
            &self.policy,
        ))
    }
}
impl NetworkState {
    fn latest_policy(&self) -> Option<&PolicyChange> {
        self.transitions
            .iter()
            .rev()
            .find_map(|t| match &t.variant {
                TransitionVariant::OwnerPolicy { change } => Some(change.as_ref()),
                _ => None,
            })
    }
    pub fn owner_policy(&self) -> Option<&OwnerPolicy> {
        self.latest_policy()?.policy.as_ref()
    }
    fn policy_payload(&self, change: &PolicyChange, actor: &str, at: u64) -> Result<String> {
        if self.kind != NetworkKind::Closed
            || !self.signed_access(actor).is_owner()
            || change.parent != history_root(&self.transitions, &[])
            || change.retained.len() > 16384
            || change.retained.iter().any(|x| x.len() != 52)
        {
            return Err(denied());
        }
        if let Some(next) = &change.policy {
            next.validate(self)?;
        }
        if self.owner_policy().is_none() {
            let keys = &change.policy.as_ref().ok_or_else(denied)?.keys;
            if keys.len() != 1 || !keys.contains_key(actor) {
                return Err(denied());
            }
        }
        Ok(change.payload(&self.network_id, actor, at))
    }
    fn roster_request(&self, t: &Transition, member: bool) -> Result<ApprovalRequest> {
        let w = t.witness.as_ref().ok_or_else(denied)?;
        let policy = self.owner_policy().ok_or_else(denied)?;
        let target = action_target(&t.variant).ok_or_else(denied)?;
        let actor = self.role_of(&w.author);
        let current = if member {
            Role::Member
        } else {
            self.role_of(target)
        };
        // Remove an enrollment explicitly before a role change so restoring
        // a controller later cannot resurrect their prior signing permission.
        if !member && policy.manager_keys.contains_key(target) {
            return Err(denied());
        }
        let mode = if current == Role::Owner
            || matches!(
                t.variant,
                TransitionVariant::RoleGrant {
                    role: Role::Owner,
                    ..
                }
            ) {
            if actor != Role::Owner || policy.keys.contains_key(target) {
                return Err(denied());
            }
            ApprovalMode::Approval
        } else if current == Role::Controller
            || (current == Role::Limited
                && matches!(t.variant, TransitionVariant::RoleRevoke { .. }))
            || matches!(
                t.variant,
                TransitionVariant::RoleGrant {
                    role: Role::Controller | Role::Limited,
                    ..
                }
            )
        {
            policy.managers
        } else if matches!(t.variant, TransitionVariant::RoleGrant { .. }) {
            policy.add
        } else {
            policy.remove
        };
        // Membership is a separate convergent log. Bind it to the policy
        // boundary, the authority term and the removal receipts it supersedes.
        let parent = if member {
            self.latest_policy().unwrap().parent.clone()
        } else {
            history_root(&self.transitions, &[])
        };
        let payload = encode((
            "mom-owner-approval-v1",
            &self.network_id,
            &parent,
            policy,
            member,
            &w.author,
            &w.authority,
            &w.replaces,
            &w.confirmed,
            t.at,
            &t.variant,
            mode,
        ));
        Ok(ApprovalRequest {
            at: t.at,
            mode,
            payload,
        })
    }
    pub fn check_owner_approval(&self, t: &Transition) -> Result<()> {
        if let TransitionVariant::OwnerPolicy { change } = &t.variant {
            let [actor] = t.signers.as_slice() else {
                return Err(denied());
            };
            let payload = self.policy_payload(change, actor, t.at)?;
            if actor != &change.seal.signer || t.witness.is_some() {
                return Err(denied());
            }
            let keys = self
                .owner_policy()
                .or(change.policy.as_ref())
                .ok_or_else(denied)?;
            return keys.verify(self, ApprovalMode::Approval, actor, &change.seal, &payload);
        }
        let Some(policy) = self.owner_policy() else {
            return Ok(());
        };
        match &t.variant {
            TransitionVariant::KindChange { .. } => {
                return Err(Error::Protocol(
                    "disable owner protection before reopening this network".into(),
                ))
            }
            TransitionVariant::TopologyChange { .. } | TransitionVariant::Split { .. } => {
                return Ok(())
            }
            _ => {}
        }
        let target = action_target(&t.variant).ok_or_else(denied)?;
        let member = is_member_tier(&t.variant, self.role_of(target));
        let w = t.witness.as_ref().ok_or_else(denied)?;
        if !t.signers.contains(&w.author)
            || !matches!(self.role_of(&w.author), Role::Owner | Role::Controller)
        {
            return Err(denied());
        }
        let request = self.roster_request(t, member)?;
        if request.mode == ApprovalMode::Allow {
            return Ok(());
        }
        policy.verify(
            self,
            request.mode,
            &w.author,
            w.approval.as_ref().ok_or_else(denied)?,
            &request.payload,
        )
    }
    pub(super) fn accepts_protected_member(&self, t: &Transition) -> bool {
        let Some(policy) = self.owner_policy() else {
            return true;
        };
        if self
            .latest_policy()
            .unwrap()
            .retained
            .contains(&history_root(&[], std::slice::from_ref(t)))
        {
            return true;
        }
        // Never take the confirmation shortcut for an unsigned late member edit.
        let Ok(req) = self.roster_request(t, true) else {
            return false;
        };
        req.mode == ApprovalMode::Allow
            || t.witness.as_ref().is_some_and(|w| {
                w.approval.as_ref().is_some_and(|s| {
                    policy
                        .verify(self, req.mode, &w.author, s, &req.payload)
                        .is_ok()
                })
            })
    }
    /// The caller supplies only the requested action. Rebuild all other
    /// fields against the current verified log, including on submission.
    pub fn prepare_approval(
        &self,
        actor: &str,
        action: &ApprovalAction,
        at: u64,
    ) -> Result<(Transition, ApprovalRequest)> {
        if !self.signed_access(actor).may_manage_members() {
            return Err(denied());
        }
        let variant = match action {
            ApprovalAction::SetPolicy { .. } | ApprovalAction::DisablePolicy => {
                let policy = match action {
                    ApprovalAction::SetPolicy { policy } => Some(policy.clone()),
                    _ => None,
                };
                let retained = self
                    .member_log
                    .iter()
                    .map(|entry| history_root(&[], std::slice::from_ref(entry)))
                    .collect();
                let change = PolicyChange {
                    parent: history_root(&self.transitions, &[]),
                    policy,
                    retained,
                    seal: OwnerSeal {
                        signer: actor.into(),
                        signature: String::new(),
                    },
                };
                TransitionVariant::OwnerPolicy {
                    change: Box::new(change),
                }
            }
            ApprovalAction::RoleGrant { target, role } => TransitionVariant::RoleGrant {
                target: target.clone(),
                role: *role,
            },
            ApprovalAction::RoleRevoke { target } => TransitionVariant::RoleRevoke {
                target: target.clone(),
            },
            ApprovalAction::Evict { target } => TransitionVariant::Evict {
                target: target.clone(),
            },
        };
        let witness = self.role_witness(&self.member_log, &variant, actor);
        let t = Transition {
            variant,
            at,
            witness,
            signers: vec![actor.into()],
            signatures: vec![],
        };
        let request = match &t.variant {
            TransitionVariant::OwnerPolicy { change } => ApprovalRequest {
                at,
                mode: ApprovalMode::Approval,
                payload: self.policy_payload(change, actor, at)?,
            },
            _ => {
                let target = action_target(&t.variant).ok_or_else(denied)?;
                self.roster_request(&t, is_member_tier(&t.variant, self.role_of(target)))?
            }
        };
        Ok((t, request))
    }
}
