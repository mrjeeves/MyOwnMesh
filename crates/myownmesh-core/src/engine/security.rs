//! An observational view of the existing Hello and anti-entropy exchanges.
//! Never a trust input. No probes, persistent identifiers or extra traffic.
use super::state::NetworkState;
use crate::network_state::{NetworkState as Governance, Role};
use crate::protocol::{features::peer_supports, Feature};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Default, Clone, Copy, Serialize)]
pub(super) struct Agreement {
    last_match: Option<u64>,
    last_report_matched: bool,
}

pub(super) fn observe(state: &NetworkState, peer: &str, matched: bool) {
    let roster = state.roster.read();
    if !crate::roster::is_authorized(&roster, peer) {
        return;
    }
    let mut log = state.roster_matches.lock();
    // Bound history by roster size without walking the roster once per
    // previous observation during a reconnect wave.
    if !log.contains_key(peer) && log.len() >= roster.authorized_devices.len() {
        let known: std::collections::HashSet<_> = roster
            .authorized_devices
            .iter()
            .map(|p| p.device_id.as_str())
            .collect();
        log.retain(|id, _| known.contains(id.as_str()));
    }
    let entry = log.entry(peer.to_owned()).or_default();
    entry.last_report_matched = matched;
    if matched {
        entry.last_match = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|d| d.as_secs());
    }
}

#[derive(Default, Serialize)]
pub struct PeerSecurity {
    pub membership_v2: Option<bool>,
    pub private_routes: Option<bool>,
    pub hybrid_capable: Option<bool>,
    pub approval_key: bool,
    pub label: String,
    #[serde(flatten)]
    agreement: Agreement,
}

#[derive(Serialize)]
pub struct NetworkSecurity {
    pub owner_approval: bool,
    pub recovery_owners: usize,
    pub public_fallback: bool,
    pub require_hybrid: bool,
    pub peers: BTreeMap<String, PeerSecurity>,
}

/// Count owners eligible to recover, not just role badges. Protected networks
/// require a distinct enrolled approval credential on the backup device.
pub fn snapshot(state: &NetworkState, governance: &Governance) -> NetworkSecurity {
    let policy = governance.owner_policy();
    let owner_count = governance
        .roles
        .keys()
        .filter(|id| {
            governance.access_for(id).is_owner() && policy.is_none_or(|p| p.keys.contains_key(*id))
        })
        .count();
    let mut peers = BTreeMap::<String, PeerSecurity>::new();
    for record in &state.roster.read().authorized_devices {
        peers
            .entry(record.device_id.clone())
            .or_default()
            .label
            .clone_from(&record.label);
    }
    for (id, role) in &governance.roles {
        let peer = peers.entry(id.clone()).or_default();
        peer.approval_key = *role == Role::Owner && policy.is_some_and(|p| p.keys.contains_key(id));
    }
    peers.remove(state.identity.public_id());
    for connection in state.peers.iter() {
        let d = connection.state.read();
        if !d.is_admitted() {
            continue;
        }
        let peer = peers.entry(connection.key().clone()).or_default();
        if !d.label.is_empty() {
            peer.label.clone_from(&d.label);
        }
        peer.membership_v2 = Some(peer_supports(&d.features, Feature::MEMBERSHIP_V2));
        peer.private_routes = Some(peer_supports(&d.features, Feature::PRIVATE_ROUTES));
        peer.hybrid_capable = Some(peer_supports(&d.features, Feature::HYBRID_TLS_V1));
    }
    let matches = state.roster_matches.lock();
    for (peer, view) in peers.iter_mut() {
        if let Some(record) = matches.get(peer) {
            view.agreement = *record;
        }
    }
    drop(matches);
    let config = state.config.read();
    NetworkSecurity {
        owner_approval: policy.is_some(),
        recovery_owners: owner_count,
        public_fallback: config.signaling.strategy != "mdns" && config.signaling.public_fallback,
        require_hybrid: config.require_hybrid,
        peers,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{
        build_test_state,
        connection::{Handshake, PeerStatus},
        insert_session_less_peer,
    };
    use crate::identity::Identity;
    use crate::network_state::NetworkKind;
    #[tokio::test]
    async fn health_distinguishes_an_old_peer_an_unverified_hello_and_an_offline_peer() {
        let s = build_test_state("identity-health");
        let remote = Identity::ephemeral();
        let peer = remote.public_id();
        crate::roster::add_peer_in(&mut s.roster.write(), peer, "desktop");
        let mut gov = Governance::empty_for(&s.network_id);
        gov.kind = NetworkKind::Closed;
        gov.roles.insert(s.identity.public_id().into(), Role::Owner);
        let view = snapshot(&s, &gov);
        assert_eq!(view.recovery_owners, 1);
        assert!(view.peers[peer].membership_v2.is_none());
        insert_session_less_peer(&s, peer, None);
        let entry = s.peers.get(peer).unwrap().value().clone();
        entry.state.write().features = vec![Feature::MEMBERSHIP_V2.into()];
        assert!(snapshot(&s, &gov).peers[peer].membership_v2.is_none());
        {
            let mut d = entry.state.write();
            d.status = PeerStatus::Active;
            d.handshake = Handshake::Classical;
            d.features.clear();
        }
        assert_eq!(snapshot(&s, &gov).peers[peer].membership_v2, Some(false));
        gov.roles.insert(peer.to_owned(), Role::Owner);
        entry.state.write().features = vec![
            Feature::MEMBERSHIP_V2.into(),
            Feature::PRIVATE_ROUTES.into(),
        ];
        let view = snapshot(&s, &gov);
        assert_eq!(view.peers[peer].membership_v2, Some(true));
        assert_eq!(view.peers[peer].private_routes, Some(true));
        assert_eq!(view.peers[peer].hybrid_capable, Some(false));
        assert_eq!(view.recovery_owners, 2);
        s.peers.remove(peer);
        assert!(snapshot(&s, &gov).peers[peer].private_routes.is_none());
    }

    #[tokio::test]
    async fn last_match_requires_agreement_and_never_changes_authority() {
        use crate::protocol::NetworkStateBroadcast;
        let s = build_test_state("health-history");
        let remote = Identity::ephemeral();
        let id = remote.public_id();
        observe(&s, id, true);
        assert!(s.roster_matches.lock().is_empty());
        crate::roster::add_peer_in(&mut s.roster.write(), id, "peer");
        s.governance_state.write().kind = NetworkKind::Closed;
        let root = crate::roster::membership_root(&s.roster.read());
        let report = |history_root| NetworkStateBroadcast {
            kind: NetworkKind::Closed,
            transitions_count: 0,
            member_log_count: 0,
            roster_root: root.clone(),
            history_root,
        };
        super::super::governance::on_state_broadcast(&s, id, report(None)).await;
        assert_eq!(s.roster_matches.lock()[id].last_match, None);
        super::super::governance::on_state_broadcast(
            &s,
            id,
            report(Some(crate::network_state::history_root(&[], &[]))),
        )
        .await;
        let matched = s.roster_matches.lock()[id].last_match;
        assert!(matched.is_some());
        super::super::governance::on_state_broadcast(&s, id, report(Some("different".into())))
            .await;
        let agreement = s.roster_matches.lock()[id];
        assert_eq!(agreement.last_match, matched);
        assert!(!agreement.last_report_matched);
        assert!(!s.governance_state.read().access_for(id).is_member());
    }
}
