use serde::{Deserialize, Serialize};
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct AuthorizedPeer {
    /// Canonical pubkey portion of the Device ID — base32-lowercase,
    /// no display suffix. Roster compares peers by this value.
    pub device_id: String,
    /// Label the peer self-reported at handshake time. Cosmetic only
    /// — peers can lie about labels, so don't trust this for
    /// anything but UI presentation.
    pub label: String,
    /// Unix-seconds timestamp of approval. Informational.
    pub approved_at: u64,
    /// Authority tier within this network's governance. Defaults to
    /// [`Role::Member`] so rosters written before the
    /// `network_state_v1` feature shipped keep loading cleanly — and
    /// so open networks (where the field is cosmetic) don't need to
    /// stamp every entry.
    ///
    /// Source of truth for *enforced* authority on a closed network
    /// is the `roles` map on [`crate::NetworkState`] — this field is
    /// the locally-cached projection for fast peer-row rendering.
    /// They are kept in sync by the engine on every signed transition.
    #[serde(default)]
    pub role: crate::network_state::Role,
}
