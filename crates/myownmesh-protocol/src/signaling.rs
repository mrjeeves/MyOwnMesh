use serde::{Deserialize, Serialize};
/// Signaling-layer capability id: the sender stamps a recipient tag on
/// every ephemeral event it publishes — `["p", <device id>]` on directed
/// offer / answer / candidate, `["p", <room handle>]` on room-addressed
/// broadcasts (`leave`) — so subscribers can ask the relay for "directed
/// to me (or the room)" instead of receiving every pairwise negotiation
/// in the room. Advertised in the announce's `caps` so receivers know
/// when the whole room tags — see `nostr::driver` for the adaptive
/// subscription that drops the legacy catch-all filter once it does.
pub const SIG_CAP_PTAG: &str = "ptag";

/// One signaling message — either an offer/answer SDP exchange, an
/// ICE candidate, or the periodic presence-announce. Each carries
/// the sender's peer-id (Device ID) so receivers route correctly.
///
/// Candidate payloads carry the full RTCIceCandidateInit-equivalent
/// shape so the receiving WebRTC stack can apply them verbatim.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SignalingMessage {
    Announce {
        peer_id: String,
        /// Signaling-layer capabilities of the announcing build (e.g.
        /// [`SIG_CAP_PTAG`]). `default` so pre-caps announces decode as
        /// an empty list — receivers treat empty as "legacy build".
        #[serde(default)]
        caps: Vec<String>,
    },
    Offer {
        peer_id: String,
        offer_id: String,
        sdp: String,
    },
    Answer {
        peer_id: String,
        offer_id: String,
        sdp: String,
    },
    Candidate {
        peer_id: String,
        candidate: String,
        #[serde(default)]
        sdp_mid: Option<String>,
        #[serde(default)]
        sdp_mline_index: Option<u16>,
        #[serde(default)]
        username_fragment: Option<String>,
    },
    /// A peer left the signaling room. This can be either an explicit
    /// departure or a server reporting that its WebSocket closed. Nostr
    /// receivers treat both as discovery loss because the two events are
    /// indistinguishable. A live data channel still owns its own lifetime.
    Leave { peer_id: String },
}

impl SignalingMessage {
    /// Device ID claimed inside the signaling payload. Transport envelopes also
    /// carry a sender; receivers must require the two to match before using
    /// either value as a peer-map key.
    pub fn peer_id(&self) -> &str {
        match self {
            Self::Announce { peer_id, .. }
            | Self::Offer { peer_id, .. }
            | Self::Answer { peer_id, .. }
            | Self::Candidate { peer_id, .. }
            | Self::Leave { peer_id } => peer_id,
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SignalingEnvelope {
    pub from: String,
    /// Recipient device id, or None for a broadcast (announce).
    #[serde(default)]
    pub to: Option<String>,
    #[serde(flatten)]
    pub msg: SignalingMessage,
}

impl SignalingEnvelope {
    /// A broadcast never has a recipient. SDP and ICE are always directed.
    /// Never accept a different sender inside an otherwise valid envelope.
    pub fn addressed_to(&self, local: &str) -> bool {
        self.msg.peer_id() == self.from
            && match &self.msg {
                SignalingMessage::Announce { .. } | SignalingMessage::Leave { .. } => {
                    self.to.is_none()
                }
                _ => self.to.as_deref() == Some(local),
            }
    }
}
