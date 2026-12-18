//! Transport-independent device handshake. Hosts supply the DTLS
//! fingerprint and drive the TLS flights on the ordered data channel.
use crate::{protocol::AuthResponseMessage, signing};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataProtection {
    NegotiatingHybrid,
    ClassicalDtls,
    HybridTls,
}

/// One progression per WebRTC session. Either half of the signed exchange
/// may arrive first. Only the two established states can reach approval.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Handshake {
    #[default]
    Waiting,
    ResponseSent,
    ProofVerified {
        hybrid: bool,
    },
    NegotiatingHybrid,
    Classical,
    Hybrid,
    Closing,
}

impl Handshake {
    pub fn protection(self) -> Option<DataProtection> {
        match self {
            Self::Classical => Some(DataProtection::ClassicalDtls),
            Self::Hybrid => Some(DataProtection::HybridTls),
            Self::NegotiatingHybrid => Some(DataProtection::NegotiatingHybrid),
            _ => None,
        }
    }

    pub fn authenticated(self) -> bool {
        matches!(self, Self::Classical | Self::Hybrid)
    }

    pub fn exchanging(self) -> bool {
        matches!(
            self,
            Self::Waiting | Self::ResponseSent | Self::ProofVerified { .. }
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HybridRequired;
pub enum Exchange {
    TlsEstablished,
    Responded,
    Verified { hybrid: bool },
}

// Both halves of the signed exchange must be on the ordered channel before
// TLS can start. Duplicate Hellos are harmless, including during retries.
pub fn next_handshake(
    current: Handshake,
    event: Exchange,
    require_hybrid: bool,
) -> Result<Handshake, HybridRequired> {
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
        (false, true) => Err(HybridRequired),
    }
}

pub fn response(key: &SigningKey, payload: &[u8]) -> AuthResponseMessage {
    AuthResponseMessage {
        signature: signing::sign_with(key, payload),
        hybrid_signature: Some(signing::sign_with(
            key,
            &signing::hybrid_offer_payload(payload),
        )),
    }
}

/// Return the authenticated capability. An invalid second proof must
/// fail the entire exchange even on a compatibility-mode network.
pub fn verify_response(
    device: &str,
    payload: &[u8],
    response: &AuthResponseMessage,
) -> crate::error::Result<bool> {
    if !signing::verify(device, payload, &response.signature)? {
        return Err(crate::error::Error::SignatureInvalid);
    }
    match &response.hybrid_signature {
        None => Ok(false),
        Some(proof) if signing::verify(device, &signing::hybrid_offer_payload(payload), proof)? => {
            Ok(true)
        }
        _ => Err(crate::error::Error::SignatureInvalid),
    }
}
