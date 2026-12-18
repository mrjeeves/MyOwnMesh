use crate::error::{Error, Result};
use data_encoding::BASE32_NOPAD;
use ed25519_dalek::VerifyingKey;

pub type DeviceId = String;
/// Derive a 5-char UPPERCASE-HEX display tag from a pubkey string.
/// Input is the base32-encoded pubkey (as bytes of that string), not
/// the raw 32-byte pubkey, so external callers can mirror this
/// exactly by hashing the same string they already have — no
/// base32-decoding required.
///
/// 5 hex chars = 20 bits ≈ 1M distinct tags. Plenty for
/// eyeball-disambiguation in a peers list, and the all-caps hex
/// rendering reads unambiguously over voice ("seven C four A one").
pub fn display_suffix(pubkey_string_bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(pubkey_string_bytes);
    let digest = hasher.finalize();
    // 3 bytes → 6 hex chars; take the first 5.
    let hex: String = digest.iter().take(3).map(|b| format!("{b:02X}")).collect();
    hex.chars().take(5).collect()
}

/// Normalize a Device ID at an API boundary.
///
/// The wire identity is always the 52-character base32-lowercase encoding of
/// an Ed25519 public key. User-facing surfaces may hand that value back in
/// uppercase, surrounded by whitespace, or with the deterministic `-XXXXX`
/// display suffix. Collapse all accepted forms to the wire identity so peer
/// maps, reconnect intents, signaling recipients, and roster rows cannot key
/// the same public key under different strings.
///
/// A supplied display suffix must be the one derived from the key. Treating an
/// arbitrary five-character tail as cosmetic makes a mistyped UI ID silently
/// target a different identity than the operator intended.
pub fn normalize_device_id(input: &str) -> Result<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(Error::Identity("device id is empty".into()));
    }

    let (body, supplied_suffix) = match trimmed.rsplit_once('-') {
        Some((body, suffix)) if suffix.len() == 5 => (body, Some(suffix)),
        _ => (trimmed, None),
    };
    let canonical = body.to_ascii_lowercase();
    let decoded = BASE32_NOPAD
        .decode(canonical.to_ascii_uppercase().as_bytes())
        .map_err(|e| Error::Identity(format!("device id is not valid base32: {e}")))?;
    if decoded.len() != ed25519_dalek::PUBLIC_KEY_LENGTH {
        return Err(Error::Identity(format!(
            "device id decodes to {} bytes; expected {}",
            decoded.len(),
            ed25519_dalek::PUBLIC_KEY_LENGTH
        )));
    }
    let mut bytes = [0u8; ed25519_dalek::PUBLIC_KEY_LENGTH];
    bytes.copy_from_slice(&decoded);
    VerifyingKey::from_bytes(&bytes)
        .map_err(|e| Error::Identity(format!("device id is not an Ed25519 public key: {e}")))?;

    if let Some(supplied) = supplied_suffix {
        let expected = display_suffix(canonical.as_bytes());
        if !supplied.eq_ignore_ascii_case(&expected) {
            return Err(Error::Identity(format!(
                "device id display suffix does not match (expected {expected})"
            )));
        }
    }
    Ok(canonical)
}
/// Normalize a user-typed Network ID. Trims whitespace, lowercases,
/// and validates that every character is alphanumeric, `-`, or `_`.
/// Length is enforced to 3–64 chars — long enough to be unambiguous,
/// short enough to share verbally. Returned string is the canonical
/// form we persist and compare against; the signaling discovery
/// handle is derived by hashing this value.
pub fn normalize_network_id(input: &str) -> Result<String> {
    let trimmed = input.trim().to_lowercase();
    if trimmed.is_empty() {
        return Err(Error::Identity("network id is empty".into()));
    }
    if trimmed.len() < 3 {
        return Err(Error::Identity(
            "network id must be at least 3 characters".into(),
        ));
    }
    if trimmed.len() > 64 {
        return Err(Error::Identity(
            "network id must be 64 characters or fewer".into(),
        ));
    }
    for c in trimmed.chars() {
        if !(c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            return Err(Error::Identity(format!(
                "network id contains '{c}'; only letters, digits, '-', and '_' are allowed"
            )));
        }
    }
    Ok(trimmed)
}
