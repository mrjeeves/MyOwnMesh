//! Load the native key only for operations requiring the local identity.
use crate::error::Result;
use crate::identity;
pub use myownmesh_protocol::signing::*;

/// Sign an arbitrary message with this device's private key. Returns
/// the 64-byte signature, base32-lowercase encoded. The caller is
/// responsible for whatever protocol-level framing wraps the message
/// — handshakes use [`handshake_payload`], which prefixes the domain
/// tag and binds in both Device IDs.
pub fn sign(message: &[u8]) -> Result<String> {
    let identity = identity::load_or_create()?;
    Ok(sign_with(identity.signing_key(), message))
}
