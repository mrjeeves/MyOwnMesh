//! Long-lived device identity for the mesh.
//!
//! On first use, an ed25519 keypair is generated and persisted to
//! `~/.myownmesh/.secrets/identity.json`. The directory is created with
//! 0700 and the file with 0600 on Unix so the secret key isn't
//! world-readable. Subsequent launches reload the same identity — this
//! pubkey is the device's permanent identifier across mesh joins,
//! restarts, and network ID changes.
//!
//! Encoding: pubkey and Network ID are surfaced as RFC-4648 base32
//! lowercase, no padding. A 32-byte ed25519 pubkey is 52 chars, which
//! is short enough to read aloud and case-insensitive on copy-paste.

use std::path::{Path, PathBuf};

use data_encoding::BASE32_NOPAD;
use ed25519_dalek::{SigningKey, VerifyingKey, SECRET_KEY_LENGTH};
use myownmesh_secrets::Store;
use parking_lot::RwLock;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

const ANCHOR_VERSION: u32 = 1;

/// Shorthand for a Device ID — the base32-lowercase representation of
/// a 32-byte ed25519 public key. Kept as a type alias for clarity at
/// the API boundary; the wire form is always a plain `String`.
pub type DeviceId = String;

/// V1 is portable. V2 protects the seed, leaving the label and ID readable.
#[derive(Serialize, Deserialize)]
struct Anchor {
    version: u32,
    created_at: String,
    /// Base32 Ed25519 seed in v1, authenticated ciphertext in v2.
    secret_key: String,
    /// 32-byte ed25519 public key, base32-lowercase, no padding.
    /// Redundant (derivable from `secret_key`) but stored so a
    /// reader can show the Device ID without touching the secret.
    public_key: String,
    /// Optional human-readable label. Free-form; the user can edit
    /// it from the settings UI. Empty by default — the UI falls back
    /// to a truncated Device ID when this is empty.
    label: String,
}

/// In-memory view of the device's identity. Holds the secret key for
/// signing operations and a precomputed encoded public key for cheap
/// display.
///
/// The `label` is interior-mutable so the daemon can update it at
/// runtime (the GUI's Identity tab and `myownmesh identity set-label`
/// both write through to disk via [`set_label`] and into this slot
/// via [`Identity::set_label`]) without rebuilding the shared
/// `Arc<Identity>` held by every joined network.
pub struct Identity {
    signing_key: SigningKey,
    public_id: String,
    label: RwLock<String>,
}

impl Identity {
    /// Build an in-memory identity from an existing signing key
    /// without touching the anchor file. Useful for tests and for
    /// embedders that manage their own key storage.
    pub fn from_signing_key(signing_key: SigningKey, label: impl Into<String>) -> Self {
        let public_id = BASE32_NOPAD
            .encode(signing_key.verifying_key().as_bytes())
            .to_lowercase();
        Self {
            signing_key,
            public_id,
            label: RwLock::new(label.into()),
        }
    }

    /// Generate a brand-new ephemeral identity from OS randomness.
    /// Not persisted; the caller is responsible for storing the
    /// signing key if they need it across runs.
    pub fn ephemeral() -> Self {
        let mut seed = [0u8; SECRET_KEY_LENGTH];
        OsRng.fill_bytes(&mut seed);
        Self::from_signing_key(SigningKey::from_bytes(&seed), String::new())
    }

    /// Base32-lowercase encoding of the public key. This is the
    /// cryptographic identifier used on the wire — peers compare
    /// pubkeys by this value. Stable across launches.
    pub fn public_id(&self) -> &str {
        &self.public_id
    }

    /// Display form of the Device ID surfaced in the UI: the
    /// public-key body, a dash, and a deterministic 5-char
    /// UPPERCASE HEX tag. The tag (sha256 of the base32 pubkey
    /// string, first 5 hex chars) makes instances easier to pick
    /// out at a glance in a peers list — the same device always
    /// shows the same tail. Display-only; the protocol still talks
    /// `public_id()`. Hashing the base32 string (rather than the
    /// raw 32 pubkey bytes) lets clients in other languages derive
    /// the same suffix from the string they already have, without
    /// base32-decoding.
    pub fn display_id(&self) -> String {
        let suffix = display_suffix(self.public_id().as_bytes());
        format!("{}-{}", self.public_id(), suffix)
    }

    /// Current human-readable label. Cloned out of the interior
    /// `RwLock` so callers never hold the lock across an await — the
    /// label is short (free-form, typically under 64 chars) so the
    /// clone is cheap.
    pub fn label(&self) -> String {
        self.label.read().clone()
    }

    /// Update the in-memory label. The on-disk anchor is the source
    /// of truth across restarts; persist via [`set_label`] in
    /// addition to this when the change should survive a daemon
    /// reboot.
    pub fn set_label(&self, new_label: &str) {
        *self.label.write() = new_label.to_string();
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }
}

pub use myownmesh_protocol::identity::{display_suffix, normalize_device_id, normalize_network_id};

/// Path of the anchor file. The directory `~/.myownmesh/.secrets/` is
/// created on demand.
fn anchor_path() -> Result<PathBuf> {
    Ok(crate::dirs::secrets_dir()?.join("identity.json"))
}

/// Load the identity from disk, generating it on first call. Idempotent
/// — repeated calls return the same identity. Errors propagate as-is so
/// callers can surface a clear failure instead of silently regenerating
/// a fresh key (which would orphan any peer relationships the user had
/// already established under the old key).
pub fn load_or_create() -> Result<Identity> {
    let path = anchor_path()?;
    load_at(&path)
}

fn load_at(path: &Path) -> Result<Identity> {
    let dir = path
        .parent()
        .ok_or_else(|| Error::Identity("missing secrets directory".into()))?;
    // Existing portable and sealed profiles can be read from read-only
    // volumes. Only creation and migration need the interprocess lock.
    let mut guard = None;
    loop {
        let store = Store::load(dir).map_err(|e| Error::io(path.to_owned(), e))?;
        match std::fs::read_to_string(path) {
            Ok(raw) => {
                let raw = Zeroizing::new(raw);
                let mut anchor: Anchor = serde_json::from_str(&raw).map_err(|e| {
                    Error::Identity(format!("parse identity anchor at {}: {e}", path.display()))
                })?;
                let migration = anchor.version == ANCHOR_VERSION && store.protected();
                if !migration {
                    return decode_anchor(&mut anchor, &store);
                }
                if guard.is_some() {
                    let identity = decode_anchor(&mut anchor, &store)?;
                    write_anchor(path, &mut anchor, &store)?;
                    return Ok(identity);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if store.protected() {
                    return Err(Error::Identity(
                        "missing protected identity. Restore the original profile".into(),
                    ));
                }
                if guard.is_some() {
                    return create_new(path);
                }
            }
            Err(e) => return Err(Error::io(path.to_owned(), e)),
        }
        // Re-read both files under the lock. Another process may have won.
        guard = Some(myownmesh_secrets::lock(dir).map_err(|e| Error::io(path.to_owned(), e))?);
    }
}

fn create_new(path: &Path) -> Result<Identity> {
    // Ensure parent directory exists with restrictive perms.
    let parent = path.parent().ok_or_else(|| {
        Error::Identity(format!(
            "identity anchor path has no parent: {}",
            path.display()
        ))
    })?;
    std::fs::create_dir_all(parent).map_err(|e| {
        Error::Identity(format!("create .secrets dir at {}: {e}", parent.display()))
    })?;
    restrict_dir_permissions(parent)?;

    // Generate a fresh ed25519 keypair from OS randomness.
    let mut seed = Zeroizing::new([0u8; SECRET_KEY_LENGTH]);
    OsRng.fill_bytes(seed.as_mut());
    let signing_key = SigningKey::from_bytes(&seed);
    let verifying = signing_key.verifying_key();

    let anchor = Anchor {
        version: ANCHOR_VERSION,
        created_at: chrono_now_iso(),
        secret_key: BASE32_NOPAD.encode(seed.as_ref()).to_lowercase(),
        public_key: BASE32_NOPAD.encode(verifying.as_bytes()).to_lowercase(),
        label: String::new(),
    };

    let serialized = serde_json::to_string_pretty(&anchor)?;
    // Atomic: a truncated anchor is unrecoverable (the secret key is
    // gone) and load_or_create deliberately refuses to regenerate over
    // a corrupt file — so this write must never be able to produce one.
    crate::persist::write_atomic(path, serialized.as_bytes()).map_err(|e| {
        Error::Identity(format!("write identity anchor to {}: {e}", path.display()))
    })?;
    restrict_file_permissions(path)?;

    Ok(Identity {
        signing_key,
        public_id: anchor.public_key,
        label: RwLock::new(anchor.label),
    })
}

fn write_anchor(path: &Path, anchor: &mut Anchor, store: &Store) -> Result<()> {
    let protected = store
        .encode(
            &format!("identity/{}", anchor.public_key),
            anchor.secret_key.as_bytes(),
        )
        .map_err(|e| Error::io(path.to_owned(), e))?;
    anchor.secret_key = String::from_utf8(protected.to_vec())
        .map_err(|_| Error::Identity("invalid key encoding".into()))?;
    anchor.version = 2;
    let bytes = serde_json::to_vec_pretty(&anchor)?;
    crate::persist::write_atomic(path, &bytes).map_err(|e| Error::io(path.to_owned(), e))
}

fn decode_anchor(anchor: &mut Anchor, store: &Store) -> Result<Identity> {
    if anchor.version == 2 {
        if !Store::is_record(anchor.secret_key.as_bytes()) {
            return Err(Error::Identity("missing sealed identity".into()));
        }
        let clear = store
            .decode(
                &format!("identity/{}", anchor.public_key),
                anchor.secret_key.as_bytes(),
            )
            .map_err(|e| Error::Identity(e.to_string()))?;
        anchor.secret_key = String::from_utf8(clear.to_vec())
            .map_err(|_| Error::Identity("invalid key encoding".into()))?;
        anchor.version = ANCHOR_VERSION;
    }
    if anchor.version != ANCHOR_VERSION {
        return Err(Error::Identity(format!(
            "identity anchor version {} unsupported (this build expects v{})",
            anchor.version, ANCHOR_VERSION
        )));
    }
    let seed_bytes = Zeroizing::new(
        BASE32_NOPAD
            .decode(anchor.secret_key.to_uppercase().as_bytes())
            .map_err(|e| {
                Error::Identity(format!(
                    "decode identity secret_key (expected base32-lowercase nopad): {e}"
                ))
            })?,
    );
    if seed_bytes.len() != SECRET_KEY_LENGTH {
        return Err(Error::Identity(format!(
            "identity secret_key length is {} bytes, expected {}",
            seed_bytes.len(),
            SECRET_KEY_LENGTH
        )));
    }
    let mut seed = Zeroizing::new([0u8; SECRET_KEY_LENGTH]);
    seed.copy_from_slice(&seed_bytes);
    let signing_key = SigningKey::from_bytes(&seed);
    if BASE32_NOPAD
        .encode(signing_key.verifying_key().as_bytes())
        .to_lowercase()
        != anchor.public_key
    {
        return Err(Error::Identity(
            "stored public key does not match the signing key".into(),
        ));
    }
    Ok(Identity {
        signing_key,
        public_id: anchor.public_key.clone(),
        label: RwLock::new(anchor.label.clone()),
    })
}

/// Generate a fresh memorable Network ID. Eight random chars from
/// `[a-z0-9]` — short enough to read over the phone, long enough
/// (36^8 ≈ 2.8 trillion) that accidental collisions don't happen.
/// The Network ID itself doesn't gate access — the per-peer auth
/// handshake does — so it doesn't need to be cryptographically
/// strong. Signaling-side discovery handles are derived by hashing
/// this value.
pub fn generate_network_id() -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut bytes = [0u8; 8];
    OsRng.fill_bytes(&mut bytes);
    bytes
        .iter()
        .map(|&b| ALPHABET[(b as usize) % ALPHABET.len()] as char)
        .collect()
}

/// Update the stored label on the anchor file. Re-reads the anchor to
/// avoid clobbering fields a future migration may have added.
pub fn set_label(label: &str) -> Result<()> {
    let path = anchor_path()?;
    let _guard = myownmesh_secrets::lock(&crate::dirs::secrets_dir()?)
        .map_err(|e| Error::io(path.clone(), e))?;
    let raw = std::fs::read_to_string(&path)
        .map_err(|e| Error::Identity(format!("read identity anchor at {}: {e}", path.display())))?;
    let mut anchor: Anchor = serde_json::from_str(&raw)?;
    anchor.label = label.to_string();
    let serialized = serde_json::to_string_pretty(&anchor)?;
    crate::persist::write_atomic(&path, serialized.as_bytes()).map_err(|e| {
        Error::Identity(format!("write identity anchor to {}: {e}", path.display()))
    })?;
    restrict_file_permissions(&path)?;
    Ok(())
}

#[cfg(unix)]
fn restrict_dir_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = std::fs::metadata(path)
        .map_err(|e| Error::io(path.to_path_buf(), e))?
        .permissions();
    perms.set_mode(0o700);
    std::fs::set_permissions(path, perms).map_err(|e| Error::io(path.to_path_buf(), e))?;
    Ok(())
}

#[cfg(unix)]
fn restrict_file_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = std::fs::metadata(path)
        .map_err(|e| Error::io(path.to_path_buf(), e))?
        .permissions();
    perms.set_mode(0o600);
    std::fs::set_permissions(path, perms).map_err(|e| Error::io(path.to_path_buf(), e))?;
    Ok(())
}

#[cfg(not(unix))]
fn restrict_dir_permissions(_path: &Path) -> Result<()> {
    // Windows: rely on the default ACL of the user profile, which
    // restricts access to the user. A future hardening pass can apply
    // a SetSecurityInfo call to remove inherited entries.
    Ok(())
}

#[cfg(not(unix))]
fn restrict_file_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

/// Minimal timestamp formatter so we don't take a `chrono` dependency
/// just for the anchor's `created_at` field. The value is informational
/// only; nothing reads or compares it.
fn chrono_now_iso() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("@{secs}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_round_trips_simple_input() {
        let normed = normalize_network_id("office-mesh").unwrap();
        assert_eq!(normed, "office-mesh");
    }

    #[test]
    fn normalize_trims_and_lowercases() {
        assert_eq!(
            normalize_network_id("  Office-Mesh  ").unwrap(),
            "office-mesh"
        );
    }

    #[test]
    fn normalize_accepts_letters_digits_dash_underscore() {
        assert_eq!(normalize_network_id("my_net_1").unwrap(), "my_net_1");
        assert_eq!(normalize_network_id("ab12").unwrap(), "ab12");
    }

    #[test]
    fn normalize_rejects_garbage() {
        assert!(normalize_network_id("").is_err());
        // Too short
        assert!(normalize_network_id("ab").is_err());
        // Too long (65 chars)
        assert!(normalize_network_id(&"a".repeat(65)).is_err());
        // Disallowed character
        assert!(normalize_network_id("not space!").is_err());
        assert!(normalize_network_id("hello world").is_err());
    }

    #[test]
    fn generate_produces_valid_id() {
        for _ in 0..50 {
            let id = generate_network_id();
            assert_eq!(id.len(), 8);
            // Round-trip: anything generate() emits must pass normalize().
            assert_eq!(normalize_network_id(&id).unwrap(), id);
        }
    }

    #[test]
    fn display_suffix_is_5_uppercase_hex() {
        let bytes = b"some-base32-pubkey-string";
        let suffix = display_suffix(bytes);
        assert_eq!(suffix.len(), 5);
        // Uppercase hex only: [0-9A-F]
        assert!(suffix
            .chars()
            .all(|c| c.is_ascii_digit() || ('A'..='F').contains(&c)));
    }

    #[test]
    fn display_suffix_is_deterministic() {
        let bytes = [7u8; 32];
        assert_eq!(display_suffix(&bytes), display_suffix(&bytes));
    }

    #[test]
    fn display_suffix_differs_across_pubkeys() {
        // Astronomically unlikely to collide on 5 chars of sha256
        // output, but assert so a future refactor that breaks the
        // determinism (or accidentally returns a constant) fails loud.
        let a = display_suffix(&[1u8; 32]);
        let b = display_suffix(&[2u8; 32]);
        assert_ne!(a, b);
    }

    #[test]
    fn normalize_device_id_collapses_wire_and_display_forms() {
        let identity = Identity::ephemeral();
        let raw = identity.public_id();
        assert_eq!(normalize_device_id(raw).unwrap(), raw);
        assert_eq!(
            normalize_device_id(&format!("  {}  ", raw.to_ascii_uppercase())).unwrap(),
            raw
        );
        assert_eq!(normalize_device_id(&identity.display_id()).unwrap(), raw);
        assert_eq!(
            normalize_device_id(&identity.display_id().to_ascii_lowercase()).unwrap(),
            raw
        );
    }

    #[test]
    fn normalize_device_id_rejects_malformed_or_mistyped_forms() {
        let identity = Identity::ephemeral();
        assert!(normalize_device_id("").is_err());
        assert!(normalize_device_id("peer-a").is_err());
        assert!(normalize_device_id(&format!("{}-00000", identity.public_id())).is_err());
        assert!(normalize_device_id(&"0".repeat(52)).is_err());
    }
}
