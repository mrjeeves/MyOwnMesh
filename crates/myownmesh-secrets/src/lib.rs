//! Shared profile protection for MoM and clients which run under the same
//! service identity. No key is acquired from a network, process argument or log.
mod platform;
pub mod service;
#[cfg(target_os = "linux")]
mod systemd;
#[cfg(test)]
mod tests;

use data_encoding::BASE64URL_NOPAD as B64;
use ring::{
    aead, digest, pbkdf2,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{self, Write},
    num::NonZeroU32,
    path::Path,
};
use zeroize::Zeroizing;

const PREFIX: &str = "mom:protected:1:";
const HEADER: &str = "profile-key.json";
type Key = Zeroizing<[u8; 32]>;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut data = [0; N];
    SystemRandom::new()
        .fill(&mut data)
        .map_err(|_| io::Error::other("OS randomness unavailable"))?;
    Ok(data)
}
fn decode(s: &str) -> io::Result<Vec<u8>> {
    B64.decode(s.as_bytes())
        .map_err(|_| invalid("invalid protected data encoding"))
}
fn key_from(data: &[u8]) -> io::Result<Key> {
    Ok(Zeroizing::new(
        data.try_into()
            .map_err(|_| invalid("expected a 32-byte profile key"))?,
    ))
}
fn fingerprint(key: &Key) -> String {
    B64.encode(digest::digest(&digest::SHA256, key.as_ref()).as_ref())
}
fn cipher(key: &Key) -> io::Result<aead::LessSafeKey> {
    aead::UnboundKey::new(&aead::AES_256_GCM, key.as_ref())
        .map(aead::LessSafeKey::new)
        .map_err(|_| invalid("invalid profile key"))
}
fn seal(key: &Key, purpose: &str, clear: &[u8]) -> io::Result<String> {
    let nonce = random::<12>()?;
    let mut bytes = Zeroizing::new(clear.to_vec());
    cipher(key)?
        .seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(purpose.as_bytes()),
            &mut *bytes,
        )
        .map_err(|_| invalid("cannot protect data"))?;
    Ok(format!(
        "{PREFIX}{}",
        B64.encode(&[nonce.as_slice(), bytes.as_slice()].concat())
    ))
}
fn open(key: &Key, purpose: &str, record: &str) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut data = Zeroizing::new(decode(
        record
            .strip_prefix(PREFIX)
            .ok_or_else(|| invalid("unknown protected record"))?,
    )?);
    let (nonce, body) = data
        .split_at_mut_checked(12)
        .ok_or_else(|| invalid("truncated protected data"))?;
    let clear = cipher(key)?
        .open_in_place(
            aead::Nonce::try_assume_unique_for_key(nonce).map_err(|_| invalid("invalid nonce"))?,
            aead::Aad::from(purpose.as_bytes()),
            body,
        )
        .map_err(|_| invalid("protected data authentication failed"))?;
    Ok(Zeroizing::new(clear.to_vec()))
}

/// One profile data key, protected by an OS provider. Only ciphertext and
/// the public key identifier are written beside the profile.
#[derive(Clone, Serialize, Deserialize)]
struct Header {
    version: u8,
    provider: String,
    id: String,
    wrapped: String,
}
impl Header {
    fn load(dir: &Path) -> io::Result<Option<Self>> {
        let data = match fs::read(dir.join(HEADER)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            result => result?,
        };
        let header: Self = serde_json::from_slice(&data)?;
        if header.version != 1 || decode(&header.id)?.len() != 32 {
            return Err(invalid("unsupported profile key"));
        }
        Ok(Some(header))
    }
    fn unlock(&self) -> io::Result<Key> {
        let key = platform::unlock(&self.provider, &self.id, &self.wrapped)?;
        if self.id != fingerprint(&key) {
            return Err(invalid("wrong profile key"));
        }
        Ok(key)
    }
}

#[derive(Serialize, Deserialize)]
struct Backup {
    version: u8,
    id: String,
    salt: String,
    wrapped: String,
}
fn pass_key(pass: &[u8], salt: &[u8]) -> io::Result<Key> {
    if pass.len() < 16 || salt.len() != 16 {
        return Err(invalid(
            "use at least 16 bytes for the recovery passphrase and a valid recovery file",
        ));
    }
    let mut key = Zeroizing::new([0; 32]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(600_000).unwrap(),
        salt,
        pass,
        key.as_mut(),
    );
    Ok(key)
}
impl Backup {
    fn create(key: &Key, pass: &[u8]) -> io::Result<Self> {
        let salt = random::<16>()?;
        Ok(Self {
            version: 1,
            id: fingerprint(key),
            salt: B64.encode(&salt),
            wrapped: seal(&pass_key(pass, &salt)?, "MoM recovery v1", key.as_ref())?,
        })
    }
    fn recover(&self, pass: &[u8]) -> io::Result<Key> {
        if self.version != 1 {
            return Err(invalid("unsupported recovery file"));
        }
        let key = key_from(&open(
            &pass_key(pass, &decode(&self.salt)?)?,
            "MoM recovery v1",
            &self.wrapped,
        )?)?;
        if fingerprint(&key) != self.id {
            return Err(invalid("wrong recovery key"));
        }
        Ok(key)
    }
}

fn new_file(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.write(true).create_new(true).open(path)
}

// Only a newly created profile file may inherit the systemd service owner.
// Never change ownership of an existing path, backup or host credential.
fn profile_file(path: &Path) -> io::Result<fs::File> {
    let file = new_file(path)?;
    #[cfg(target_os = "linux")]
    if let Some(dir) = path.parent().filter(|dir| service::managed_directory(dir)) {
        service::inherit_owner(&file, dir)?;
    }
    Ok(file)
}

fn lock_file(path: &Path) -> io::Result<fs::File> {
    match profile_file(path) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            fs::OpenOptions::new().write(true).open(path)
        }
        other => other,
    }
}

fn write_new(path: &Path, data: &[u8]) -> io::Result<()> {
    write_and_sync(new_file(path)?, path, data)
}
fn write_and_sync(mut f: fs::File, _path: &Path, data: &[u8]) -> io::Result<()> {
    f.write_all(data)?;
    f.sync_all()?;
    #[cfg(unix)]
    fs::File::open(
        _path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )?
    .sync_all()?;
    Ok(())
}

/// Serialize first use and migration across CLI and daemon processes.
pub fn lock(dir: &Path) -> io::Result<fs::File> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(dir)?;
    let guard = lock_file(&dir.join("profile.lock"))?;
    fs2::FileExt::lock_exclusive(&guard)?;
    Ok(guard)
}

pub struct Store {
    key: Option<Key>,
    provider: String,
}
impl Store {
    /// Absent headers mean the previous portable format. An inaccessible
    /// provider or malformed header is always an error, even on first boot.
    pub fn load(dir: &Path) -> io::Result<Self> {
        match Header::load(dir)? {
            Some(header) => Ok(Self {
                key: Some(header.unlock()?),
                provider: header.provider,
            }),
            None => {
                // A copied profile without its key must never start saving
                // fresh plaintext over a previously protected profile.
                let anchor = dir.join("identity.json");
                if anchor.try_exists()? {
                    let raw = Zeroizing::new(fs::read(anchor)?);
                    #[derive(Deserialize)]
                    struct Version {
                        version: u32,
                    }
                    if serde_json::from_slice::<Version>(&raw)?.version >= 2 {
                        return Err(invalid("missing profile key. Restore the original header"));
                    }
                }
                Ok(Self {
                    key: None,
                    provider: "portable".into(),
                })
            }
        }
    }
    pub fn provider(&self) -> &str {
        &self.provider
    }
    pub fn protected(&self) -> bool {
        self.key.is_some()
    }
    pub fn is_record(bytes: &[u8]) -> bool {
        bytes.starts_with(b"mom:protected:")
    }
    pub fn encode(&self, purpose: &str, bytes: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
        match &self.key {
            Some(key) => Ok(Zeroizing::new(seal(key, purpose, bytes)?.into_bytes())),
            None => Ok(Zeroizing::new(bytes.to_vec())),
        }
    }
    pub fn decode(&self, purpose: &str, bytes: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
        if !Self::is_record(bytes) {
            return Ok(Zeroizing::new(bytes.to_vec()));
        }
        let key = self.key.as_ref().ok_or_else(|| {
            invalid("protected record has no profile key. Restore the profile header")
        })?;
        open(
            key,
            purpose,
            std::str::from_utf8(bytes).map_err(|_| invalid("invalid protected record"))?,
        )
    }

    /// Create the encrypted recovery key *before* activation. An interrupted
    /// run can leave an unused recovery file but cannot orphan any records.
    pub fn provision(dir: &Path, provider: &str, backup: &Path, pass: &[u8]) -> io::Result<()> {
        let _guard = lock(dir)?;
        let plan = service::Plan::resolve(dir, provider)?;
        service::ensure_idle(dir)?;
        if Header::load(dir)?.is_some() {
            return Err(invalid("profile already protected"));
        }
        let key = Zeroizing::new(random()?);
        let recovery = Backup::create(&key, pass)?;
        write_new(backup, &serde_json::to_vec(&recovery)?)?;
        let checked: Backup = serde_json::from_slice(&fs::read(backup)?)?;
        if checked.recover(pass)? != key {
            return Err(invalid("recovery check failed"));
        }
        activate(dir, &plan, &key)
    }
    /// Re-bind a copied profile to a new provider. Never replace a different
    /// profile or generate a new device identity.
    pub fn recover(dir: &Path, provider: &str, backup: &Path, pass: &[u8]) -> io::Result<()> {
        let _guard = lock(dir)?;
        let plan = service::Plan::resolve(dir, provider)?;
        service::ensure_idle(dir)?;
        let recovery: Backup = serde_json::from_slice(&fs::read(backup)?)?;
        let current = Header::load(dir)?.ok_or_else(|| {
            invalid("copy the original profile including its header before restoring")
        })?;
        if current.id != recovery.id {
            return Err(invalid("recovery file belongs to a different profile"));
        }
        let key = recovery.recover(pass)?;
        activate(dir, &plan, &key)
    }
}

fn activate(dir: &Path, plan: &service::Plan, key: &Key) -> io::Result<()> {
    let provider = plan.provider.as_str();
    let id = fingerprint(key);
    let wrapped = platform::protect(provider, &id, key)?;
    let header = Header {
        version: 1,
        provider: provider.into(),
        id,
        wrapped,
    };
    if header.unlock()? != *key {
        return Err(invalid("profile read-back failed"));
    }
    service::stage_or_commit(dir, plan, &header, key)
}

fn replace(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    let tmp = dir.join(format!("profile-{}.tmp", B64.encode(&random::<12>()?)));
    write_and_sync(profile_file(&tmp)?, &tmp, bytes)?;
    fs::rename(tmp, dir.join(name))?;
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}
