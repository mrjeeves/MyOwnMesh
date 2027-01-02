//! Offline enrollment for service-owned profiles. An installer proving it can
//! decrypt a candidate says nothing about the account the supervisor will use.
//! Let each real service try it on its next start, without switching live data.
use super::*;
use ring::hmac;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::path::PathBuf;

const PENDING: &str = "profile-key.pending";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Service {
    AllMyStuff,
    MyOwnMesh,
}

impl Service {
    fn name(self) -> &'static str {
        match self {
            Self::AllMyStuff => "allmystuff",
            Self::MyOwnMesh => "myownmesh",
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub(super) struct Plan {
    pub(super) provider: String,
    services: Vec<Service>,
    system: bool,
}

fn policy(os: &str, system: bool, service: Service) -> io::Result<&'static str> {
    match (os, system, service) {
        ("windows", _, _) => Ok("windows-machine"),
        ("linux", false, _) => Ok("systemd-user"),
        ("linux", true, Service::AllMyStuff) => Ok("systemd-ams"),
        ("linux", true, Service::MyOwnMesh) => Ok("systemd-mom"),
        // A login Keychain may prompt after a binary update. Never make an
        // existing unattended service depend on interactive approval.
        _ => Err(invalid(
            "no unattended provider for this service. Keep portable storage",
        )),
    }
}

fn compatible(expected: &str, provider: &str) -> bool {
    expected == provider || (expected.starts_with("systemd-") && provider == "systemd")
}

fn choose(os: &str, requested: &str, services: &[Service], system: bool) -> io::Result<String> {
    let Some(&first) = services.first() else {
        if requested != "auto" {
            if requested.starts_with("systemd-") && requested != "systemd-user" {
                return Err(invalid("managed credentials require an installed service"));
            }
            return Ok(requested.into());
        }
        return match os {
            "windows" => Ok("windows-user".into()),
            "macos" => Ok("keychain".into()),
            "linux" if std::env::var_os("CREDENTIALS_DIRECTORY").is_some() => Ok("systemd".into()),
            "linux" if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some() => {
                Ok("secret-service".into())
            }
            _ => Err(invalid(
                "no local automatic provider. Keep portable storage or supply a systemd credential",
            )),
        };
    };
    let provider = policy(os, system, first)?;
    if requested == "auto" {
        return Ok(provider.into());
    }
    if compatible(provider, requested) {
        return Ok(requested.into());
    }
    Err(invalid(
        "this provider cannot unlock the installed service unattended. Use --backend auto",
    ))
}

impl Plan {
    pub(super) fn resolve(dir: &Path, requested: &str) -> io::Result<Self> {
        let (services, system) = installed(dir)?;
        let provider = choose(std::env::consts::OS, requested, &services, system)?;
        Ok(Self {
            provider,
            services,
            system,
        })
    }
}

pub fn selected_provider(dir: &Path, requested: &str) -> io::Result<String> {
    Ok(Plan::resolve(dir, requested)?.provider)
}

#[cfg(target_os = "linux")]
pub(super) fn managed_directory(dir: &Path) -> bool {
    let root = if dir.ends_with(".secrets") {
        dir.parent().unwrap_or(dir)
    } else {
        dir
    };
    [
        "/var/lib/myownmesh",
        "/var/lib/allmystuff",
        "/var/lib/private/myownmesh",
        "/var/lib/private/allmystuff",
    ]
    .iter()
    .any(|path| root == Path::new(path))
}

#[cfg(target_os = "linux")]
pub(super) fn inherit_owner(file: &fs::File, dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::{fchown, MetadataExt};
    // Maintenance runs outside the DynamicUser namespace. The directory's
    // on-disk owner also works with id-mapped systemd state directories.
    if file.metadata()?.uid() == 0 {
        let owner = fs::metadata(dir)?;
        if owner.uid() != 0 {
            fchown(file, Some(owner.uid()), Some(owner.gid()))?;
        }
    }
    Ok(())
}

/// Use the profile store's owner-preserving, atomic writer during offline
/// migration of identity, custody and configuration under a system unit.
#[cfg(target_os = "linux")]
pub fn write_managed_record(path: &Path, bytes: &[u8]) -> Option<io::Result<()>> {
    let dir = path.parent().filter(|dir| managed_directory(dir))?;
    let name = path.file_name()?.to_str()?;
    match name {
        "identity.json" | "custody.json" | "config.json" => Some(replace(dir, name, bytes)),
        _ => None,
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn installed(dir: &Path) -> io::Result<(Vec<Service>, bool)> {
    let profile = dir
        .parent()
        .ok_or_else(|| invalid("invalid profile path"))?;
    let mut services = Vec::new();
    for svc in [Service::AllMyStuff, Service::MyOwnMesh] {
        let name = svc.name();
        let unit = format!("{name}.service");
        let label = format!("com.{name}.daemon.plist");
        let system_path = if cfg!(target_os = "macos") {
            PathBuf::from("/Library/Application Support").join(match svc {
                Service::AllMyStuff => "AllMyStuff",
                Service::MyOwnMesh => "MyOwnMesh",
            })
        } else {
            PathBuf::from("/var/lib").join(name)
        };
        if profile == system_path
            || (profile.exists()
                && system_path.exists()
                && profile.canonicalize()? == system_path.canonicalize()?)
        {
            return Ok((vec![svc], true));
        }
        if let Some(home) = dirs::home_dir() {
            let path = if cfg!(target_os = "macos") {
                home.join("Library/LaunchAgents").join(label)
            } else {
                home.join(".config/systemd/user").join(unit)
            };
            if path.try_exists()? {
                let contents = fs::read_to_string(path)?;
                if profile == home.join(".myownmesh")
                    || contents.contains(profile.to_string_lossy().as_ref())
                {
                    services.push(svc);
                }
            }
        }
    }
    Ok((services, false))
}

#[cfg(any(windows, test))]
fn windows_home(command: &str) -> Option<std::path::PathBuf> {
    let (_, rest) = command.split_once(" --state-home ")?;
    let rest = rest.trim_matches(char::from(0)).trim_start();
    let home = if let Some(quoted) = rest.strip_prefix('"') {
        quoted.split_once('"')?.0
    } else {
        rest.split_whitespace().next()?
    };
    if home.is_empty() {
        return None;
    }
    Some(home.into())
}

#[cfg(any(windows, test))]
fn windows_profile(command: &str, enrolling: bool) -> io::Result<Option<std::path::PathBuf>> {
    match windows_home(command) {
        Some(path) => Ok(Some(path)),
        // A legacy installation has no managed profile to preflight. Leave
        // its original restart path intact, but never guess during enrollment.
        None if !enrolling && !command.contains("--state-home") => Ok(None),
        None => Err(invalid(
            "refresh the legacy Windows service before changing profile credentials",
        )),
    }
}

#[cfg(windows)]
pub fn registered_windows_home() -> io::Result<Option<std::path::PathBuf>> {
    read_windows_home(false)
}

#[cfg(windows)]
fn read_windows_home(enrolling: bool) -> io::Result<Option<std::path::PathBuf>> {
    use windows_sys::{
        core::w,
        Win32::{Foundation::*, System::Registry::*},
    };
    let mut command = vec![0u16; 32768];
    let mut bytes = (command.len() * 2) as u32;
    // SAFETY: static NUL-terminated names, writable UTF-16 buffer sized in bytes.
    let result = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!("SYSTEM\\CurrentControlSet\\Services\\AllMyStuff"),
            w!("ImagePath"),
            RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND,
            std::ptr::null_mut(),
            command.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if result == ERROR_FILE_NOT_FOUND || result == ERROR_PATH_NOT_FOUND {
        return Ok(None);
    }
    if result != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    let args = String::from_utf16_lossy(&command[..bytes as usize / 2]);
    windows_profile(&args, enrolling)
}

#[cfg(windows)]
fn installed(dir: &Path) -> io::Result<(Vec<Service>, bool)> {
    let Some(profile) = dir.parent() else {
        return Ok((vec![], false));
    };
    let Some(home) = read_windows_home(true)? else {
        return Ok((vec![], false));
    };
    let active = home.join(".myownmesh");
    let normalized = |p: &Path| p.to_string_lossy().replace('/', "\\").to_lowercase();
    let applies = normalized(profile) == normalized(&active)
        || (active.try_exists()?
            && profile.try_exists()?
            && profile.canonicalize()? == active.canonicalize()?);
    Ok((
        if applies {
            vec![Service::AllMyStuff]
        } else {
            vec![]
        },
        true,
    ))
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn installed(_: &Path) -> io::Result<(Vec<Service>, bool)> {
    Ok((vec![], false))
}

/// Refuse a service-incompatible profile before replacing a working unit,
/// copying a binary over it, stopping it, or trying to change its identity.
pub fn check_install(dir: &Path, service: Service, system: bool) -> io::Result<()> {
    if pending(dir)? {
        return Err(invalid(
            "finish or cancel the pending profile check before installing a service",
        ));
    }
    check_restart(dir, service, system)
}

/// Validate the active binding before stopping an existing service. Pending
/// candidates do not replace the current provider during a trial start.
pub fn check_restart(dir: &Path, service: Service, system: bool) -> io::Result<()> {
    let Some(header) = Header::load(dir)? else {
        return Store::load(dir).map(drop);
    };
    if !compatible(
        policy(std::env::consts::OS, system, service)?,
        &header.provider,
    ) {
        return Err(invalid("installed service would lose profile access. Rebind with a compatible recovery key first"));
    }
    header.unlock().map(drop)
}

#[derive(Serialize, Deserialize)]
struct Pending {
    plan: Plan,
    header: Header,
    // Bind all receipts to this exact attempt and to the existing header.
    nonce: String,
    previous: Option<String>,
    device: String,
    challenge: String,
}

fn device(dir: &Path) -> io::Result<String> {
    #[derive(Deserialize)]
    struct Public {
        public_key: String,
    }
    let anchor: Public =
        serde_json::from_slice(&Zeroizing::new(fs::read(dir.join("identity.json"))?))?;
    if anchor.public_key.is_empty() {
        return Err(invalid("missing device ID"));
    }
    Ok(anchor.public_key)
}

fn previous(dir: &Path) -> io::Result<Option<String>> {
    match fs::read(dir.join(HEADER)) {
        Ok(bytes) => Ok(Some(
            B64.encode(digest::digest(&digest::SHA256, &bytes).as_ref()),
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}
pub fn pending(dir: &Path) -> io::Result<bool> {
    dir.join(PENDING).try_exists()
}

pub(super) fn ensure_idle(dir: &Path) -> io::Result<()> {
    if pending(dir)? {
        return Err(invalid(
            "profile protection already staged. Finish or cancel it first",
        ));
    }
    Ok(())
}

pub(super) fn stage_or_commit(
    dir: &Path,
    plan: &Plan,
    header: &Header,
    key: &Key,
) -> io::Result<()> {
    if plan.services.is_empty() {
        return replace(dir, HEADER, &serde_json::to_vec(header)?);
    }
    let nonce = B64.encode(&random::<24>()?);
    let challenge = seal(key, "profile service check v1", nonce.as_bytes())?;
    let staged = Pending {
        plan: plan.clone(),
        header: header.clone(),
        nonce,
        previous: previous(dir)?,
        device: device(dir)?,
        challenge,
    };
    replace(dir, PENDING, &serde_json::to_vec(&staged)?)
}

fn read_pending(dir: &Path) -> io::Result<(Pending, Vec<u8>)> {
    let bytes = fs::read(dir.join(PENDING))?;
    let request: Pending = serde_json::from_slice(&bytes)?;
    if request.header.version != 1
        || request.header.provider != request.plan.provider
        || request.plan.services.is_empty()
        || request.previous != previous(dir)?
        || request.device != device(dir)?
    {
        return Err(invalid(
            "stale or invalid profile check. Cancel and stage again",
        ));
    }
    Ok((request, bytes))
}

fn unlock_candidate(request: &Pending) -> io::Result<Key> {
    let key = request.header.unlock()?;
    if *open(&key, "profile service check v1", &request.challenge)? != request.nonce.as_bytes() {
        return Err(invalid("invalid service challenge"));
    }
    Ok(key)
}

fn receipt(service: Service) -> String {
    format!("profile-key.{}.checked", service.name())
}
fn receipt_key(key: &Key, service: Service) -> hmac::Key {
    let root = hmac::Key::new(hmac::HMAC_SHA256, key.as_ref());
    let tag = hmac::sign(
        &root,
        format!("MoM service check v1/{}", service.name()).as_bytes(),
    );
    hmac::Key::new(hmac::HMAC_SHA256, tag.as_ref())
}

fn check_request(dir: &Path, service: Service) -> io::Result<(Key, Vec<u8>)> {
    let (request, bytes) = read_pending(dir)?;
    if !request.plan.services.contains(&service)
        || !compatible(
            policy(std::env::consts::OS, request.plan.system, service)?,
            &request.plan.provider,
        )
    {
        return Err(invalid("service does not match this profile check"));
    }
    Ok((unlock_candidate(&request)?, bytes))
}

/// A short-lived verification handle. Never hold the profile lock while
/// launching the paired executable or waiting for its answer.
pub struct Trial {
    dir: std::path::PathBuf,
    service: Service,
    key: Key,
    request: Vec<u8>,
    lease: Lease,
}

/// Keep the shared enrollment lease for the lifetime of the service that
/// checked this candidate. Normal starts without a trial create no files.
pub struct Lease {
    _guard: fs::File,
}
fn lease(dir: &Path, exclusive: bool) -> io::Result<Lease> {
    let guard = lock_file(&dir.join("profile-trial.lock"))?;
    if exclusive {
        fs2::FileExt::try_lock_exclusive(&guard)
            .map_err(|_| invalid("stop the service before finishing profile protection"))?;
    } else {
        fs2::FileExt::try_lock_shared(&guard)?;
    }
    Ok(Lease { _guard: guard })
}

impl Trial {
    pub fn begin(dir: &Path, service: Service) -> io::Result<Option<Self>> {
        if !pending(dir)? {
            return Ok(None);
        }
        verify_context(service)?;
        Self::in_context(dir, service).map(Some)
    }

    fn in_context(dir: &Path, service: Service) -> io::Result<Self> {
        let lease = lease(dir, false)?;
        let (key, request) = check_request(dir, service)?;
        Ok(Self {
            dir: dir.to_owned(),
            service,
            key,
            request,
            lease,
        })
    }

    /// No key material leaves a process. Both readers must have unsealed
    /// the same challenge under the service account before confirming.
    pub fn confirmation(&self) -> String {
        let tag = hmac::sign(&receipt_key(&self.key, self.service), &self.request);
        format!("profile-verified-v1 {}", B64.encode(tag.as_ref()))
    }

    pub fn complete(self, paired: Option<&str>) -> io::Result<Lease> {
        if self.service == Service::AllMyStuff && paired != Some(self.confirmation().as_str()) {
            return Err(invalid("paired daemon could not verify this profile"));
        }
        let _guard = lock(&self.dir)?;
        if fs::read(self.dir.join(PENDING))? != self.request {
            return Err(invalid("service candidate changed during verification"));
        }
        let tag = hmac::sign(&receipt_key(&self.key, self.service), &self.request);
        replace(&self.dir, &receipt(self.service), tag.as_ref())?;
        Ok(self.lease)
    }
}

#[cfg(windows)]
fn verify_context(_: Service) -> io::Result<()> {
    use windows_sys::Win32::{Foundation::CloseHandle, Security::*, System::Threading::*};
    // SAFETY: aligned storage is large enough for TOKEN_USER plus a SID.
    // The token remains open and the backing storage lives through the SID check.
    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = [0usize; 64];
        let mut size = 0;
        let ok = GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            std::mem::size_of_val(&buf) as u32,
            &mut size,
        );
        CloseHandle(token);
        if ok == 0
            || IsWellKnownSid(
                (*(buf.as_ptr().cast::<TOKEN_USER>())).User.Sid,
                WinLocalSystemSid,
            ) == 0
        {
            return Err(invalid(
                "only the LocalSystem service can confirm profile access",
            ));
        }
    }
    Ok(())
}
#[cfg(target_os = "linux")]
fn verify_context(service: Service) -> io::Result<()> {
    verify_unit(service.name())
}
#[cfg(target_os = "linux")]
fn verify_unit(name: &str) -> io::Result<()> {
    let group = fs::read_to_string("/proc/self/cgroup")?;
    let unit = format!("{name}.service");
    if !group
        .lines()
        .any(|line| line.split('/').any(|part| part == unit))
    {
        return Err(invalid(
            "start the installed systemd service to confirm profile access",
        ));
    }
    Ok(())
}
#[cfg(not(any(windows, target_os = "linux")))]
fn verify_context(_: Service) -> io::Result<()> {
    Err(invalid("unattended credential verification unavailable"))
}

fn cleanup(dir: &Path) -> io::Result<()> {
    for name in [
        PENDING.to_owned(),
        receipt(Service::AllMyStuff),
        receipt(Service::MyOwnMesh),
    ] {
        if let Err(e) = fs::remove_file(dir.join(name)) {
            if e.kind() != io::ErrorKind::NotFound {
                return Err(e);
            }
        }
    }
    Ok(())
}
pub fn cancel(dir: &Path) -> io::Result<()> {
    let _guard = lock(dir)?;
    cleanup(dir)
}

/// Called offline by the profile owner. A receipt is a readiness check,
/// never an authorization boundary against processes with profile-key access.
pub fn finish(dir: &Path) -> io::Result<()> {
    let _guard = lock(dir)?;
    if !pending(dir)? {
        return Ok(());
    }
    let _lease = lease(dir, true)?;
    let (request, bytes) = read_pending(dir)?;
    let plan = Plan::resolve(dir, &request.header.provider)?;
    commit(dir, request, &bytes, &plan)
}
pub fn verified(dir: &Path) -> io::Result<bool> {
    if !pending(dir)? {
        return Ok(false);
    }
    let (request, bytes) = read_pending(dir)?;
    let plan = Plan::resolve(dir, &request.header.provider)?;
    verify_receipts(dir, &request, &bytes, &plan).map(|_| true)
}

fn commit(dir: &Path, request: Pending, bytes: &[u8], plan: &Plan) -> io::Result<()> {
    verify_receipts(dir, &request, bytes, plan)?;
    replace(dir, HEADER, &serde_json::to_vec(&request.header)?)?;
    cleanup(dir)
}

fn verify_receipts(dir: &Path, request: &Pending, bytes: &[u8], plan: &Plan) -> io::Result<()> {
    if request.plan != *plan {
        return Err(invalid(
            "service configuration changed. Cancel and stage again",
        ));
    }
    let key = unlock_candidate(request)?;
    for &service in &plan.services {
        let proof = fs::read(dir.join(receipt(service)))
            .map_err(|_| invalid("waiting for a verified service start"))?;
        hmac::verify(&receipt_key(&key, service), bytes, &proof)
            .map_err(|_| invalid("stale or invalid service verification"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
