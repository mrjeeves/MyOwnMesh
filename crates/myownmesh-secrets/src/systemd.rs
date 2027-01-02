//! Managed systemd credentials. User units and their desktop share the
//! per-user systemd-creds provider. A DynamicUser cannot read the host key,
//! so PID 1 delivers its unit's wrapping key in CREDENTIALS_DIRECTORY.
use super::*;
use std::process::{Command, Stdio};

fn credential(provider: &str) -> io::Result<&'static str> {
    match provider {
        "systemd-ams" => Ok("allmystuff.profile"),
        "systemd-mom" => Ok("myownmesh.profile"),
        "systemd-user" => Ok("myownmesh-user.profile"),
        _ => Err(invalid("unsupported systemd provider")),
    }
}

fn transform(
    program: &Path,
    provider: &str,
    encrypt: bool,
    input: &[u8],
) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut cmd = Command::new(program);
    cmd.arg("--no-ask-password")
        .arg(format!("--name={}", credential(provider)?));
    if provider == "systemd-user" {
        cmd.arg("--user");
    }
    if encrypt {
        cmd.args(["--with-key=host", "encrypt"]);
    } else {
        cmd.arg("decrypt");
    }
    let mut child = cmd
        .args(["-", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let sent = child.stdin.take().unwrap().write_all(input);
    let result = child.wait_with_output()?;
    let out = Zeroizing::new(result.stdout);
    sent?;
    if !result.status.success() || out.is_empty() {
        return Err(invalid("systemd-creds unavailable or locked. User credentials need systemd 256+. Keep the current profile"));
    }
    Ok(out)
}
fn creds(provider: &str, encrypt: bool, input: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    transform(
        Path::new("/usr/bin/systemd-creds"),
        provider,
        encrypt,
        input,
    )
}

// Only maintenance commands running as root need host decryption. A service
// must demonstrate manager delivery, even when called by a privileged unit.
fn host_key(provider: &str, create: bool) -> io::Result<Key> {
    let name = credential(provider)?;
    if let Some(dir) = std::env::var_os("CREDENTIALS_DIRECTORY") {
        let dir = std::path::PathBuf::from(dir);
        if !dir.is_absolute() {
            return Err(invalid("invalid systemd credential directory"));
        }
        return key_from(&Zeroizing::new(fs::read(dir.join(name))?));
    }
    if std::env::var_os("INVOCATION_ID").is_some() {
        return Err(invalid(
            "service did not receive its credential. Refresh the managed service unit",
        ));
    }
    let root = Path::new("/etc/credstore.encrypted");
    let path = root.join(name);
    if create && !path.try_exists()? {
        let key = Zeroizing::new(random::<32>()?);
        let encrypted = creds(provider, true, key.as_ref())?;
        if key_from(&creds(provider, false, &encrypted)?)? != key {
            return Err(invalid("systemd credential read-back failed"));
        }
        fs::create_dir_all(root)?;
        write_new(&path, &encrypted)?;
    }
    key_from(&creds(provider, false, &fs::read(path)?)?)
}

pub(super) fn protect(provider: &str, id: &str, key: &Key) -> io::Result<String> {
    if provider == "systemd-user" {
        return Ok(B64.encode(&creds(provider, true, key.as_ref())?));
    }
    seal(&host_key(provider, true)?, id, key.as_ref())
}

pub(super) fn unlock(provider: &str, id: &str, wrapped: &str) -> io::Result<Key> {
    if provider == "systemd-user" {
        return key_from(&creds(provider, false, &decode(wrapped)?)?);
    }
    key_from(&open(&host_key(provider, false)?, id, wrapped)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn helpers_never_accept_empty_output_or_failures() {
        for name in ["/bin/false", "/bin/true"] {
            assert!(transform(Path::new(name), "systemd-user", false, b"input").is_err());
        }
        assert!(credential("../../../etc/passwd").is_err());
    }
}
