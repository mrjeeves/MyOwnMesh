use super::*;
#[cfg(target_os = "linux")]
use std::path::PathBuf;

fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "profile key provider unavailable on this platform",
    )
}

pub(super) fn protect(provider: &str, id: &str, key: &Key) -> io::Result<String> {
    match provider {
        #[cfg(windows)]
        "windows-user" | "windows-machine" => {
            Ok(B64.encode(&dpapi(key.as_ref(), true, provider == "windows-machine")?))
        }
        #[cfg(target_os = "macos")]
        "keychain" => {
            security_framework::passwords::set_generic_password(
                "net.myownmesh.profile",
                id,
                key.as_ref(),
            )
            .map_err(|_| invalid("cannot save profile in Keychain"))?;
            Ok(String::new())
        }
        #[cfg(target_os = "linux")]
        "secret-service" => {
            use std::process::Stdio;
            let mut child = secret_tool()
                .args([
                    "store",
                    "--label=MyOwnMesh profile",
                    "application",
                    "myownmesh",
                    "profile",
                    id,
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .spawn()?;
            let result = child
                .stdin
                .take()
                .unwrap()
                .write_all(Zeroizing::new(B64.encode(key.as_ref())).as_bytes());
            let status = child.wait()?;
            result?;
            if !status.success() {
                return Err(invalid("cannot store profile in Secret Service"));
            }
            Ok(String::new())
        }
        #[cfg(target_os = "linux")]
        "systemd" => seal(&service_key()?, id, key.as_ref()),
        #[cfg(target_os = "linux")]
        "systemd-user" | "systemd-ams" | "systemd-mom" => systemd::protect(provider, id, key),
        _ => {
            let _ = (id, key);
            Err(unsupported())
        }
    }
}

pub(super) fn unlock(provider: &str, id: &str, wrapped: &str) -> io::Result<Key> {
    match provider {
        #[cfg(windows)]
        "windows-user" | "windows-machine" => key_from(&dpapi(&decode(wrapped)?, false, false)?),
        #[cfg(target_os = "macos")]
        "keychain" => key_from(&Zeroizing::new(
            security_framework::passwords::get_generic_password("net.myownmesh.profile", id)
                .map_err(|_| invalid("cannot access Keychain profile"))?,
        )),
        #[cfg(target_os = "linux")]
        "secret-service" => {
            let result = secret_tool()
                .args(["lookup", "application", "myownmesh", "profile", id])
                .output()?;
            let raw = Zeroizing::new(result.stdout);
            if !result.status.success() {
                return Err(invalid("Secret Service profile unavailable"));
            }
            let value =
                std::str::from_utf8(&raw).map_err(|_| invalid("invalid Secret Service key"))?;
            key_from(&Zeroizing::new(decode(value.trim_end())?))
        }
        #[cfg(target_os = "linux")]
        "systemd" => key_from(&open(&service_key()?, id, wrapped)?),
        #[cfg(target_os = "linux")]
        "systemd-user" | "systemd-ams" | "systemd-mom" => systemd::unlock(provider, id, wrapped),
        _ => {
            let _ = (id, wrapped);
            Err(unsupported())
        }
    }
}

#[cfg(target_os = "linux")]
fn secret_tool() -> std::process::Command {
    // No shell, PATH lookup, command-line password or automatic provider switch.
    std::process::Command::new("/usr/bin/secret-tool")
}
#[cfg(target_os = "linux")]
fn service_key() -> io::Result<Key> {
    let dir = std::env::var_os("CREDENTIALS_DIRECTORY")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or_else(|| invalid("systemd credential directory unavailable"))?;
    key_from(&Zeroizing::new(fs::read(dir.join("myownmesh.key"))?))
}

#[cfg(windows)]
fn dpapi(bytes: &[u8], encrypt: bool, machine: bool) -> io::Result<Zeroizing<Vec<u8>>> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::{Foundation::LocalFree, Security::Cryptography::*};
    use zeroize::Zeroize;
    let input = CRYPT_INTEGER_BLOB {
        cbData: bytes
            .len()
            .try_into()
            .map_err(|_| invalid("invalid DPAPI input"))?,
        pbData: bytes.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: both blobs live for the call. Windows allocates the output with
    // LocalAlloc on success. Copy, scrub and free it exactly once.
    unsafe {
        let ok = if encrypt {
            let flags = CRYPTPROTECT_UI_FORBIDDEN
                | if machine {
                    CRYPTPROTECT_LOCAL_MACHINE
                } else {
                    0
                };
            CryptProtectData(&input, null(), null(), null(), null(), flags, &mut output)
        } else {
            CryptUnprotectData(
                &input,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if output.pbData.is_null() {
            return Err(invalid("empty DPAPI output"));
        }
        let data = std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
        let result = Zeroizing::new(data.to_vec());
        data.zeroize();
        LocalFree(output.pbData.cast());
        Ok(result)
    }
}
