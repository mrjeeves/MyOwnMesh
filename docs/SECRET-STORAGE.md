# Protect an existing profile

`myownmesh identity storage` shows the active provider. Portable profiles
keep their current format until you explicitly enroll. Choose the account
that actually starts the daemon. Every local client that reads these files
must be able to use the same provider, including at boot.

| Provider | Suitable for | Required locally |
| --- | --- | --- |
| `windows-user` | A single Windows login | The same account and its loaded DPAPI profile |
| `windows-machine` | A Windows service and a local desktop sharing a profile | **Restrict the profile ACL** to trusted accounts. Anyone on that PC who can read the files can use machine DPAPI. |
| `keychain` | A signed-in Mac | The login Keychain, unlocked and accessible to every client |
| `secret-service` | An unlocked Linux desktop | Secret Service, a session bus and `/usr/bin/secret-tool` |
| `systemd` | A Linux service before login | The same 32 random bytes delivered as `myownmesh.key` in each unit's `CREDENTIALS_DIRECTORY`, including the maintenance process |

For systemd, use `LoadCredentialEncrypted=myownmesh.key:/path/to/encrypted-credential`
with a credential provisioned for this host. The decrypted value is exactly
32 binary bytes, without a newline. Keep it outside the profile. If a desktop
keyring needs a login or a prompt, it is unsuitable for unattended service
startup. Embedded systems without a supported provider can keep portable
storage and restrictive file permissions.

## Enroll offline

1. Upgrade all programs opening this profile and record `myownmesh identity show`.
   Stop the daemon and clients. Check `MYOWNMESH_HOME` and back up the whole
   directory privately. Older programs can still connect as peers, but cannot
   read a converted profile on disk.
2. Run the following under the intended account. Replace the provider and
   backup path for your host. Use a fresh path outside the profile.

   ```sh
   myownmesh identity protect --backend windows-user --recovery-file /backup/device.recovery
   ```

   Enter a long unique passphrase twice at the prompt. Store it separately.
   The command verifies the recovery file and OS key before switching providers.
   If it stops after activation, resolve the error and run
   `myownmesh identity finish-protection` with the same provider available.
3. Check the device ID again and restart the services. Verify startup under
   the actual boot account. Allow supporting clients to finish their own
   migrations. Inspect their logs for any failures before copying the profile.
4. Stop the clients and daemon again for a consistent backup. Include hidden
   files and **all of `.secrets`**, especially `profile-key.json`. Keep the
   protected directory, recovery file and passphrase separately. Retire old
   plaintext copies securely after verifying the new backup.

## Recover or change hosts

Restore the whole protected directory while services are stopped. Provision
the target provider first. Run the command under its account.

```sh
myownmesh identity recover --backend systemd --recovery-file /backup/device.recovery
myownmesh identity show
```

Verify the ID before starting the replacement. Keep the old device offline.
The recovery file unlocks the profile key only. It cannot recreate a lost
identity, header, membership history or archive. If the provider is locked,
restore access or use recovery. Never delete the profile to clear an error.
Rolling back to an older binary requires a compatible backup. Keep in mind
that restoring an old snapshot can roll back revocations or spent codes.

## Scope

The device signing seed, custody enrollments and configured TURN passwords
are sealed locally with a random AES-256-GCM profile key. Record contexts
separate uses of the same key. The recovery file wraps that key with a
passphrase and a random salt using PBKDF2-HMAC-SHA256 (600,000 rounds) and
AES-GCM. Startup uses the local provider without the recovery passphrase,
a connection to a Venue or an online account.

Public identifiers, device labels, usernames, server addresses and topology
remain readable. Use `config edit` to re-seal changed passwords on successful
save. Direct file edits and editor backups can leave plaintext. Changing a
TURN username, network or URL list requires reentering its password.

The daemon still handles signing material in memory. An authorized process
or a compromised account can use unlocked secrets. Protect the entire
directory against modification, deletion and rollback. This feature does
not change peer authentication, permissions, membership lifetime or TURN
transport.
