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

## Always On and background services

The default `--backend auto` checks the managed MyOwnMesh and AllMyStuff
installations for the selected profile. Windows Always On uses machine DPAPI
so LocalSystem can start before sign-in. A Linux user unit uses
`systemd-creds --user` (systemd 256+). A system unit uses its own encrypted
host credential in `/etc/credstore.encrypted`. Its managed unit asks PID 1
for that credential using `LoadCredentialEncrypted=`. Missing optional
credentials leave portable installs unchanged. Upgrade the installed unit
and the paired binaries before starting a trial.

For a Linux system installation, use the managed state directory
(`/var/lib/allmystuff` or `/var/lib/myownmesh`) as `MYOWNMESH_HOME` for
each maintenance command. Keep the recovery file outside that directory.
The service manager delivers its credential on startup. Offline maintenance
preserves the service's ownership of private profile files.

For a manually managed systemd credential, choose `--backend systemd` and
provide `myownmesh.key` to every reader, including the offline maintenance
command. The decrypted value must be exactly 32 binary bytes. For example a
system administrator can use `LoadCredentialEncrypted=myownmesh.key:/path/to/credential`.
For unsupported hosts, older user managers and macOS services that could
require a login Keychain prompt, retain portable storage. A per-user Mac
LaunchAgent still requires sign-in. No existing install is auto-enrolled.
Custom service wrappers outside the managed installers require explicit
operator verification of the boot account and environment.

## Enroll offline

1. Upgrade all programs opening this profile and record `myownmesh identity show`.
   Stop the daemon and clients. Check `MYOWNMESH_HOME` and back up the whole
   directory privately. Older programs can still connect as peers, but cannot
   read a converted profile on disk.
2. Run the following under the intended account. Replace the backup path for your host. Use a fresh path outside the profile.

   ```sh
   myownmesh identity protect --backend auto --recovery-file /backup/device.recovery
   ```

   Enter a long unique passphrase twice at the prompt. Store it separately.
   The command verifies the backup and local key. With an installed service
   it stages an encrypted candidate and keeps the current binding active.
3. For pending verification start the installed service normally. When both
   services share a profile, start each in turn. AMS verifies its paired MoM
   executable with the service account. Check `myownmesh identity storage`,
   stop the services and run `myownmesh identity finish-protection`. The
   service holds a lock until it exits. A missing response, changed device,
   old daemon or a different service configuration prevents the switch.
   To abandon a trial run `myownmesh identity cancel-protection`. It leaves
   the active key and recovery file untouched. Retry with a new backup path.
4. If conversion stopped after activation, resolve the reported problem and
   repeat `identity finish-protection`. Check the device ID and restart the
   services. Check the client logs for any migration failures. Verify remote
   access from another authorized device after a cold boot and sign-out.
5. Stop all profile users before taking a consistent backup. Include hidden
   files and **all of `.secrets`**, especially `profile-key.json`. Keep the
   protected directory, recovery file and passphrase separately. Retire old
   plaintext copies securely after verifying the new backup.

## Recover or change hosts

Restore the whole protected directory while services are stopped. Provision
the target provider first. Run the command under its account.

```sh
myownmesh identity recover --backend auto --recovery-file /backup/device.recovery
```

Complete any pending service verification as above. Check `identity show` before using the replacement. Keep the old device offline.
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
