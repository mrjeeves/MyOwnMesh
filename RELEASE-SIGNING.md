# Release signing (minisign)

The self-updater (`myownmesh-updater`) verifies every downloaded artifact:

1. **Integrity** — a published `<asset>.sha256` (or `SHA256SUMS`) is **mandatory**.
   A missing checksum now fails closed; nothing unverified is ever staged.
2. **Provenance** — when the shipped build has a release public key baked in
   (`MYOWNMESH_RELEASE_PUBKEY`), a valid detached **minisign** signature
   (`<asset>.minisig`) over the artifact is **required** before it is staged.

The release workflow requires a configured key pair. Each standalone daemon
carries the release public key. The final job signs every installer and portable
archive, verifies the signatures, compares the downloaded draft assets against
the verified local files, and publishes the draft. A missing setting, key
mismatch, or failed verification stops publication.

## One-time setup

1. **Generate a password-less signing key** (CI must sign non-interactively):

   ```sh
   minisign -G -W -p minisign.pub -s minisign.key
   ```

   - `minisign.pub` holds a comment line and the base64 **public key** (line 2).
   - `minisign.key` is the **secret key** — treat it like any signing secret.

2. **Add the secret key to GitHub Actions** as repository secret
   `MINISIGN_SECRET_KEY` (the full contents of `minisign.key`).

3. **Set the GitHub Actions repository variable `MYOWNMESH_RELEASE_PUBKEY`** to
   the base64 public-key string from line 2 of `minisign.pub`. The release
   workflow embeds this value in every daemon it packages and uses it to
   verify the signatures.

## Note on the bundled daemon

AllMyStuff ships this `myownmesh` daemon as a Tauri sidecar pinned via
`.myownmesh-rev`. That sidecar is fetched/built at AllMyStuff build time and is
covered by AllMyStuff's own release verification; this key signs the standalone
MyOwnMesh release archives consumed by `myownmesh update`.

## Rotation

Generate a new key, update both `MINISIGN_SECRET_KEY` and
`MYOWNMESH_RELEASE_PUBKEY`, and roll across two releases (sign with the old key
while shipping the new pubkey) for a seamless hand-off.
