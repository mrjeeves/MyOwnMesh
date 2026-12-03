# Release verification

GitHub releases include a SHA-256 checksum for each portable archive.
The MyOwnMesh self-updater requires a matching checksum before staging a
download. The release workflow also downloads the GitHub draft and compares
every archive, installer, and checksum with the staged files before publishing.

AllMyStuff pins the MyOwnMesh daemon via its `.myownmesh-rev` file. It packages
the daemon as a sidecar and uses its own release verification.

## Optional Minisign verification for custom builds

A custom build can embed a Minisign public key via `MYOWNMESH_RELEASE_PUBKEY`
at compile time. Its self-updater then requires a valid `<asset>.minisig` from
that key alongside each archive and checksum. Publish those signatures on the
update feed used by that build.
