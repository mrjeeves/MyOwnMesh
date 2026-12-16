# Releases

After the maintenance PR passes CI and merges, tag the reviewed commit on `main`.
When the versions are already prepared in the PR, the release recipe has no
version changes to commit:

```
just release 0.3.22
```

The recipe synchronizes the daemon and GUI manifests and lockfiles, commits
any version changes, and pushes the branch and version tag atomically.
For a single generated version bump, CI skips its builder probe and all build
jobs so the tag workflow gets first use of local runners. GitHub may still show
a skipped CI run. The release verifies the tag against the checkout and all
three manifests before building.

The bump commit records its parent in the `MyOwnMesh-Release-Base` trailer.
CI still runs if the push includes earlier unpushed commits, if the version
files already had edits, or if the commit only has a release-style title.
Pull requests and manual CI runs always keep their checks.

To retry an existing draft manually, dispatch the workflow on the tag itself.

```
gh workflow run release.yml --ref v0.3.22 -f tag=v0.3.22
```

The desktop matrix builds the daemon, the Tauri installers, and portable daemon
and GUI archives for Linux x86_64 and ARM64, macOS Intel and Apple silicon,
and Windows x86_64. The appliance matrix builds static musl daemons.

- NanoKVM uses `myownmesh-linux-riscv64.tar.gz`.
- NanoKVM-Pro uses `myownmesh-linux-aarch64-musl.tar.gz`.
- NanoKVM Go uses `myownmesh-linux-armv7-musl.tar.gz`.

The final job checks the entire platform matrix and the portable SHA-256
checksums, then uploads the assets to a draft. It downloads the draft assets
and compares them with the verified builds before making the release public.
See [Release verification](RELEASE-SIGNING.md) for how downstream projects
verify these downloads.

## Builder selection

CI on main, trusted same-repository PRs, manual builds and releases prefer
local builders. A hosted selector gives each platform about 30 seconds to
respond. Busy or offline platforms use their GitHub-hosted matrix entry.
Fork and bot-authored PRs stay hosted. Keep new PRs restricted to collaborators
and require approval for external workflows while these runners are enabled.

| Label | Work |
|---|---|
| `mom-mac-arm64` | Apple Silicon and Intel builds in sequence, with Rosetta for Intel tests |
| `mom-win-x64` | Windows x86_64 |
| `mom-linux-x64` | Ubuntu 22.04 x86_64 with preinstalled desktop dependencies |

FRANK6 builds both Windows executables, the portable archives and the NSIS
installer. A hosted Windows job verifies the GUI archive and packages that
executable as an MSI with WiX validation. When Windows falls back to GitHub,
the matrix job creates both installers directly.

GitHub runs the ARM Linux desktop build, appliance cross-compiles and final
verification and publication. Local builders keep Cargo targets separately for
CI and releases and regenerate installer bundles. Local Linux builders need
the packages listed in the hosted Linux install step and Python 3.9 or newer.

Run **Choose builders** to check availability. Select **Use GitHub-hosted
runners for every job** on manual runs, or set the repository variable
`MOM_HOSTED_ONLY=true` to force hosted builds. If a runner drops offline
after selection, cancel the queued run and dispatch again with hosted builds.

To rehearse packaging, use the version from the selected ref's manifests.
This builds that ref and validates all artifacts without changing tags or
creating, uploading to or publishing a GitHub release.

```
gh workflow run release.yml --ref main -f tag=v0.4.1 -f dry_run=true
```

## What's published, what isn't

| Artifact | Where | Audience |
|---|---|---|
| `myownmesh-<platform>.{tar.gz,zip}` + `.sha256` | [GitHub Releases](https://github.com/mrjeeves/MyOwnMesh/releases) | End users running the headless daemon; the self-updater consumes the same artifacts. |
| `myownmesh-gui-<platform>.{tar.gz,zip}` + `.sha256` | GitHub Releases | The shell installer drops this next to the daemon so a bare `myownmesh` opens the GUI. The self-updater keeps it in lockstep with the daemon (it swaps this binary too when one is installed beside `myownmesh`). Lightweight (relies on the system webview); the OS bundles below are the full desktop install. |
| Tauri GUI bundles (`.deb` / `.AppImage` / `.dmg` / `.msi` / `.exe`) | GitHub Releases | End users who want the desktop app with full OS integration. |
| `myownmesh-core`, `myownmesh-signaling`, `myownmesh-updater` source | Git tag `vX.Y.Z` | Embedders, via `git = …, tag = "vX.Y.Z"` in their `Cargo.toml`. |

The three library crates are **not on crates.io yet** — embedders
pull them as git dependencies pinned to a release tag. The first
crates.io publish is gated on a public-API freeze; until then the
git-tag pin is the supported integration path (and gives downstream
projects exact reproducibility because the tag content is
immutable).

The order of operations to add crates.io later is straightforward —
`cargo publish -p myownmesh-signaling` first, then `-p myownmesh-core`
(which depends on signaling), then `-p myownmesh-updater` (depends on
core), then `-p myownmesh` (depends on all three). The workspace
dependency table already pins each inter-crate edge with `version =
"X.Y.Z"` alongside the path entry, which is exactly the shape
`cargo publish` requires. When the time comes, add `cargo publish`
steps to `release.yml` after the GitHub-release upload.

## Versioning

Semver. `MAJOR.MINOR.PATCH`:

- **PATCH**: bug fixes, no protocol changes, no API changes that
  break embedders.
- **MINOR**: new optional protocol message kinds (added to the
  `features` matrix so older peers ignore them), new public API
  surface (additive), new config fields with defaults.
- **MAJOR**: incompatible protocol shape change (bumps
  `PROTOCOL_VERSION`), removed / renamed public API, removed
  config keys.

`PROTOCOL_VERSION` is at the wire-protocol layer; embedders that
pin a specific MyOwnMesh version don't need to track it. Bumping
the workspace version doesn't automatically bump the protocol
version.

## Updater channels

The self-updater hits one of two URLs:

- `auto_update.stable_url` (or `MYOWNMESH_RELEASE_URL_STABLE` if
  unset): `https://api.github.com/repos/mrjeeves/MyOwnMesh/releases/latest`
- `auto_update.beta_url` (or `MYOWNMESH_RELEASE_URL_BETA`):
  `https://api.github.com/repos/mrjeeves/MyOwnMesh/releases`

Override either to host your own release feed (forks, internal
fleets).

## Apply policy

Configured via `auto_update.auto_apply`:

- `patch`: auto-apply patch bumps only (`0.1.5 → 0.1.6`).
- `minor`: auto-apply patch + minor (`0.1.5 → 0.2.0` ok).
- `all`: apply any version bump.
- `none`: stage updates but require a manual `myownmesh update apply`.

Package-manager installs (Homebrew / apt / rpm / MSI / choco) are
detected on first launch and self-update is skipped — the OS
package manager stays the source of truth.

## What updates

A release bumps the daemon (`myownmesh`) and the desktop GUI
(`myownmesh-gui`) together. The self-updater keeps **both** current:
when it stages an update it stages the GUI binary too, as long as one
is installed beside the daemon (the portable `curl | sh` layout), and
the next launch swaps both. This is what keeps the GUI's window title
from lagging behind the daemon it spawns.

A headless box with no GUI updates the daemon alone. A full desktop
bundle (macOS `.app` / `.dmg`, Linux `.deb` / `.AppImage`, Windows
`.msi`) is owned by its own installer and is left untouched — same
rule as a package-manager install.

## Updating by hand

```
myownmesh update
```

Fetches the latest release and updates everything (daemon + GUI) in one
shot — the equivalent of MyOwnLLM's `myownllm update`. It ignores the
`auto_apply` policy and the check interval (you asked for it), but still
defers to the OS package manager. Restart MyOwnMesh afterwards to run
the new binaries.

The granular subcommands remain for scripting and inspection:

- `myownmesh update check` — check the feed now and stage any permitted
  update (respects `auto_apply`).
- `myownmesh update apply` — apply what's already staged.
- `myownmesh update status` — version, channel, policy, last check, staged.
- `myownmesh update enable` / `disable` — toggle background checks.

## Forking

If you're maintaining a fork that publishes its own releases:

1. Set `MYOWNMESH_RELEASE_URL_STABLE` / `_BETA` at build time to
   your release feed.
2. Set `MYOWNMESH_TRYSTERO_APP_ID` to a fork-specific app id so
   your peers land in their own signaling rooms.
3. Update `SIGN_DOMAIN_TAG` in `crates/myownmesh-core/src/lib.rs`
   if you want signature non-interop with upstream peers (default
   is `"myownmesh-mesh-auth-v1:"`).
