<a name="myownmesh"></a>
<h1 align="center"><img src="docs/images/hybrid-mesh.png" width="100%" alt="MyOwnMesh — Private mesh networking with hybrid post-quantum key exchange"></h1>

<div align="center">

[Website](https://myownmesh.net/) · [Install](#install) · [Quick start](docs/QUICKSTART.md) · [Protocol](docs/PROTOCOL.md) · [Architecture](ARCHITECTURE.md) · [Connection engine](CONNECTION-ENGINE.md) · [Contributing](CONTRIBUTING.md) · [Releases](https://github.com/mrjeeves/MyOwnMesh/releases)

[![CI](https://github.com/mrjeeves/MyOwnMesh/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/mrjeeves/MyOwnMesh/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Platforms](https://img.shields.io/badge/macOS_·_Linux_·_Windows_·_Pi-2ea44f.svg)](#platforms)

</div>

MyOwnMesh connects your computers, servers and embedded devices over WebRTC.
Find nearby devices with mDNS, reach remote ones through signaling, and decide
which peers to trust. Use the [desktop app](#desktop-gui), run a [headless
daemon](#daemon--cli), or [embed the Rust core](#3-embed-in-your-rust-app-library).
You can [host the infrastructure yourself](docs/SERVICES.md).

## Hybrid post-quantum key exchange

Two upgraded peers automatically combine **X25519** with **[ML-KEM-768](https://csrc.nist.gov/pubs/fips/203/final)**
in TLS 1.3. This helps protect mesh data captured today from future decryption.
The devices authenticate each other before exchanging approvals, control messages or application data.

> **[New in v0.4.0](https://github.com/mrjeeves/MyOwnMesh/releases/tag/v0.4.0)** · [Install MyOwnMesh](#install) on both devices.
> Hybrid TLS starts automatically when both peers support it. You can upgrade one device
> at a time and [test the handshake locally](#4-try-it-without-leaving-the-workspace).

[![MyOwnMesh desktop showing LAN, STUN and TURN routes and the Render peer’s hybrid TLS data link](docs/images/link.png)](docs/images/link.png)

*Desktop view with sample devices. Select a peer and look for **data on this link**,
or run `myownmesh ctl peers <network>` and check `data_protection`.*

| Connection | What happens |
| --- | --- |
| Both devices support hybrid TLS | The link uses `hybrid_tls` over a direct path or through TURN. |
| An older device joins with the default policy | Its link uses `classical_dtls`. Upgraded peers still use hybrid TLS with one another. |
| This device requires hybrid TLS | It refuses older peers on that network, including older forwarders. |
| A peer advertises hybrid support but its proof or handshake fails | The connection closes. It cannot retry as classical on that link. |

**To require hybrid links**, open **Settings → Networks → Settings**, select the network,
check **Require hybrid TLS for data** and save. This reconnects the local device’s links
on that network. Set the policy on each device that must reject older peers.

![Connection policy with Require hybrid TLS for data enabled](docs/images/require-hybrid.png)

**What stays classical?** Ed25519 authenticates device identities. Native RTP audio and video
use DTLS-SRTP. TURN carries the encrypted link intact. A mesh peer forwarding messages
can read them because each hop has its own keys. See the [handshake design](CONNECTION-ENGINE.md#hybrid-data-channel-protection)
for the signed capability proof, key pinning and failure behavior.

## Install

These commands install the latest release from [GitHub](https://github.com/mrjeeves/MyOwnMesh/releases).
The installer detects the platform, checks SHA-256 and puts the daemon and desktop app on your PATH.

```sh
# macOS / Linux
curl -fsSL https://raw.githubusercontent.com/mrjeeves/MyOwnMesh/main/scripts/install.sh | sh
```

```powershell
# Windows
irm https://raw.githubusercontent.com/mrjeeves/MyOwnMesh/main/scripts/install.ps1 | iex
```

The installer writes to `/usr/local/bin` (or `~/.local/bin` if not
writable) on Unix and `%LOCALAPPDATA%\Programs\MyOwnMesh` on
Windows, and adds the directory to PATH if it isn't already there.
The installer includes the desktop GUI by default. Pass `--no-gui` (Unix) or `-NoGui` (Windows) for a daemon-only
install on a headless box. The GUI binary relies on the system
webview (libwebkit2gtk / WebView2 / WKWebView). For full OS
integration (menu entry, icon) grab the `.deb` / `.AppImage` /
`.dmg` / `.msi` bundle from Releases instead. Pass `--serve` (Unix)
or `-Serve` (Windows) to launch the daemon once the install
finishes.

Prefer a tarball directly? The portable binaries
(`myownmesh-<platform>.{tar.gz,zip}` + `.sha256` sidecar) are on
[Releases](https://github.com/mrjeeves/MyOwnMesh/releases) for the
[desktop and appliance targets](#platforms).

## One workspace, three personas

| Start with | Use it for |
| --- | --- |
| [Desktop GUI](gui/) | Inspect links, approve peers and manage networks in Tauri and Svelte. |
| [Daemon and CLI](crates/myownmesh/) | Run a node as a service, host infrastructure or automate a headless device. |
| [Rust core](crates/myownmesh-core/) | Add mesh networking, typed channels and RPC to your app. |

The daemon also uses [signaling](crates/myownmesh-signaling/) for discovery,
[services](crates/myownmesh-services/) for STUN and TURN, and the
[updater](crates/myownmesh-updater/) for release feeds. You can embed the
core without the desktop UI or updater.

### Sharing the protocol with a browser

[myownmesh-protocol](crates/myownmesh-protocol/) contains the wire types, device
authentication, signed membership state, topology, heartbeat and relay retry
rules. The native engine uses it through `myownmesh-core`. A WebAssembly host
can select `nostr` and `browser-tls` for the signaling codec and the hybrid TLS
channel. The host supplies WebSockets, WebRTC, clocks and storage. Native
builds select `native-tls` for the native TLS provider.

A venue introduces peers and carries connection negotiation. Losing a relay
subscription leaves an authenticated data channel running. The transport
and heartbeat detect an actual disconnect. A new connection still needs
a working discovery and negotiation path.

## Get started

Pick the persona that matches what you're doing — none of them
depend on each other, so any combination works on the same box.

### 1. Run a node (build from source)

```bash
git clone --branch v0.4.0 https://github.com/mrjeeves/MyOwnMesh
cd MyOwnMesh
just setup                                    # Rust toolchain via rustup
cargo install --locked --path crates/myownmesh --bin myownmesh         # daemon + CLI on $PATH
# or run without installing:
cargo run -p myownmesh --bin myownmesh -- serve
# or with debug logging:
just serve
```

### 2. Run the desktop GUI

The [one-command install](#install) above already includes the GUI
binary, so a bare `myownmesh` opens it. For full OS integration,
pre-built installers (`.deb` / `.AppImage` / `.dmg` / `.msi` /
`.exe`) ship in the same [GitHub Releases](https://github.com/mrjeeves/MyOwnMesh/releases)
as the daemon. The GUI auto-spawns the daemon as a child process,
so installing only the GUI bundle gets you both.

From source, use two shells in the same checkout.

```bash
just serve   # one shell — daemon + control socket (with debug logging)
just dev     # another shell — Tauri GUI with hot reload
```

You can also run the same tools directly.

```bash
cargo run -p myownmesh --bin myownmesh -- serve           # one shell
cd gui && pnpm install && pnpm tauri dev  # another shell
```

For a release build of the GUI: `cd gui && pnpm tauri build`.

### 3. Embed in your Rust app (library)

The library crates are Git dependencies. Use the same release tag for the core and
the WebRTC patches. Cargo reads `[patch.crates-io]` from the **root of your
workspace**, even when the application is a member crate. Put `[dependencies]`
in the application's manifest. For a standalone app, both go in `Cargo.toml`.

```toml
[dependencies]
myownmesh-core = { git = "https://github.com/mrjeeves/MyOwnMesh", tag = "v0.4.6" }
tokio = { version = "1", features = ["full"] }

[patch.crates-io]
interceptor = { git = "https://github.com/mrjeeves/MyOwnMesh", tag = "v0.4.6" }
webrtc-util = { git = "https://github.com/mrjeeves/MyOwnMesh", tag = "v0.4.6" }
turn = { git = "https://github.com/mrjeeves/MyOwnMesh", tag = "v0.4.6" }
webrtc-mdns = { git = "https://github.com/mrjeeves/MyOwnMesh", tag = "v0.4.6" }
```

This example requires hybrid TLS for the local network. Omit the
`require_hybrid` assignment to allow older peers while still upgrading
compatible links automatically. Choose your own network ID on both devices.

```rust
use myownmesh_core::{Mesh, MeshConfig, NetworkConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mesh = Mesh::open(MeshConfig::load().unwrap_or_default()).await?;
    let mut config = NetworkConfig::from_network_id("home", "home-studio");
    config.require_hybrid = true; // Only accept hybrid data links.
    let mut events = mesh.events();
    let net = mesh.join(config).await?;
    let _signaling = myownmesh_core::engine::attach_signaling(&net.state());
    while let Ok(event) = events.recv().await {
        println!("{event:?}");
    }
    Ok(())
}
```

When upgrading, change all tags together. For a sibling checkout, point the core
to `../MyOwnMesh/crates/myownmesh-core` and each patch to its directory under
`../MyOwnMesh/vendor/`. The TURN client and webrtc-util must come from the same
revision for TCP and TLS relay support.
If you import `myownmesh-signaling` directly, use the same tag as the core.

Override `MYOWNMESH_HOME=~/.youapp/mesh` to keep your app's identity
+ rosters under its own directory tree (defaults to
`~/.myownmesh/`). Narrative walkthrough:
[`docs/QUICKSTART.md`](docs/QUICKSTART.md).

### 4. Try it without leaving the workspace

The two-peer test verifies hybrid TLS on both ends and sends typed messages
over loopback. It uses temporary identities and a local signaling broker.

```bash
git clone --branch v0.4.0 https://github.com/mrjeeves/MyOwnMesh
cd MyOwnMesh
cargo test --locked -p myownmesh-core --test two_peer_handshake -- --nocapture
```

The runnable examples cover the three common embedder shapes:

```bash
cargo run --example two_peer_chat -p myownmesh-core   # typed channel
cargo run --example echo_rpc      -p myownmesh-core   # generic RPC
cargo run --example roster_demo   -p myownmesh-core   # approve / persist / reconnect
```

### 5. Hack on the workspace

```bash
just setup       # Rust toolchain via rustup (idempotent)
just build       # cargo build --workspace
just test        # cargo test --workspace
just check       # fmt + clippy -D warnings + test
just fmt         # cargo fmt --all
just lint        # cargo clippy --workspace --all-targets -- -D warnings
```

CI runs `fmt --check`, `clippy -D warnings`, and the full test suite
across `linux-x86_64`, `macos-aarch64`, `windows-x86_64`. See
[`CONTRIBUTING.md`](CONTRIBUTING.md) for code conventions, the
protocol-message checklist, and the topology-mode checklist.

## What it gives you

- **[Hybrid key exchange](#hybrid-post-quantum-key-exchange).** See which data links use X25519 and ML-KEM-768, and choose where to require both.
- **ed25519 mutual auth, with eyeballs.** Every peer encounter exchanges a `hello` + `auth_response` where each side signs the other's nonce under `myownmesh-mesh-auth-v1:`. A 6-char `[a-z0-9]` verification code rides along for out-of-band confirmation ("the code I see matches what you read me"). Approved peers land in a per-network roster and skip the prompt on reconnect.
- **Recovery from reliable signals, not ICE guesswork.** webrtc-rs reports ICE `Connected` on dead relay paths and `Failed` on live ones, so the engine trusts only the data-channel open/close events and inbound-frame recency. A graduated ladder — Steady → Wake probe → ICE watchdog → in-place ICE restart (confirmed by inbound traffic, not by ICE state) → clean rebuild → stop-and-start — does the cheapest action that still recovers from the failure class above it, and never tears a live link down on an ICE-state blip. Every tunable constant is documented in [`CONNECTION-ENGINE.md`](CONNECTION-ENGINE.md) with the field bug it was discovered through.
- **Trystero-wire-compatible Nostr signaling.** Same room-handle derivation as JS Trystero v0.24 (`SHA-256(app_id || ":" || network_id)`), same deterministic relay shuffle. Eight published-fix patches against `@trystero-p2p/core` are baked in natively — catalogued in [`crates/myownmesh-signaling/src/upstream.rs`](crates/myownmesh-signaling/src/upstream.rs) so upstream-tracking is a code-level diff, not a patches/ folder.
- **Zeroconf LAN discovery, on by default.** An mDNS/DNS-SD driver runs alongside Nostr: each network registers a `_myownmesh._tcp.local.` instance with the room handle in TXT, browses for peers in the same room, and exchanges SDP over a unicast TCP port advertised in SRV. Pure Rust (`mdns-sd` — no Avahi/Bonjour binding; coexists with system daemons on 5353) and clock-free, so it works on a device whose RTC still reads the epoch. Outbound signals fan out to both drivers and an inbound gate drops cross-transport duplicates, so co-located peers mesh even with every relay unreachable. Set `signaling.strategy = "none"` and keep `mdns = true` for a fully air-gapped mesh — zero remote infrastructure. Details in [`crates/myownmesh-signaling/README.md`](crates/myownmesh-signaling/README.md).
- **Host your own infrastructure.** A device can be any combination of a mesh node and hosted services: a relay (roster-gated routing), an **intelligent signaling relay** (a NIP-01 server the built-in driver speaks to unchanged — with live presence, instant-departure coordination, and flood limits, so it's safe to run publicly), and STUN / TURN servers (RFC 5389 / 5766, the latter with a per-connection bandwidth cap). Turn off the node role for a **pure-infrastructure box**. Toggle everything from the GUI (Settings → Services), the CLI (`myownmesh ctl services …`), or `config.json`; hosts advertise their roles + endpoints so the fleet self-discovers them. This is what makes a **fully internet-isolated network** trivial — no Google STUN, no Cloudflare TURN, no public relay. See [`docs/SERVICES.md`](docs/SERVICES.md).
- **Selectable topologies.** Ring (default — sorted-lex with 2 neighbours + shortcuts), Star (explicit hub), FullMesh (everyone to everyone). All built on the same shelving primitive; both sides of every pair run the same pure-function selector over the same sorted input, so the result is symmetric without coordination.
- **Typed pub/sub + generic RPC over one data channel.** `Channel<T>` is a typed publish/subscribe channel keyed by name. `Rpc::call` / `serve` / `call_stream` / `serve_stream` is the generic request/response surface. Embedders define their own message types — the mesh treats payloads opaquely.
- **Embed without the GUI or updater.** The daemon, the library, and the desktop GUI are separate crates. An app embedding `myownmesh-core` doesn't pull in the HTTP self-updater or the Tauri stack. The GUI itself is a *client* of the daemon (over a local control socket) so crashing the UI never disturbs the running mesh.
- **Appliance builds.** Static musl daemons run on ARMv7, ARM64 and RISC-V Linux devices. See [platforms](#platforms).
- **One identity, many networks.** Per-device long-lived ed25519 keypair under `~/.myownmesh/.secrets/identity.json` (0600). Per-network rosters at `~/.myownmesh/mesh/rosters/{network_id}.json`. Switching the active network swaps rosters but preserves identity.

## Daemon + CLI

```sh
myownmesh                  # open the desktop GUI (myownmesh-gui)
myownmesh serve            # run the daemon in the foreground (headless)
myownmesh service install  # run serve as a background service (systemd/launchd)
myownmesh service status   # installed / enabled / running (start|stop|restart|uninstall)
myownmesh identity show    # print this device's id
myownmesh ctl status       # query a running daemon
myownmesh ctl networks list
myownmesh ctl peers <network>       # inspect each link’s negotiated data protection
myownmesh ctl networks join <id>    # join a network (defaults) — persist + attach live
myownmesh ctl networks leave <id>   # leave a network — detach + remove from config
myownmesh update           # update everything now (daemon + GUI), then restart
myownmesh update status    # version, channel, policy, staged update
myownmesh update check     # check the feed now and stage if permitted
myownmesh config edit      # open ~/.myownmesh/config.json in $EDITOR
myownmesh install caddy <domain>    # idempotent stock Caddy for WSS + native TURN TLS + firewall setup
myownmesh caddy path       # print the Caddyfile location to edit
```

A bare `myownmesh update` fetches the latest release and updates the
daemon **and** the desktop GUI together. The GUI ships as its own binary
beside the daemon, so the self-updater swaps both; restart afterwards to
run the new version. Everything the updater does is also a screen —
Settings → Updates — including the release-feed URL, so you can point a
fleet at your own release host (white-label) without rebuilding.

A bare `myownmesh` (no subcommand) opens the desktop GUI, which
auto-spawns the daemon for you. On a headless box
with no display it prints a pointer to `myownmesh serve` instead, so
servers run the daemon directly. Daemon reads `~/.myownmesh/config.json` (auto-created on first edit;
sensible defaults until then), joins every network listed there,
attaches the signaling drivers per network (Nostr, plus mDNS/DNS-SD
LAN discovery on by default), and listens for
`myownmesh ctl …` clients on a local socket
(`~/.myownmesh/daemon.sock` on Unix, named pipe on Windows). Full
reference in [`crates/myownmesh/README.md`](crates/myownmesh/README.md).

## Desktop GUI

A Tauri + Svelte 5 frontend in [`gui/`](gui/), running as a **client**
of the daemon — talks to `myownmesh serve` over the local control
socket, never embeds `myownmesh-core` directly. Crashing the UI
never disturbs the running mesh. Launch it with a bare `myownmesh`
(no subcommand) once the bundle is installed — the daemon binary
locates `myownmesh-gui` and hands off to it — or `just dev` from a
source checkout.

- **Node graph** — self at the centre, peers laid out by topology. Click a node (or pick it from the sidebar) for label / display suffix / RTT / capabilities; during pending approval the popup surfaces the per-session 6-char verification code as a tile for out-of-band confirmation.
- **Approvals tab** (default in Settings) — pending peer requests from every joined network flatten into one list with Approve / Deny inline.
- **Networks** — one home per network: Status · Settings (label, topology, signaling / STUN / TURN, hybrid TLS policy, auto-approve, export, remove) · Connections (live peer table) · Roster (approved devices + roles) · Governance (open ↔ closed, propose / sign / deny). The per-network gear in the sidebar jumps straight here.
- **Updates** — current version, the auto-update toggle and policy (channel + which version bumps apply on their own), any staged update, and the release-feed URL for white-labelling.
- **Activity** — unified event log: peer state transitions, phase changes, ICE / handshake / signaling diagnostics. Quiet toggle suppresses info-level chatter; warns and errors always land.

| Connections | Hosted services |
| --- | --- |
| [![Example peer authentication and round-trip times](docs/images/connections.png)](docs/images/connections.png) | [![Example node and signaling service settings](docs/images/services.png)](docs/images/services.png) |
| Settings → Networks → Connections | Settings → Services |

Layout / wire protocol in [`gui/README.md`](gui/README.md).

## Platforms

| Build | Supported targets |
| --- | --- |
| Desktop and daemon | macOS on Apple Silicon or Intel, Windows x86-64, Linux x86-64 and ARM64 (including Raspberry Pi 4 and 5) |
| Static Linux daemon | ARMv7, ARM64 and RISC-V 64 using musl |

The desktop Linux builds target Ubuntu 22.04 (glibc 2.35). The static
daemon archives have no glibc dependency. See [NanoKVM builds](docs/NANOKVM.md)
and the [full download list](https://myownmesh.net/download.html).

## Lineage

MyOwnMesh started as [MyOwnLLM](https://github.com/mrjeeves/MyOwnLLM)'s
`src/mesh-*.ts` + `src-tauri/src/mesh/` substrate. The connection
engine's recovery ladder, the Trystero-patch catalogue, the 6-char
verification-code UX, the per-network roster model — all of it was
field-tested inside MyOwnLLM first, then lifted into pure Rust and
generalised so any app that wants a peer-to-peer substrate can
embed it without inheriting the LLM stack. See
[`ARCHITECTURE.md`](ARCHITECTURE.md) for the crate-by-crate
relationship to the original TypeScript modules.

## More

[`docs/QUICKSTART.md`](docs/QUICKSTART.md) — embedder walkthrough ·
[`docs/PROTOCOL.md`](docs/PROTOCOL.md) — wire-protocol reference ·
[`docs/NETWORK-TYPES.md`](docs/NETWORK-TYPES.md) — open vs closed networks (role tiers, signed transitions, split + recovery) ·
[`docs/NANOKVM.md`](docs/NANOKVM.md) — cross-building the daemon for a NanoKVM (riscv64 + musl) or NanoKVM-Pro (aarch64 + musl) ·
[`ARCHITECTURE.md`](ARCHITECTURE.md) — crate layout, trust model, persistent state ·
[`CONNECTION-ENGINE.md`](CONNECTION-ENGINE.md) — the recovery ladder, every tunable ·
[`CONTRIBUTING.md`](CONTRIBUTING.md) — setup, conventions, testing ·
[`RELEASE.md`](RELEASE.md) — cutting a release ·
[`gui/README.md`](gui/README.md) — desktop GUI ·
Rustdoc: `cargo doc --workspace --no-deps --open` ·
[LICENSE](LICENSE) — MIT
