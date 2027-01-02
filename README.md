<a name="myownmesh"></a>
<h1 align="center"><img src="docs/images/hybrid-mesh.png" width="100%" alt="MyOwnMesh — Private mesh networking with hybrid post-quantum key exchange"></h1>

<div align="center">

[Install](#install) · [Embed in Rust](docs/QUICKSTART.md) · [Self-host](docs/SERVICES.md) · [Relay status](https://myownmesh.net/status/) · [Owner approvals](docs/OWNER-APPROVAL.md) · [Documentation](#more) · [Releases](https://github.com/mrjeeves/MyOwnMesh/releases)

[![CI](https://github.com/mrjeeves/MyOwnMesh/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/mrjeeves/MyOwnMesh/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Platforms](https://img.shields.io/badge/macOS_·_Linux_·_Windows_·_Pi-2ea44f.svg)](#platforms)

</div>

MyOwnMesh connects your devices over WebRTC. Approve the devices you trust,
then see which are nearby, which connect directly over the internet and which
use a TURN relay. Each network has its own map, roster and security settings.

[![Studio PC with two local devices, one direct link, one relayed link, a pending request and an offline tablet](docs/images/map.png)](docs/images/map.png)

*Sample network in [v0.4.15](https://github.com/mrjeeves/MyOwnMesh/releases/tag/v0.4.15) · [Explore the desktop](https://myownmesh.net/#desktop)*

## Install

[Download the desktop app](https://myownmesh.net/download.html) or install the latest
release from a terminal. The scripts check SHA-256 and add the binaries to your PATH.

```sh
# macOS / Linux
curl -fsSL https://raw.githubusercontent.com/mrjeeves/MyOwnMesh/main/scripts/install.sh | sh
```

```powershell
# Windows
irm https://raw.githubusercontent.com/mrjeeves/MyOwnMesh/main/scripts/install.ps1 | iex
```

For a headless machine, use the daemon archive from [Releases](https://github.com/mrjeeves/MyOwnMesh/releases)
or pass `--no-gui` on Unix or `-NoGui` on Windows to the downloaded installer.
The scripts install to `/usr/local/bin` or `~/.local/bin` on Unix and
`%LOCALAPPDATA%\Programs\MyOwnMesh` on Windows.

## Desktop GUI

1. Open MyOwnMesh on both devices. Running `myownmesh` also starts the app and daemon.
2. Select **+** beside **Networks**. Generate an ID on one device and enter it on the other. For an existing network, use **Connect device** to copy the ID.
3. Select the pending device on the map or open **Approvals**. Compare both suffixes and both codes over a trusted channel. Approve on both devices only if all four match.

| Review a request | Inspect a connection |
| --- | --- |
| [![Compare both verification codes and device suffixes before confirming a role](docs/images/review.png)](docs/images/review.png) | [![Laptop details showing a verified identity, local path and hybrid TLS](docs/images/link.png)](docs/images/link.png) |

Compare routes and latency in [Connections](docs/images/connections.png).
Use the [Roster](docs/images/roster.png) to manage roles, including for offline devices.

## Hybrid post-quantum key exchange

Upgraded peers automatically use **X25519 and ML-KEM-768** in TLS 1.3 for mesh data.
Check **Data on this link** in the app or `data_protection` in `myownmesh ctl peers <network>`.

| Peers | Data link |
| --- | --- |
| Both support hybrid TLS | `hybrid_tls` over a direct path or TURN. A failed proof or handshake closes the link. |
| One uses an older version | `classical_dtls` by default. You can upgrade devices individually. |
| This device requires hybrid TLS | It rejects older peers, including older forwarders. |

To enforce this on a device, select the network and open **Settings**,
enable [Require hybrid TLS for data](docs/images/require-hybrid.png) and save.
The device reconnects its links on that network.

Ed25519 authenticates device identities. Native audio and video use DTLS-SRTP.
TURN carries encrypted traffic. Ordinary routed channels trust each mesh forwarder.
Use [private channels](CONNECTION-ENGINE.md#private-channels) for endpoint protection
across mesh hops. [Handshake details](CONNECTION-ENGINE.md#hybrid-data-channel-protection)

In **Security**, expand **Device protection** to check each peer’s link,
membership and private route support. The same view shows [owner recovery](docs/OWNER-APPROVAL.md#recovery)
and public fallback.

[![Security in the sample network showing three hybrid links and one classical link](docs/images/security.png)](docs/images/security.png)

For protection on disk, [bind a device profile to the OS](docs/SECRET-STORAGE.md).
Keep the same device ID and prepare an offline recovery key before moving hosts.

## Daemon + CLI

Run `myownmesh serve` in one terminal. In another, replace `NETWORK_ID` with the shared ID to join and inspect the network.

```sh
myownmesh ctl networks join NETWORK_ID
myownmesh ctl status
myownmesh ctl peers NETWORK_ID
```

[CLI and configuration](crates/myownmesh/README.md) · [Troubleshoot a connection](docs/DEBUGGING-CONNECTIONS.md) · [Host signaling and TURN](docs/SERVICES.md)

<a name="one-workspace-three-personas"></a>

## Get started

Choose the [desktop](#desktop-gui), [daemon](#daemon--cli) or [library](docs/QUICKSTART.md). The steps below are for working from source.

### 1. Run a node (build from source)

With Rust installed through rustup, build the daemon and CLI from a release tag.

```sh
git clone --branch v0.4.15 https://github.com/mrjeeves/MyOwnMesh
cd MyOwnMesh
cargo install --locked --path crates/myownmesh --bin myownmesh
myownmesh serve
```

### 2. Run the desktop GUI

Start the daemon and Tauri app in separate terminals. The [desktop build guide](gui/README.md#run) covers prerequisites and commands.

### 3. Embed in your Rust app (library)

The [Rust quick start](docs/QUICKSTART.md) includes a standalone program, the
workspace patches, typed channels and RPC. Embedding [the core](crates/myownmesh-core/)
doesn’t require the desktop app or updater.

### 4. Try it without leaving the workspace

Run the [two-peer test](crates/myownmesh-core/tests/two_peer_handshake.rs)
with temporary identities and a local signaling broker. It checks hybrid TLS on
both ends and exchanges typed messages.

```sh
cargo test --locked -p myownmesh-core --test two_peer_handshake
```

### 5. Hack on the workspace

Run `just setup` and `just check`. See [Contributing](CONTRIBUTING.md) for tools
and tests and [Releases](RELEASE.md) for packaging.

### Sharing the protocol with a browser

[myownmesh-protocol](crates/myownmesh-protocol/) shares wire types, authentication,
topology and recovery rules across native and WebAssembly clients. A browser host
provides WebSockets, WebRTC, clocks and storage. Enable `nostr` and `browser-tls`
for the signaling codec and hybrid data channel.

Use the same `Venue` for a room's subscriptions, received events and outbound
messages. With a compatible [self-hosted venue](docs/SERVICES.md), native
and browser clients can [discover nearby peers first](docs/PROTOCOL.md#nearby-discovery-and-endpoint-selection)
and omit private ICE addresses for peers on different public networks.
Ordinary Nostr relays still work without this extension.

## Platforms

| Build | Supported targets |
| --- | --- |
| Desktop and daemon | macOS on Apple Silicon or Intel, Windows x86-64, Linux x86-64 and ARM64 (including Raspberry Pi 4 and 5) |
| Static Linux daemon | ARMv7, ARM64 and RISC-V 64 using musl |

The desktop Linux builds target Ubuntu 22.04 (glibc 2.35). The static
daemon archives have no glibc dependency. See [NanoKVM builds](docs/NANOKVM.md)
and the [full download list](https://myownmesh.net/download.html).

<a name="what-it-gives-you"></a>
<a name="lineage"></a>

## More

| Topic | Guide |
| --- | --- |
| Discovery | [LAN and internet signaling](crates/myownmesh-signaling/) · [Public relay activity](https://myownmesh.net/status/) |
| Access | [Open, closed and silent networks](docs/NETWORK-TYPES.md) |
| Routing and recovery | [Topologies](ARCHITECTURE.md#topology) · [Connection engine](CONNECTION-ENGINE.md) · [Reading the counters](CONNECTION-ENGINE.md#reading-the-counters) |
| Development | [Architecture](ARCHITECTURE.md) · [Wire protocol](docs/PROTOCOL.md) · [Examples](crates/myownmesh-core/examples/) |
| Project | [Website](https://myownmesh.net/) · [Origins in MyOwnLLM](ARCHITECTURE.md#lineage-from-myownllm) · [MIT license](LICENSE) |
