# Architecture

The desktop app talks to a local daemon. The daemon and native applications use
the same Rust core. Browser clients reuse the protocol and provide their own
WebRTC, WebSocket, storage and clock implementations.

## Crates

| Component | Responsibility |
| --- | --- |
| [Desktop](gui/) | Tauri and Svelte client of the control socket, built in a separate workspace |
| [Daemon and CLI](crates/myownmesh/) | Network lifecycle, control requests, service manager and configuration |
| [Core](crates/myownmesh-core/) | Native peer connections, recovery, media, channels and RPC |
| [Protocol](crates/myownmesh-protocol/src/) | Shared wire formats, identity proofs, topology, liveness and network state |
| [Signaling](crates/myownmesh-signaling/) | LAN discovery, Nostr client and server, in-process broker |
| [Hosted services](crates/myownmesh-services/) | STUN and TURN servers |
| [Updater](crates/myownmesh-updater/) | Release checks, staging and installation |

## Module map (`myownmesh-core`)

Start in [handle.rs](crates/myownmesh-core/src/handle.rs) for the public API.
`Mesh::open` loads the identity and initializes the WebRTC transport.
`MeshHandle::join` starts a driver per network and returns a `JoinedNetwork`.
The host attaches discovery through the [signaling bridge](crates/myownmesh-core/src/engine/signaling_bridge.rs).

- [Transport](crates/myownmesh-core/src/transport/) owns the WebRTC sessions.
- [Channels](crates/myownmesh-core/src/channels.rs) and [RPC](crates/myownmesh-core/src/rpc.rs) expose application messages.
- [Events](crates/myownmesh-core/src/events.rs) report peer state, network phase and diagnostics.
- The core re-exports [wire types](crates/myownmesh-protocol/src/protocol/) and [selectors](crates/myownmesh-protocol/src/topology/) from `myownmesh-protocol`.

## The engine

The [driver loop](crates/myownmesh-core/src/engine/mod.rs) handles commands,
signaling and transport events. The [handshake](crates/myownmesh-core/src/engine/handshake.rs)
authenticates each session. The [heartbeat](crates/myownmesh-core/src/engine/heartbeat.rs)
and [ICE watchdog](crates/myownmesh-core/src/engine/ice_watchdog.rs) check liveness.
An ICE restart needs inbound traffic to confirm recovery. If the path stays
silent, the engine rebuilds that session.

[Recovery timing and counters](CONNECTION-ENGINE.md) · [Troubleshooting](docs/DEBUGGING-CONNECTIONS.md)

## Trust model

A device has a long-lived Ed25519 identity. Its public key determines the device ID.
Peers answer each other’s challenges, then check approval on this network.
Compare verification codes before approving a new peer. Labels are self-reported.

[Network types](docs/NETWORK-TYPES.md) govern who may admit members.
[Hybrid data protection](CONNECTION-ENGINE.md#hybrid-data-channel-protection)
is negotiated per link. TURN carries encrypted packets. A mesh forwarder
terminates each hop and can read ordinary routed messages. [Private channels](CONNECTION-ENGINE.md#private-channels)
carry an additional endpoint TLS stream through the same topology. Forwarders
still see addresses, timing and sizes.

## Topology

[TopologyMode](crates/myownmesh-protocol/src/config.rs) controls which peer
connections the engine maintains. Use the same configuration on participating devices.

| Mode | Normal operation | When to use it |
| --- | --- | --- |
| `FullMesh` (default) | Every pair connects directly. | Small networks where each device can maintain all its links. |
| `Ring` | Each peer prefers its two neighbors and, by default, one shortcut. | Limit the number of steady connections without dedicated hubs. |
| `Star` | Spokes use one named hub. | Route traffic through a specific device. |
| `Hubs` | Hubs connect to one another. Each spoke selects a configurable number of hubs. | Spread traffic across several designated devices. |

The [engine](crates/myownmesh-core/src/engine/ladder.rs) can temporarily dial
other members if all configured hubs are unavailable. It returns to hub routing
when service recovers. The [recovery tests](crates/myownmesh-core/tests/topology_recovery.rs)
cover hub return and delivery in both directions around a ring.

[Forwarded channel messages](crates/myownmesh-core/src/engine/routing.rs)
have a hop limit. Broadcasts also carry an ID for duplicate suppression.
A successful handoff to a forwarder does not confirm delivery at the destination.
Use a direct link for acknowledged sends. Media sessions can dial their peer on demand.

## Wire protocol

The [protocol reference](docs/PROTOCOL.md) describes messages tagged by `kind`.
Gate optional messages on the peer’s advertised features. Older readers ignore
unknown kinds.

The ordered data channel carries control and application messages. Native media
uses RTP. The daemon exposes `media_track_pipe` and `media_source_pipe` for
binary H.264 and Opus traffic. The `video_send` and `video_inbound` operations
remain available for clients using JSON.

## Signaling

By default devices use mDNS/DNS-SD on the LAN and
[one reference relay](crates/myownmesh-signaling/src/nostr/defaults.rs) at
`wss://myownmesh.com`. The bridge deduplicates signals received through both
paths. If a relay subscription disappears, a healthy authenticated connection
can keep carrying data. A new session still needs a working signaling path.

Set `signaling.strategy` to `"none"` and leave `signaling.mdns` enabled
for LAN discovery only. Review STUN and TURN separately if the network
must stay isolated. Tests can use [LocalBroker](crates/myownmesh-signaling/)
to exchange signaling messages within one process.

## Hosted services

Use the [operator guide](docs/SERVICES.md) for service roles, listener limits,
Caddy, native TURN TLS and [relay counters](docs/SERVICES.md#3-verify-traffic-is-actually-arriving).

## Persistent state

```
~/.myownmesh/
├── config.json                  # user-editable
├── .secrets/identity.json       # 0600 — ed25519 keypair
├── mesh/rosters/{net}.json      # 0600 each — per-network approved peers
├── mesh/states/                 # signed network state
├── daemon.sock                  # Unix-domain socket for `myownmesh ctl …`
└── updates/                     # staging area for self-update
```

Override the root via `MYOWNMESH_HOME`.

## API surface

Start with the [Rust quick start](docs/QUICKSTART.md). Generate the local API
reference with `cargo doc --workspace --no-deps --open`.

## Lineage from MyOwnLLM

MyOwnMesh grew out of [MyOwnLLM](https://github.com/mrjeeves/MyOwnLLM).
The Rust engine took over the TypeScript client’s recovery and routing work.
The [signaling compatibility notes](crates/myownmesh-signaling/src/upstream.rs)
track the Trystero fixes. The [protocol crate](crates/myownmesh-protocol/src/lib.rs)
defines the application ID for room discovery and the domain tag for signatures.

## Out of scope for v1

Applications own their payload schemas, permissions and any end-to-end
encryption across mesh forwarders. Star hubs are configured explicitly.
Use release-tagged Git dependencies for the library crates.
