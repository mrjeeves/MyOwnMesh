# myownmesh-core

The mesh runtime. This is the crate embedders depend on.

Pin the core and the WebRTC patches to the same release. Put the patch
table in the workspace root. See the [quick start](../../docs/QUICKSTART.md).

```toml
[dependencies]
myownmesh-core = { git = "https://github.com/mrjeeves/MyOwnMesh", tag = "v0.4.6" }

[patch.crates-io]
interceptor = { git = "https://github.com/mrjeeves/MyOwnMesh", tag = "v0.4.6" }
webrtc-util = { git = "https://github.com/mrjeeves/MyOwnMesh", tag = "v0.4.6" }
turn = { git = "https://github.com/mrjeeves/MyOwnMesh", tag = "v0.4.6" }
webrtc-mdns = { git = "https://github.com/mrjeeves/MyOwnMesh", tag = "v0.4.6" }
```

See [`../../RELEASE.md`](../../RELEASE.md) for the published-artifact
catalogue and the path to crates.io.

## What's in here

- **Identity** — long-lived ed25519 keypair, base32-lowercase device id.
- **Roster** — per-network approved-peers file (0600 on Unix).
- **Wire protocol** — `MeshMessage` variants, capability matrix.
- **Topology** — Ring (default) / Star / FullMesh selectors. Pure functions; symmetric across peers.
- **Transport** — webrtc-rs wrapper. `PeerSession` per peer, event mpsc the engine drains.
- **[Hybrid TLS](../../CONNECTION-ENGINE.md#hybrid-data-channel-protection)** — X25519 and ML-KEM-768 protect data links between upgraded devices. Set `require_hybrid` to exclude older peers.
- **Engine** — `hello` → `auth_response` handshake, ping/pong heartbeat, recovery driven by reliable transport signals (in-place ICE restart confirmed by inbound traffic, clean rebuild on failure), topology shelving.
- **Channels** — typed pub/sub via `Channel<T>`.
- **RPC** — generic `Rpc::call` / `serve` / `call_stream` / `serve_stream`.
- **Facade** — `Mesh` → `MeshHandle` → `JoinedNetwork`.

## Public API tour

```rust
use myownmesh_core::{Mesh, MeshConfig, NetworkConfig};

let mesh = Mesh::open(MeshConfig::default()).await?;
let config = NetworkConfig::from_network_id("home", "home-studio");
let net = mesh.join(config).await?;
let _signaling = myownmesh_core::engine::attach_signaling(&net.state());
let chan = net.channel::<String>("my-channel");
let rpc  = net.rpc();
```

Full surface: `Mesh`, `MeshHandle`, `JoinedNetwork`, `MeshConfig`,
`NetworkConfig`, `TopologyMode`, `Identity`, `DeviceId`, `Roster`,
`AuthorizedPeer`, `MeshEvent`, `PeerEvent`, `MeshPhase`,
`DiagEntry`, `CapabilityAdvert`, `ConnectionTier`, `Channel`,
`ChannelMessage`, `ChannelError`, `Rpc`, `RpcCall`, `RpcResponse`,
`RpcError`. Helpers: `generate_network_id`, `normalize_network_id`.
Constants: `SIGN_DOMAIN_TAG`, `TRYSTERO_APP_ID`, `PROTOCOL_VERSION`.

See [`../../docs/QUICKSTART.md`](../../docs/QUICKSTART.md) for the
narrative walkthrough — identity, channels, RPC, roster,
topology, shutdown.

## Persistent state

```
~/.myownmesh/
├── .secrets/identity.json       (0600 — ed25519 keypair)
└── mesh/rosters/{network_id}.json  (0600 — per-network approved peers)
```

Override the root via `MYOWNMESH_HOME=~/.youapp/mesh` so embedders
keep their state under their own directory tree.

## Tests

```
cargo test -p myownmesh-core
```

Includes [`tests/two_peer_handshake.rs`](tests/two_peer_handshake.rs) —
two ephemeral identities, joined the same network via the in-process
broker, full handshake + typed channel exchange end-to-end.
