# myownmesh-core

Native Rust runtime for applications embedding MyOwnMesh. Start with the
[dependencies and working example](../../docs/QUICKSTART.md#1-dependencies).

## What's in here

[The connection engine](../../CONNECTION-ENGINE.md) handles authentication,
link protection and recovery. The core re-exports wire types and topology
from [myownmesh-protocol](../myownmesh-protocol/).

## Public API tour

| Handle | Use it to |
| --- | --- |
| `MeshHandle` | Join networks and subscribe to events. |
| `JoinedNetwork` | Inspect peers, manage the roster, change topology or leave. |
| `Channel<T>` | Exchange typed messages on a named channel. |
| `Rpc` | Serve or call methods with single or streaming responses. |

[API entry points](src/handle.rs) · [Runnable examples](examples/) · [Topology choices](../../ARCHITECTURE.md#topology)

## Persistent state

Set `MYOWNMESH_HOME` to a private directory to isolate your application’s
identity and rosters. The [default layout](../../ARCHITECTURE.md#persistent-state)
is shared with the daemon.

## Tests

```sh
cargo test --locked -p myownmesh-core
```

The [two-peer test](tests/two_peer_handshake.rs) uses temporary identities
and a local signaling broker to exchange typed messages over hybrid TLS.
