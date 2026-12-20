# Quick start (embedder)

Build a native Rust client that joins one network, prints events and leaves on
Ctrl+C. To try two peers locally without joining a real network, run the
[loopback test](../README.md#4-try-it-without-leaving-the-workspace).

## 1. Dependencies

Use current stable Rust. Run `cargo new mesh-demo` and open the new project.
Add the following to `Cargo.toml`, replacing the empty `[dependencies]` heading.
In a larger workspace, put `[patch.crates-io]` at the root. Keep all five tags
in sync.

```toml
[dependencies]
myownmesh-core = { git = "https://github.com/mrjeeves/MyOwnMesh", tag = "v0.4.10" }
tokio = { version = "1", features = ["full"] }

[patch.crates-io]
interceptor = { git = "https://github.com/mrjeeves/MyOwnMesh", tag = "v0.4.10" }
webrtc-util = { git = "https://github.com/mrjeeves/MyOwnMesh", tag = "v0.4.10" }
turn = { git = "https://github.com/mrjeeves/MyOwnMesh", tag = "v0.4.10" }
webrtc-mdns = { git = "https://github.com/mrjeeves/MyOwnMesh", tag = "v0.4.10" }
```

## 2. Open the mesh

Save this as `src/main.rs`. The first run creates a device identity in
`~/.myownmesh/.secrets/identity.json`. Set `MYOWNMESH_HOME` to a separate
directory before starting if you want an isolated test identity.

```rust
use myownmesh_core::{Mesh, MeshConfig, NetworkConfig};
use tokio::sync::broadcast::error::RecvError;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let id = std::env::args().nth(1).ok_or("Pass a network ID")?;
    let mesh = Mesh::open(MeshConfig::default()).await?;
    println!("Device {}", mesh.identity().display_id());

    let mut events = mesh.events();
    let config = NetworkConfig::from_network_id("demo", id);
    let net = mesh.join(config).await?;
    let _signaling = myownmesh_core::engine::attach_signaling(&net.state());

    loop {
        tokio::select! {
            stop = tokio::signal::ctrl_c() => {
                stop?;
                break;
            }
            event = events.recv() => match event {
                Ok(event) => println!("{event:?}"),
                Err(RecvError::Lagged(n)) => eprintln!("Missed {n} events"),
                Err(RecvError::Closed) => break,
            }
        }
    }
    net.leave().await?;
    Ok(())
}
```

## 3. Join a network

From the project directory run `cargo run -- YOUR_NETWORK_ID`, replacing
`YOUR_NETWORK_ID` with the ID from the other device. The first argument to
`from_network_id` is a local configuration name. The second identifies the shared
network. Keep the signaling handle alive while discovering peers.

Upgraded peers negotiate [hybrid TLS](../CONNECTION-ENGINE.md#hybrid-data-channel-protection)
automatically. To refuse older peers, make `config` mutable and set
`config.require_hybrid = true;` before joining.

## 4. Subscribe to events

The example subscribes **before** joining so you can see the first phase changes.
Look for `MeshEvent::Peer` when the second device appears. This example observes
events. Your app still needs to handle [approval](#7-roster) before exchanging data.
Keep event logs private as they can contain device identifiers.

The following snippets use `net` from the example and the approved device ID as
`peer_id`. The [chat](../crates/myownmesh-core/examples/two_peer_chat.rs) and
[RPC](../crates/myownmesh-core/examples/echo_rpc.rs) examples use a local broker
to run both sides in one process.

## 5. Typed channels

Run `cargo add serde --features derive`. Use the same channel name and message type on both peers.

```rust
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Debug)]
struct Greeting { from: String, text: String }

let chan = net.channel::<Greeting>("greetings");
let mut sub = chan.subscribe();

// Send to one peer
chan.send_to(&peer_id, &Greeting {
    from: "alice".into(),
    text: "hi bob".into(),
}).await?;

// Broadcast to every active peer
let delivered = chan.broadcast(&Greeting {
    from: "alice".into(),
    text: "hi everyone".into(),
}).await?;
println!("sent to {delivered} peers");

// Receive
while let Some(Ok(msg)) = sub.recv().await {
    println!("{} says: {}", msg.from, msg.body.text);
}
```

## 6. RPC

Run `cargo add serde_json`. Register the handler on one peer and call it
by name on the other.

```rust
let rpc = net.rpc();

// Server side
rpc.serve("echo", |call| async move {
    Ok(myownmesh_core::RpcResponse::from_value(call.payload))
});

// Client side
let resp = rpc.call(
    &peer_id,
    "echo",
    serde_json::json!({ "hello": "world" }),
).await?;
println!("got back: {:?}", resp.body);
```

For a stream, pair `serve_stream` with `call_stream`.

```rust
use tokio::sync::mpsc;

rpc.serve_stream("count", |call| async move {
    let (tx, rx) = mpsc::channel(8);
    let n = call.payload.get("n").and_then(|v| v.as_u64()).unwrap_or(5);
    tokio::spawn(async move {
        for i in 0..n {
            let _ = tx.send(serde_json::json!({ "i": i })).await;
        }
    });
    Ok(rx)
});

let mut stream = rpc.call_stream(&peer_id, "count", serde_json::json!({"n": 3})).await?;
while let Some(chunk) = stream.recv().await {
    println!("{chunk:?}");
}
```

## 7. Roster

Verify the device ID before approving it. An approved peer can reconnect
without prompting on that network. See the [roster example](../crates/myownmesh-core/examples/roster_demo.rs).

```rust
net.roster_approve(&peer_id, "Alice's Laptop").await?;
let peers = net.roster_list().await?;
for entry in peers {
    println!("{}: {}", entry.device_id, entry.label);
}
// To revoke this approval later, call net.roster_remove(&peer_id).await?
```

Leave `auto_approve` off when sharing a network ID with untrusted devices.
Turning it on skips the prompt for new peers.

## 8. Topology

The default is `FullMesh`. To change this device’s connections at runtime,
choose a [topology](../ARCHITECTURE.md#topology) and send it to the engine.

```rust
use myownmesh_core::TopologyMode;

net.set_topology(TopologyMode::Ring { n_preferred: Some(3) }).await?;
```

## 9. Clean shutdown

The example calls `net.leave().await?` on exit. This consumes the joined network
handle and shuts down its sessions. You can still use the mesh for other networks.

## More

[API overview](../crates/myownmesh-core/) · [Wire protocol](PROTOCOL.md) · [Connection recovery](../CONNECTION-ENGINE.md)
