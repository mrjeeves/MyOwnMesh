# MyOwnMesh GUI

The Tauri and Svelte desktop app connects to the daemon through its local
control socket. See [connecting two devices](../README.md#desktop-gui) for
first use.

## Layout

Select a peer in the graph to see its link and latency. Use the gear next
to a network in the sidebar to open its settings.

| In Settings | What you can do |
| --- | --- |
| Approvals | Compare the device suffix and session code, then approve or deny requests across networks. |
| Networks | Add a network, inspect [connections](../docs/images/connections.png), set link protection, manage the roster or review governance proposals. |
| Services | [Configure listeners](../docs/SERVICES.md) and check which ones are running. [View the panel](../docs/images/services.png). |
| Updates | Check the installed version, staged update, channel, schedule and release feed. |
| Identity | Inspect this device’s identity. |
| Activity | Follow connection and signaling events. Quiet mode keeps warnings and errors visible. |

## Run

Install Rust, Node.js, pnpm and the [Tauri system dependencies](https://v2.tauri.app/start/prerequisites/).
From the repository root, run `just serve` and `just dev` in separate terminals.
The equivalent commands without `just` are below.

```sh
# Terminal 1
cargo run --locked -p myownmesh --bin myownmesh -- serve
```

```sh
# Terminal 2
cd gui
pnpm install --frozen-lockfile
pnpm tauri dev
```

Vite uses port 1421. Run `pnpm tauri build` from `gui/` for a release build.

## Wire protocol

The [Tauri client](src-tauri/src/control_client.rs) and CLI use the daemon’s
[JSON control protocol](../crates/myownmesh/src/control.rs). A separate
subscription streams events. The backend emits `mesh://event` and
[the Svelte client](src/mesh-client.svelte.ts) updates the view.
