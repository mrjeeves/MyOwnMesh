# MyOwnMesh GUI

The Tauri and Svelte desktop app connects to the daemon through its local
control socket. See [connecting two devices](../README.md#desktop-gui) for
first use.

## Layout

Choose a network to see connections from this device. Select a peer on
the map or search [Connections](../docs/images/connections.png) to inspect
its path, latency and data protection. A dotted outline marks an offline device.
The topology picker shows the configured shape. The map only draws links
observed here.

Use **Roster** for approved devices and **Security** for data protection,
owner recovery and public fallback. **Governance** holds proposals and
signatures. **Settings** changes this network’s configuration.

| On this device | What you can do |
| --- | --- |
| Approvals | Compare the device suffix and session code, then approve or deny requests across networks. |
| Services | [Configure listeners](../docs/SERVICES.md) and check which ones are running. [View the panel](../docs/images/services.png). |
| Updates | Check the installed version, staged update, channel, schedule and release feed. |
| Device name | Edit the label or export the public identity. |
| Activity | Search events or show warnings and errors only. |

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

## Offline UI tests

From `gui/`, run `pnpm check`, `pnpm test` and `pnpm build`. The tests run
the Svelte UI in headless Chrome with a simulated Tauri bridge. They open
no local server and use no real device data. Set `CHROME_PATH` to select
a Chromium executable and `MOM_SCREENSHOTS` to save sample screenshots.

## Wire protocol

The [Tauri client](src-tauri/src/control_client.rs) and CLI use the daemon’s
[JSON control protocol](../crates/myownmesh/src/control.rs). A separate
subscription streams events. The backend emits `mesh://event` and
[the Svelte client](src/mesh-client.svelte.ts) updates the view.
