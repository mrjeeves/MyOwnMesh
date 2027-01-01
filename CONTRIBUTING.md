# Contributing to MyOwnMesh

## Setup

```
just setup       # installs Rust toolchain via rustup
just build       # cargo build --workspace
just check       # Rust formatting, Clippy, tests and GUI checks
```

The pinned toolchain (`rust-toolchain.toml`) is 1.88.0.

## Repository layout

See the [crate map](ARCHITECTURE.md#crates) for runtime, protocol, desktop
and service boundaries. The [engine guide](CONNECTION-ENGINE.md) explains
how the recovery timers interact.

## Workflow

1. Branch from `main`.
2. `just check` must pass before pushing.
3. Open a PR. CI runs `fmt --check`, `clippy -D warnings`, and the
   full test suite across linux-x86_64, macos-aarch64, and
   windows-x86_64.

Include `<!-- ci:hosted -->` in the initial PR body to run all CI jobs on
GitHub-hosted machines and avoid local firewall prompts.

## Code conventions

- **Edge cases are load-bearing.** The connection engine's timing
  constants and the Trystero patch behaviors were each discovered
  by a field bug. If you change one, update
  `CONNECTION-ENGINE.md` and
  `crates/myownmesh-signaling/src/upstream.rs` to match — and the
  commit message should explain which bug your change addresses.

- **Async sync primitives**: use `tokio::sync::*` for cross-task
  coordination, `parking_lot::*` for short critical sections inside
  a task. **Never hold a `parking_lot` guard across an `.await`** —
  the engine driver loop must stay `Send`.

- **Errors at API boundaries**: each lib crate has its own
  `thiserror` enum. `anyhow` lives only in the bin.

- **Comments explain WHY, not WHAT.** Well-named identifiers cover
  the WHAT. Reserve comments for hidden constraints, subtle
  invariants, and field-discovered workarounds.

- **Tests:**
  - Unit tests live alongside the code in `#[cfg(test)] mod tests`.
  - Integration tests live in `crates/myownmesh-core/tests/`.
  - When you add a tunable, add a test that pins its behavior in
    at least one extreme.

## Adding a new protocol message kind

1. Extend [`MeshMessage`](crates/myownmesh-protocol/src/protocol/mod.rs). Preserve the `Unknown` fallback.
2. For optional messages, add a [feature ID](crates/myownmesh-protocol/src/protocol/features.rs) and gate the sender with `peer_supports`.
3. Wire up [inbound dispatch](crates/myownmesh-core/src/engine/mod.rs) and test older peers.
4. Update the [protocol reference](docs/PROTOCOL.md).

## Adding a new topology mode

1. Extend [`TopologyMode`](crates/myownmesh-protocol/src/config.rs).
2. Implement [`Topology`](crates/myownmesh-protocol/src/topology/) and register the selector in `from_mode`.
3. Test both ends of the smallest and largest peer sets, including recovery after a member leaves.

## Cutting a release

See the [release runbook](RELEASE.md).

## Filing issues

If you hit a network blip the engine doesn't recover from cleanly,
the most useful artifact is the diag stream — set
`MYOWNMESH_LOG=debug,myownmesh=trace` and capture the output from
the start of the trouble through recovery. The `[trystero-patch]`
prefix in the logs corresponds to entries in
`crates/myownmesh-signaling/src/upstream.rs` — naming the entry in
your report saves diagnosis time.

## License

MIT. By contributing you agree your changes ship under the same.
