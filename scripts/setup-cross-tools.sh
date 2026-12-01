#!/usr/bin/env bash
set -euo pipefail

case "$1" in
  armv7-unknown-linux-musleabihf) revision=6e6a046f3597613019dd2220638b1abb544acda6 ;; # v0.19.8
  riscv64gc-unknown-linux-musl|aarch64-unknown-linux-musl)
    revision=bbb57ac6a5eb90f53617a5c218fda03080599e4a ;; # v0.20.1
  *) echo "Unsupported appliance target: $1" >&2; exit 1 ;;
esac

tools_dir=$(mktemp -d "$RUNNER_TEMP/myownmesh-cross-tools.XXXXXX")
zig_name=zig-linux-x86_64-0.13.0
zig_archive="$tools_dir/$zig_name.tar.xz"
curl -fsSL -o "$zig_archive" "https://ziglang.org/download/0.13.0/$zig_name.tar.xz"
printf '%s  %s\n' d45312e61ebcc48032b77bc4cf7fd6915c11fa16e4aad116b66c9468211230ea "$zig_archive" | sha256sum --check
tar -xJf "$zig_archive" -C "$tools_dir"
cargo install --git https://github.com/rust-cross/cargo-zigbuild \
  --rev "$revision" --locked --root "$tools_dir/cargo-zigbuild" cargo-zigbuild
printf '%s\n' "$tools_dir/$zig_name" "$tools_dir/cargo-zigbuild/bin" >> "$GITHUB_PATH"
