#!/usr/bin/env bash
# Build the rustyMind CLI clients (rmvault, rmctl) for every platform we run
# from ONE place, with cargo-zigbuild inside a rust container:
#   x86_64-unknown-linux-musl   Linux x86_64 (static, any distro)
#   aarch64-unknown-linux-musl  Linux arm64, e.g. Raspberry Pi (static)
#   aarch64-apple-darwin        macOS on Apple silicon
# Output: dist/<target>/{rmvault,rmctl} + dist/SHA256SUMS. Nothing is installed.
#
#   deploy/build-clients.sh            all targets
#   deploy/build-clients.sh <target>   one target
#
# Needs docker. Caches live in docker volumes (rm-zig-*), so reruns are fast.
set -euo pipefail
cd "$(dirname "$0")/.."
TARGETS=("x86_64-unknown-linux-musl" "aarch64-unknown-linux-musl" "aarch64-apple-darwin")
[ $# -gt 0 ] && TARGETS=("$@")
mkdir -p dist
for t in "${TARGETS[@]}"; do
  echo "== building $t"
  docker run --rm \
    -v "$PWD:/build" -v rm-zig-cargo:/usr/local/cargo -v rm-zig-rustup:/usr/local/rustup \
    -v "rm-zig-target-$t:/build/target" \
    -e CARGO_TERM_COLOR=never -w /build rust:1-bookworm bash -euo pipefail -c '
      export PATH=/usr/local/cargo/bin:$PATH
      # zig lives in the container filesystem (not a volume): install it every run
      # (pip cache makes this a few seconds); cargo-zigbuild itself persists in the cargo volume.
      apt-get update -qq && apt-get install -y -qq --no-install-recommends python3-pip python3-venv >/dev/null 2>&1
      python3 -m venv /usr/local/zigvenv && /usr/local/zigvenv/bin/pip install -q ziglang
      command -v cargo-zigbuild >/dev/null || cargo install --locked cargo-zigbuild >/dev/null 2>&1
      export PATH=/usr/local/zigvenv/bin:$PATH
      rustup target add '"$t"' >/dev/null 2>&1
      cargo zigbuild --release --target '"$t"' --bin rmvault --bin rmctl 2>&1 | tail -4
      mkdir -p /build/dist/'"$t"'
      cp target/'"$t"'/release/rmvault target/'"$t"'/release/rmctl /build/dist/'"$t"'/
      chown -R '"$(id -u):$(id -g)"' /build/dist
    '
done
(cd dist && find . -type f \( -name rmvault -o -name rmctl \) -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
echo "== done"; cat dist/SHA256SUMS
