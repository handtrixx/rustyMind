# rustyMind - multi-stage Rust build. Builder and runtime on the same glibc
# (bookworm) so the binary cannot hit a newer-glibc host.
FROM rust:1-bookworm AS builder
WORKDIR /build

# Dependency cache layer: build the deps with stub binaries first (one per [[bin]]).
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src/bin \
    && echo "fn main() {}" > src/main.rs \
    && echo "fn main() {}" > src/bin/rmvault.rs \
    && echo "fn main() {}" > src/bin/rmctl.rs \
    && cargo build --release \
    && rm -rf src

COPY src ./src
# The dep-cache build above left artifacts NEWER than the copied sources (rsync
# preserves mtimes), so cargo would reuse the stub binaries. Touch all mains to
# force the real crate to rebuild against the cached deps.
RUN touch src/main.rs src/bin/rmvault.rs src/bin/rmctl.rs && cargo build --release

FROM debian:bookworm-slim
# git + ca-certificates: the optional kb git mirror (KB_MIRROR_*) shells out to
# git over https; the mirror's askpass helper keeps tokens out of URLs/argv.
# tzdata: the TZ variable needs the zone files (log lines, audit timestamps, write dates).
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates curl tzdata \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /build/target/release/rustymind /usr/local/bin/rustymind
COPY --from=builder /build/target/release/rmvault /usr/local/bin/rmvault
COPY --from=builder /build/target/release/rmctl /usr/local/bin/rmctl
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
# The entrypoint starts as root only to set up (ownership of /data, time zone check) and then runs the
# service as PUID:PGID (default 1000:1000), with UMASK and TZ applied. A container started with
# `user:` / `--user` skips the user switch.
EXPOSE 8000
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]