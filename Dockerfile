FROM rust:latest AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends musl-tools \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

# Pre-fetch and compile dependencies first for layer caching.
COPY Cargo.toml Cargo.lock ./
COPY crates/policy-core/Cargo.toml crates/policy-core/Cargo.toml
COPY crates/hermes-guard/Cargo.toml crates/hermes-guard/Cargo.toml
COPY crates/memory-server/Cargo.toml crates/memory-server/Cargo.toml
COPY crates/agent-hook-cli/Cargo.toml crates/agent-hook-cli/Cargo.toml
RUN mkdir -p crates/policy-core/src crates/hermes-guard/src crates/memory-server/src/bin crates/agent-hook-cli/src \
    && printf 'pub fn _stub() {}\n' > crates/policy-core/src/lib.rs \
    && printf 'pub fn _stub() {}\n' > crates/hermes-guard/src/lib.rs \
    && printf 'fn main() {}\n' > crates/hermes-guard/src/main.rs \
    && printf 'pub fn _stub() {}\n' > crates/memory-server/src/lib.rs \
    && printf 'fn main() {}\n' > crates/memory-server/src/main.rs \
    && printf 'fn main() {}\n' > crates/memory-server/src/bin/mcp.rs \
    && printf 'fn main() {}\n' > crates/agent-hook-cli/src/main.rs \
    && ARCH="$(uname -m)" \
    && MUSL_TARGET="${ARCH}-unknown-linux-musl" \
    && rustup target add "${MUSL_TARGET}" \
    && TARGET_LOWER="$(echo "${MUSL_TARGET}" | tr '-' '_')" \
    && TARGET_UPPER="$(echo "${MUSL_TARGET}" | tr '[:lower:]-' '[:upper:]_')" \
    && export "CC_${TARGET_LOWER}=musl-gcc" \
    && export "CARGO_TARGET_${TARGET_UPPER}_LINKER=musl-gcc" \
    && cargo build --release --locked --target "${MUSL_TARGET}" --bin memory-server \
    && rm -rf crates/policy-core/src crates/hermes-guard/src crates/memory-server/src crates/agent-hook-cli/src

# Copy only policy-core and memory-server; hermes-guard and agent-hook-cli remain stubs.
ARG BUILD_ID=container
ENV BUILD_ID=${BUILD_ID}
COPY crates/policy-core crates/policy-core
COPY crates/memory-server crates/memory-server
RUN mkdir -p crates/hermes-guard/src crates/agent-hook-cli/src \
    && printf 'pub fn _stub() {}\n' > crates/hermes-guard/src/lib.rs \
    && printf 'fn main() {}\n' > crates/hermes-guard/src/main.rs \
    && printf 'fn main() {}\n' > crates/agent-hook-cli/src/main.rs \
    && ARCH="$(uname -m)" \
    && MUSL_TARGET="${ARCH}-unknown-linux-musl" \
    && TARGET_LOWER="$(echo "${MUSL_TARGET}" | tr '-' '_')" \
    && TARGET_UPPER="$(echo "${MUSL_TARGET}" | tr '[:lower:]-' '[:upper:]_')" \
    && export "CC_${TARGET_LOWER}=musl-gcc" \
    && export "CARGO_TARGET_${TARGET_UPPER}_LINKER=musl-gcc" \
    && cargo build --release --locked --target "${MUSL_TARGET}" --bin memory-server \
    && mkdir -p /out/tmp /out/memory-sync \
    && cp "target/${MUSL_TARGET}/release/memory-server" /out/memory-server \
    && strip /out/memory-server \
    && chmod 0755 /out/memory-server \
    && chmod 1777 /out/tmp \
    && (! ldd /out/memory-server 2>&1 | grep -q '=>')

FROM scratch

COPY --from=builder /out/memory-server /usr/local/bin/memory-server
COPY --from=builder /out/tmp /tmp
COPY --from=builder /out/memory-sync /memory-sync

ENV AGENT_HOOKD_HOST=0.0.0.0
ENV AGENT_HOOKD_PORT=37241
ENV SYNC_OUTPUT_DIR=/memory-sync/out
ENV SYNC_STATE_PATH=/memory-sync/state.json

EXPOSE 37241

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD ["/usr/local/bin/memory-server", "--healthcheck"]

ENTRYPOINT ["/usr/local/bin/memory-server"]
