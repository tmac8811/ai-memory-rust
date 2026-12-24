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
    && cargo build --release --locked --target "${MUSL_TARGET}" --bin agent-hook-cli --bin hermes-guard \
    && rm -rf crates/policy-core/src crates/hermes-guard/src crates/memory-server/src crates/agent-hook-cli/src

# Copy only policy-core, hermes-guard, and agent-hook-cli; memory-server stays a stub.
ARG BUILD_ID=container
ENV BUILD_ID=${BUILD_ID}
COPY crates/policy-core crates/policy-core
COPY crates/hermes-guard crates/hermes-guard
COPY crates/agent-hook-cli crates/agent-hook-cli
RUN mkdir -p crates/memory-server/src/bin \
    && printf 'pub fn _stub() {}\n' > crates/memory-server/src/lib.rs \
    && printf 'fn main() {}\n' > crates/memory-server/src/main.rs \
    && printf 'fn main() {}\n' > crates/memory-server/src/bin/mcp.rs \
    && ARCH="$(uname -m)" \
    && MUSL_TARGET="${ARCH}-unknown-linux-musl" \
    && TARGET_LOWER="$(echo "${MUSL_TARGET}" | tr '-' '_')" \
    && TARGET_UPPER="$(echo "${MUSL_TARGET}" | tr '[:lower:]-' '[:upper:]_')" \
    && export "CC_${TARGET_LOWER}=musl-gcc" \
    && export "CARGO_TARGET_${TARGET_UPPER}_LINKER=musl-gcc" \
    && cargo build --release --locked --target "${MUSL_TARGET}" --bin agent-hook-cli --bin hermes-guard \
    && mkdir -p /out \
    && cp "target/${MUSL_TARGET}/release/agent-hook-cli" /out/agent-hook-cli \
    && cp "target/${MUSL_TARGET}/release/hermes-guard" /out/hermes-guard \
    && strip /out/agent-hook-cli /out/hermes-guard \
    && chmod 0755 /out/agent-hook-cli /out/hermes-guard \
    && (! ldd /out/agent-hook-cli 2>&1 | grep -q '=>') \
    && (! ldd /out/hermes-guard 2>&1 | grep -q '=>')

FROM scratch AS export
COPY --from=builder /out/agent-hook-cli /agent-hook-cli
COPY --from=builder /out/hermes-guard /hermes-guard
