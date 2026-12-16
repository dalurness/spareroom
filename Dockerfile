FROM node:24-bookworm-slim AS node

FROM node AS browser-tests
WORKDIR /test
COPY web/package*.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund

FROM rust:bookworm AS workspace
RUN apt-get update && apt-get install -y --no-install-recommends protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY src/ src/
COPY protocol/ protocol/
COPY storage/ storage/
COPY web/ web/
COPY bench/ bench/

FROM workspace AS verify
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY tests/ tests/
COPY --from=browser-tests /test/node_modules web/node_modules/
RUN rustup component add rustfmt clippy && cargo fetch --locked && openssl version
ENV CARGO_NET_OFFLINE=true
RUN node --test web/assets/*.test.mjs
RUN cargo test --workspace --locked
RUN bash tests/peer_tls.sh
RUN cargo run --locked -p spareroom-web --example interop -- /tmp/synthetic \
    && node web/assets/interop.mjs /tmp/synthetic/output
RUN cargo fmt --all -- --check
RUN cargo clippy --locked --workspace --all-targets -- -D warnings

FROM workspace AS build
# Git archives can carry file times older than the compiler cache. Rebuild
# workspace crates (including embedded web assets) while retaining dependencies.
RUN --mount=type=cache,target=/usr/local/cargo/registry --mount=type=cache,target=/build/target \
    cargo clean --release -p spareroom-sim -p spareroom-storage -p spareroom-protocol -p spareroom-web \
    && cargo build --locked --release -p spareroom-web --bins \
    && cp target/release/preflight target/release/spareroom-web /tmp/

FROM debian:bookworm-slim
RUN mkdir -p /backup /app && mkdir -m 700 /state /storage /source /worker1 /worker2 /worker3 /recovery && chown 10001:10001 /state /storage /source /worker1 /worker2 /worker3 /recovery
WORKDIR /app
COPY --from=build /tmp/preflight /usr/local/bin/
COPY --from=build /tmp/spareroom-web /usr/local/bin/
COPY --from=build /usr/bin/openssl /usr/bin/
COPY --from=build /usr/lib/*/libcrypto.so.3 /usr/lib/
COPY --from=build /usr/lib/*/libssl.so.3 /usr/lib/
COPY --from=build /etc/ssl/openssl.cnf /etc/ssl/openssl.cnf
COPY deploy/init.sh deploy/host.sh LICENSE /app/
COPY web/assets/vendor/hash-wasm.LICENSE web/assets/vendor/NOTICES /app/
ENV OPENSSL_CONF=/etc/ssl/openssl.cnf
USER 10001:10001
ENV SERVER_HOST=0.0.0.0 SERVER_PORT=8000 APP_URL=http://localhost:8000
EXPOSE 8000
ENTRYPOINT ["sh", "-ec", "preflight --startup && exec spareroom-web"]
