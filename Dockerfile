FROM node:24-bookworm-slim AS node

FROM rust:bookworm AS workspace
WORKDIR /build
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY src/ src/
COPY protocol/ protocol/
COPY storage/ storage/
COPY web/ web/

FROM workspace AS verify
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY tests/ tests/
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
RUN cargo build --locked --release -p spareroom-web --bins

FROM debian:bookworm-slim
RUN mkdir -p /state /backup /storage /app && chown 10001:10001 /state && chmod 700 /state
WORKDIR /app
COPY --from=build /build/target/release/preflight /usr/local/bin/
COPY --from=build /build/target/release/spareroom-web /usr/local/bin/
USER 10001:10001
ENV SERVER_HOST=0.0.0.0 SERVER_PORT=8000 APP_URL=http://localhost:8000
EXPOSE 8000
ENTRYPOINT ["sh", "-ec", "preflight && exec spareroom-web"]
