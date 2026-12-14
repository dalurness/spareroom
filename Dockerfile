FROM rust:bookworm AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY src/ src/
COPY protocol/ protocol/
COPY storage/ storage/
COPY web/ web/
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
