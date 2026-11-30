# Multi-stage Dockerfile for aegis-server (Ed25519 Licensing Server + Embedded Web Console)
FROM rust:1.85-bookworm AS builder

WORKDIR /src
COPY Cargo.toml ./
COPY crates ./crates

RUN cargo build --release -p aegis-server

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -u 10001 -m -d /data aegis

COPY --from=builder /src/target/release/aegis-server /usr/local/bin/aegis-server

USER aegis
WORKDIR /data

ENV AEGIS_BIND=0.0.0.0:8080
ENV AEGIS_DB=/data/aegis_auth.db
ENV AEGIS_PRIVATE_KEY=/data/vendor_private.key

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8080/health || exit 1

ENTRYPOINT ["/usr/local/bin/aegis-server"]
