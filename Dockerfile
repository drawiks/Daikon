# Daikon — build stage
# rust:1-slim has no C toolchain; jemalloc-sys and vendored Lua need cc/make.
FROM rust:1-slim AS builder
ARG RUST_TOOLCHAIN=nightly-2026-11-26
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
    && rm -rf /var/lib/apt/lists/*
RUN rustup toolchain install "${RUST_TOOLCHAIN}" --profile minimal
ENV RUSTUP_TOOLCHAIN=${RUST_TOOLCHAIN}
WORKDIR /app
COPY . .
RUN cargo build --release --bin daikon-server

# Runtime stage: distroless (no shell, no package manager — minimal attack surface)
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /app/target/release/daikon-server /usr/local/bin/daikon-server
EXPOSE 6379
USER nonroot:nonroot
ENTRYPOINT ["daikon-server"]
