# Daikon — build stage
FROM rust:1-slim AS builder
WORKDIR /app
COPY . .
RUN cargo build --release --bin daikon-server

# Runtime stage: distroless (no shell, no package manager — minimal attack surface)
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /app/target/release/daikon-server /usr/local/bin/daikon-server
EXPOSE 6379
USER nonroot:nonroot
ENTRYPOINT ["daikon-server"]