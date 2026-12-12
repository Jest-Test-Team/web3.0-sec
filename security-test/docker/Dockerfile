# ChainEvidence Guard — security-test container image (Rust)
# Scanned by Trivy container + Snyk Container + Checkov (dockerfile)

FROM rust:1.85-slim AS builder
WORKDIR /build
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libssl-dev && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release

# SECURITY-DEMO: running as root is a container finding. Switch to non-root in prod.
FROM debian:bookworm-slim
WORKDIR /app
COPY --from=builder /build/target/release/ceg-security-test /usr/local/bin/ceg-security-test
# RUN useradd -m ceg && USER ceg   # <-- uncomment to fix the container finding
ENTRYPOINT ["/usr/local/bin/ceg-security-test"]
