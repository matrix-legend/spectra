FROM rust:1.76-slim AS builder
WORKDIR /build
COPY . .
RUN cargo build --release -p spectra-cli

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /workspace
COPY --from=builder /build/target/release/spectra-cli /usr/local/bin/spectra
COPY docker/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
