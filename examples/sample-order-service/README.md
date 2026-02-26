Sample Order Service
====================

This folder contains:
- a minimal Rust HTTP service (`src/main.rs`)
- an OpenAPI file (`openapi.yaml`)
- realistic observed traffic events (`traffic.ndjson`)

Quick demo from repo root:

  cargo run -p spectra-cli -- observe --service sample-order --input examples/sample-order-service/traffic.ndjson --openapi-seed examples/sample-order-service/openapi.yaml
  cargo run -p spectra-cli -- spec show --service sample-order --format table
  cargo run -p spectra-cli -- check --service sample-order --json
