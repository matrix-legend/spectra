#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

cargo build --manifest-path examples/sample-order-service/Cargo.toml

cargo run -q -p spectra-cli -- observe \
  --service sample-order \
  --input examples/sample-order-service/traffic.ndjson \
  --openapi-seed examples/sample-order-service/openapi.yaml

cargo run -q -p spectra-cli -- spec show --service sample-order --format table
cargo run -q -p spectra-cli -- spec validate --service sample-order
cargo run -q -p spectra-cli -- spec stats --service sample-order --json
cargo run -q -p spectra-cli -- spec promote --service sample-order
cargo run -q -p spectra-cli -- check --service sample-order --json
cargo run -q -p spectra-cli -- monitor anomalies --service sample-order --json
cargo run -q -p spectra-cli -- integrations export --service sample-order --target prometheus --output /tmp/sample-order.prom
cargo run -q -p spectra-cli -- integrations notify --service sample-order --target github --output /tmp/sample-order.notify.md

echo "sample demo complete"
