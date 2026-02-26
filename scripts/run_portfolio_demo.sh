#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

OUT_DIR="reports/portfolio"
mkdir -p "$OUT_DIR"
rm -f "$OUT_DIR"/report.md "$OUT_DIR"/report.csv "$OUT_DIR"/failures.json "$OUT_DIR"/history.json

cargo build -p spectra-cli >/dev/null
BIN="$ROOT/target/debug/spectra-cli"

# Build baseline + latest for two services.
"$BIN" import openapi --service sample-order --file examples/sample-order-service/openapi.yaml
"$BIN" observe --service sample-order --input examples/sample-order-service/traffic.ndjson --duration 30
"$BIN" spec promote --service sample-order
"$BIN" observe --service sample-order --input examples/sample-order-service/traffic.ndjson --duration 30

"$BIN" import openapi --service tiny-invoice --file examples/tiny-invoice-service/openapi.yaml
"$BIN" observe --service tiny-invoice --input examples/tiny-invoice-service/traffic.ndjson --duration 30
"$BIN" spec promote --service tiny-invoice
"$BIN" observe --service tiny-invoice --input examples/tiny-invoice-service/traffic.ndjson --duration 30

# Registry + policy.
"$BIN" enterprise registry init --force
"$BIN" enterprise registry upsert --service sample-order --owner-team orders --tier high --repo "github.com/example/orders"
"$BIN" enterprise registry upsert --service tiny-invoice --owner-team billing --tier medium --repo "github.com/example/invoice"
"$BIN" enterprise policy init --force

# Portfolio analytics and persisted snapshot.
"$BIN" portfolio report --format md --output "$OUT_DIR/report.md"
"$BIN" portfolio report --format csv --output "$OUT_DIR/report.csv"
"$BIN" portfolio failures --json > "$OUT_DIR/failures.json"
"$BIN" portfolio snapshot --label "portfolio-demo"
"$BIN" portfolio history --json > "$OUT_DIR/history.json"

echo "portfolio demo complete"
echo "outputs in $OUT_DIR"
