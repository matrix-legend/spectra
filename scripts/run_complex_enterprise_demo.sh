#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

SERVICE="complex-commerce"
FIXTURE_DIR="examples/complex-commerce-platform"
OUT_DIR="reports/complex-commerce"
BUNDLE_DIR="$OUT_DIR/bundle"

mkdir -p "$OUT_DIR"
rm -f \
  "$OUT_DIR"/check.json \
  "$OUT_DIR"/anomalies.json \
  "$OUT_DIR"/hotspots.md \
  "$OUT_DIR"/blast-radius.md \
  "$OUT_DIR"/governance.json \
  "$OUT_DIR"/enterprise-report.md \
  "$OUT_DIR"/gate.json \
  "$OUT_DIR"/manifest.md \
  "$OUT_DIR"/evidence.md \
  "$OUT_DIR"/repo-scale.json \
  "$OUT_DIR"/sarif.json \
  "$OUT_DIR"/prometheus.prom
rm -rf "$BUNDLE_DIR"

cargo build -p spectra-cli >/dev/null
BIN="$ROOT/target/debug/spectra-cli"

# Seed initial imported contract model.
"$BIN" import openapi --service "$SERVICE" --file "$FIXTURE_DIR/openapi.yaml"

# Build baseline then promote.
"$BIN" observe --service "$SERVICE" --input "$FIXTURE_DIR/traffic-baseline.ndjson" --duration 60
"$BIN" spec promote --service "$SERVICE"

# Re-observe latest behavior with drift.
"$BIN" observe --service "$SERVICE" --input "$FIXTURE_DIR/traffic-latest.ndjson" --duration 60

# Enterprise ownership and gating policy bootstrap.
"$BIN" enterprise registry init --force
"$BIN" enterprise registry upsert \
  --service "$SERVICE" \
  --owner-team "checkout-platform" \
  --tier critical \
  --repo "github.com/example/complex-commerce" \
  --slack-channel "#checkout-ops" \
  --pagerduty-service "checkout-critical" \
  --tags "payments,checkout,platform"

"$BIN" enterprise policy init --force
"$BIN" enterprise policy set-tier \
  --tier critical \
  --min-confidence 0.97 \
  --max-breaking-changes 0 \
  --max-p95-ms 180 \
  --max-anomalies 0

# Deep analysis outputs.
"$BIN" check --service "$SERVICE" --json > "$OUT_DIR/check.json"
"$BIN" monitor anomalies --service "$SERVICE" --json > "$OUT_DIR/anomalies.json"
"$BIN" analyze hotspots --service "$SERVICE" --latest --format md > "$OUT_DIR/hotspots.md"
"$BIN" analyze blast-radius --service "$SERVICE" --format md > "$OUT_DIR/blast-radius.md"
"$BIN" analyze governance --service "$SERVICE" --latest --format json > "$OUT_DIR/governance.json"
"$BIN" analyze report --service "$SERVICE" --format md > "$OUT_DIR/enterprise-report.md"
"$BIN" enterprise gate --service "$SERVICE" --json > "$OUT_DIR/gate.json"

# Packaging and operational exports.
"$BIN" package manifest --service "$SERVICE" --format md > "$OUT_DIR/manifest.md"
"$BIN" package evidence --service "$SERVICE" --latest > "$OUT_DIR/evidence.md"
"$BIN" package bundle --service "$SERVICE" --output-dir "$BUNDLE_DIR"
"$BIN" analyze repo-scale --root . --format json > "$OUT_DIR/repo-scale.json"
"$BIN" integrations export --service "$SERVICE" --target sarif > "$OUT_DIR/sarif.json"
"$BIN" integrations export --service "$SERVICE" --target prometheus --latest > "$OUT_DIR/prometheus.prom"

echo "complex enterprise demo complete"
echo "outputs in $OUT_DIR"
