#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "[spectra] building release binary..."
cargo build --release -p spectra-cli

INSTALL_DIR="${HOME}/.local/bin"
mkdir -p "$INSTALL_DIR"

# Install canonical binary and a friendly `spectra` launcher.
cp target/release/spectra-cli "$INSTALL_DIR/spectra-cli"
cat >"$INSTALL_DIR/spectra" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
exec "${HOME}/.local/bin/spectra-cli" "$@"
EOF
chmod +x "$INSTALL_DIR/spectra"

echo "[spectra] installed:"
echo "  - $INSTALL_DIR/spectra-cli"
echo "  - $INSTALL_DIR/spectra"
echo
echo "If needed, add this to your shell profile:"
echo "  export PATH=\"\$HOME/.local/bin:\$PATH\""
echo
echo "Verify:"
echo "  spectra --help"
