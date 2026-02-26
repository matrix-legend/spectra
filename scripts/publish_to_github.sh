#!/usr/bin/env bash
set -euo pipefail

if ! command -v gh >/dev/null 2>&1; then
  echo "error: GitHub CLI (gh) is required." >&2
  exit 1
fi

if ! gh auth status >/dev/null 2>&1; then
  echo "error: gh is not authenticated. Run: gh auth login" >&2
  exit 1
fi

REPO_NAME="${1:-spectra}"
VISIBILITY="${2:-private}" # private|public|internal
DESCRIPTION="${3:-Spectra - behavioral API specification and governance tool}"

echo "[spectra] creating repo ${REPO_NAME} (${VISIBILITY})..."
gh repo create "$REPO_NAME" \
  --"${VISIBILITY}" \
  --description "$DESCRIPTION" \
  --source . \
  --remote origin \
  --push

echo "[spectra] published successfully."
echo "repo: $(gh repo view --json url -q .url)"
