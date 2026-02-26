# Spectra Dev Tool

Spectra is a Linux-first behavioral specification tool that observes HTTP/JSON runtime behavior,
produces SPECL artifacts, validates behavioral drift, detects anomalies, and exports integration payloads.

## Build and Test

```bash
cargo build --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Install as `spectra` (global)

```bash
./scripts/install_spectra.sh
spectra --help
```

This installs launchers into `~/.local/bin`, so after `cd` into any repo you can run:

```bash
spectra <command> ...
```

## Quick Start

```bash
# Initialize current project for Spectra
spectra project init --service my-api

# (Optional) initialize config
spectra config init

# Observe traffic and create latest spec
spectra observe --service my-api --duration 120

# Show baseline spec
spectra spec show --service my-api --format table

# Validate and summarize
spectra spec validate --service my-api
spectra spec stats --service my-api --json

# Check drift (warn by default, fail with --strict)
spectra check --service my-api --json

# Detect anomalies
spectra monitor anomalies --service my-api --json

# Promote latest to baseline when intentional
spectra spec promote --service my-api
```

## Integrations

```bash
# Monitoring payloads
cargo run -p spectra-cli -- integrations export --service my-api --target prometheus --output integrations/prom.txt
cargo run -p spectra-cli -- integrations export --service my-api --target datadog --output integrations/datadog.json
cargo run -p spectra-cli -- integrations export --service my-api --target github-actions --output integrations/gha.yml
cargo run -p spectra-cli -- integrations export --service my-api --target sarif --output integrations/diff.sarif

# Notification payloads
cargo run -p spectra-cli -- integrations notify --service my-api --target github --output integrations/notify.md
cargo run -p spectra-cli -- integrations notify --service my-api --target slack --webhook-url https://hooks.slack.com/services/...
```

GitHub Actions included:
- `.github/actions/spectra-check/action.yml`
- `.github/actions/spectra-portfolio/action.yml`

## Deep Analysis and Enterprise Gating

```bash
# Endpoint risk ranking and blast radius
cargo run -p spectra-cli -- analyze hotspots --service my-api --latest --format md
cargo run -p spectra-cli -- analyze blast-radius --service my-api --format md

# Ownership registry and policy
cargo run -p spectra-cli -- enterprise registry init --force
cargo run -p spectra-cli -- enterprise registry upsert --service my-api --owner-team platform --tier high
cargo run -p spectra-cli -- enterprise policy init --force

# Enterprise release gate
cargo run -p spectra-cli -- enterprise gate --service my-api --json

# Package release artifacts
cargo run -p spectra-cli -- package manifest --service my-api --format md
cargo run -p spectra-cli -- package bundle --service my-api --output-dir reports/my-api-bundle
```

## Portfolio Governance (Many Services)

```bash
# Fleet report from all specs under spec/spectra and .spectra/latest
cargo run -p spectra-cli -- portfolio report --format md --output reports/portfolio.md

# Export fleet summary as CSV for BI tooling
cargo run -p spectra-cli -- portfolio report --format csv --output reports/portfolio.csv

# Persist a historical fleet snapshot
cargo run -p spectra-cli -- portfolio snapshot --label nightly-main

# Query snapshot history or inspect one snapshot
cargo run -p spectra-cli -- portfolio history --json
cargo run -p spectra-cli -- portfolio history --snapshot-id 12 --json
```

## Diagnostics

```bash
cargo run -p spectra-cli -- doctor --service my-api --json
```

## Git Integration

```bash
# Repo + spec status
cargo run -p spectra-cli -- git status --service my-api --json

# Compare current spec against a git ref
cargo run -p spectra-cli -- git diff --service my-api --reference HEAD --latest --format md

# Write markdown snapshot artifact
cargo run -p spectra-cli -- git snapshot --service my-api --output .spectra/snapshots/my-api.md
```

## Sample Project

A runnable sample project and data are included:

- `examples/sample-order-service/`
- `scripts/run_sample_project_demo.sh`
- `examples/complex-commerce-platform/`
- `scripts/run_complex_enterprise_demo.sh`
- `scripts/run_portfolio_demo.sh`

Run demo:

```bash
./scripts/run_sample_project_demo.sh
```

## Publish to GitHub

With authenticated GitHub CLI (`gh auth login` done):

```bash
./scripts/publish_to_github.sh <repo-name> <private|public|internal> "description"
```

## Command Reference

Detailed plain-text command guide:

- `docs/SPECTRA_COMMANDS.txt`
