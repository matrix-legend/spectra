# Spectra Beginner Guide

This guide explains Spectra from scratch:

1. What it is
2. Why you would use it
3. How to use it in a small project
4. How to scale it to teams and enterprise environments

If this is your first time, read this top-to-bottom once, then copy the quick-start commands.

---

## 1) What Spectra Is

Spectra is a **behavioral API specification tool**.

It watches real HTTP traffic, learns what your service actually does, and writes that behavior into a machine-readable spec file (`.specl.yaml`).

It helps you answer:

- "What does my API really return in production-like traffic?"
- "Did this PR introduce a breaking behavior change?"
- "Which endpoints are risky or unstable?"
- "Which services are failing policy gates in our org?"

---

## 2) Core Idea in 30 Seconds

Spectra keeps two specs for each service:

- **Baseline spec**: your accepted contract  
  `spec/spectra/<service>.specl.yaml`
- **Latest spec**: newly observed behavior  
  `.spectra/latest/<service>.specl.yaml`

Then it compares them:

- no breaking differences -> safe
- breaking differences -> warning or fail (strict mode)

---

## 3) Install / Build

From repo root:

```bash
cargo build --workspace
```

Run CLI:

```bash
cargo run -p spectra-cli -- --help
```

### Install Globally (recommended)

So you can run `spectra ...` from any project folder:

```bash
./scripts/install_spectra.sh
```

Then in any repo:

```bash
spectra --help
```

Optional quality checks:

```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

---

## 4) Quick Start (Personal Project)

Assume service name `my-api`.

### Step 0: Initialize current project folder for Spectra

From your project root:

```bash
spectra project init --service my-api
```

This creates Spectra directories/config and adds common generated-artifact ignores to `.gitignore`.

### Step A: (Optional) Create default config

```bash
spectra config init
```

### Step B: Observe behavior and generate latest spec

```bash
spectra observe --service my-api --duration 60
```

### Step C: Inspect what was learned

```bash
spectra spec show --service my-api --format table
```

### Step D: First-time baseline promotion

```bash
spectra spec promote --service my-api
```

Now your baseline exists at:

`spec/spectra/my-api.specl.yaml`

### Step E: Future runs (drift detection)

```bash
spectra observe --service my-api --duration 60
spectra check --service my-api --json
```

---

## 5) Typical Daily Workflow

1. Developer changes API code
2. Run `observe` with test/staging traffic
3. Run `check`
4. If intended change, run `spec promote`
5. If unintended/breaking, fix code or adjust policy

Useful commands:

```bash
# Validate spec structure
spectra spec validate --service my-api

# Stats summary
spectra spec stats --service my-api --json

# Search in contract
spectra spec query --service my-api --q "orders"

# Explain one endpoint
spectra spec explain --service my-api --endpoint "POST /api/orders"
```

---

## 6) Command Groups (Simple Mental Model)

- `observe` = collect runtime evidence and build latest spec
- `spec` = inspect/query/promote/validate specs
- `check` = compare baseline vs latest for regressions
- `monitor` = anomaly detection and reports
- `integrations` = export payloads (Prometheus, SARIF, CI snippets, notifications)
- `enterprise` = ownership registry, policy, service gate
- `analyze` = hotspots, blast radius, governance, repo scale
- `package` = release artifacts/bundles
- `portfolio` = fleet-wide, multi-service governance
- `git` = git-aware status/diff/snapshot helpers

---

## 7) Bringing Spectra Into an Existing Project

Recommended rollout:

1. Pick one service (`--service`)
2. Generate baseline with known-good traffic
3. Run `check` in CI in warn mode first
4. Move critical services to strict mode later

For OpenAPI-first teams:

```bash
spectra import openapi --service my-api --file openapi.yaml
```

This seeds contracts, then observation confirms/updates them.

---

## 8) CI/CD Integration (Team Scale)

Per-service check:

```bash
spectra check --service my-api --strict
```

Useful exports:

```bash
# SARIF for code scanning
spectra integrations export --service my-api --target sarif --output integrations/diff.sarif

# CI templates
spectra integrations export --service my-api --target github-actions
spectra integrations export --service my-api --target gitlab-ci
```

Included GitHub composite actions:

- `.github/actions/spectra-check/action.yml`
- `.github/actions/spectra-portfolio/action.yml`

---

## 9) Enterprise Policy and Ownership

Initialize enterprise config:

```bash
spectra enterprise registry init --force
spectra enterprise policy init --force
```

Register a service owner:

```bash
spectra enterprise registry upsert \
  --service my-api \
  --owner-team platform \
  --tier high
```

Run gate:

```bash
spectra enterprise gate --service my-api --json
```

Use `--strict` to fail pipelines when gate fails.

---

## 10) Deep Analysis Features

Hotspot ranking:

```bash
spectra analyze hotspots --service my-api --latest --format md
```

Blast radius:

```bash
spectra analyze blast-radius --service my-api --format md
```

Governance score:

```bash
spectra analyze governance --service my-api --latest --format json
```

Combined executive report:

```bash
spectra analyze report --service my-api --format md
```

Repo scale analysis:

```bash
spectra analyze repo-scale --root . --format md
```

---

## 11) Release Packaging

Generate manifest:

```bash
spectra package manifest --service my-api --format md
```

Generate full bundle:

```bash
spectra package bundle --service my-api --output-dir reports/my-api-bundle
```

Bundle contains manifest, diffs, anomaly report, enterprise report, CI snippets, monitoring exports, and repo-scale outputs.

---

## 12) Fleet-Scale Governance (`portfolio`)

Use this when you have many services/teams.

Fleet report:

```bash
spectra portfolio report --format md --output reports/portfolio.md
```

List failing services:

```bash
spectra portfolio failures --json
```

Persist history snapshot:

```bash
spectra portfolio snapshot --label nightly-main
```

Read history:

```bash
spectra portfolio history --json
spectra portfolio history --snapshot-id 1 --json
```

---

## 13) Where Files Go

- Baseline specs: `spec/spectra/`
- Latest specs: `.spectra/latest/`
- Imported seeds: `.spectra/imported/`
- Enterprise registry/policy: `.spectra/enterprise/`
- SQLite index/history: `.spectra/index.db`
- Bundles/reports: usually under `reports/` or `.spectra/bundles/`

---

## 14) Common Problems and Fixes

### "service not provided"

Pass `--service <name>` or set:

```toml
[defaults]
service = "my-api"
```

in `.spectra/config.toml`.

### "missing baseline spec"

Run:

1. `observe`
2. `spec promote`

### Too many warnings in early rollout

Start in warn mode (`check` without `--strict`), then tighten policy per tier.

### Want deterministic demos/tests

Use `--input <traffic.ndjson>` instead of live collection.

---

## 15) Suggested Adoption Path

### Solo developer / personal project

- use `observe`, `spec show`, `check`, `spec promote`

### Small team

- add `check` in CI
- use `monitor anomalies`
- generate SARIF and markdown summaries

### Large org / enterprise

- enforce `enterprise registry` ownership
- tune `enterprise policy` by service tier
- run `enterprise gate --strict` on critical services
- run `portfolio report/snapshot/history` for fleet governance
- generate `package bundle` for release evidence

---

## 16) Demo Scripts Included

Run these to see real outputs quickly:

```bash
./scripts/run_sample_project_demo.sh
./scripts/run_complex_enterprise_demo.sh
./scripts/run_portfolio_demo.sh
```

---

## 18) Publish to Your GitHub Account

If this project is ready and your `gh` CLI is authenticated:

```bash
./scripts/publish_to_github.sh <repo-name> <private|public|internal> "repo description"
```

Example:

```bash
./scripts/publish_to_github.sh spectra public "Spectra behavioral spec platform"
```

This script creates the repo, sets `origin`, and pushes current code.

---

## 19) Final Practical Advice

Start simple:

1. One service
2. One baseline
3. One CI check

Then scale feature-by-feature (anomalies, enterprise gate, portfolio) as your team grows.
