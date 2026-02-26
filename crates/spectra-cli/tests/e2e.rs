use assert_cmd::cargo::cargo_bin_cmd;
use std::fs;
use std::process::Command as StdCommand;

fn run_git(cwd: &std::path::Path, args: &[&str]) {
    let status = StdCommand::new("git")
        .current_dir(cwd)
        .args(args)
        .status()
        .expect("git should run");
    assert!(status.success(), "git command failed: {:?}", args);
}

#[test]
fn observe_then_run_full_command_set() {
    let tmp = tempfile::tempdir().expect("tempdir");
    fs::create_dir_all(tmp.path().join("spec/spectra")).expect("mkdir");
    run_git(tmp.path(), &["init"]);
    run_git(
        tmp.path(),
        &["config", "user.email", "spectra-test@example.com"],
    );
    run_git(tmp.path(), &["config", "user.name", "Spectra Test"]);
    fs::write(tmp.path().join("README.md"), "spectra e2e").expect("write readme");
    run_git(tmp.path(), &["add", "README.md"]);
    run_git(tmp.path(), &["commit", "-m", "init"]);

    let mut observe = cargo_bin_cmd!("spectra-cli");
    observe
        .current_dir(tmp.path())
        .args(["observe", "--service", "demo", "--duration", "15"])
        .assert()
        .success();

    let mut doctor = cargo_bin_cmd!("spectra-cli");
    doctor
        .current_dir(tmp.path())
        .args(["doctor", "--service", "demo", "--json"])
        .assert()
        .success();

    let mut show = cargo_bin_cmd!("spectra-cli");
    show.current_dir(tmp.path())
        .args(["spec", "show", "--service", "demo", "--format", "table"])
        .assert()
        .success();

    let mut validate = cargo_bin_cmd!("spectra-cli");
    validate
        .current_dir(tmp.path())
        .args(["spec", "validate", "--service", "demo"])
        .assert()
        .success();

    let mut stats = cargo_bin_cmd!("spectra-cli");
    stats
        .current_dir(tmp.path())
        .args(["spec", "stats", "--service", "demo", "--json"])
        .assert()
        .success();

    let mut query = cargo_bin_cmd!("spectra-cli");
    query
        .current_dir(tmp.path())
        .args([
            "spec",
            "query",
            "--service",
            "demo",
            "--q",
            "orders",
            "--format",
            "table",
        ])
        .assert()
        .success();

    let mut explain = cargo_bin_cmd!("spectra-cli");
    explain
        .current_dir(tmp.path())
        .args([
            "spec",
            "explain",
            "--service",
            "demo",
            "--endpoint",
            "POST /api/orders",
        ])
        .assert()
        .success();

    let mut check = cargo_bin_cmd!("spectra-cli");
    check
        .current_dir(tmp.path())
        .args(["check", "--service", "demo", "--json"])
        .assert()
        .success();

    let mut report = cargo_bin_cmd!("spectra-cli");
    report
        .current_dir(tmp.path())
        .args([
            "monitor",
            "report",
            "--service",
            "demo",
            "--output",
            "reports/demo.md",
        ])
        .assert()
        .success();

    let mut anomalies = cargo_bin_cmd!("spectra-cli");
    anomalies
        .current_dir(tmp.path())
        .args(["monitor", "anomalies", "--service", "demo", "--json"])
        .assert()
        .success();

    let mut integration_export = cargo_bin_cmd!("spectra-cli");
    integration_export
        .current_dir(tmp.path())
        .args([
            "integrations",
            "export",
            "--service",
            "demo",
            "--target",
            "prometheus",
            "--output",
            "integrations/prom.txt",
        ])
        .assert()
        .success();

    let mut ci_export = cargo_bin_cmd!("spectra-cli");
    ci_export
        .current_dir(tmp.path())
        .args([
            "integrations",
            "export",
            "--service",
            "demo",
            "--target",
            "github-actions",
            "--output",
            "integrations/gha.yml",
        ])
        .assert()
        .success();

    let mut integration_notify = cargo_bin_cmd!("spectra-cli");
    integration_notify
        .current_dir(tmp.path())
        .args([
            "integrations",
            "notify",
            "--service",
            "demo",
            "--target",
            "github",
            "--output",
            "integrations/notify.md",
        ])
        .assert()
        .success();

    let mut config_init = cargo_bin_cmd!("spectra-cli");
    config_init
        .current_dir(tmp.path())
        .args(["config", "init"])
        .assert()
        .success();

    let mut config_show = cargo_bin_cmd!("spectra-cli");
    config_show
        .current_dir(tmp.path())
        .args(["config", "show", "--json"])
        .assert()
        .success();

    run_git(tmp.path(), &["add", "spec/spectra/demo.specl.yaml"]);
    run_git(tmp.path(), &["commit", "-m", "baseline spec"]);

    let mut git_status = cargo_bin_cmd!("spectra-cli");
    git_status
        .current_dir(tmp.path())
        .args(["git", "status", "--service", "demo", "--json"])
        .assert()
        .success();

    let mut git_diff = cargo_bin_cmd!("spectra-cli");
    git_diff
        .current_dir(tmp.path())
        .args([
            "git",
            "diff",
            "--service",
            "demo",
            "--reference",
            "HEAD",
            "--latest",
            "--format",
            "json",
        ])
        .assert()
        .success();

    let mut git_snapshot = cargo_bin_cmd!("spectra-cli");
    git_snapshot
        .current_dir(tmp.path())
        .args([
            "git",
            "snapshot",
            "--service",
            "demo",
            "--output",
            "integrations/git-snapshot.md",
        ])
        .assert()
        .success();

    let mut sarif_export = cargo_bin_cmd!("spectra-cli");
    sarif_export
        .current_dir(tmp.path())
        .args([
            "integrations",
            "export",
            "--service",
            "demo",
            "--target",
            "sarif",
            "--output",
            "integrations/diff.sarif",
        ])
        .assert()
        .success();

    let mut registry_init = cargo_bin_cmd!("spectra-cli");
    registry_init
        .current_dir(tmp.path())
        .args(["enterprise", "registry", "init", "--force"])
        .assert()
        .success();

    let mut registry_upsert = cargo_bin_cmd!("spectra-cli");
    registry_upsert
        .current_dir(tmp.path())
        .args([
            "enterprise",
            "registry",
            "upsert",
            "--service",
            "demo",
            "--owner-team",
            "platform",
            "--tier",
            "high",
        ])
        .assert()
        .success();

    let mut policy_init = cargo_bin_cmd!("spectra-cli");
    policy_init
        .current_dir(tmp.path())
        .args(["enterprise", "policy", "init", "--force"])
        .assert()
        .success();

    let mut gate = cargo_bin_cmd!("spectra-cli");
    gate.current_dir(tmp.path())
        .args(["enterprise", "gate", "--service", "demo", "--json"])
        .assert()
        .success();

    let mut analyze_hotspots = cargo_bin_cmd!("spectra-cli");
    analyze_hotspots
        .current_dir(tmp.path())
        .args([
            "analyze",
            "hotspots",
            "--service",
            "demo",
            "--format",
            "json",
        ])
        .assert()
        .success();

    let mut analyze_report = cargo_bin_cmd!("spectra-cli");
    analyze_report
        .current_dir(tmp.path())
        .args([
            "analyze",
            "report",
            "--service",
            "demo",
            "--format",
            "md",
            "--output",
            "reports/enterprise.md",
        ])
        .assert()
        .success();

    let mut package_manifest = cargo_bin_cmd!("spectra-cli");
    package_manifest
        .current_dir(tmp.path())
        .args([
            "package",
            "manifest",
            "--service",
            "demo",
            "--format",
            "json",
            "--output",
            "reports/manifest.json",
        ])
        .assert()
        .success();

    let mut package_bundle = cargo_bin_cmd!("spectra-cli");
    package_bundle
        .current_dir(tmp.path())
        .args([
            "package",
            "bundle",
            "--service",
            "demo",
            "--output-dir",
            "reports/bundle",
        ])
        .assert()
        .success();

    let mut portfolio_report = cargo_bin_cmd!("spectra-cli");
    portfolio_report
        .current_dir(tmp.path())
        .args([
            "portfolio",
            "report",
            "--format",
            "json",
            "--output",
            "reports/portfolio.json",
        ])
        .assert()
        .success();

    let mut portfolio_failures = cargo_bin_cmd!("spectra-cli");
    portfolio_failures
        .current_dir(tmp.path())
        .args(["portfolio", "failures", "--json"])
        .assert()
        .success();

    let mut portfolio_snapshot = cargo_bin_cmd!("spectra-cli");
    portfolio_snapshot
        .current_dir(tmp.path())
        .args(["portfolio", "snapshot", "--label", "e2e-snapshot"])
        .assert()
        .success();

    let mut portfolio_history = cargo_bin_cmd!("spectra-cli");
    portfolio_history
        .current_dir(tmp.path())
        .args(["portfolio", "history", "--json"])
        .assert()
        .success();

    assert!(tmp.path().join("reports/demo.md").exists());
    assert!(tmp.path().join("reports/enterprise.md").exists());
    assert!(tmp.path().join("reports/manifest.json").exists());
    assert!(tmp.path().join("reports/portfolio.json").exists());
    assert!(tmp.path().join("reports/bundle/manifest.json").exists());
    assert!(tmp.path().join("integrations/prom.txt").exists());
    assert!(tmp.path().join("integrations/notify.md").exists());
    assert!(tmp.path().join("integrations/gha.yml").exists());
    assert!(tmp.path().join("integrations/git-snapshot.md").exists());
    assert!(tmp.path().join("integrations/diff.sarif").exists());
    assert!(tmp.path().join(".spectra/config.toml").exists());
}

#[test]
fn service_can_be_resolved_from_config_default() {
    let tmp = tempfile::tempdir().expect("tempdir");
    fs::create_dir_all(tmp.path().join(".spectra")).expect("mkdir");

    fs::write(
        tmp.path().join(".spectra/config.toml"),
        r#"
[defaults]
service = "cfg-demo"

[observe]
sample_rate = 1.0
max_events = 1000
max_body_bytes = 8192
duration_secs = 20

[monitor]
latency_factor = 1.5
confidence_drop = 0.1

[integrations]
timeout_secs = 5
"#,
    )
    .expect("write config");

    let mut observe = cargo_bin_cmd!("spectra-cli");
    observe
        .current_dir(tmp.path())
        .args(["observe", "--duration", "10"])
        .assert()
        .success();

    let mut show = cargo_bin_cmd!("spectra-cli");
    show.current_dir(tmp.path())
        .args(["spec", "show", "--format", "table"])
        .assert()
        .success();
}
