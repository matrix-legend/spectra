use anyhow::Context;
use chrono::Utc;
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::{generate, shells::Shell};
use sha2::{Digest, Sha256};
use spectra_capture::{apply_masking, load_events, CaptureOptions, PiiMasker};
use spectra_ci::render_diff_markdown;
use spectra_config::{
    default_config_path, load_default_if_exists, load_from_path, write_default, SpectraConfig,
};
use spectra_enterprise::{
    analyze_blast_radius, analyze_hotspots, analyze_repo_scale, build_portfolio_report,
    build_release_manifest, build_service_portfolio_snapshot, compute_governance_score,
    default_policy_path, default_registry_path, discover_services_from_spec_dir, evaluate_gate,
    load_policy, load_registry, manifest_to_markdown, registry_get, render_enterprise_report_json,
    render_enterprise_report_markdown, render_portfolio_csv, render_portfolio_markdown,
    render_repo_scale_markdown, validate_registry, write_policy, write_registry, GateEvaluation,
    GateInput, PolicyConfig, PortfolioReport, ServiceRecord, ServiceRegistry, ServiceTier,
};
use spectra_induction::{induce_from_events, InductionOptions};
use spectra_integrations::{
    detect_anomalies, export_datadog_metrics, export_grafana_annotations, export_otel_events,
    export_prometheus, export_sarif_from_diffs, generate_ci_snippet,
    notify_payload_github_markdown, notify_payload_pagerduty, notify_payload_slack,
    send_json_webhook, CiPlatform,
};
use spectra_openapi::import_openapi;
use spectra_specl::{
    diff_specs, endpoint_key, query_spec, read_specl, validate_spec, write_specl, SpeclDocument,
};
use spectra_store::{PortfolioServiceInsert, PortfolioSnapshotInsert, SpecStore};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Parser)]
#[command(
    name = "spectra",
    about = "Spectra Living Specification Engine (comprehensive developer tool)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Observe {
        #[arg(long)]
        service: Option<String>,
        #[arg(long)]
        duration: Option<u64>,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        input: Option<PathBuf>,
        #[arg(long)]
        openapi_seed: Option<PathBuf>,
        #[arg(long)]
        sample_rate: Option<f64>,
        #[arg(long)]
        max_events: Option<usize>,
        #[arg(long)]
        max_body_bytes: Option<usize>,
    },
    Spec {
        #[command(subcommand)]
        command: SpecCommands,
    },
    Check {
        #[arg(long)]
        service: Option<String>,
        #[arg(long, default_value_t = false)]
        strict: bool,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    Import {
        #[command(subcommand)]
        command: ImportCommands,
    },
    Monitor {
        #[command(subcommand)]
        command: MonitorCommands,
    },
    Integrations {
        #[command(subcommand)]
        command: IntegrationCommands,
    },
    Config {
        #[command(subcommand)]
        command: ConfigCommands,
    },
    Doctor {
        #[arg(long)]
        service: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    Git {
        #[command(subcommand)]
        command: GitCommands,
    },
    Analyze {
        #[command(subcommand)]
        command: AnalyzeCommands,
    },
    Enterprise {
        #[command(subcommand)]
        command: EnterpriseCommands,
    },
    Package {
        #[command(subcommand)]
        command: PackageCommands,
    },
    Portfolio {
        #[command(subcommand)]
        command: PortfolioCommands,
    },
    Project {
        #[command(subcommand)]
        command: ProjectCommands,
    },
    Completions {
        #[arg(long, value_enum)]
        shell: ShellArg,
    },
}

#[derive(Subcommand)]
enum SpecCommands {
    Show {
        #[arg(long)]
        service: Option<String>,
        #[arg(long, value_enum, default_value_t = OutputFormat::Yaml)]
        format: OutputFormat,
    },
    Diff {
        #[arg(long)]
        base: PathBuf,
        #[arg(long)]
        head: PathBuf,
        #[arg(long, value_enum, default_value_t = DiffFormat::Json)]
        format: DiffFormat,
    },
    Query {
        #[arg(long)]
        service: Option<String>,
        #[arg(long)]
        q: String,
        #[arg(long, value_enum, default_value_t = QueryFormat::Table)]
        format: QueryFormat,
    },
    Explain {
        #[arg(long)]
        service: Option<String>,
        #[arg(long)]
        endpoint: String,
    },
    History {
        #[arg(long)]
        service: Option<String>,
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    Promote {
        #[arg(long)]
        service: Option<String>,
    },
    Validate {
        #[arg(long)]
        service: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    Stats {
        #[arg(long)]
        service: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum ImportCommands {
    Openapi {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        service: Option<String>,
    },
}

#[derive(Subcommand)]
enum MonitorCommands {
    Report {
        #[arg(long)]
        service: Option<String>,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    Anomalies {
        #[arg(long)]
        service: Option<String>,
        #[arg(long)]
        latency_factor: Option<f64>,
        #[arg(long)]
        confidence_drop: Option<f64>,
        #[arg(long, default_value_t = false)]
        json: bool,
        #[arg(long, default_value_t = false)]
        fail_on_anomaly: bool,
    },
}

#[derive(Subcommand)]
enum IntegrationCommands {
    Export {
        #[arg(long)]
        service: Option<String>,
        #[arg(long, value_enum)]
        target: IntegrationExportTarget,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        latest: bool,
    },
    Notify {
        #[arg(long)]
        service: Option<String>,
        #[arg(long, value_enum)]
        target: IntegrationNotifyTarget,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        webhook_url: Option<String>,
        #[arg(long)]
        bearer_token: Option<String>,
        #[arg(long)]
        latency_factor: Option<f64>,
        #[arg(long)]
        confidence_drop: Option<f64>,
        #[arg(long, default_value_t = false)]
        fail_if_critical: bool,
    },
}

#[derive(Subcommand)]
enum ConfigCommands {
    Init {
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    Show {
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    Validate {
        #[arg(long)]
        path: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum GitCommands {
    Status {
        #[arg(long)]
        service: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    Diff {
        #[arg(long)]
        service: Option<String>,
        #[arg(long, default_value = "HEAD")]
        reference: String,
        #[arg(long, default_value_t = false)]
        latest: bool,
        #[arg(long, value_enum, default_value_t = DiffFormat::Md)]
        format: DiffFormat,
    },
    Snapshot {
        #[arg(long)]
        service: Option<String>,
        #[arg(long)]
        output: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum AnalyzeCommands {
    Hotspots {
        #[arg(long)]
        service: Option<String>,
        #[arg(long, default_value_t = 25)]
        limit: usize,
        #[arg(long, default_value_t = false)]
        latest: bool,
        #[arg(long, value_enum, default_value_t = ReportFormat::Md)]
        format: ReportFormat,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    BlastRadius {
        #[arg(long)]
        service: Option<String>,
        #[arg(long)]
        base: Option<PathBuf>,
        #[arg(long)]
        head: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = ReportFormat::Md)]
        format: ReportFormat,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    Governance {
        #[arg(long)]
        service: Option<String>,
        #[arg(long, default_value_t = false)]
        latest: bool,
        #[arg(long)]
        anomaly_count: Option<usize>,
        #[arg(long)]
        registry: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = ReportFormat::Md)]
        format: ReportFormat,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    RepoScale {
        #[arg(long)]
        root: Option<PathBuf>,
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long, value_enum, default_value_t = ReportFormat::Md)]
        format: ReportFormat,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    Report {
        #[arg(long)]
        service: Option<String>,
        #[arg(long)]
        tier: Option<ServiceTierArg>,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long)]
        registry: Option<PathBuf>,
        #[arg(long)]
        anomaly_count: Option<usize>,
        #[arg(long, value_enum, default_value_t = ReportFormat::Md)]
        format: ReportFormat,
        #[arg(long)]
        output: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum EnterpriseCommands {
    Registry {
        #[command(subcommand)]
        command: EnterpriseRegistryCommands,
    },
    Policy {
        #[command(subcommand)]
        command: EnterprisePolicyCommands,
    },
    Gate {
        #[arg(long)]
        service: Option<String>,
        #[arg(long)]
        tier: Option<ServiceTierArg>,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long)]
        registry: Option<PathBuf>,
        #[arg(long)]
        anomaly_count: Option<usize>,
        #[arg(long, default_value_t = false)]
        json: bool,
        #[arg(long, default_value_t = false)]
        strict: bool,
    },
}

#[derive(Subcommand)]
enum EnterpriseRegistryCommands {
    Init {
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    Show {
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    Validate {
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    Upsert {
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long)]
        service: String,
        #[arg(long)]
        owner_team: String,
        #[arg(long, value_enum)]
        tier: ServiceTierArg,
        #[arg(long)]
        repo: Option<String>,
        #[arg(long)]
        slack_channel: Option<String>,
        #[arg(long)]
        pagerduty_service: Option<String>,
        #[arg(long, value_delimiter = ',')]
        tags: Vec<String>,
    },
    Remove {
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long)]
        service: String,
    },
}

#[derive(Subcommand)]
enum EnterprisePolicyCommands {
    Init {
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    Show {
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    Validate {
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    SetTier {
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long, value_enum)]
        tier: ServiceTierArg,
        #[arg(long)]
        min_confidence: Option<f64>,
        #[arg(long)]
        max_breaking_changes: Option<u32>,
        #[arg(long)]
        max_p95_ms: Option<u64>,
        #[arg(long)]
        max_anomalies: Option<u32>,
    },
}

#[derive(Subcommand)]
enum PackageCommands {
    Manifest {
        #[arg(long)]
        service: Option<String>,
        #[arg(long)]
        base: Option<PathBuf>,
        #[arg(long)]
        head: Option<PathBuf>,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long)]
        registry: Option<PathBuf>,
        #[arg(long)]
        tier: Option<ServiceTierArg>,
        #[arg(long)]
        anomaly_count: Option<usize>,
        #[arg(long, value_enum, default_value_t = PackageFormat::Json)]
        format: PackageFormat,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    Bundle {
        #[arg(long)]
        service: Option<String>,
        #[arg(long)]
        base: Option<PathBuf>,
        #[arg(long)]
        head: Option<PathBuf>,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long)]
        registry: Option<PathBuf>,
        #[arg(long)]
        tier: Option<ServiceTierArg>,
        #[arg(long)]
        anomaly_count: Option<usize>,
        #[arg(long)]
        output_dir: Option<PathBuf>,
    },
    Evidence {
        #[arg(long)]
        service: Option<String>,
        #[arg(long, default_value_t = false)]
        latest: bool,
        #[arg(long)]
        output: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum PortfolioCommands {
    Report {
        #[arg(long)]
        registry: Option<PathBuf>,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long, default_value = "spec/spectra")]
        spec_dir: PathBuf,
        #[arg(long, default_value = ".spectra/latest")]
        latest_dir: PathBuf,
        #[arg(long, default_value_t = false)]
        registry_only: bool,
        #[arg(long, default_value_t = 20)]
        top: usize,
        #[arg(long, value_enum, default_value_t = PortfolioFormat::Md)]
        format: PortfolioFormat,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    Failures {
        #[arg(long)]
        registry: Option<PathBuf>,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long, default_value = "spec/spectra")]
        spec_dir: PathBuf,
        #[arg(long, default_value = ".spectra/latest")]
        latest_dir: PathBuf,
        #[arg(long, default_value_t = false)]
        registry_only: bool,
        #[arg(long, default_value_t = false)]
        json: bool,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    Snapshot {
        #[arg(long)]
        label: Option<String>,
        #[arg(long)]
        registry: Option<PathBuf>,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long, default_value = "spec/spectra")]
        spec_dir: PathBuf,
        #[arg(long, default_value = ".spectra/latest")]
        latest_dir: PathBuf,
        #[arg(long, default_value_t = false)]
        registry_only: bool,
    },
    History {
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        snapshot_id: Option<i64>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum ProjectCommands {
    Init {
        #[arg(long)]
        service: Option<String>,
        #[arg(long, default_value_t = false)]
        force_config: bool,
        #[arg(long, default_value_t = true)]
        update_gitignore: bool,
    },
}

#[derive(Copy, Clone, ValueEnum)]
enum OutputFormat {
    Yaml,
    Json,
    Table,
}

#[derive(Copy, Clone, ValueEnum)]
enum DiffFormat {
    Json,
    Md,
}

#[derive(Copy, Clone, ValueEnum)]
enum QueryFormat {
    Json,
    Table,
}

#[derive(Copy, Clone, ValueEnum)]
enum IntegrationExportTarget {
    Prometheus,
    Otel,
    Datadog,
    Grafana,
    Sarif,
    GithubActions,
    GitlabCi,
    Jenkins,
}

#[derive(Copy, Clone, ValueEnum, PartialEq, Eq)]
enum IntegrationNotifyTarget {
    Slack,
    Pagerduty,
    Github,
}

#[derive(Copy, Clone, ValueEnum)]
enum ReportFormat {
    Json,
    Md,
}

#[derive(Copy, Clone, ValueEnum)]
enum PackageFormat {
    Json,
    Md,
    Yaml,
}

#[derive(Copy, Clone, ValueEnum)]
enum ServiceTierArg {
    Critical,
    High,
    Medium,
    Low,
}

#[derive(Copy, Clone, ValueEnum)]
enum PortfolioFormat {
    Json,
    Md,
    Csv,
}

#[derive(Copy, Clone, ValueEnum)]
enum ShellArg {
    Bash,
    Zsh,
    Fish,
    PowerShell,
    Elvish,
}

impl From<ServiceTierArg> for ServiceTier {
    fn from(value: ServiceTierArg) -> Self {
        match value {
            ServiceTierArg::Critical => ServiceTier::Critical,
            ServiceTierArg::High => ServiceTier::High,
            ServiceTierArg::Medium => ServiceTier::Medium,
            ServiceTierArg::Low => ServiceTier::Low,
        }
    }
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_target(false)
        .init();

    let cfg = load_default_if_exists()?.unwrap_or_default();

    let cli = Cli::parse();
    match cli.command {
        Commands::Observe {
            service,
            duration,
            output,
            input,
            openapi_seed,
            sample_rate,
            max_events,
            max_body_bytes,
        } => cmd_observe(
            &cfg,
            service,
            duration,
            output.as_deref(),
            input.as_deref(),
            openapi_seed.as_deref(),
            sample_rate,
            max_events,
            max_body_bytes,
        ),
        Commands::Spec { command } => match command {
            SpecCommands::Show { service, format } => cmd_spec_show(&cfg, service, format),
            SpecCommands::Diff { base, head, format } => cmd_spec_diff(&base, &head, format),
            SpecCommands::Query { service, q, format } => cmd_spec_query(&cfg, service, &q, format),
            SpecCommands::Explain { service, endpoint } => {
                cmd_spec_explain(&cfg, service, &endpoint)
            }
            SpecCommands::History { service, limit } => cmd_spec_history(&cfg, service, limit),
            SpecCommands::Promote { service } => cmd_spec_promote(&cfg, service),
            SpecCommands::Validate { service, json } => cmd_spec_validate(&cfg, service, json),
            SpecCommands::Stats { service, json } => cmd_spec_stats(&cfg, service, json),
        },
        Commands::Check {
            service,
            strict,
            json,
        } => cmd_check(&cfg, service, strict, json),
        Commands::Import { command } => match command {
            ImportCommands::Openapi { file, service } => cmd_import_openapi(&cfg, &file, service),
        },
        Commands::Monitor { command } => match command {
            MonitorCommands::Report { service, output } => {
                cmd_monitor_report(&cfg, service, output)
            }
            MonitorCommands::Anomalies {
                service,
                latency_factor,
                confidence_drop,
                json,
                fail_on_anomaly,
            } => cmd_monitor_anomalies(
                &cfg,
                service,
                latency_factor,
                confidence_drop,
                json,
                fail_on_anomaly,
            ),
        },
        Commands::Integrations { command } => match command {
            IntegrationCommands::Export {
                service,
                target,
                output,
                latest,
            } => cmd_integrations_export(&cfg, service, target, output, latest),
            IntegrationCommands::Notify {
                service,
                target,
                output,
                webhook_url,
                bearer_token,
                latency_factor,
                confidence_drop,
                fail_if_critical,
            } => cmd_integrations_notify(
                &cfg,
                service,
                target,
                output,
                webhook_url,
                bearer_token,
                latency_factor,
                confidence_drop,
                fail_if_critical,
            ),
        },
        Commands::Config { command } => match command {
            ConfigCommands::Init { path, force } => cmd_config_init(path, force),
            ConfigCommands::Show { path, json } => cmd_config_show(path, json),
            ConfigCommands::Validate { path } => cmd_config_validate(path),
        },
        Commands::Doctor { service, json } => cmd_doctor(&cfg, service, json),
        Commands::Git { command } => match command {
            GitCommands::Status { service, json } => cmd_git_status(&cfg, service, json),
            GitCommands::Diff {
                service,
                reference,
                latest,
                format,
            } => cmd_git_diff(&cfg, service, &reference, latest, format),
            GitCommands::Snapshot { service, output } => cmd_git_snapshot(&cfg, service, output),
        },
        Commands::Analyze { command } => match command {
            AnalyzeCommands::Hotspots {
                service,
                limit,
                latest,
                format,
                output,
            } => cmd_analyze_hotspots(&cfg, service, limit, latest, format, output),
            AnalyzeCommands::BlastRadius {
                service,
                base,
                head,
                format,
                output,
            } => cmd_analyze_blast_radius(&cfg, service, base, head, format, output),
            AnalyzeCommands::Governance {
                service,
                latest,
                anomaly_count,
                registry,
                format,
                output,
            } => cmd_analyze_governance(
                &cfg,
                service,
                latest,
                anomaly_count,
                registry,
                format,
                output,
            ),
            AnalyzeCommands::RepoScale {
                root,
                limit,
                format,
                output,
            } => cmd_analyze_repo_scale(root, limit, format, output),
            AnalyzeCommands::Report {
                service,
                tier,
                policy,
                registry,
                anomaly_count,
                format,
                output,
            } => cmd_analyze_report(
                &cfg,
                service,
                tier,
                policy,
                registry,
                anomaly_count,
                format,
                output,
            ),
        },
        Commands::Enterprise { command } => match command {
            EnterpriseCommands::Registry { command } => match command {
                EnterpriseRegistryCommands::Init { path, force } => {
                    cmd_enterprise_registry_init(path, force)
                }
                EnterpriseRegistryCommands::Show { path, json } => {
                    cmd_enterprise_registry_show(path, json)
                }
                EnterpriseRegistryCommands::Validate { path, json } => {
                    cmd_enterprise_registry_validate(path, json)
                }
                EnterpriseRegistryCommands::Upsert {
                    path,
                    service,
                    owner_team,
                    tier,
                    repo,
                    slack_channel,
                    pagerduty_service,
                    tags,
                } => cmd_enterprise_registry_upsert(
                    path,
                    service,
                    owner_team,
                    tier,
                    repo,
                    slack_channel,
                    pagerduty_service,
                    tags,
                ),
                EnterpriseRegistryCommands::Remove { path, service } => {
                    cmd_enterprise_registry_remove(path, service)
                }
            },
            EnterpriseCommands::Policy { command } => match command {
                EnterprisePolicyCommands::Init { path, force } => {
                    cmd_enterprise_policy_init(path, force)
                }
                EnterprisePolicyCommands::Show { path, json } => {
                    cmd_enterprise_policy_show(path, json)
                }
                EnterprisePolicyCommands::Validate { path, json } => {
                    cmd_enterprise_policy_validate(path, json)
                }
                EnterprisePolicyCommands::SetTier {
                    path,
                    tier,
                    min_confidence,
                    max_breaking_changes,
                    max_p95_ms,
                    max_anomalies,
                } => cmd_enterprise_policy_set_tier(
                    path,
                    tier,
                    min_confidence,
                    max_breaking_changes,
                    max_p95_ms,
                    max_anomalies,
                ),
            },
            EnterpriseCommands::Gate {
                service,
                tier,
                policy,
                registry,
                anomaly_count,
                json,
                strict,
            } => cmd_enterprise_gate(
                &cfg,
                service,
                tier,
                policy,
                registry,
                anomaly_count,
                json,
                strict,
            ),
        },
        Commands::Package { command } => match command {
            PackageCommands::Manifest {
                service,
                base,
                head,
                policy,
                registry,
                tier,
                anomaly_count,
                format,
                output,
            } => cmd_package_manifest(
                &cfg,
                service,
                base,
                head,
                policy,
                registry,
                tier,
                anomaly_count,
                format,
                output,
            ),
            PackageCommands::Bundle {
                service,
                base,
                head,
                policy,
                registry,
                tier,
                anomaly_count,
                output_dir,
            } => cmd_package_bundle(
                &cfg,
                service,
                base,
                head,
                policy,
                registry,
                tier,
                anomaly_count,
                output_dir,
            ),
            PackageCommands::Evidence {
                service,
                latest,
                output,
            } => cmd_package_evidence(&cfg, service, latest, output),
        },
        Commands::Portfolio { command } => match command {
            PortfolioCommands::Report {
                registry,
                policy,
                spec_dir,
                latest_dir,
                registry_only,
                top,
                format,
                output,
            } => cmd_portfolio_report(
                &cfg,
                registry,
                policy,
                spec_dir,
                latest_dir,
                registry_only,
                top,
                format,
                output,
            ),
            PortfolioCommands::Failures {
                registry,
                policy,
                spec_dir,
                latest_dir,
                registry_only,
                json,
                limit,
            } => cmd_portfolio_failures(
                &cfg,
                registry,
                policy,
                spec_dir,
                latest_dir,
                registry_only,
                json,
                limit,
            ),
            PortfolioCommands::Snapshot {
                label,
                registry,
                policy,
                spec_dir,
                latest_dir,
                registry_only,
            } => cmd_portfolio_snapshot(
                &cfg,
                label,
                registry,
                policy,
                spec_dir,
                latest_dir,
                registry_only,
            ),
            PortfolioCommands::History {
                limit,
                snapshot_id,
                json,
            } => cmd_portfolio_history(limit, snapshot_id, json),
        },
        Commands::Project { command } => match command {
            ProjectCommands::Init {
                service,
                force_config,
                update_gitignore,
            } => cmd_project_init(&cfg, service, force_config, update_gitignore),
        },
        Commands::Completions { shell } => cmd_completions(shell),
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_observe(
    cfg: &SpectraConfig,
    service: Option<String>,
    duration: Option<u64>,
    output: Option<&Path>,
    input: Option<&Path>,
    openapi_seed: Option<&Path>,
    sample_rate: Option<f64>,
    max_events: Option<usize>,
    max_body_bytes: Option<usize>,
) -> anyhow::Result<()> {
    let service = resolve_service(cfg, service)?;

    let mut events = load_events(&CaptureOptions {
        service: service.clone(),
        duration_secs: duration.unwrap_or(cfg.observe.duration_secs),
        input_path: input.map(|p| p.display().to_string()),
        sample_rate: sample_rate.unwrap_or(cfg.observe.sample_rate),
        max_events: max_events.unwrap_or(cfg.observe.max_events),
        max_body_bytes: max_body_bytes.unwrap_or(cfg.observe.max_body_bytes),
    })?;

    let masker = PiiMasker::new("spectra-mvp-salt")?;
    apply_masking(&mut events, &masker);

    let imported = if let Some(path) = openapi_seed {
        Some(import_openapi(path, &service)?)
    } else {
        let imported_path = PathBuf::from(format!(".spectra/imported/{}.specl.yaml", service));
        if imported_path.exists() {
            Some(read_specl(&imported_path)?)
        } else {
            None
        }
    };

    let doc = induce_from_events(
        &InductionOptions {
            service: service.clone(),
            hard_threshold: 0.9995,
        },
        &events,
        imported.as_ref(),
    );

    let (canonical, latest) = spec_paths(&service);
    let out = output.unwrap_or(latest.as_path());
    write_specl(out, &doc)?;
    if out != latest.as_path() {
        write_specl(&latest, &doc)?;
    }

    if !canonical.exists() {
        write_specl(&canonical, &doc)?;
    }

    let hash = hash_doc(&doc)?;
    let mut store = SpecStore::open(Path::new(".spectra/index.db"))?;
    store.upsert_spec(&service, out, &hash, &doc)?;

    println!(
        "observed service={} events={} endpoints={} output={} latest={} baseline={}",
        service,
        events.len(),
        doc.endpoints.len(),
        out.display(),
        latest.display(),
        canonical.display()
    );
    Ok(())
}

fn cmd_spec_show(
    cfg: &SpectraConfig,
    service: Option<String>,
    format: OutputFormat,
) -> anyhow::Result<()> {
    let service = resolve_service(cfg, service)?;
    let (canonical, _) = spec_paths(&service);
    let doc = read_specl(&canonical).with_context(|| {
        format!(
            "spec not found for service {} at {}",
            service,
            canonical.display()
        )
    })?;

    match format {
        OutputFormat::Yaml => {
            println!("{}", serde_yaml::to_string(&doc)?);
        }
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&doc)?);
        }
        OutputFormat::Table => {
            println!("METHOD\tPATH\tCONFIDENCE\tOBS\tP95\tINVARIANTS");
            for ep in &doc.endpoints {
                let p95 = ep.latency.as_ref().map(|l| l.p95_ms).unwrap_or(0);
                println!(
                    "{}\t{}\t{:.4}\t{}\t{}\t{}",
                    ep.method,
                    ep.path,
                    ep.confidence,
                    ep.observation_count,
                    p95,
                    ep.invariants.len()
                );
            }
        }
    }
    Ok(())
}

fn cmd_spec_diff(base: &Path, head: &Path, format: DiffFormat) -> anyhow::Result<()> {
    let base_doc = read_specl(base)?;
    let head_doc = read_specl(head)?;
    let diffs = diff_specs(&base_doc, &head_doc);

    match format {
        DiffFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&diffs)?);
        }
        DiffFormat::Md => {
            println!("{}", render_diff_markdown(&diffs));
        }
    }

    let mut store = SpecStore::open(Path::new(".spectra/index.db"))?;
    store.record_diffs(&head_doc.service, &diffs)?;
    Ok(())
}

fn cmd_spec_query(
    cfg: &SpectraConfig,
    service: Option<String>,
    q: &str,
    format: QueryFormat,
) -> anyhow::Result<()> {
    let service = resolve_service(cfg, service)?;
    let (canonical, _) = spec_paths(&service);
    let doc = read_specl(&canonical)?;
    let mut results = query_spec(&doc, q);

    if results.is_empty() {
        let store = SpecStore::open(Path::new(".spectra/index.db"))?;
        let fallback = store.find_endpoint_keys(&service, q, 25)?;
        results = fallback
            .into_iter()
            .map(|endpoint_key| spectra_specl::QueryResult {
                endpoint_key,
                match_reason: "store endpoint key".to_string(),
            })
            .collect();
    }

    match format {
        QueryFormat::Json => println!("{}", serde_json::to_string_pretty(&results)?),
        QueryFormat::Table => {
            println!("ENDPOINT\tMATCH");
            for r in results {
                println!("{}\t{}", r.endpoint_key, r.match_reason);
            }
        }
    }
    Ok(())
}

fn cmd_spec_explain(
    cfg: &SpectraConfig,
    service: Option<String>,
    endpoint: &str,
) -> anyhow::Result<()> {
    let service = resolve_service(cfg, service)?;
    let (canonical, _) = spec_paths(&service);
    let doc = read_specl(&canonical)?;
    let endpoint_norm = endpoint.trim().to_uppercase();

    let found = doc
        .endpoints
        .iter()
        .find(|ep| endpoint_key(ep).to_uppercase() == endpoint_norm)
        .with_context(|| format!("endpoint not found: {}", endpoint))?;

    println!("endpoint: {}", endpoint_key(found));
    println!("confidence: {:.4}", found.confidence);
    println!("observations: {}", found.observation_count);
    if let Some(lat) = &found.latency {
        println!(
            "latency_ms: p50={} p95={} p99={}",
            lat.p50_ms, lat.p95_ms, lat.p99_ms
        );
    }
    if !found.invariants.is_empty() {
        println!("invariants:");
        for inv in &found.invariants {
            println!("- {} ({:.3})", inv.expression, inv.confidence);
        }
    }
    println!("statuses: {:?}", found.status_codes);
    Ok(())
}

fn cmd_spec_history(
    cfg: &SpectraConfig,
    service: Option<String>,
    limit: usize,
) -> anyhow::Result<()> {
    let service = resolve_service(cfg, service)?;
    let store = SpecStore::open(Path::new(".spectra/index.db"))?;
    let versions = store.list_versions(&service, limit)?;
    let diffs = store.recent_diffs(&service, limit)?;

    println!("versions:");
    for v in versions {
        println!(
            "- service={} generated_at={} path={} hash={}",
            v.service,
            v.generated_at,
            v.spec_path,
            &v.spec_hash[..12]
        );
    }
    println!("recent_diffs:");
    for d in diffs {
        println!(
            "- {} {} {} {}",
            d.created_at, d.change_kind, d.endpoint_key, d.details
        );
    }
    Ok(())
}

fn cmd_spec_promote(cfg: &SpectraConfig, service: Option<String>) -> anyhow::Result<()> {
    let service = resolve_service(cfg, service)?;
    let (canonical, latest) = spec_paths(&service);
    if !latest.exists() {
        anyhow::bail!(
            "latest candidate spec does not exist at {}",
            latest.display()
        );
    }
    if let Some(parent) = canonical.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::copy(&latest, &canonical)?;
    println!("promoted {} -> {}", latest.display(), canonical.display());
    Ok(())
}

fn cmd_spec_validate(
    cfg: &SpectraConfig,
    service: Option<String>,
    json: bool,
) -> anyhow::Result<()> {
    let service = resolve_service(cfg, service)?;
    let (canonical, _) = spec_paths(&service);
    let doc = read_specl(&canonical)?;
    let issues = validate_spec(&doc);

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "service": service,
                "valid": issues.is_empty(),
                "issues": issues,
            }))?
        );
    } else if issues.is_empty() {
        println!("spec is valid");
    } else {
        println!("spec validation issues:");
        for issue in issues {
            println!("- {}", issue);
        }
    }
    Ok(())
}

fn cmd_spec_stats(cfg: &SpectraConfig, service: Option<String>, json: bool) -> anyhow::Result<()> {
    let service = resolve_service(cfg, service)?;
    let (canonical, _) = spec_paths(&service);
    let doc = read_specl(&canonical)?;

    let endpoint_count = doc.endpoints.len();
    let topology_count = doc.topology.len();
    let sequence_count = doc.sequences.len();
    let invariant_count: usize = doc.endpoints.iter().map(|e| e.invariants.len()).sum();
    let avg_confidence = if endpoint_count == 0 {
        0.0
    } else {
        doc.endpoints.iter().map(|e| e.confidence).sum::<f64>() / endpoint_count as f64
    };

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "service": service,
                "endpoints": endpoint_count,
                "topology_edges": topology_count,
                "sequence_rules": sequence_count,
                "invariants": invariant_count,
                "avg_confidence": avg_confidence,
            }))?
        );
    } else {
        println!("service: {}", service);
        println!("endpoints: {}", endpoint_count);
        println!("topology_edges: {}", topology_count);
        println!("sequence_rules: {}", sequence_count);
        println!("invariants: {}", invariant_count);
        println!("avg_confidence: {:.4}", avg_confidence);
    }

    Ok(())
}

fn cmd_check(
    cfg: &SpectraConfig,
    service: Option<String>,
    strict: bool,
    json: bool,
) -> anyhow::Result<()> {
    let service = resolve_service(cfg, service)?;
    let (base, candidate) = spec_paths(&service);

    let base_doc = read_specl(&base)
        .with_context(|| format!("missing baseline spec at {}", base.display()))?;
    let candidate_doc = read_specl(&candidate)
        .with_context(|| format!("missing latest observed spec at {}", candidate.display()))?;

    let diffs = diff_specs(&base_doc, &candidate_doc);
    let has_confirmed_break = diffs.iter().any(|d| d.breaking);

    if json {
        let payload = serde_json::json!({
            "service": service,
            "strict": strict,
            "confirmed_break": has_confirmed_break,
            "diff_count": diffs.len(),
            "diffs": diffs,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else if has_confirmed_break {
        println!("check completed with warnings (use --strict to fail)");
    } else {
        println!("check passed: no confirmed behavioral regressions");
    }

    if strict && has_confirmed_break {
        anyhow::bail!("strict mode: confirmed behavioral regressions detected");
    }

    Ok(())
}

fn cmd_import_openapi(
    cfg: &SpectraConfig,
    file: &Path,
    service: Option<String>,
) -> anyhow::Result<()> {
    let service = resolve_service(cfg, service)?;
    let doc = import_openapi(file, &service)?;
    let path = PathBuf::from(format!(".spectra/imported/{}.specl.yaml", service));
    write_specl(&path, &doc)?;
    println!(
        "imported {} endpoints into {}",
        doc.endpoints.len(),
        path.display()
    );
    Ok(())
}

fn cmd_monitor_report(
    cfg: &SpectraConfig,
    service: Option<String>,
    output: Option<PathBuf>,
) -> anyhow::Result<()> {
    let service = resolve_service(cfg, service)?;
    let (canonical, _) = spec_paths(&service);
    let doc = read_specl(&canonical)?;

    let mut report = String::new();
    report.push_str(&format!("# Spectra Report: {}\n\n", service));
    report.push_str(&format!("generated_at: {}\n\n", doc.generated_at));
    report.push_str(&format!("endpoints: {}\n", doc.endpoints.len()));
    report.push_str(&format!("topology_edges: {}\n", doc.topology.len()));
    report.push_str(&format!("sequence_rules: {}\n\n", doc.sequences.len()));

    report.push_str("## Topology\n");
    for edge in &doc.topology {
        report.push_str(&format!(
            "- {} -> {} [{}] count={}\n",
            edge.from, edge.to, edge.protocol, edge.observation_count
        ));
    }

    report.push_str("\n## High Confidence Sequences\n");
    for seq in doc.sequences.iter().filter(|s| s.confidence >= 0.8) {
        report.push_str(&format!(
            "- {} => {} (conf={:.2}, count={})\n",
            seq.from, seq.to, seq.confidence, seq.count
        ));
    }

    write_or_print(output, &report)
}

fn cmd_monitor_anomalies(
    cfg: &SpectraConfig,
    service: Option<String>,
    latency_factor: Option<f64>,
    confidence_drop: Option<f64>,
    json: bool,
    fail_on_anomaly: bool,
) -> anyhow::Result<()> {
    let service = resolve_service(cfg, service)?;
    let (baseline, latest) = load_baseline_latest(&service)?;
    let anomalies = detect_anomalies(
        &baseline,
        &latest,
        latency_factor.unwrap_or(cfg.monitor.latency_factor),
        confidence_drop.unwrap_or(cfg.monitor.confidence_drop),
    );

    if json {
        println!("{}", serde_json::to_string_pretty(&anomalies)?);
    } else if anomalies.is_empty() {
        println!("no anomalies detected");
    } else {
        for a in &anomalies {
            println!(
                "{:?} [{}] {} - {}",
                a.kind, a.severity, a.endpoint, a.details
            );
        }
    }

    if fail_on_anomaly && !anomalies.is_empty() {
        anyhow::bail!("anomalies detected and fail_on_anomaly=true");
    }

    Ok(())
}

fn cmd_integrations_export(
    cfg: &SpectraConfig,
    service: Option<String>,
    target: IntegrationExportTarget,
    output: Option<PathBuf>,
    latest: bool,
) -> anyhow::Result<()> {
    let service = resolve_service(cfg, service)?;
    let (baseline_path, latest_path) = spec_paths(&service);
    let doc = if latest {
        read_specl(&latest_path)?
    } else {
        read_specl(&baseline_path)?
    };

    let payload = match target {
        IntegrationExportTarget::Prometheus => export_prometheus(&doc),
        IntegrationExportTarget::Otel => export_otel_events(&doc),
        IntegrationExportTarget::Datadog => export_datadog_metrics(&doc),
        IntegrationExportTarget::Grafana => export_grafana_annotations(&doc),
        IntegrationExportTarget::Sarif => {
            let latest_doc = read_specl(&latest_path)?;
            let diffs = if latest {
                diff_specs(&read_specl(&baseline_path)?, &latest_doc)
            } else {
                diff_specs(&doc, &latest_doc)
            };
            export_sarif_from_diffs(&service, &diffs)
        }
        IntegrationExportTarget::GithubActions => {
            generate_ci_snippet(CiPlatform::GithubActions, &service)
        }
        IntegrationExportTarget::GitlabCi => generate_ci_snippet(CiPlatform::GitlabCi, &service),
        IntegrationExportTarget::Jenkins => generate_ci_snippet(CiPlatform::Jenkins, &service),
    };

    write_or_print(output, &payload)
}

#[allow(clippy::too_many_arguments)]
fn cmd_integrations_notify(
    cfg: &SpectraConfig,
    service: Option<String>,
    target: IntegrationNotifyTarget,
    output: Option<PathBuf>,
    webhook_url: Option<String>,
    bearer_token: Option<String>,
    latency_factor: Option<f64>,
    confidence_drop: Option<f64>,
    fail_if_critical: bool,
) -> anyhow::Result<()> {
    let service = resolve_service(cfg, service)?;
    let (baseline, latest) = load_baseline_latest(&service)?;
    let anomalies = detect_anomalies(
        &baseline,
        &latest,
        latency_factor.unwrap_or(cfg.monitor.latency_factor),
        confidence_drop.unwrap_or(cfg.monitor.confidence_drop),
    );

    let payload = match target {
        IntegrationNotifyTarget::Slack => notify_payload_slack(&service, &anomalies),
        IntegrationNotifyTarget::Pagerduty => notify_payload_pagerduty(&service, &anomalies),
        IntegrationNotifyTarget::Github => notify_payload_github_markdown(&service, &anomalies),
    };

    if fail_if_critical
        && anomalies
            .iter()
            .any(|a| a.severity.eq_ignore_ascii_case("critical"))
    {
        anyhow::bail!("critical anomalies detected");
    }

    if let Some(url) = webhook_url {
        let json_payload = if target == IntegrationNotifyTarget::Github {
            serde_json::json!({ "body": payload }).to_string()
        } else {
            payload.clone()
        };

        let (status, body) = send_json_webhook(
            &url,
            &json_payload,
            bearer_token.as_deref(),
            cfg.integrations.timeout_secs,
            cfg.integrations.retry_attempts,
            cfg.integrations.retry_backoff_ms,
        )?;
        println!("webhook delivered status={} body={}", status, body);
        Ok(())
    } else {
        write_or_print(output, &payload)
    }
}

fn cmd_config_init(path: Option<PathBuf>, force: bool) -> anyhow::Result<()> {
    let p = path.unwrap_or_else(default_config_path);
    if p.exists() && !force {
        anyhow::bail!(
            "config file already exists at {} (use --force to overwrite)",
            p.display()
        );
    }
    write_default(&p)?;
    println!("wrote default config to {}", p.display());
    Ok(())
}

fn cmd_config_show(path: Option<PathBuf>, json: bool) -> anyhow::Result<()> {
    let p = path.unwrap_or_else(default_config_path);
    let cfg =
        load_from_path(&p).with_context(|| format!("failed to load config at {}", p.display()))?;

    if json {
        println!("{}", serde_json::to_string_pretty(&cfg)?);
    } else {
        println!("{}", toml::to_string_pretty(&cfg)?);
    }
    Ok(())
}

fn cmd_config_validate(path: Option<PathBuf>) -> anyhow::Result<()> {
    let p = path.unwrap_or_else(default_config_path);
    let _ =
        load_from_path(&p).with_context(|| format!("failed to parse config at {}", p.display()))?;
    println!("config is valid: {}", p.display());
    Ok(())
}

fn cmd_doctor(cfg: &SpectraConfig, service: Option<String>, json: bool) -> anyhow::Result<()> {
    let config_path = default_config_path();
    let config_exists = config_path.exists();
    let config_loaded = load_default_if_exists().is_ok();

    let db_ok = SpecStore::open(Path::new(".spectra/index.db")).is_ok();

    let service_name = resolve_service(cfg, service).ok();
    let mut baseline_exists = false;
    let mut latest_exists = false;
    let mut validation_issue_count = 0usize;

    if let Some(svc) = service_name.as_deref() {
        let (baseline, latest) = spec_paths(svc);
        baseline_exists = baseline.exists();
        latest_exists = latest.exists();
        if baseline_exists {
            let doc = read_specl(&baseline)?;
            validation_issue_count = validate_spec(&doc).len();
        }
    }

    let diagnostics = serde_json::json!({
        "config_path": config_path,
        "config_exists": config_exists,
        "config_loaded": config_loaded,
        "database_ok": db_ok,
        "service": service_name,
        "baseline_exists": baseline_exists,
        "latest_exists": latest_exists,
        "validation_issue_count": validation_issue_count,
    });

    if json {
        println!("{}", serde_json::to_string_pretty(&diagnostics)?);
    } else {
        println!("doctor report");
        println!("- config_exists: {}", config_exists);
        println!("- config_loaded: {}", config_loaded);
        println!("- database_ok: {}", db_ok);
        println!("- baseline_exists: {}", baseline_exists);
        println!("- latest_exists: {}", latest_exists);
        println!("- validation_issue_count: {}", validation_issue_count);
    }

    Ok(())
}

fn cmd_git_status(cfg: &SpectraConfig, service: Option<String>, json: bool) -> anyhow::Result<()> {
    require_git_repo()?;

    let branch = run_git_output(&["rev-parse", "--abbrev-ref", "HEAD"])?;
    let head = run_git_output(&["rev-parse", "--short", "HEAD"])?;
    let porcelain = run_git_output(&["status", "--porcelain"])?;
    let dirty_count = porcelain.lines().count();
    let clean = dirty_count == 0;

    let resolved_service = resolve_service(cfg, service).ok();
    let mut baseline_exists = false;
    let mut latest_exists = false;
    let mut diff_count = 0usize;
    let mut breaking_count = 0usize;

    if let Some(svc) = resolved_service.as_deref() {
        let (baseline_path, latest_path) = spec_paths(svc);
        baseline_exists = baseline_path.exists();
        latest_exists = latest_path.exists();
        if baseline_exists && latest_exists {
            let baseline = read_specl(&baseline_path)?;
            let latest = read_specl(&latest_path)?;
            let diffs = diff_specs(&baseline, &latest);
            diff_count = diffs.len();
            breaking_count = diffs.iter().filter(|d| d.breaking).count();
        }
    }

    if json {
        let payload = serde_json::json!({
            "branch": branch,
            "head": head,
            "clean": clean,
            "dirty_count": dirty_count,
            "service": resolved_service,
            "baseline_exists": baseline_exists,
            "latest_exists": latest_exists,
            "diff_count": diff_count,
            "breaking_count": breaking_count,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!("git branch: {}", branch);
        println!("git head: {}", head);
        println!("working_tree_clean: {}", clean);
        println!("dirty_entries: {}", dirty_count);
        if let Some(svc) = resolved_service {
            println!("service: {}", svc);
            println!("baseline_exists: {}", baseline_exists);
            println!("latest_exists: {}", latest_exists);
            println!("spec_diff_count: {}", diff_count);
            println!("breaking_changes: {}", breaking_count);
        }
    }

    Ok(())
}

fn cmd_git_diff(
    cfg: &SpectraConfig,
    service: Option<String>,
    reference: &str,
    latest: bool,
    format: DiffFormat,
) -> anyhow::Result<()> {
    require_git_repo()?;
    let service = resolve_service(cfg, service)?;
    let spec_rel = format!("spec/spectra/{}.specl.yaml", service);
    let ref_spec = run_git_output(&["show", &format!("{}:{}", reference, spec_rel)])?;
    let ref_doc: SpeclDocument = serde_yaml::from_str(&ref_spec)?;

    let (baseline_path, latest_path) = spec_paths(&service);
    let current_doc = if latest {
        read_specl(&latest_path)?
    } else {
        read_specl(&baseline_path)?
    };
    let diffs = diff_specs(&ref_doc, &current_doc);

    match format {
        DiffFormat::Json => println!("{}", serde_json::to_string_pretty(&diffs)?),
        DiffFormat::Md => println!("{}", render_diff_markdown(&diffs)),
    }
    Ok(())
}

fn cmd_git_snapshot(
    cfg: &SpectraConfig,
    service: Option<String>,
    output: Option<PathBuf>,
) -> anyhow::Result<()> {
    require_git_repo()?;
    let service = resolve_service(cfg, service)?;
    let branch = run_git_output(&["rev-parse", "--abbrev-ref", "HEAD"])?;
    let head = run_git_output(&["rev-parse", "--short", "HEAD"])?;
    let (baseline_path, latest_path) = spec_paths(&service);

    let mut text = String::new();
    text.push_str("# Spectra Git Snapshot\n\n");
    text.push_str(&format!("service: {}\n", service));
    text.push_str(&format!("branch: {}\n", branch));
    text.push_str(&format!("head: {}\n", head));
    text.push_str(&format!("baseline_path: {}\n", baseline_path.display()));
    text.push_str(&format!("latest_path: {}\n\n", latest_path.display()));

    if baseline_path.exists() && latest_path.exists() {
        let baseline = read_specl(&baseline_path)?;
        let latest = read_specl(&latest_path)?;
        let diffs = diff_specs(&baseline, &latest);
        text.push_str("## Diff Summary\n");
        text.push_str(&format!("changes: {}\n", diffs.len()));
        text.push_str(&format!(
            "breaking: {}\n\n",
            diffs.iter().filter(|d| d.breaking).count()
        ));
        for d in diffs.iter().take(30) {
            text.push_str(&format!(
                "- {} [{}|{}] {}\n",
                d.key,
                if d.breaking { "breaking" } else { "safe" },
                format!("{:?}", d.severity).to_lowercase(),
                d.details
            ));
        }
    } else {
        text.push_str("No baseline/latest pair available to diff.\n");
    }

    let out_path = output.unwrap_or_else(|| {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        PathBuf::from(format!(".spectra/snapshots/{}-{}.md", ts, service))
    });
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&out_path, text)?;
    println!("wrote snapshot to {}", out_path.display());
    Ok(())
}

fn cmd_analyze_hotspots(
    cfg: &SpectraConfig,
    service: Option<String>,
    limit: usize,
    latest: bool,
    format: ReportFormat,
    output: Option<PathBuf>,
) -> anyhow::Result<()> {
    let service = resolve_service(cfg, service)?;
    let (baseline_path, latest_path) = spec_paths(&service);
    let target_path = if latest { latest_path } else { baseline_path };
    let doc = read_specl(&target_path)?;
    let hotspots = analyze_hotspots(&doc, limit);

    let payload = match format {
        ReportFormat::Json => serde_json::to_string_pretty(&hotspots)?,
        ReportFormat::Md => {
            let mut out = String::new();
            out.push_str(&format!("# Hotspots: {}\n\n", service));
            out.push_str(&format!("source: {}\n\n", target_path.display()));
            for h in hotspots {
                out.push_str(&format!(
                    "- {} risk={:.3} obs={} p95={}ms confidence={:.3} nodes={} depth={}\n",
                    h.endpoint,
                    h.risk_score,
                    h.observations,
                    h.p95_ms,
                    h.confidence,
                    h.complexity_nodes,
                    h.complexity_depth
                ));
            }
            out
        }
    };

    write_or_print(output, &payload)
}

fn cmd_analyze_blast_radius(
    cfg: &SpectraConfig,
    service: Option<String>,
    base: Option<PathBuf>,
    head: Option<PathBuf>,
    format: ReportFormat,
    output: Option<PathBuf>,
) -> anyhow::Result<()> {
    let (base_doc, head_doc, service_name, base_path_text, head_path_text) = match (base, head) {
        (Some(base_path), Some(head_path)) => {
            let base_doc = read_specl(&base_path)?;
            let head_doc = read_specl(&head_path)?;
            (
                base_doc,
                head_doc,
                resolve_service(cfg, service).unwrap_or_else(|_| "unknown".to_string()),
                base_path.display().to_string(),
                head_path.display().to_string(),
            )
        }
        (None, None) => {
            let service_name = resolve_service(cfg, service)?;
            let (base_path, head_path) = spec_paths(&service_name);
            let base_doc = read_specl(&base_path)?;
            let head_doc = read_specl(&head_path)?;
            (
                base_doc,
                head_doc,
                service_name,
                base_path.display().to_string(),
                head_path.display().to_string(),
            )
        }
        _ => anyhow::bail!("must provide both --base and --head together"),
    };

    let diffs = diff_specs(&base_doc, &head_doc);
    let blast = analyze_blast_radius(&base_doc, &head_doc, &diffs);
    let payload = match format {
        ReportFormat::Json => serde_json::to_string_pretty(&serde_json::json!({
            "service": service_name,
            "base": base_path_text,
            "head": head_path_text,
            "diff_count": diffs.len(),
            "blast_radius": blast,
        }))?,
        ReportFormat::Md => {
            let mut out = String::new();
            out.push_str(&format!("# Blast Radius: {}\n\n", service_name));
            out.push_str(&format!("base: {}\n", base_path_text));
            out.push_str(&format!("head: {}\n", head_path_text));
            out.push_str(&format!("diff_count: {}\n", diffs.len()));
            out.push_str(&format!("changed_endpoints: {}\n", blast.changed_endpoints));
            out.push_str(&format!("breaking_changes: {}\n", blast.breaking_changes));
            out.push_str(&format!(
                "impacted_services: {}\n",
                blast.impacted_services.join(", ")
            ));
            out.push_str(&format!(
                "impacted_sequence_rules: {}\n",
                blast.impacted_sequence_rules
            ));
            out.push_str(&format!("severity: {}\n", blast.severity));
            out
        }
    };

    write_or_print(output, &payload)
}

fn cmd_analyze_governance(
    cfg: &SpectraConfig,
    service: Option<String>,
    latest: bool,
    anomaly_count: Option<usize>,
    registry: Option<PathBuf>,
    format: ReportFormat,
    output: Option<PathBuf>,
) -> anyhow::Result<()> {
    let service = resolve_service(cfg, service)?;
    let (baseline_path, latest_path) = spec_paths(&service);
    let current_path = if latest {
        latest_path.clone()
    } else {
        baseline_path.clone()
    };
    let doc = read_specl(&current_path)?;

    let diffs = if baseline_path.exists() && latest_path.exists() {
        let baseline = read_specl(&baseline_path)?;
        let latest_doc = read_specl(&latest_path)?;
        diff_specs(&baseline, &latest_doc)
    } else {
        Vec::new()
    };

    let registry_path = registry.unwrap_or_else(default_registry_path);
    let has_registry_entry = if registry_path.exists() {
        let reg = load_registry(&registry_path)?;
        registry_get(&reg, &service).is_some()
    } else {
        false
    };

    let governance =
        compute_governance_score(&doc, &diffs, anomaly_count.unwrap_or(0), has_registry_entry);

    let payload = match format {
        ReportFormat::Json => serde_json::to_string_pretty(&governance)?,
        ReportFormat::Md => {
            let mut out = String::new();
            out.push_str(&format!("# Governance Score: {}\n\n", service));
            out.push_str(&format!("score: {:.2}\n", governance.score));
            out.push_str(&format!("source: {}\n", current_path.display()));
            if governance.factors.is_empty() {
                out.push_str("factors: none\n");
            } else {
                out.push_str("factors:\n");
                for factor in &governance.factors {
                    out.push_str(&format!("- {}\n", factor));
                }
            }
            out
        }
    };

    write_or_print(output, &payload)
}

fn cmd_analyze_repo_scale(
    root: Option<PathBuf>,
    limit: usize,
    format: ReportFormat,
    output: Option<PathBuf>,
) -> anyhow::Result<()> {
    let root = root.unwrap_or_else(|| PathBuf::from("."));
    let metrics = analyze_repo_scale(&root, limit)?;
    let payload = match format {
        ReportFormat::Json => serde_json::to_string_pretty(&metrics)?,
        ReportFormat::Md => render_repo_scale_markdown(&metrics),
    };
    write_or_print(output, &payload)
}

#[allow(clippy::too_many_arguments)]
fn cmd_analyze_report(
    cfg: &SpectraConfig,
    service: Option<String>,
    tier: Option<ServiceTierArg>,
    policy: Option<PathBuf>,
    registry: Option<PathBuf>,
    anomaly_count: Option<usize>,
    format: ReportFormat,
    output: Option<PathBuf>,
) -> anyhow::Result<()> {
    let service = resolve_service(cfg, service)?;
    let (baseline_path, latest_path) = spec_paths(&service);
    let baseline_doc = read_specl(&baseline_path)?;
    let latest_doc = read_specl(&latest_path)?;
    let diffs = diff_specs(&baseline_doc, &latest_doc);
    let anomalies = detect_anomalies(
        &baseline_doc,
        &latest_doc,
        cfg.monitor.latency_factor,
        cfg.monitor.confidence_drop,
    );

    let registry_path = registry.unwrap_or_else(default_registry_path);
    let registry_doc = if registry_path.exists() {
        load_registry(&registry_path)?
    } else {
        ServiceRegistry::default()
    };
    let registry_entry = registry_get(&registry_doc, &service);
    let resolved_tier = tier
        .map(Into::into)
        .or_else(|| registry_entry.map(|r| r.tier.clone()))
        .unwrap_or(ServiceTier::Medium);

    let policy_path = policy.unwrap_or_else(default_policy_path);
    let policy_doc = if policy_path.exists() {
        load_policy(&policy_path)?
    } else {
        PolicyConfig::default()
    };

    let min_confidence = latest_doc
        .endpoints
        .iter()
        .map(|e| e.confidence)
        .fold(1.0, f64::min);
    let max_p95_ms = latest_doc
        .endpoints
        .iter()
        .filter_map(|e| e.latency.as_ref().map(|l| l.p95_ms))
        .max()
        .unwrap_or(0);
    let breaking_changes = diffs.iter().filter(|d| d.breaking).count();
    let anomaly_total = anomaly_count.unwrap_or(anomalies.len());

    let gate = evaluate_gate(
        &policy_doc,
        GateInput {
            service: service.clone(),
            tier: resolved_tier,
            min_confidence,
            max_p95_ms,
            breaking_changes,
            anomalies: anomaly_total,
        },
    );

    let hotspots = analyze_hotspots(&latest_doc, 25);
    let blast = analyze_blast_radius(&baseline_doc, &latest_doc, &diffs);
    let governance =
        compute_governance_score(&latest_doc, &diffs, anomaly_total, registry_entry.is_some());

    let payload = match format {
        ReportFormat::Json => {
            render_enterprise_report_json(&service, &hotspots, &blast, &governance, &gate)
        }
        ReportFormat::Md => {
            render_enterprise_report_markdown(&service, &hotspots, &blast, &governance, &gate)
        }
    };

    write_or_print(output, &payload)
}

fn cmd_enterprise_registry_init(path: Option<PathBuf>, force: bool) -> anyhow::Result<()> {
    let path = path.unwrap_or_else(default_registry_path);
    if path.exists() && !force {
        anyhow::bail!(
            "registry already exists at {} (use --force to overwrite)",
            path.display()
        );
    }
    write_registry(&path, &ServiceRegistry::default())?;
    println!("wrote enterprise registry to {}", path.display());
    Ok(())
}

fn cmd_enterprise_registry_show(path: Option<PathBuf>, json: bool) -> anyhow::Result<()> {
    let path = path.unwrap_or_else(default_registry_path);
    let registry = if path.exists() {
        load_registry(&path)?
    } else {
        ServiceRegistry::default()
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&registry)?);
    } else {
        println!("registry_path: {}", path.display());
        if registry.services.is_empty() {
            println!("services: <empty>");
        } else {
            println!("services:");
            for svc in registry.services {
                println!(
                    "- {} owner={} tier={}",
                    svc.name,
                    svc.owner_team,
                    service_tier_text(&svc.tier)
                );
            }
        }
    }
    Ok(())
}

fn cmd_enterprise_registry_validate(path: Option<PathBuf>, json: bool) -> anyhow::Result<()> {
    let path = path.unwrap_or_else(default_registry_path);
    let registry = if path.exists() {
        load_registry(&path)?
    } else {
        ServiceRegistry::default()
    };
    let issues = validate_registry(&registry);

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "path": path,
                "valid": issues.is_empty(),
                "issues": issues,
            }))?
        );
    } else if issues.is_empty() {
        println!("registry is valid: {}", path.display());
    } else {
        println!("registry validation issues:");
        for issue in issues {
            println!("- {}", issue);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_enterprise_registry_upsert(
    path: Option<PathBuf>,
    service: String,
    owner_team: String,
    tier: ServiceTierArg,
    repo: Option<String>,
    slack_channel: Option<String>,
    pagerduty_service: Option<String>,
    tags: Vec<String>,
) -> anyhow::Result<()> {
    let path = path.unwrap_or_else(default_registry_path);
    let mut registry = if path.exists() {
        load_registry(&path)?
    } else {
        ServiceRegistry::default()
    };

    let record = ServiceRecord {
        name: service.clone(),
        owner_team,
        tier: tier.into(),
        repo,
        slack_channel,
        pagerduty_service,
        tags,
    };

    if let Some(existing) = registry.services.iter_mut().find(|s| s.name == service) {
        *existing = record;
    } else {
        registry.services.push(record);
    }
    registry.services.sort_by(|a, b| a.name.cmp(&b.name));

    write_registry(&path, &registry)?;
    println!("upserted service {} in {}", service, path.display());
    Ok(())
}

fn cmd_enterprise_registry_remove(path: Option<PathBuf>, service: String) -> anyhow::Result<()> {
    let path = path.unwrap_or_else(default_registry_path);
    let mut registry = load_registry(&path)
        .with_context(|| format!("failed to load registry at {}", path.display()))?;
    let old_len = registry.services.len();
    registry.services.retain(|s| s.name != service);
    if registry.services.len() == old_len {
        anyhow::bail!("service {} not found in registry", service);
    }
    write_registry(&path, &registry)?;
    println!("removed service {} from {}", service, path.display());
    Ok(())
}

fn cmd_enterprise_policy_init(path: Option<PathBuf>, force: bool) -> anyhow::Result<()> {
    let path = path.unwrap_or_else(default_policy_path);
    if path.exists() && !force {
        anyhow::bail!(
            "policy already exists at {} (use --force to overwrite)",
            path.display()
        );
    }
    write_policy(&path, &PolicyConfig::default())?;
    println!("wrote enterprise policy to {}", path.display());
    Ok(())
}

fn cmd_enterprise_policy_show(path: Option<PathBuf>, json: bool) -> anyhow::Result<()> {
    let path = path.unwrap_or_else(default_policy_path);
    let policy = if path.exists() {
        load_policy(&path)?
    } else {
        PolicyConfig::default()
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&policy)?);
    } else {
        println!("{}", toml::to_string_pretty(&policy)?);
    }
    Ok(())
}

fn cmd_enterprise_policy_validate(path: Option<PathBuf>, json: bool) -> anyhow::Result<()> {
    let path = path.unwrap_or_else(default_policy_path);
    let policy = if path.exists() {
        load_policy(&path)?
    } else {
        PolicyConfig::default()
    };
    let issues = validate_policy_config(&policy);
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "path": path,
                "valid": issues.is_empty(),
                "issues": issues,
            }))?
        );
    } else if issues.is_empty() {
        println!("policy is valid");
    } else {
        println!("policy validation issues:");
        for issue in issues {
            println!("- {}", issue);
        }
    }
    Ok(())
}

fn cmd_enterprise_policy_set_tier(
    path: Option<PathBuf>,
    tier: ServiceTierArg,
    min_confidence: Option<f64>,
    max_breaking_changes: Option<u32>,
    max_p95_ms: Option<u64>,
    max_anomalies: Option<u32>,
) -> anyhow::Result<()> {
    let path = path.unwrap_or_else(default_policy_path);
    let mut policy = if path.exists() {
        load_policy(&path)?
    } else {
        PolicyConfig::default()
    };
    let target = match tier {
        ServiceTierArg::Critical => &mut policy.critical,
        ServiceTierArg::High => &mut policy.high,
        ServiceTierArg::Medium => &mut policy.medium,
        ServiceTierArg::Low => &mut policy.low,
    };
    if let Some(v) = min_confidence {
        target.min_confidence = v;
    }
    if let Some(v) = max_breaking_changes {
        target.max_breaking_changes = v;
    }
    if let Some(v) = max_p95_ms {
        target.max_p95_ms = v;
    }
    if let Some(v) = max_anomalies {
        target.max_anomalies = v;
    }
    let issues = validate_policy_config(&policy);
    if !issues.is_empty() {
        anyhow::bail!("invalid policy after update: {}", issues.join("; "));
    }
    write_policy(&path, &policy)?;
    println!(
        "updated tier {} in {}",
        service_tier_arg_text(tier),
        path.display()
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_enterprise_gate(
    cfg: &SpectraConfig,
    service: Option<String>,
    tier: Option<ServiceTierArg>,
    policy: Option<PathBuf>,
    registry: Option<PathBuf>,
    anomaly_count: Option<usize>,
    json: bool,
    strict: bool,
) -> anyhow::Result<()> {
    let service = resolve_service(cfg, service)?;
    let (baseline_path, latest_path) = spec_paths(&service);
    let baseline_doc = read_specl(&baseline_path)?;
    let latest_doc = read_specl(&latest_path)?;
    let diffs = diff_specs(&baseline_doc, &latest_doc);
    let anomalies = detect_anomalies(
        &baseline_doc,
        &latest_doc,
        cfg.monitor.latency_factor,
        cfg.monitor.confidence_drop,
    );

    let registry_path = registry.unwrap_or_else(default_registry_path);
    let registry_doc = if registry_path.exists() {
        load_registry(&registry_path)?
    } else {
        ServiceRegistry::default()
    };
    let registry_entry = registry_get(&registry_doc, &service);
    let resolved_tier = tier
        .map(Into::into)
        .or_else(|| registry_entry.map(|r| r.tier.clone()))
        .unwrap_or(ServiceTier::Medium);

    let policy_path = policy.unwrap_or_else(default_policy_path);
    let policy_doc = if policy_path.exists() {
        load_policy(&policy_path)?
    } else {
        PolicyConfig::default()
    };

    let min_confidence = latest_doc
        .endpoints
        .iter()
        .map(|e| e.confidence)
        .fold(1.0, f64::min);
    let max_p95_ms = latest_doc
        .endpoints
        .iter()
        .filter_map(|e| e.latency.as_ref().map(|l| l.p95_ms))
        .max()
        .unwrap_or(0);
    let breaking_changes = diffs.iter().filter(|d| d.breaking).count();
    let anomaly_total = anomaly_count.unwrap_or(anomalies.len());

    let eval = evaluate_gate(
        &policy_doc,
        GateInput {
            service: service.clone(),
            tier: resolved_tier,
            min_confidence,
            max_p95_ms,
            breaking_changes,
            anomalies: anomaly_total,
        },
    );

    if json {
        println!("{}", serde_json::to_string_pretty(&eval)?);
    } else {
        print_gate_human(&eval);
    }

    if strict && !eval.pass {
        anyhow::bail!("gate failed in strict mode");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_package_manifest(
    cfg: &SpectraConfig,
    service: Option<String>,
    base: Option<PathBuf>,
    head: Option<PathBuf>,
    policy: Option<PathBuf>,
    registry: Option<PathBuf>,
    tier: Option<ServiceTierArg>,
    anomaly_count: Option<usize>,
    format: PackageFormat,
    output: Option<PathBuf>,
) -> anyhow::Result<()> {
    let service = resolve_service(cfg, service)?;
    let (default_base, default_head) = spec_paths(&service);
    let base_path = base.unwrap_or(default_base);
    let head_path = head.unwrap_or(default_head);
    let baseline_doc = read_specl(&base_path)?;
    let latest_doc = read_specl(&head_path)?;
    let diffs = diff_specs(&baseline_doc, &latest_doc);
    let anomalies = detect_anomalies(
        &baseline_doc,
        &latest_doc,
        cfg.monitor.latency_factor,
        cfg.monitor.confidence_drop,
    );

    let registry_path = registry.unwrap_or_else(default_registry_path);
    let registry_doc = if registry_path.exists() {
        load_registry(&registry_path)?
    } else {
        ServiceRegistry::default()
    };
    let registry_entry = registry_get(&registry_doc, &service);
    let resolved_tier = tier
        .map(Into::into)
        .or_else(|| registry_entry.map(|r| r.tier.clone()))
        .unwrap_or(ServiceTier::Medium);

    let policy_path = policy.unwrap_or_else(default_policy_path);
    let policy_doc = if policy_path.exists() {
        load_policy(&policy_path)?
    } else {
        PolicyConfig::default()
    };

    let gate = build_gate_eval(
        &service,
        resolved_tier,
        &latest_doc,
        &diffs,
        anomaly_count.unwrap_or(anomalies.len()),
        &policy_doc,
    );
    let manifest = build_release_manifest(
        &service,
        &base_path,
        &head_path,
        &diffs,
        anomaly_count.unwrap_or(anomalies.len()),
        &gate,
    );

    let payload = match format {
        PackageFormat::Json => serde_json::to_string_pretty(&manifest)?,
        PackageFormat::Md => manifest_to_markdown(&manifest),
        PackageFormat::Yaml => serde_yaml::to_string(&manifest)?,
    };

    write_or_print(output, &payload)
}

#[allow(clippy::too_many_arguments)]
fn cmd_package_bundle(
    cfg: &SpectraConfig,
    service: Option<String>,
    base: Option<PathBuf>,
    head: Option<PathBuf>,
    policy: Option<PathBuf>,
    registry: Option<PathBuf>,
    tier: Option<ServiceTierArg>,
    anomaly_count: Option<usize>,
    output_dir: Option<PathBuf>,
) -> anyhow::Result<()> {
    let service = resolve_service(cfg, service)?;
    let (default_base, default_head) = spec_paths(&service);
    let base_path = base.unwrap_or(default_base);
    let head_path = head.unwrap_or(default_head);
    let baseline_doc = read_specl(&base_path)?;
    let latest_doc = read_specl(&head_path)?;
    let diffs = diff_specs(&baseline_doc, &latest_doc);
    let anomalies = detect_anomalies(
        &baseline_doc,
        &latest_doc,
        cfg.monitor.latency_factor,
        cfg.monitor.confidence_drop,
    );

    let registry_path = registry.unwrap_or_else(default_registry_path);
    let registry_doc = if registry_path.exists() {
        load_registry(&registry_path)?
    } else {
        ServiceRegistry::default()
    };
    let registry_entry = registry_get(&registry_doc, &service);
    let resolved_tier = tier
        .map(Into::into)
        .or_else(|| registry_entry.map(|r| r.tier.clone()))
        .unwrap_or(ServiceTier::Medium);

    let policy_path = policy.unwrap_or_else(default_policy_path);
    let policy_doc = if policy_path.exists() {
        load_policy(&policy_path)?
    } else {
        PolicyConfig::default()
    };

    let anomaly_total = anomaly_count.unwrap_or(anomalies.len());
    let gate = build_gate_eval(
        &service,
        resolved_tier,
        &latest_doc,
        &diffs,
        anomaly_total,
        &policy_doc,
    );
    let manifest = build_release_manifest(
        &service,
        &base_path,
        &head_path,
        &diffs,
        anomaly_total,
        &gate,
    );
    let hotspots = analyze_hotspots(&latest_doc, 50);
    let blast = analyze_blast_radius(&baseline_doc, &latest_doc, &diffs);
    let governance =
        compute_governance_score(&latest_doc, &diffs, anomaly_total, registry_entry.is_some());

    let out_dir = output_dir.unwrap_or_else(|| {
        let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
        PathBuf::from(format!(".spectra/bundles/{}-{}", service, ts))
    });
    fs::create_dir_all(&out_dir)?;
    fs::create_dir_all(out_dir.join("ci"))?;
    fs::create_dir_all(out_dir.join("monitoring"))?;

    fs::write(
        out_dir.join("manifest.json"),
        serde_json::to_string_pretty(&manifest)?,
    )?;
    fs::write(out_dir.join("manifest.md"), manifest_to_markdown(&manifest))?;
    fs::write(
        out_dir.join("diff.json"),
        serde_json::to_string_pretty(&diffs)?,
    )?;
    fs::write(out_dir.join("diff.md"), render_diff_markdown(&diffs))?;
    fs::write(
        out_dir.join("anomalies.json"),
        serde_json::to_string_pretty(&anomalies)?,
    )?;
    fs::write(
        out_dir.join("enterprise_report.json"),
        render_enterprise_report_json(&service, &hotspots, &blast, &governance, &gate),
    )?;
    fs::write(
        out_dir.join("enterprise_report.md"),
        render_enterprise_report_markdown(&service, &hotspots, &blast, &governance, &gate),
    )?;

    fs::write(
        out_dir.join("ci/github-actions.yml"),
        generate_ci_snippet(CiPlatform::GithubActions, &service),
    )?;
    fs::write(
        out_dir.join("ci/gitlab-ci.yml"),
        generate_ci_snippet(CiPlatform::GitlabCi, &service),
    )?;
    fs::write(
        out_dir.join("ci/Jenkinsfile"),
        generate_ci_snippet(CiPlatform::Jenkins, &service),
    )?;

    fs::write(
        out_dir.join("monitoring/prometheus.prom"),
        export_prometheus(&latest_doc),
    )?;
    fs::write(
        out_dir.join("monitoring/otel.ndjson"),
        export_otel_events(&latest_doc),
    )?;
    fs::write(
        out_dir.join("monitoring/datadog.json"),
        export_datadog_metrics(&latest_doc),
    )?;
    fs::write(
        out_dir.join("monitoring/grafana.json"),
        export_grafana_annotations(&latest_doc),
    )?;

    let repo_scale = analyze_repo_scale(Path::new("."), 20)?;
    fs::write(
        out_dir.join("repo_scale.json"),
        serde_json::to_string_pretty(&repo_scale)?,
    )?;
    fs::write(
        out_dir.join("repo_scale.md"),
        render_repo_scale_markdown(&repo_scale),
    )?;

    let mut readme = String::new();
    readme.push_str("# Spectra Bundle\n\n");
    readme.push_str(&format!("service: {}\n", service));
    readme.push_str(&format!("generated_at: {}\n", Utc::now().to_rfc3339()));
    readme.push_str(&format!("base_spec: {}\n", base_path.display()));
    readme.push_str(&format!("head_spec: {}\n", head_path.display()));
    readme.push_str(&format!("gate_pass: {}\n", gate.pass));
    readme.push_str(&format!("diff_count: {}\n", diffs.len()));
    readme.push_str(&format!(
        "breaking_count: {}\n",
        diffs.iter().filter(|d| d.breaking).count()
    ));
    readme.push_str(&format!("anomaly_count: {}\n", anomaly_total));
    fs::write(out_dir.join("README.txt"), readme)?;

    println!("wrote package bundle to {}", out_dir.display());
    Ok(())
}

fn cmd_package_evidence(
    cfg: &SpectraConfig,
    service: Option<String>,
    latest: bool,
    output: Option<PathBuf>,
) -> anyhow::Result<()> {
    let service = resolve_service(cfg, service)?;
    let (baseline_path, latest_path) = spec_paths(&service);
    let source_path = if latest { latest_path } else { baseline_path };
    let doc = read_specl(&source_path)?;

    let endpoint_count = doc.endpoints.len();
    let invariant_count: usize = doc.endpoints.iter().map(|e| e.invariants.len()).sum();
    let avg_confidence = if endpoint_count == 0 {
        0.0
    } else {
        doc.endpoints.iter().map(|e| e.confidence).sum::<f64>() / endpoint_count as f64
    };
    let min_confidence = doc
        .endpoints
        .iter()
        .map(|e| e.confidence)
        .fold(1.0, f64::min);
    let max_confidence = doc
        .endpoints
        .iter()
        .map(|e| e.confidence)
        .fold(0.0, f64::max);

    let mut out = String::new();
    out.push_str("# Spectra Evidence Summary\n\n");
    out.push_str(&format!("service: {}\n", service));
    out.push_str(&format!("source_spec: {}\n", source_path.display()));
    out.push_str(&format!(
        "generated_at: {}\n",
        doc.generated_at.to_rfc3339()
    ));
    out.push_str(&format!("endpoints: {}\n", endpoint_count));
    out.push_str(&format!("topology_edges: {}\n", doc.topology.len()));
    out.push_str(&format!("sequence_rules: {}\n", doc.sequences.len()));
    out.push_str(&format!("invariants: {}\n", invariant_count));
    out.push_str(&format!("avg_confidence: {:.4}\n", avg_confidence));
    out.push_str(&format!("min_confidence: {:.4}\n", min_confidence));
    out.push_str(&format!("max_confidence: {:.4}\n", max_confidence));
    out.push_str("\n## Lowest Confidence Endpoints\n");

    let mut endpoints = doc.endpoints.clone();
    endpoints.sort_by(|a, b| {
        a.confidence
            .partial_cmp(&b.confidence)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    for ep in endpoints.iter().take(20) {
        let p95 = ep.latency.as_ref().map(|l| l.p95_ms).unwrap_or(0);
        out.push_str(&format!(
            "- {} confidence={:.4} observations={} p95_ms={}\n",
            endpoint_key(ep),
            ep.confidence,
            ep.observation_count,
            p95
        ));
    }

    write_or_print(output, &out)
}

#[allow(clippy::too_many_arguments)]
fn cmd_portfolio_report(
    cfg: &SpectraConfig,
    registry: Option<PathBuf>,
    policy: Option<PathBuf>,
    spec_dir: PathBuf,
    latest_dir: PathBuf,
    registry_only: bool,
    top: usize,
    format: PortfolioFormat,
    output: Option<PathBuf>,
) -> anyhow::Result<()> {
    let report =
        collect_portfolio_report(cfg, registry, policy, spec_dir, latest_dir, registry_only)?;

    let payload = match format {
        PortfolioFormat::Json => serde_json::to_string_pretty(&report)?,
        PortfolioFormat::Md => render_portfolio_markdown(&report, top),
        PortfolioFormat::Csv => render_portfolio_csv(&report),
    };
    write_or_print(output, &payload)
}

#[allow(clippy::too_many_arguments)]
fn cmd_portfolio_failures(
    cfg: &SpectraConfig,
    registry: Option<PathBuf>,
    policy: Option<PathBuf>,
    spec_dir: PathBuf,
    latest_dir: PathBuf,
    registry_only: bool,
    json: bool,
    limit: usize,
) -> anyhow::Result<()> {
    let report =
        collect_portfolio_report(cfg, registry, policy, spec_dir, latest_dir, registry_only)?;
    let mut failures = report
        .snapshots
        .into_iter()
        .filter(|s| !s.gate_pass)
        .collect::<Vec<_>>();
    failures.truncate(limit.max(1));

    if json {
        println!("{}", serde_json::to_string_pretty(&failures)?);
    } else if failures.is_empty() {
        println!("no failing services in portfolio");
    } else {
        println!("failing services:");
        for row in failures {
            println!(
                "- {} tier={} risk={:.2} governance={:.2} breaks={} anomalies={} reasons={}",
                row.service,
                service_tier_text(&row.tier),
                row.risk_score,
                row.governance_score,
                row.breaking_count,
                row.anomaly_count,
                if row.gate_reasons.is_empty() {
                    "none".to_string()
                } else {
                    row.gate_reasons.join(" | ")
                }
            );
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_portfolio_snapshot(
    cfg: &SpectraConfig,
    label: Option<String>,
    registry: Option<PathBuf>,
    policy: Option<PathBuf>,
    spec_dir: PathBuf,
    latest_dir: PathBuf,
    registry_only: bool,
) -> anyhow::Result<()> {
    let report =
        collect_portfolio_report(cfg, registry, policy, spec_dir, latest_dir, registry_only)?;
    let snapshot_label =
        label.unwrap_or_else(|| format!("portfolio-{}", Utc::now().format("%Y%m%dT%H%M%SZ")));

    let summary = PortfolioSnapshotInsert {
        label: snapshot_label.clone(),
        service_count: report.service_count,
        failing_gate_count: report.failing_gate_count,
        total_breaking_changes: report.total_breaking_changes,
        total_anomalies: report.total_anomalies,
        average_governance_score: report.average_governance_score,
    };
    let rows = report
        .snapshots
        .iter()
        .map(|s| PortfolioServiceInsert {
            service: s.service.clone(),
            tier: service_tier_text(&s.tier).to_string(),
            gate_pass: s.gate_pass,
            governance_score: s.governance_score,
            diff_count: s.diff_count,
            breaking_count: s.breaking_count,
            anomaly_count: s.anomaly_count,
            endpoint_count: s.endpoint_count,
            avg_confidence: s.avg_confidence,
            min_confidence: s.min_confidence,
            max_p95_ms: s.max_p95_ms,
            risk_score: s.risk_score,
            has_registry_entry: s.has_registry_entry,
            reasons: s.gate_reasons.clone(),
        })
        .collect::<Vec<_>>();

    let mut store = SpecStore::open(Path::new(".spectra/index.db"))?;
    let snapshot_id = store.record_portfolio_snapshot(&summary, &rows)?;
    println!(
        "recorded portfolio snapshot id={} label={} services={} failing={} breaks={} anomalies={}",
        snapshot_id,
        snapshot_label,
        report.service_count,
        report.failing_gate_count,
        report.total_breaking_changes,
        report.total_anomalies
    );
    Ok(())
}

fn cmd_portfolio_history(limit: usize, snapshot_id: Option<i64>, json: bool) -> anyhow::Result<()> {
    let store = SpecStore::open(Path::new(".spectra/index.db"))?;
    if let Some(id) = snapshot_id {
        let rows = store.list_portfolio_services(id, limit)?;
        if json {
            let payload = rows
                .iter()
                .map(|row| {
                    serde_json::json!({
                        "service": row.service,
                        "tier": row.tier,
                        "gate_pass": row.gate_pass,
                        "governance_score": row.governance_score,
                        "diff_count": row.diff_count,
                        "breaking_count": row.breaking_count,
                        "anomaly_count": row.anomaly_count,
                        "risk_score": row.risk_score,
                        "reasons": row.reasons,
                    })
                })
                .collect::<Vec<_>>();
            println!("{}", serde_json::to_string_pretty(&payload)?);
        } else if rows.is_empty() {
            println!("no portfolio service rows for snapshot {}", id);
        } else {
            println!("portfolio snapshot {} service rows:", id);
            for row in rows {
                println!(
                    "- {} tier={} gate_pass={} governance={:.2} breaks={} anomalies={} risk={:.2}",
                    row.service,
                    row.tier,
                    row.gate_pass,
                    row.governance_score,
                    row.breaking_count,
                    row.anomaly_count,
                    row.risk_score
                );
            }
        }
    } else {
        let rows = store.list_portfolio_snapshots(limit)?;
        if json {
            let payload = rows
                .iter()
                .map(|row| {
                    serde_json::json!({
                        "id": row.id,
                        "label": row.label,
                        "created_at": row.created_at,
                        "service_count": row.service_count,
                        "failing_gate_count": row.failing_gate_count,
                        "total_breaking_changes": row.total_breaking_changes,
                        "total_anomalies": row.total_anomalies,
                        "average_governance_score": row.average_governance_score,
                    })
                })
                .collect::<Vec<_>>();
            println!("{}", serde_json::to_string_pretty(&payload)?);
        } else if rows.is_empty() {
            println!("no portfolio snapshots recorded");
        } else {
            println!("portfolio snapshots:");
            for row in rows {
                println!(
                    "- id={} label={} created_at={} services={} failing={} breaks={} anomalies={} governance_avg={:.2}",
                    row.id,
                    row.label,
                    row.created_at,
                    row.service_count,
                    row.failing_gate_count,
                    row.total_breaking_changes,
                    row.total_anomalies,
                    row.average_governance_score
                );
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn collect_portfolio_report(
    cfg: &SpectraConfig,
    registry_path: Option<PathBuf>,
    policy_path: Option<PathBuf>,
    spec_dir: PathBuf,
    latest_dir: PathBuf,
    registry_only: bool,
) -> anyhow::Result<PortfolioReport> {
    let registry_path = registry_path.unwrap_or_else(default_registry_path);
    let registry = if registry_path.exists() {
        load_registry(&registry_path)?
    } else {
        ServiceRegistry::default()
    };
    let policy_path = policy_path.unwrap_or_else(default_policy_path);
    let policy = if policy_path.exists() {
        load_policy(&policy_path)?
    } else {
        PolicyConfig::default()
    };

    let services = collect_portfolio_services(&registry, &spec_dir, &latest_dir, registry_only)?;
    if services.is_empty() {
        anyhow::bail!(
            "no services found for portfolio report (registry_only={}, spec_dir={}, latest_dir={})",
            registry_only,
            spec_dir.display(),
            latest_dir.display()
        );
    }

    let mut snapshots = Vec::new();
    for service in services {
        let baseline_path = spec_dir.join(format!("{}.specl.yaml", service));
        let latest_path = latest_dir.join(format!("{}.specl.yaml", service));
        let Some((baseline_doc, latest_doc)) =
            load_service_docs_for_portfolio(&baseline_path, &latest_path)?
        else {
            continue;
        };

        let diffs = diff_specs(&baseline_doc, &latest_doc);
        let anomalies = detect_anomalies(
            &baseline_doc,
            &latest_doc,
            cfg.monitor.latency_factor,
            cfg.monitor.confidence_drop,
        );
        let registry_entry = registry_get(&registry, &service);
        let tier = registry_entry
            .map(|r| r.tier.clone())
            .unwrap_or(ServiceTier::Medium);

        snapshots.push(build_service_portfolio_snapshot(
            &service,
            tier,
            &latest_doc,
            &diffs,
            anomalies.len(),
            &policy,
            registry_entry.is_some(),
        ));
    }

    if snapshots.is_empty() {
        anyhow::bail!("no readable baseline/latest specs found for portfolio services");
    }
    Ok(build_portfolio_report(snapshots))
}

fn collect_portfolio_services(
    registry: &ServiceRegistry,
    spec_dir: &Path,
    latest_dir: &Path,
    registry_only: bool,
) -> anyhow::Result<Vec<String>> {
    if registry_only {
        let mut names = registry
            .services
            .iter()
            .map(|s| s.name.clone())
            .collect::<Vec<_>>();
        names.sort();
        names.dedup();
        return Ok(names);
    }

    let mut names = HashSet::new();
    for svc in discover_services_from_spec_dir(spec_dir)? {
        names.insert(svc);
    }
    for svc in discover_services_from_spec_dir(latest_dir)? {
        names.insert(svc);
    }
    for svc in &registry.services {
        names.insert(svc.name.clone());
    }
    let mut out = names.into_iter().collect::<Vec<_>>();
    out.sort();
    Ok(out)
}

fn load_service_docs_for_portfolio(
    baseline_path: &Path,
    latest_path: &Path,
) -> anyhow::Result<Option<(SpeclDocument, SpeclDocument)>> {
    match (baseline_path.exists(), latest_path.exists()) {
        (false, false) => Ok(None),
        (true, true) => Ok(Some((read_specl(baseline_path)?, read_specl(latest_path)?))),
        (true, false) => {
            let doc = read_specl(baseline_path)?;
            Ok(Some((doc.clone(), doc)))
        }
        (false, true) => {
            let doc = read_specl(latest_path)?;
            Ok(Some((doc.clone(), doc)))
        }
    }
}

fn cmd_project_init(
    cfg: &SpectraConfig,
    service: Option<String>,
    force_config: bool,
    update_gitignore: bool,
) -> anyhow::Result<()> {
    let default_service = service
        .or_else(|| cfg.defaults.service.clone())
        .unwrap_or_else(|| "my-service".to_string());

    let config_path = default_config_path();
    if config_path.exists() && !force_config {
        println!(
            "config already exists at {} (use --force-config to overwrite)",
            config_path.display()
        );
    } else {
        let mut init_cfg = SpectraConfig::default();
        init_cfg.defaults.service = Some(default_service.clone());
        if let Some(parent) = config_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&config_path, toml::to_string_pretty(&init_cfg)?)?;
        println!("wrote config to {}", config_path.display());
    }

    fs::create_dir_all(".spectra/latest")?;
    fs::create_dir_all(".spectra/imported")?;
    fs::create_dir_all(".spectra/enterprise")?;
    fs::create_dir_all("spec/spectra")?;
    fs::create_dir_all("reports")?;

    if update_gitignore {
        append_gitignore_entries(Path::new(".gitignore"))?;
    }

    println!("project initialized for service={}", default_service);
    println!("next steps:");
    println!(
        "1) spectra observe --service {} --duration 60",
        default_service
    );
    println!("2) spectra spec promote --service {}", default_service);
    println!("3) spectra check --service {} --json", default_service);
    Ok(())
}

fn append_gitignore_entries(path: &Path) -> anyhow::Result<()> {
    let mut existing = String::new();
    if path.exists() {
        existing = fs::read_to_string(path)?;
    }

    let required = [
        ".spectra/latest/",
        ".spectra/imported/",
        ".spectra/index.db",
        ".spectra/bundles/",
        "reports/portfolio/",
        "reports/complex-commerce/",
    ];
    let mut missing = Vec::new();
    for entry in required {
        if !existing.lines().any(|l| l.trim() == entry) {
            missing.push(entry);
        }
    }
    if missing.is_empty() {
        return Ok(());
    }

    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    if !existing.ends_with('\n') && !existing.is_empty() {
        writeln!(file)?;
    }
    writeln!(file, "# Spectra generated artifacts")?;
    for entry in missing {
        writeln!(file, "{}", entry)?;
    }
    Ok(())
}

fn cmd_completions(shell: ShellArg) -> anyhow::Result<()> {
    let mut cmd = Cli::command();
    let shell = match shell {
        ShellArg::Bash => Shell::Bash,
        ShellArg::Zsh => Shell::Zsh,
        ShellArg::Fish => Shell::Fish,
        ShellArg::PowerShell => Shell::PowerShell,
        ShellArg::Elvish => Shell::Elvish,
    };
    generate(shell, &mut cmd, "spectra", &mut std::io::stdout());
    Ok(())
}

fn validate_policy_config(policy: &PolicyConfig) -> Vec<String> {
    let mut issues = Vec::new();
    for (name, tier) in [
        ("critical", &policy.critical),
        ("high", &policy.high),
        ("medium", &policy.medium),
        ("low", &policy.low),
    ] {
        if !(0.0..=1.0).contains(&tier.min_confidence) {
            issues.push(format!(
                "{}.min_confidence out of range: {}",
                name, tier.min_confidence
            ));
        }
        if tier.max_p95_ms == 0 {
            issues.push(format!("{}.max_p95_ms must be > 0", name));
        }
    }
    issues
}

fn build_gate_eval(
    service: &str,
    tier: ServiceTier,
    latest_doc: &SpeclDocument,
    diffs: &[spectra_specl::EndpointDiff],
    anomaly_count: usize,
    policy: &PolicyConfig,
) -> GateEvaluation {
    let min_confidence = latest_doc
        .endpoints
        .iter()
        .map(|e| e.confidence)
        .fold(1.0, f64::min);
    let max_p95_ms = latest_doc
        .endpoints
        .iter()
        .filter_map(|e| e.latency.as_ref().map(|l| l.p95_ms))
        .max()
        .unwrap_or(0);
    let breaking_changes = diffs.iter().filter(|d| d.breaking).count();
    evaluate_gate(
        policy,
        GateInput {
            service: service.to_string(),
            tier,
            min_confidence,
            max_p95_ms,
            breaking_changes,
            anomalies: anomaly_count,
        },
    )
}

fn print_gate_human(eval: &GateEvaluation) {
    println!("gate_pass: {}", eval.pass);
    println!("tier: {}", service_tier_text(&eval.tier));
    println!("min_confidence: {:.4}", eval.input.min_confidence);
    println!("max_p95_ms: {}", eval.input.max_p95_ms);
    println!("breaking_changes: {}", eval.input.breaking_changes);
    println!("anomalies: {}", eval.input.anomalies);
    if eval.reasons.is_empty() {
        println!("reasons: none");
    } else {
        println!("reasons:");
        for reason in &eval.reasons {
            println!("- {}", reason);
        }
    }
}

fn service_tier_text(tier: &ServiceTier) -> &'static str {
    match tier {
        ServiceTier::Critical => "critical",
        ServiceTier::High => "high",
        ServiceTier::Medium => "medium",
        ServiceTier::Low => "low",
    }
}

fn service_tier_arg_text(tier: ServiceTierArg) -> &'static str {
    match tier {
        ServiceTierArg::Critical => "critical",
        ServiceTierArg::High => "high",
        ServiceTierArg::Medium => "medium",
        ServiceTierArg::Low => "low",
    }
}

fn require_git_repo() -> anyhow::Result<()> {
    let inside = run_git_output(&["rev-parse", "--is-inside-work-tree"])?;
    if inside.trim() != "true" {
        anyhow::bail!("current directory is not a git work tree");
    }
    Ok(())
}

fn run_git_output(args: &[&str]) -> anyhow::Result<String> {
    let output = ProcessCommand::new("git").args(args).output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("git {:?} failed: {}", args, stderr.trim());
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn write_or_print(output: Option<PathBuf>, payload: &str) -> anyhow::Result<()> {
    if let Some(output_path) = output {
        if let Some(parent) = output_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&output_path, payload)?;
        println!("wrote output to {}", output_path.display());
    } else {
        println!("{}", payload);
    }
    Ok(())
}

fn load_baseline_latest(service: &str) -> anyhow::Result<(SpeclDocument, SpeclDocument)> {
    let (baseline_path, latest_path) = spec_paths(service);
    let baseline = read_specl(&baseline_path)?;
    let latest = read_specl(&latest_path)?;
    Ok((baseline, latest))
}

fn spec_paths(service: &str) -> (PathBuf, PathBuf) {
    (
        PathBuf::from(format!("spec/spectra/{}.specl.yaml", service)),
        PathBuf::from(format!(".spectra/latest/{}.specl.yaml", service)),
    )
}

fn resolve_service(cfg: &SpectraConfig, service: Option<String>) -> anyhow::Result<String> {
    if let Some(svc) = service {
        if !svc.trim().is_empty() {
            return Ok(svc);
        }
    }
    if let Some(default_svc) = &cfg.defaults.service {
        if !default_svc.trim().is_empty() {
            return Ok(default_svc.clone());
        }
    }
    anyhow::bail!(
        "service not provided. pass --service or set defaults.service in .spectra/config.toml"
    )
}

fn hash_doc(doc: &SpeclDocument) -> anyhow::Result<String> {
    let raw = serde_yaml::to_string(doc)?;
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    Ok(format!("{:x}", hasher.finalize()))
}
