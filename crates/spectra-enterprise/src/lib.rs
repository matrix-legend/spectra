use chrono::Utc;
use serde::{Deserialize, Serialize};
use spectra_specl::{
    endpoint_key, validate_spec, DiffSeverity, EndpointDiff, SchemaNode, SpeclDocument,
};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Component;
use std::path::{Path, PathBuf};

pub const DEFAULT_REGISTRY_PATH: &str = ".spectra/enterprise/registry.toml";
pub const DEFAULT_POLICY_PATH: &str = ".spectra/enterprise/policy.toml";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ServiceTier {
    Critical,
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceRecord {
    pub name: String,
    pub owner_team: String,
    pub tier: ServiceTier,
    pub repo: Option<String>,
    pub slack_channel: Option<String>,
    pub pagerduty_service: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ServiceRegistry {
    pub services: Vec<ServiceRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TierPolicy {
    pub min_confidence: f64,
    pub max_breaking_changes: u32,
    pub max_p95_ms: u64,
    pub max_anomalies: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyConfig {
    pub critical: TierPolicy,
    pub high: TierPolicy,
    pub medium: TierPolicy,
    pub low: TierPolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hotspot {
    pub endpoint: String,
    pub observations: u64,
    pub p95_ms: u64,
    pub confidence: f64,
    pub complexity_nodes: usize,
    pub complexity_depth: usize,
    pub risk_score: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlastRadiusReport {
    pub changed_endpoints: usize,
    pub breaking_changes: usize,
    pub impacted_services: Vec<String>,
    pub impacted_sequence_rules: usize,
    pub severity: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GovernanceScore {
    pub service: String,
    pub score: f64,
    pub factors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateInput {
    pub service: String,
    pub tier: ServiceTier,
    pub min_confidence: f64,
    pub max_p95_ms: u64,
    pub breaking_changes: usize,
    pub anomalies: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateEvaluation {
    pub pass: bool,
    pub tier: ServiceTier,
    pub reasons: Vec<String>,
    pub input: GateInput,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseManifest {
    pub service: String,
    pub generated_at: String,
    pub baseline_spec_path: String,
    pub latest_spec_path: String,
    pub diff_count: usize,
    pub breaking_count: usize,
    pub anomaly_count: usize,
    pub gate_pass: bool,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoExtensionMetric {
    pub extension: String,
    pub files: usize,
    pub lines: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoLargeFile {
    pub path: String,
    pub lines: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoScaleMetrics {
    pub root: String,
    pub file_count: usize,
    pub source_file_count: usize,
    pub total_lines: u64,
    pub total_bytes: u64,
    pub by_extension: Vec<RepoExtensionMetric>,
    pub largest_files: Vec<RepoLargeFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortfolioServiceSnapshot {
    pub service: String,
    pub tier: ServiceTier,
    pub gate_pass: bool,
    pub gate_reasons: Vec<String>,
    pub governance_score: f64,
    pub diff_count: usize,
    pub breaking_count: usize,
    pub anomaly_count: usize,
    pub endpoint_count: usize,
    pub avg_confidence: f64,
    pub min_confidence: f64,
    pub max_p95_ms: u64,
    pub risk_score: f64,
    pub has_registry_entry: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortfolioReport {
    pub generated_at: String,
    pub service_count: usize,
    pub failing_gate_count: usize,
    pub total_breaking_changes: usize,
    pub total_anomalies: usize,
    pub average_governance_score: f64,
    pub snapshots: Vec<PortfolioServiceSnapshot>,
}

impl Default for TierPolicy {
    fn default() -> Self {
        Self {
            min_confidence: 0.95,
            max_breaking_changes: 0,
            max_p95_ms: 250,
            max_anomalies: 0,
        }
    }
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            critical: TierPolicy {
                min_confidence: 0.99,
                max_breaking_changes: 0,
                max_p95_ms: 120,
                max_anomalies: 0,
            },
            high: TierPolicy {
                min_confidence: 0.97,
                max_breaking_changes: 0,
                max_p95_ms: 180,
                max_anomalies: 1,
            },
            medium: TierPolicy {
                min_confidence: 0.95,
                max_breaking_changes: 1,
                max_p95_ms: 250,
                max_anomalies: 2,
            },
            low: TierPolicy {
                min_confidence: 0.90,
                max_breaking_changes: 2,
                max_p95_ms: 450,
                max_anomalies: 4,
            },
        }
    }
}

pub fn default_registry_path() -> PathBuf {
    PathBuf::from(DEFAULT_REGISTRY_PATH)
}

pub fn default_policy_path() -> PathBuf {
    PathBuf::from(DEFAULT_POLICY_PATH)
}

pub fn load_registry(path: &Path) -> anyhow::Result<ServiceRegistry> {
    let content = std::fs::read_to_string(path)?;
    Ok(toml::from_str(&content)?)
}

pub fn write_registry(path: &Path, registry: &ServiceRegistry) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let content = toml::to_string_pretty(registry)?;
    std::fs::write(path, content)?;
    Ok(())
}

pub fn load_policy(path: &Path) -> anyhow::Result<PolicyConfig> {
    let content = std::fs::read_to_string(path)?;
    Ok(toml::from_str(&content)?)
}

pub fn write_policy(path: &Path, policy: &PolicyConfig) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let content = toml::to_string_pretty(policy)?;
    std::fs::write(path, content)?;
    Ok(())
}

pub fn validate_registry(registry: &ServiceRegistry) -> Vec<String> {
    let mut issues = Vec::new();
    let mut names = HashSet::new();
    for svc in &registry.services {
        if svc.name.trim().is_empty() {
            issues.push("service has empty name".to_string());
        }
        if svc.owner_team.trim().is_empty() {
            issues.push(format!("service {} missing owner_team", svc.name));
        }
        if !names.insert(svc.name.clone()) {
            issues.push(format!("duplicate service name {}", svc.name));
        }
    }
    issues
}

pub fn registry_get<'a>(registry: &'a ServiceRegistry, service: &str) -> Option<&'a ServiceRecord> {
    registry.services.iter().find(|s| s.name == service)
}

pub fn policy_for_tier<'a>(policy: &'a PolicyConfig, tier: &ServiceTier) -> &'a TierPolicy {
    match tier {
        ServiceTier::Critical => &policy.critical,
        ServiceTier::High => &policy.high,
        ServiceTier::Medium => &policy.medium,
        ServiceTier::Low => &policy.low,
    }
}

pub fn evaluate_gate(policy: &PolicyConfig, input: GateInput) -> GateEvaluation {
    let tier_policy = policy_for_tier(policy, &input.tier);
    let mut reasons = Vec::new();

    if input.min_confidence < tier_policy.min_confidence {
        reasons.push(format!(
            "min confidence {:.3} below threshold {:.3}",
            input.min_confidence, tier_policy.min_confidence
        ));
    }
    if input.max_p95_ms > tier_policy.max_p95_ms {
        reasons.push(format!(
            "max p95 {}ms above threshold {}ms",
            input.max_p95_ms, tier_policy.max_p95_ms
        ));
    }
    if input.breaking_changes as u32 > tier_policy.max_breaking_changes {
        reasons.push(format!(
            "breaking changes {} exceed threshold {}",
            input.breaking_changes, tier_policy.max_breaking_changes
        ));
    }
    if input.anomalies as u32 > tier_policy.max_anomalies {
        reasons.push(format!(
            "anomalies {} exceed threshold {}",
            input.anomalies, tier_policy.max_anomalies
        ));
    }

    GateEvaluation {
        pass: reasons.is_empty(),
        tier: input.tier.clone(),
        reasons,
        input,
    }
}

pub fn analyze_hotspots(doc: &SpeclDocument, limit: usize) -> Vec<Hotspot> {
    let mut rows = Vec::new();
    for ep in &doc.endpoints {
        let (nodes, depth) = schema_complexity(ep.request_schema.as_ref());
        let p95 = ep.latency.as_ref().map(|l| l.p95_ms).unwrap_or(0);
        let risk = (ep.observation_count as f64).ln_1p()
            * (1.0 - ep.confidence + 0.001)
            * ((p95 as f64) / 100.0 + 1.0)
            * (depth as f64 / 2.0 + 1.0);
        rows.push(Hotspot {
            endpoint: endpoint_key(ep),
            observations: ep.observation_count,
            p95_ms: p95,
            confidence: ep.confidence,
            complexity_nodes: nodes,
            complexity_depth: depth,
            risk_score: risk,
        });
    }
    rows.sort_by(|a, b| {
        b.risk_score
            .partial_cmp(&a.risk_score)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    rows.truncate(limit.max(1));
    rows
}

pub fn analyze_blast_radius(
    baseline: &SpeclDocument,
    latest: &SpeclDocument,
    diffs: &[EndpointDiff],
) -> BlastRadiusReport {
    let breaking_changes = diffs.iter().filter(|d| d.breaking).count();
    let changed_endpoints = diffs.len();

    let impacted_services = latest
        .topology
        .iter()
        .filter(|edge| edge.to == latest.service)
        .map(|edge| edge.from.clone())
        .collect::<HashSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();

    let changed_keys = diffs.iter().map(|d| d.key.clone()).collect::<HashSet<_>>();
    let sequence_keys = latest
        .sequences
        .iter()
        .filter(|seq| changed_keys.contains(&seq.from) || changed_keys.contains(&seq.to))
        .count();

    let severity = if breaking_changes > 0 {
        "critical"
    } else if changed_endpoints > 0 {
        "warning"
    } else {
        "info"
    }
    .to_string();

    // use baseline so callers can compare quickly in one payload (currently unused for calc)
    let _ = baseline.service.len();

    BlastRadiusReport {
        changed_endpoints,
        breaking_changes,
        impacted_services,
        impacted_sequence_rules: sequence_keys,
        severity,
    }
}

pub fn compute_governance_score(
    doc: &SpeclDocument,
    diffs: &[EndpointDiff],
    anomaly_count: usize,
    has_registry_entry: bool,
) -> GovernanceScore {
    let mut score = 100.0;
    let mut factors = Vec::new();

    let validation_issues = validate_spec(doc);
    if !validation_issues.is_empty() {
        score -= (validation_issues.len() as f64) * 4.0;
        factors.push(format!("{} validation issues", validation_issues.len()));
    }

    let avg_confidence = if doc.endpoints.is_empty() {
        0.0
    } else {
        doc.endpoints.iter().map(|e| e.confidence).sum::<f64>() / doc.endpoints.len() as f64
    };
    if avg_confidence < 0.95 {
        score -= (0.95 - avg_confidence) * 100.0;
        factors.push(format!(
            "average confidence {:.3} below 0.95",
            avg_confidence
        ));
    }

    let critical_breaking = diffs
        .iter()
        .filter(|d| d.breaking || matches!(d.severity, DiffSeverity::Critical))
        .count();
    if critical_breaking > 0 {
        score -= (critical_breaking as f64) * 8.0;
        factors.push(format!("{} breaking/critical diffs", critical_breaking));
    }

    if anomaly_count > 0 {
        score -= (anomaly_count as f64) * 3.0;
        factors.push(format!("{} active anomalies", anomaly_count));
    }

    if !has_registry_entry {
        score -= 12.0;
        factors.push("missing service registry ownership record".to_string());
    }

    if score < 0.0 {
        score = 0.0;
    }

    GovernanceScore {
        service: doc.service.clone(),
        score,
        factors,
    }
}

pub fn build_release_manifest(
    service: &str,
    baseline_path: &Path,
    latest_path: &Path,
    diffs: &[EndpointDiff],
    anomaly_count: usize,
    gate: &GateEvaluation,
) -> ReleaseManifest {
    ReleaseManifest {
        service: service.to_string(),
        generated_at: Utc::now().to_rfc3339(),
        baseline_spec_path: baseline_path.display().to_string(),
        latest_spec_path: latest_path.display().to_string(),
        diff_count: diffs.len(),
        breaking_count: diffs.iter().filter(|d| d.breaking).count(),
        anomaly_count,
        gate_pass: gate.pass,
        notes: gate.reasons.clone(),
    }
}

pub fn manifest_to_markdown(m: &ReleaseManifest) -> String {
    let mut out = String::new();
    out.push_str("# Spectra Release Manifest\n\n");
    out.push_str(&format!("service: {}\n", m.service));
    out.push_str(&format!("generated_at: {}\n", m.generated_at));
    out.push_str(&format!("baseline_spec: {}\n", m.baseline_spec_path));
    out.push_str(&format!("latest_spec: {}\n", m.latest_spec_path));
    out.push_str(&format!("diff_count: {}\n", m.diff_count));
    out.push_str(&format!("breaking_count: {}\n", m.breaking_count));
    out.push_str(&format!("anomaly_count: {}\n", m.anomaly_count));
    out.push_str(&format!("gate_pass: {}\n", m.gate_pass));
    if !m.notes.is_empty() {
        out.push_str("\n## Gate Notes\n");
        for n in &m.notes {
            out.push_str(&format!("- {}\n", n));
        }
    }
    out
}

fn schema_complexity(root: Option<&SchemaNode>) -> (usize, usize) {
    fn walk(node: &SchemaNode, depth: usize, nodes: &mut usize, max_depth: &mut usize) {
        *nodes += 1;
        if depth > *max_depth {
            *max_depth = depth;
        }
        if let Some(props) = &node.properties {
            for child in props.values() {
                walk(child, depth + 1, nodes, max_depth);
            }
        }
        if let Some(items) = &node.items {
            walk(items, depth + 1, nodes, max_depth);
        }
    }

    if let Some(node) = root {
        let mut nodes = 0;
        let mut max_depth = 1;
        walk(node, 1, &mut nodes, &mut max_depth);
        (nodes, max_depth)
    } else {
        (0, 0)
    }
}

pub fn render_enterprise_report_json(
    service: &str,
    hotspots: &[Hotspot],
    blast: &BlastRadiusReport,
    governance: &GovernanceScore,
    gate: &GateEvaluation,
) -> String {
    serde_json::json!({
        "service": service,
        "hotspots": hotspots,
        "blast_radius": blast,
        "governance": governance,
        "gate": gate,
    })
    .to_string()
}

pub fn render_enterprise_report_markdown(
    service: &str,
    hotspots: &[Hotspot],
    blast: &BlastRadiusReport,
    governance: &GovernanceScore,
    gate: &GateEvaluation,
) -> String {
    let mut out = String::new();
    out.push_str(&format!("# Enterprise Report: {}\n\n", service));
    out.push_str("## Gate\n");
    out.push_str(&format!("pass: {}\n", gate.pass));
    out.push_str(&format!("tier: {:?}\n", gate.tier));
    if !gate.reasons.is_empty() {
        for r in &gate.reasons {
            out.push_str(&format!("- {}\n", r));
        }
    }

    out.push_str("\n## Governance\n");
    out.push_str(&format!("score: {:.2}\n", governance.score));
    for f in &governance.factors {
        out.push_str(&format!("- {}\n", f));
    }

    out.push_str("\n## Blast Radius\n");
    out.push_str(&format!("changed_endpoints: {}\n", blast.changed_endpoints));
    out.push_str(&format!("breaking_changes: {}\n", blast.breaking_changes));
    out.push_str(&format!(
        "impacted_services: {}\n",
        blast.impacted_services.join(", ")
    ));
    out.push('\n');
    out.push_str(&format!(
        "impacted_sequence_rules: {}\n",
        blast.impacted_sequence_rules
    ));
    out.push_str(&format!("severity: {}\n", blast.severity));

    out.push_str("\n## Hotspots\n");
    for h in hotspots {
        out.push_str(&format!(
            "- {} obs={} p95={} confidence={:.3} nodes={} depth={} risk={:.3}\n",
            h.endpoint,
            h.observations,
            h.p95_ms,
            h.confidence,
            h.complexity_nodes,
            h.complexity_depth,
            h.risk_score
        ));
    }

    out
}

pub fn discover_services_from_spec_dir(spec_dir: &Path) -> anyhow::Result<Vec<String>> {
    if !spec_dir.exists() {
        return Ok(Vec::new());
    }

    let mut services = Vec::new();
    for entry in fs::read_dir(spec_dir)? {
        let entry = entry?;
        let path = entry.path();
        if !entry.file_type()?.is_file() {
            continue;
        }
        let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if let Some(service) = file_name.strip_suffix(".specl.yaml") {
            if !service.trim().is_empty() {
                services.push(service.to_string());
            }
        }
    }
    services.sort();
    services.dedup();
    Ok(services)
}

pub fn build_service_portfolio_snapshot(
    service: &str,
    tier: ServiceTier,
    latest_doc: &SpeclDocument,
    diffs: &[EndpointDiff],
    anomaly_count: usize,
    policy: &PolicyConfig,
    has_registry_entry: bool,
) -> PortfolioServiceSnapshot {
    let endpoint_count = latest_doc.endpoints.len();
    let avg_confidence = if endpoint_count == 0 {
        0.0
    } else {
        latest_doc
            .endpoints
            .iter()
            .map(|e| e.confidence)
            .sum::<f64>()
            / endpoint_count as f64
    };
    let min_confidence = if endpoint_count == 0 {
        0.0
    } else {
        latest_doc
            .endpoints
            .iter()
            .map(|e| e.confidence)
            .fold(1.0, f64::min)
    };
    let max_p95_ms = latest_doc
        .endpoints
        .iter()
        .filter_map(|e| e.latency.as_ref().map(|l| l.p95_ms))
        .max()
        .unwrap_or(0);

    let diff_count = diffs.len();
    let breaking_count = diffs.iter().filter(|d| d.breaking).count();
    let governance = compute_governance_score(latest_doc, diffs, anomaly_count, has_registry_entry);
    let gate = evaluate_gate(
        policy,
        GateInput {
            service: service.to_string(),
            tier: tier.clone(),
            min_confidence,
            max_p95_ms,
            breaking_changes: breaking_count,
            anomalies: anomaly_count,
        },
    );

    let mut risk_score = (breaking_count as f64 * 20.0)
        + (anomaly_count as f64 * 10.0)
        + ((1.0 - avg_confidence).max(0.0) * 100.0)
        + (max_p95_ms as f64 / 200.0);
    if !gate.pass {
        risk_score += 15.0;
    }
    if !has_registry_entry {
        risk_score += 5.0;
    }
    if endpoint_count == 0 {
        risk_score += 20.0;
    }

    PortfolioServiceSnapshot {
        service: service.to_string(),
        tier,
        gate_pass: gate.pass,
        gate_reasons: gate.reasons,
        governance_score: governance.score,
        diff_count,
        breaking_count,
        anomaly_count,
        endpoint_count,
        avg_confidence,
        min_confidence,
        max_p95_ms,
        risk_score,
        has_registry_entry,
    }
}

pub fn build_portfolio_report(mut snapshots: Vec<PortfolioServiceSnapshot>) -> PortfolioReport {
    snapshots.sort_by(|a, b| {
        b.risk_score
            .partial_cmp(&a.risk_score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.service.cmp(&b.service))
    });

    let service_count = snapshots.len();
    let failing_gate_count = snapshots.iter().filter(|s| !s.gate_pass).count();
    let total_breaking_changes = snapshots.iter().map(|s| s.breaking_count).sum();
    let total_anomalies = snapshots.iter().map(|s| s.anomaly_count).sum();
    let average_governance_score = if service_count == 0 {
        0.0
    } else {
        snapshots.iter().map(|s| s.governance_score).sum::<f64>() / service_count as f64
    };

    PortfolioReport {
        generated_at: Utc::now().to_rfc3339(),
        service_count,
        failing_gate_count,
        total_breaking_changes,
        total_anomalies,
        average_governance_score,
        snapshots,
    }
}

pub fn render_portfolio_markdown(report: &PortfolioReport, limit: usize) -> String {
    let mut out = String::new();
    out.push_str("# Spectra Portfolio Report\n\n");
    out.push_str(&format!("generated_at: {}\n", report.generated_at));
    out.push_str(&format!("service_count: {}\n", report.service_count));
    out.push_str(&format!(
        "failing_gate_count: {}\n",
        report.failing_gate_count
    ));
    out.push_str(&format!(
        "total_breaking_changes: {}\n",
        report.total_breaking_changes
    ));
    out.push_str(&format!("total_anomalies: {}\n", report.total_anomalies));
    out.push_str(&format!(
        "average_governance_score: {:.2}\n",
        report.average_governance_score
    ));

    out.push_str("\n## Highest Risk Services\n");
    for row in report.snapshots.iter().take(limit.max(1)) {
        out.push_str(&format!(
            "- {} tier={:?} risk={:.2} gate_pass={} governance={:.2} breaks={} anomalies={} min_conf={:.3} p95_max={}ms\n",
            row.service,
            row.tier,
            row.risk_score,
            row.gate_pass,
            row.governance_score,
            row.breaking_count,
            row.anomaly_count,
            row.min_confidence,
            row.max_p95_ms
        ));
    }
    out
}

pub fn render_portfolio_csv(report: &PortfolioReport) -> String {
    let mut out = String::new();
    out.push_str("service,tier,gate_pass,governance_score,diff_count,breaking_count,anomaly_count,endpoint_count,avg_confidence,min_confidence,max_p95_ms,risk_score,has_registry_entry\n");
    for s in &report.snapshots {
        out.push_str(&format!(
            "{},{:?},{},{:.4},{},{},{},{},{:.4},{:.4},{},{:.4},{}\n",
            s.service,
            s.tier,
            s.gate_pass,
            s.governance_score,
            s.diff_count,
            s.breaking_count,
            s.anomaly_count,
            s.endpoint_count,
            s.avg_confidence,
            s.min_confidence,
            s.max_p95_ms,
            s.risk_score,
            s.has_registry_entry
        ));
    }
    out
}

pub fn analyze_repo_scale(root: &Path, largest_limit: usize) -> anyhow::Result<RepoScaleMetrics> {
    let mut file_count = 0usize;
    let mut source_file_count = 0usize;
    let mut total_lines = 0u64;
    let mut total_bytes = 0u64;
    let mut by_extension: HashMap<String, (usize, u64, u64)> = HashMap::new();
    let mut largest = Vec::new();
    let mut stack = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            let ftype = entry.file_type()?;
            if ftype.is_dir() {
                if should_skip_dir(&path) {
                    continue;
                }
                stack.push(path);
                continue;
            }
            if !ftype.is_file() {
                continue;
            }

            file_count += 1;
            let meta = entry.metadata()?;
            let bytes = meta.len();
            let content = fs::read(&path).unwrap_or_default();
            let lines = if content.is_empty() {
                0
            } else {
                count_lines(&content)
            };
            total_lines += lines;
            total_bytes += bytes;

            let ext = path
                .extension()
                .and_then(|s| s.to_str())
                .map(str::to_ascii_lowercase)
                .unwrap_or_else(|| "<none>".to_string());
            let ext_entry = by_extension.entry(ext).or_insert((0, 0, 0));
            ext_entry.0 += 1;
            ext_entry.1 += lines;
            ext_entry.2 += bytes;

            if is_source_like(&path) {
                source_file_count += 1;
            }

            largest.push(RepoLargeFile {
                path: path.display().to_string(),
                lines,
                bytes,
            });
        }
    }

    largest.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    largest.truncate(largest_limit.max(1));

    let mut ext_rows = by_extension
        .into_iter()
        .map(|(extension, (files, lines, bytes))| RepoExtensionMetric {
            extension,
            files,
            lines,
            bytes,
        })
        .collect::<Vec<_>>();
    ext_rows.sort_by(|a, b| b.bytes.cmp(&a.bytes));

    Ok(RepoScaleMetrics {
        root: root.display().to_string(),
        file_count,
        source_file_count,
        total_lines,
        total_bytes,
        by_extension: ext_rows,
        largest_files: largest,
    })
}

pub fn render_repo_scale_markdown(metrics: &RepoScaleMetrics) -> String {
    let mut out = String::new();
    out.push_str("# Repository Scale Analysis\n\n");
    out.push_str(&format!("root: {}\n", metrics.root));
    out.push_str(&format!("file_count: {}\n", metrics.file_count));
    out.push_str(&format!(
        "source_file_count: {}\n",
        metrics.source_file_count
    ));
    out.push_str(&format!("total_lines: {}\n", metrics.total_lines));
    out.push_str(&format!("total_bytes: {}\n", metrics.total_bytes));

    out.push_str("\n## By Extension\n");
    for row in metrics.by_extension.iter().take(20) {
        out.push_str(&format!(
            "- .{} files={} lines={} bytes={}\n",
            row.extension, row.files, row.lines, row.bytes
        ));
    }

    out.push_str("\n## Largest Files\n");
    for row in &metrics.largest_files {
        out.push_str(&format!(
            "- {} lines={} bytes={}\n",
            row.path, row.lines, row.bytes
        ));
    }
    out
}

fn should_skip_dir(path: &Path) -> bool {
    path.components().any(|c| {
        let Component::Normal(seg) = c else {
            return false;
        };
        matches!(
            seg.to_str(),
            Some(".git") | Some("target") | Some("node_modules") | Some(".spectra")
        )
    })
}

fn is_source_like(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|s| s.to_str()),
        Some(
            "rs" | "go"
                | "py"
                | "java"
                | "kt"
                | "ts"
                | "tsx"
                | "js"
                | "jsx"
                | "c"
                | "h"
                | "hpp"
                | "cpp"
                | "cc"
                | "cs"
                | "rb"
                | "swift"
                | "scala"
                | "php"
                | "sh"
                | "sql"
                | "proto"
                | "yaml"
                | "yml"
                | "toml"
                | "json"
        )
    )
}

fn count_lines(content: &[u8]) -> u64 {
    let newlines = content.iter().filter(|&&b| b == b'\n').count() as u64;
    if content.last().copied() == Some(b'\n') {
        newlines
    } else {
        newlines + 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use spectra_specl::{ConfidencePolicy, SpecSource};

    #[test]
    fn default_policy_gate() {
        let policy = PolicyConfig::default();
        let input = GateInput {
            service: "svc".to_string(),
            tier: ServiceTier::Critical,
            min_confidence: 0.80,
            max_p95_ms: 500,
            breaking_changes: 2,
            anomalies: 1,
        };
        let eval = evaluate_gate(&policy, input);
        assert!(!eval.pass);
        assert!(!eval.reasons.is_empty());
    }

    #[test]
    fn registry_validation() {
        let reg = ServiceRegistry {
            services: vec![
                ServiceRecord {
                    name: "a".to_string(),
                    owner_team: "team1".to_string(),
                    tier: ServiceTier::High,
                    repo: None,
                    slack_channel: None,
                    pagerduty_service: None,
                    tags: vec![],
                },
                ServiceRecord {
                    name: "a".to_string(),
                    owner_team: "team2".to_string(),
                    tier: ServiceTier::Low,
                    repo: None,
                    slack_channel: None,
                    pagerduty_service: None,
                    tags: vec![],
                },
            ],
        };
        let issues = validate_registry(&reg);
        assert!(!issues.is_empty());
    }

    #[test]
    fn portfolio_rollup_orders_risk() {
        let policy = PolicyConfig::default();
        let doc = SpeclDocument {
            service: "svc".to_string(),
            generated_at: Utc::now(),
            sources: vec![SpecSource::Observed],
            confidence_policy: ConfidencePolicy::default(),
            endpoints: vec![],
            topology: vec![],
            sequences: vec![],
        };

        let mut a = build_service_portfolio_snapshot(
            "svc-a",
            ServiceTier::High,
            &doc,
            &[],
            0,
            &policy,
            true,
        );
        let mut b = build_service_portfolio_snapshot(
            "svc-b",
            ServiceTier::High,
            &doc,
            &[],
            3,
            &policy,
            true,
        );
        // force a deterministic ordering assertion on risk sort behavior
        a.risk_score = 10.0;
        b.risk_score = 30.0;
        let report = build_portfolio_report(vec![a, b]);
        assert_eq!(report.snapshots[0].service, "svc-b");
        assert_eq!(report.service_count, 2);
    }

    #[test]
    fn discovers_services_from_spec_dir() {
        let uniq = Utc::now().timestamp_nanos_opt().unwrap_or_default();
        let root = std::env::temp_dir().join(format!("spectra-enterprise-test-{}", uniq));
        std::fs::create_dir_all(&root).expect("create test dir");
        std::fs::write(root.join("alpha.specl.yaml"), "service: alpha\n").expect("write alpha");
        std::fs::write(root.join("beta.specl.yaml"), "service: beta\n").expect("write beta");
        std::fs::write(root.join("ignore.txt"), "x").expect("write ignore");

        let mut services = discover_services_from_spec_dir(&root).expect("discover services");
        services.sort();
        assert_eq!(services, vec!["alpha".to_string(), "beta".to_string()]);

        let _ = std::fs::remove_dir_all(&root);
    }
}
