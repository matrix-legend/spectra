use chrono::{DateTime, Utc};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SpecSource {
    Observed,
    Imported,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfidencePolicy {
    pub hard_threshold: f64,
    pub warning_threshold: f64,
}

impl Default for ConfidencePolicy {
    fn default() -> Self {
        Self {
            hard_threshold: 0.9995,
            warning_threshold: 0.95,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpeclDocument {
    pub service: String,
    pub generated_at: DateTime<Utc>,
    pub sources: Vec<SpecSource>,
    pub confidence_policy: ConfidencePolicy,
    pub endpoints: Vec<EndpointContract>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub topology: Vec<TopologyEdge>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sequences: Vec<SequenceRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointContract {
    pub method: String,
    pub path: String,
    pub status_codes: Vec<u16>,
    pub request_schema: Option<SchemaNode>,
    pub response_schemas: BTreeMap<u16, SchemaNode>,
    pub confidence: f64,
    pub first_observed: DateTime<Utc>,
    pub last_observed: DateTime<Utc>,
    pub observation_count: u64,
    pub source: SpecSource,
    pub source_confidence_weight: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invariants: Vec<InvariantItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency: Option<LatencyNorm>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum SchemaType {
    Null,
    Boolean,
    Integer,
    Number,
    String,
    Array,
    Object,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SchemaNode {
    #[serde(rename = "type")]
    pub schema_type: SchemaType,
    pub required: bool,
    pub nullable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub r#enum: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub properties: Option<IndexMap<String, SchemaNode>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub items: Option<Box<SchemaNode>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvariantItem {
    pub expression: String,
    pub confidence: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatencyNorm {
    pub p50_ms: u64,
    pub p95_ms: u64,
    pub p99_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopologyEdge {
    pub from: String,
    pub to: String,
    pub protocol: String,
    pub observation_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SequenceRule {
    pub from: String,
    pub to: String,
    pub confidence: f64,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointDiff {
    pub key: String,
    pub change: DiffKind,
    pub details: String,
    #[serde(default)]
    pub breaking: bool,
    #[serde(default)]
    pub severity: DiffSeverity,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changed_fields: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffKind {
    Added,
    Removed,
    Modified,
    ImportedOnly,
    ObservedConfirmed,
    ObservedConflicted,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DiffSeverity {
    #[default]
    Info,
    Warning,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryResult {
    pub endpoint_key: String,
    pub match_reason: String,
}

pub fn read_specl(path: &std::path::Path) -> anyhow::Result<SpeclDocument> {
    let raw = std::fs::read_to_string(path)?;
    Ok(serde_yaml::from_str(&raw)?)
}

pub fn write_specl(path: &std::path::Path, doc: &SpeclDocument) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let yaml = serde_yaml::to_string(doc)?;
    std::fs::write(path, yaml)?;
    Ok(())
}

pub fn diff_specs(base: &SpeclDocument, head: &SpeclDocument) -> Vec<EndpointDiff> {
    let mut diffs = Vec::new();
    let mut base_map = BTreeMap::new();
    let mut head_map = BTreeMap::new();

    for endpoint in &base.endpoints {
        base_map.insert(endpoint_key(endpoint), endpoint);
    }
    for endpoint in &head.endpoints {
        head_map.insert(endpoint_key(endpoint), endpoint);
    }

    for (key, endpoint) in &head_map {
        match base_map.get(key) {
            None => diffs.push(EndpointDiff {
                key: key.clone(),
                change: DiffKind::Added,
                details: format!(
                    "new endpoint observed with confidence {:.4}",
                    endpoint.confidence
                ),
                breaking: false,
                severity: DiffSeverity::Info,
                changed_fields: vec![],
            }),
            Some(base_ep) => {
                let analysis = analyze_endpoint_change(base_ep, endpoint);
                if analysis.modified {
                    diffs.push(EndpointDiff {
                        key: key.clone(),
                        change: DiffKind::Modified,
                        details: analysis.details,
                        breaking: analysis.breaking,
                        severity: analysis.severity,
                        changed_fields: analysis.changed_fields,
                    });
                }

                if endpoint.source == SpecSource::Imported && endpoint.observation_count == 0 {
                    diffs.push(EndpointDiff {
                        key: key.clone(),
                        change: DiffKind::ImportedOnly,
                        details: "contract exists only from OpenAPI import".to_string(),
                        breaking: false,
                        severity: DiffSeverity::Info,
                        changed_fields: vec![],
                    });
                } else if endpoint.source == SpecSource::Observed
                    && base_ep.source == SpecSource::Imported
                {
                    diffs.push(EndpointDiff {
                        key: key.clone(),
                        change: DiffKind::ObservedConfirmed,
                        details: "imported contract confirmed by observed traffic".to_string(),
                        breaking: false,
                        severity: DiffSeverity::Info,
                        changed_fields: vec![],
                    });
                }
            }
        }
    }

    for key in base_map.keys() {
        if !head_map.contains_key(key) {
            diffs.push(EndpointDiff {
                key: key.clone(),
                change: DiffKind::Removed,
                details: "endpoint no longer present".to_string(),
                breaking: true,
                severity: DiffSeverity::Critical,
                changed_fields: vec![],
            });
        }
    }

    diffs
}

#[derive(Default)]
struct EndpointChangeAnalysis {
    modified: bool,
    breaking: bool,
    severity: DiffSeverity,
    changed_fields: Vec<String>,
    details: String,
}

#[derive(Copy, Clone)]
enum SchemaContext {
    Request,
    Response,
}

fn analyze_endpoint_change(
    base: &EndpointContract,
    head: &EndpointContract,
) -> EndpointChangeAnalysis {
    let mut modified = false;
    let mut breaking = false;
    let mut changed_fields = Vec::new();
    let mut notes = Vec::new();

    compare_schema_optional(
        base.request_schema.as_ref(),
        head.request_schema.as_ref(),
        "request",
        SchemaContext::Request,
        &mut changed_fields,
        &mut notes,
        &mut breaking,
    );

    for status in base.response_schemas.keys() {
        if !head.response_schemas.contains_key(status) {
            breaking = true;
            modified = true;
            changed_fields.push(format!("response.{}", status));
            notes.push(format!("response status {} removed", status));
        }
    }
    for status in head.response_schemas.keys() {
        if !base.response_schemas.contains_key(status) {
            modified = true;
            changed_fields.push(format!("response.{}", status));
            notes.push(format!("response status {} added", status));
        }
    }
    for (status, base_schema) in &base.response_schemas {
        if let Some(head_schema) = head.response_schemas.get(status) {
            compare_schema_optional(
                Some(base_schema),
                Some(head_schema),
                &format!("response.{}", status),
                SchemaContext::Response,
                &mut changed_fields,
                &mut notes,
                &mut breaking,
            );
        }
    }

    if head.confidence + 0.0001 < base.confidence {
        modified = true;
        changed_fields.push("confidence".to_string());
        notes.push("confidence dropped".to_string());
        if base.confidence - head.confidence > 0.1 {
            breaking = true;
        }
    }

    if head.invariants.len() != base.invariants.len() {
        modified = true;
        changed_fields.push("invariants".to_string());
        notes.push("invariants changed".to_string());
    }

    if head.status_codes != base.status_codes {
        modified = true;
        changed_fields.push("status_codes".to_string());
        notes.push("status code set changed".to_string());
    }

    let severity = if breaking {
        DiffSeverity::Critical
    } else if modified {
        DiffSeverity::Warning
    } else {
        DiffSeverity::Info
    };

    EndpointChangeAnalysis {
        modified,
        breaking,
        severity,
        changed_fields: dedup(changed_fields),
        details: if notes.is_empty() {
            "no semantic changes".to_string()
        } else {
            dedup(notes).join(", ")
        },
    }
}

fn compare_schema_optional(
    base: Option<&SchemaNode>,
    head: Option<&SchemaNode>,
    path: &str,
    context: SchemaContext,
    changed_fields: &mut Vec<String>,
    notes: &mut Vec<String>,
    breaking: &mut bool,
) {
    match (base, head) {
        (None, Some(h)) => {
            changed_fields.push(path.to_string());
            notes.push(format!("{} schema added", path));
            if matches!(context, SchemaContext::Request) && h.required {
                *breaking = true;
                notes.push(format!("{} is newly required", path));
            }
        }
        (Some(_), None) => {
            changed_fields.push(path.to_string());
            notes.push(format!("{} schema removed", path));
            *breaking = true;
        }
        (Some(b), Some(h)) => {
            compare_schema_nodes(b, h, path, context, changed_fields, notes, breaking);
        }
        (None, None) => {}
    }
}

fn compare_schema_nodes(
    base: &SchemaNode,
    head: &SchemaNode,
    path: &str,
    context: SchemaContext,
    changed_fields: &mut Vec<String>,
    notes: &mut Vec<String>,
    breaking: &mut bool,
) {
    if base.schema_type != head.schema_type {
        changed_fields.push(path.to_string());
        notes.push(format!(
            "{} type changed from {:?} to {:?}",
            path, base.schema_type, head.schema_type
        ));
        *breaking = true;
    }

    if matches!(context, SchemaContext::Request) && !base.required && head.required {
        changed_fields.push(path.to_string());
        notes.push(format!("{} became required", path));
        *breaking = true;
    }

    if let (Some(base_enum), Some(head_enum)) = (&base.r#enum, &head.r#enum) {
        let missing = base_enum
            .iter()
            .filter(|v| !head_enum.contains(*v))
            .cloned()
            .collect::<Vec<_>>();
        if !missing.is_empty() {
            changed_fields.push(path.to_string());
            notes.push(format!("{} enum removed values {:?}", path, missing));
            *breaking = true;
        }
    }

    if let (Some(bmin), Some(hmin)) = (base.min, head.min) {
        if hmin > bmin {
            changed_fields.push(path.to_string());
            notes.push(format!("{} min tightened from {} to {}", path, bmin, hmin));
            *breaking = true;
        }
    }

    if let (Some(bmax), Some(hmax)) = (base.max, head.max) {
        if hmax < bmax {
            changed_fields.push(path.to_string());
            notes.push(format!("{} max tightened from {} to {}", path, bmax, hmax));
            *breaking = true;
        }
    }

    match (&base.properties, &head.properties) {
        (Some(bprops), Some(hprops)) => {
            for (name, bchild) in bprops {
                let child_path = format!("{}.{}", path, name);
                match hprops.get(name) {
                    None => {
                        changed_fields.push(child_path.clone());
                        notes.push(format!("{} removed", child_path));
                        *breaking = true;
                    }
                    Some(hchild) => compare_schema_nodes(
                        bchild,
                        hchild,
                        &child_path,
                        context,
                        changed_fields,
                        notes,
                        breaking,
                    ),
                }
            }
            for (name, hchild) in hprops {
                if !bprops.contains_key(name) {
                    let child_path = format!("{}.{}", path, name);
                    changed_fields.push(child_path.clone());
                    notes.push(format!("{} added", child_path));
                    if matches!(context, SchemaContext::Request) && hchild.required {
                        *breaking = true;
                        notes.push(format!("{} is newly required", child_path));
                    }
                }
            }
        }
        (Some(_), None) => {
            changed_fields.push(path.to_string());
            notes.push(format!("{} properties removed", path));
            *breaking = true;
        }
        (None, Some(_)) => {
            changed_fields.push(path.to_string());
            notes.push(format!("{} properties added", path));
        }
        (None, None) => {}
    }

    match (&base.items, &head.items) {
        (Some(bi), Some(hi)) => compare_schema_nodes(
            bi,
            hi,
            &format!("{}[]", path),
            context,
            changed_fields,
            notes,
            breaking,
        ),
        (Some(_), None) => {
            changed_fields.push(format!("{}[]", path));
            notes.push(format!("{}[] removed", path));
            *breaking = true;
        }
        (None, Some(_)) => {
            changed_fields.push(format!("{}[]", path));
            notes.push(format!("{}[] added", path));
        }
        (None, None) => {}
    }
}

fn dedup(mut items: Vec<String>) -> Vec<String> {
    items.sort();
    items.dedup();
    items
}

pub fn query_spec(doc: &SpeclDocument, query: &str) -> Vec<QueryResult> {
    let q = query.to_lowercase();
    let mut out = Vec::new();

    for endpoint in &doc.endpoints {
        let key = endpoint_key(endpoint);
        let mut matched = None;
        if endpoint.method.to_lowercase().contains(&q) || endpoint.path.to_lowercase().contains(&q)
        {
            matched = Some("endpoint method/path".to_string());
        }

        if matched.is_none() {
            if let Some(schema) = &endpoint.request_schema {
                if schema_contains_token(schema, &q) {
                    matched = Some("request schema".to_string());
                }
            }
        }

        if matched.is_none()
            && endpoint
                .response_schemas
                .values()
                .any(|schema| schema_contains_token(schema, &q))
        {
            matched = Some("response schema".to_string());
        }

        if matched.is_none()
            && endpoint
                .invariants
                .iter()
                .any(|inv| inv.expression.to_lowercase().contains(&q))
        {
            matched = Some("invariant".to_string());
        }

        if let Some(reason) = matched {
            out.push(QueryResult {
                endpoint_key: key,
                match_reason: reason,
            });
        }
    }

    out
}

pub fn validate_spec(doc: &SpeclDocument) -> Vec<String> {
    let mut issues = Vec::new();
    let mut keys = std::collections::HashSet::new();

    for ep in &doc.endpoints {
        let key = endpoint_key(ep);
        if !keys.insert(key.clone()) {
            issues.push(format!("duplicate endpoint key: {}", key));
        }
        if !(0.0..=1.0).contains(&ep.confidence) {
            issues.push(format!("endpoint {} confidence out of range", key));
        }
        if ep.status_codes.is_empty() {
            issues.push(format!("endpoint {} has no status codes", key));
        }
        if let Some(lat) = &ep.latency {
            if !(lat.p50_ms <= lat.p95_ms && lat.p95_ms <= lat.p99_ms) {
                issues.push(format!(
                    "endpoint {} has invalid latency ordering p50<=p95<=p99 violated",
                    key
                ));
            }
        }
    }

    issues
}

fn schema_contains_token(schema: &SchemaNode, q: &str) -> bool {
    if let Some(props) = &schema.properties {
        for (k, v) in props {
            if k.to_lowercase().contains(q) || schema_contains_token(v, q) {
                return true;
            }
        }
    }
    if let Some(items) = &schema.items {
        return schema_contains_token(items, q);
    }
    false
}

pub fn endpoint_key(endpoint: &EndpointContract) -> String {
    format!("{} {}", endpoint.method.to_uppercase(), endpoint.path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_yaml() {
        let doc = SpeclDocument {
            service: "svc".to_string(),
            generated_at: Utc::now(),
            sources: vec![SpecSource::Observed],
            confidence_policy: ConfidencePolicy::default(),
            endpoints: vec![],
            topology: vec![],
            sequences: vec![],
        };
        let yaml = serde_yaml::to_string(&doc).expect("yaml serialization should work");
        let parsed: SpeclDocument = serde_yaml::from_str(&yaml).expect("yaml parse should work");
        assert_eq!(parsed.service, "svc");
    }
}
