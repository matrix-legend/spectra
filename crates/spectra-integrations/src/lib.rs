use chrono::Utc;
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use serde_json::json;
use spectra_specl::{endpoint_key, DiffSeverity, EndpointDiff, SpeclDocument};
use std::collections::HashMap;
use std::thread;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyKind {
    LatencyRegression,
    ConfidenceDrop,
    EndpointRemoved,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnomalyRecord {
    pub kind: AnomalyKind,
    pub endpoint: String,
    pub severity: String,
    pub details: String,
}

#[derive(Debug, Clone, Copy)]
pub enum CiPlatform {
    GithubActions,
    GitlabCi,
    Jenkins,
}

pub fn detect_anomalies(
    baseline: &SpeclDocument,
    latest: &SpeclDocument,
    latency_factor: f64,
    confidence_drop: f64,
) -> Vec<AnomalyRecord> {
    let mut anomalies = Vec::new();
    let mut baseline_map = HashMap::new();
    for ep in &baseline.endpoints {
        baseline_map.insert(endpoint_key(ep), ep);
    }

    let mut latest_keys = HashMap::new();
    for ep in &latest.endpoints {
        latest_keys.insert(endpoint_key(ep), true);
        let key = endpoint_key(ep);
        if let Some(base_ep) = baseline_map.get(&key) {
            if let (Some(lat_now), Some(lat_before)) = (&ep.latency, &base_ep.latency) {
                if (lat_now.p95_ms as f64) > (lat_before.p95_ms as f64) * latency_factor {
                    anomalies.push(AnomalyRecord {
                        kind: AnomalyKind::LatencyRegression,
                        endpoint: key.clone(),
                        severity: "warning".to_string(),
                        details: format!(
                            "p95 latency increased from {}ms to {}ms",
                            lat_before.p95_ms, lat_now.p95_ms
                        ),
                    });
                }
            }

            if ep.confidence + confidence_drop < base_ep.confidence {
                anomalies.push(AnomalyRecord {
                    kind: AnomalyKind::ConfidenceDrop,
                    endpoint: key,
                    severity: "warning".to_string(),
                    details: format!(
                        "confidence dropped from {:.3} to {:.3}",
                        base_ep.confidence, ep.confidence
                    ),
                });
            }
        }
    }

    for ep in &baseline.endpoints {
        let key = endpoint_key(ep);
        if !latest_keys.contains_key(&key) {
            anomalies.push(AnomalyRecord {
                kind: AnomalyKind::EndpointRemoved,
                endpoint: key,
                severity: "critical".to_string(),
                details: "endpoint no longer observed in latest spec".to_string(),
            });
        }
    }

    anomalies
}

pub fn export_prometheus(doc: &SpeclDocument) -> String {
    let mut out = String::new();
    out.push_str("# HELP spectra_endpoint_total Number of endpoints in spec\n");
    out.push_str("# TYPE spectra_endpoint_total gauge\n");
    out.push_str(&format!("spectra_endpoint_total {}\n", doc.endpoints.len()));

    out.push_str("# HELP spectra_sequence_total Number of mined sequence rules\n");
    out.push_str("# TYPE spectra_sequence_total gauge\n");
    out.push_str(&format!("spectra_sequence_total {}\n", doc.sequences.len()));

    out.push_str("# HELP spectra_endpoint_confidence Endpoint confidence score\n");
    out.push_str("# TYPE spectra_endpoint_confidence gauge\n");
    out.push_str("# HELP spectra_endpoint_latency_p95_ms Endpoint p95 latency in milliseconds\n");
    out.push_str("# TYPE spectra_endpoint_latency_p95_ms gauge\n");

    for ep in &doc.endpoints {
        let method = ep.method.to_lowercase();
        let path = ep.path.replace('"', "");
        out.push_str(&format!(
            "spectra_endpoint_confidence{{method=\"{}\",path=\"{}\"}} {:.6}\n",
            method, path, ep.confidence
        ));
        if let Some(lat) = &ep.latency {
            out.push_str(&format!(
                "spectra_endpoint_latency_p95_ms{{method=\"{}\",path=\"{}\"}} {}\n",
                method, path, lat.p95_ms
            ));
        }
    }
    out
}

pub fn export_otel_events(doc: &SpeclDocument) -> String {
    let mut lines = Vec::new();
    for ep in &doc.endpoints {
        let evt = json!({
            "timestamp": Utc::now().to_rfc3339(),
            "name": "spectra.endpoint",
            "attributes": {
                "service": doc.service,
                "endpoint": endpoint_key(ep),
                "confidence": ep.confidence,
                "observations": ep.observation_count,
                "status_codes": ep.status_codes,
            }
        });
        lines.push(evt.to_string());
    }
    lines.join("\n")
}

pub fn export_datadog_metrics(doc: &SpeclDocument) -> String {
    let ts = Utc::now().timestamp();
    let mut series = Vec::new();

    series.push(json!({
        "metric": "spectra.endpoint.total",
        "type": "gauge",
        "points": [[ts, doc.endpoints.len()]],
        "tags": [format!("service:{}", doc.service)],
    }));

    for ep in &doc.endpoints {
        series.push(json!({
            "metric": "spectra.endpoint.confidence",
            "type": "gauge",
            "points": [[ts, ep.confidence]],
            "tags": [
                format!("service:{}", doc.service),
                format!("method:{}", ep.method),
                format!("path:{}", ep.path)
            ],
        }));
        if let Some(lat) = &ep.latency {
            series.push(json!({
                "metric": "spectra.endpoint.latency_p95_ms",
                "type": "gauge",
                "points": [[ts, lat.p95_ms]],
                "tags": [
                    format!("service:{}", doc.service),
                    format!("method:{}", ep.method),
                    format!("path:{}", ep.path)
                ],
            }));
        }
    }

    json!({"series": series}).to_string()
}

pub fn export_grafana_annotations(doc: &SpeclDocument) -> String {
    let annotations = doc
        .endpoints
        .iter()
        .map(|ep| {
            json!({
                "time": Utc::now().timestamp_millis(),
                "text": format!(
                    "{} confidence {:.3} observations {}",
                    endpoint_key(ep),
                    ep.confidence,
                    ep.observation_count
                ),
                "tags": [
                    "spectra",
                    doc.service,
                    ep.method,
                    ep.path,
                ],
            })
        })
        .collect::<Vec<_>>();

    json!({ "annotations": annotations }).to_string()
}

pub fn export_sarif_from_diffs(service: &str, diffs: &[EndpointDiff]) -> String {
    let mut rules = Vec::new();
    let mut results = Vec::new();

    for (idx, d) in diffs.iter().enumerate() {
        let rule_id = format!("spectra-{:03}", idx + 1);
        let level = match d.severity {
            DiffSeverity::Info => "note",
            DiffSeverity::Warning => "warning",
            DiffSeverity::Critical => "error",
        };
        rules.push(json!({
            "id": rule_id,
            "name": d.key,
            "shortDescription": { "text": d.details },
        }));
        results.push(json!({
            "ruleId": format!("spectra-{:03}", idx + 1),
            "level": level,
            "message": {
                "text": format!(
                    "[{}] service={} endpoint={} details={} changed_fields={}",
                    if d.breaking { "breaking" } else { "non-breaking" },
                    service,
                    d.key,
                    d.details,
                    d.changed_fields.join(",")
                )
            },
        }));
    }

    json!({
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "spectra",
                    "informationUri": "https://github.com/example/spectra",
                    "rules": rules
                }
            },
            "results": results
        }]
    })
    .to_string()
}

pub fn generate_ci_snippet(platform: CiPlatform, service: &str) -> String {
    match platform {
        CiPlatform::GithubActions => format!(
            "name: spectra-check\non: [pull_request]\njobs:\n  spectra:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo run -p spectra-cli -- check --service {} --strict\n",
            service
        ),
        CiPlatform::GitlabCi => format!(
            "spectra_check:\n  stage: test\n  script:\n    - cargo run -p spectra-cli -- check --service {} --strict\n",
            service
        ),
        CiPlatform::Jenkins => format!(
            "pipeline {{\n  agent any\n  stages {{\n    stage('Spectra Check') {{\n      steps {{\n        sh 'cargo run -p spectra-cli -- check --service {} --strict'\n      }}\n    }}\n  }}\n}}\n",
            service
        ),
    }
}

pub fn notify_payload_slack(service: &str, anomalies: &[AnomalyRecord]) -> String {
    let text = if anomalies.is_empty() {
        format!("Spectra: no anomalies detected for service `{}`", service)
    } else {
        let mut msg = format!("Spectra anomalies for service `{}`:\n", service);
        for a in anomalies {
            msg.push_str(&format!(
                "- [{}] {}: {}\n",
                a.severity, a.endpoint, a.details
            ));
        }
        msg
    };
    json!({ "text": text }).to_string()
}

pub fn notify_payload_pagerduty(service: &str, anomalies: &[AnomalyRecord]) -> String {
    let severity = if anomalies.iter().any(|a| a.severity == "critical") {
        "critical"
    } else if anomalies.is_empty() {
        "info"
    } else {
        "warning"
    };

    json!({
        "routing_key": "REPLACE_WITH_ROUTING_KEY",
        "event_action": "trigger",
        "payload": {
            "summary": format!("Spectra anomaly report for {} ({} anomalies)", service, anomalies.len()),
            "source": "spectra-cli",
            "severity": severity,
            "custom_details": {
                "service": service,
                "anomalies": anomalies,
            }
        }
    })
    .to_string()
}

pub fn notify_payload_github_markdown(service: &str, anomalies: &[AnomalyRecord]) -> String {
    let mut out = format!("## Spectra Notification for `{}`\n\n", service);
    if anomalies.is_empty() {
        out.push_str("No anomalies detected.\n");
        return out;
    }

    for a in anomalies {
        out.push_str(&format!(
            "- **{}** `{}`: {}\n",
            a.severity, a.endpoint, a.details
        ));
    }
    out
}

pub fn send_json_webhook(
    url: &str,
    payload: &str,
    bearer_token: Option<&str>,
    timeout_secs: u64,
    retry_attempts: u32,
    retry_backoff_ms: u64,
) -> anyhow::Result<(u16, String)> {
    let client = Client::builder()
        .timeout(Duration::from_secs(timeout_secs.max(1)))
        .build()?;
    let attempts = retry_attempts.max(1);

    let mut last_err: Option<anyhow::Error> = None;
    for attempt in 1..=attempts {
        let mut req = client
            .post(url)
            .header("Content-Type", "application/json")
            .body(payload.to_string());
        if let Some(token) = bearer_token {
            req = req.bearer_auth(token);
        }

        match req.send() {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let body = resp.text().unwrap_or_default();
                if (200..300).contains(&status) {
                    return Ok((status, body));
                }
                last_err = Some(anyhow::anyhow!(
                    "webhook returned status={} body={}",
                    status,
                    body
                ));
            }
            Err(e) => {
                last_err = Some(anyhow::Error::from(e));
            }
        }

        if attempt < attempts {
            let factor = u64::from(attempt);
            thread::sleep(Duration::from_millis(
                retry_backoff_ms.saturating_mul(factor),
            ));
        }
    }

    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("webhook request failed")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use spectra_specl::{
        ConfidencePolicy, EndpointContract, SchemaNode, SchemaType, SpecSource, SpeclDocument,
    };
    use std::collections::BTreeMap;

    fn doc_with_endpoint(confidence: f64, p95: u64) -> SpeclDocument {
        SpeclDocument {
            service: "svc".to_string(),
            generated_at: Utc::now(),
            sources: vec![SpecSource::Observed],
            confidence_policy: ConfidencePolicy::default(),
            endpoints: vec![EndpointContract {
                method: "POST".to_string(),
                path: "/orders".to_string(),
                status_codes: vec![200],
                request_schema: Some(SchemaNode {
                    schema_type: SchemaType::Object,
                    required: true,
                    nullable: false,
                    r#enum: None,
                    min: None,
                    max: None,
                    pattern: None,
                    properties: None,
                    items: None,
                }),
                response_schemas: BTreeMap::new(),
                confidence,
                first_observed: Utc::now(),
                last_observed: Utc::now(),
                observation_count: 10,
                source: SpecSource::Observed,
                source_confidence_weight: 1.0,
                invariants: vec![],
                latency: Some(spectra_specl::LatencyNorm {
                    p50_ms: p95 / 2,
                    p95_ms: p95,
                    p99_ms: p95 + 20,
                }),
            }],
            topology: vec![],
            sequences: vec![],
        }
    }

    #[test]
    fn finds_anomalies() {
        let base = doc_with_endpoint(0.99, 100);
        let latest = doc_with_endpoint(0.70, 220);
        let anomalies = detect_anomalies(&base, &latest, 1.5, 0.1);
        assert!(!anomalies.is_empty());
    }

    #[test]
    fn renders_prometheus() {
        let doc = doc_with_endpoint(0.95, 120);
        let text = export_prometheus(&doc);
        assert!(text.contains("spectra_endpoint_total"));
    }

    #[test]
    fn generates_ci_snippet() {
        let txt = generate_ci_snippet(CiPlatform::GithubActions, "svc");
        assert!(txt.contains("spectra-cli -- check --service svc"));
    }

    #[test]
    fn renders_sarif() {
        let diffs = vec![EndpointDiff {
            key: "POST /orders".to_string(),
            change: spectra_specl::DiffKind::Modified,
            details: "request schema changed".to_string(),
            breaking: true,
            severity: DiffSeverity::Critical,
            changed_fields: vec!["request.items".to_string()],
        }];
        let out = export_sarif_from_diffs("svc", &diffs);
        assert!(out.contains("\"runs\""));
        assert!(out.contains("breaking"));
    }
}
