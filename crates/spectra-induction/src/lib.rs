use chrono::Utc;
use indexmap::IndexMap;
use serde_json::Value;
use spectra_capture::HttpExchangeEvent;
use spectra_specl::{
    ConfidencePolicy, EndpointContract, InvariantItem, LatencyNorm, SchemaNode, SchemaType,
    SequenceRule, SpecSource, SpeclDocument, TopologyEdge,
};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Debug, Clone)]
pub struct InductionOptions {
    pub service: String,
    pub hard_threshold: f64,
}

#[derive(Debug, Clone, Default)]
struct SchemaAccumulator {
    seen: u64,
    null_count: u64,
    types: HashSet<SchemaType>,
    min: Option<f64>,
    max: Option<f64>,
    string_values: HashMap<String, u64>,
    properties: HashMap<String, SchemaAccumulator>,
    items: Option<Box<SchemaAccumulator>>,
}

impl SchemaAccumulator {
    fn update(&mut self, v: &Value) {
        self.seen += 1;
        match v {
            Value::Null => {
                self.null_count += 1;
                self.types.insert(SchemaType::Null);
            }
            Value::Bool(_) => {
                self.types.insert(SchemaType::Boolean);
            }
            Value::Number(n) => {
                if n.is_i64() || n.is_u64() {
                    self.types.insert(SchemaType::Integer);
                } else {
                    self.types.insert(SchemaType::Number);
                }
                if let Some(f) = n.as_f64() {
                    self.min = Some(self.min.map_or(f, |m| m.min(f)));
                    self.max = Some(self.max.map_or(f, |m| m.max(f)));
                }
            }
            Value::String(s) => {
                self.types.insert(SchemaType::String);
                *self.string_values.entry(s.clone()).or_insert(0) += 1;
            }
            Value::Array(items) => {
                self.types.insert(SchemaType::Array);
                let child = self
                    .items
                    .get_or_insert_with(|| Box::new(SchemaAccumulator::default()));
                for item in items {
                    child.update(item);
                }
            }
            Value::Object(map) => {
                self.types.insert(SchemaType::Object);
                for (k, child_v) in map {
                    self.properties
                        .entry(k.clone())
                        .or_default()
                        .update(child_v);
                }
            }
        }
    }

    fn to_schema_node(&self, required: bool) -> SchemaNode {
        let selected_type = if self.types.contains(&SchemaType::Object) {
            SchemaType::Object
        } else if self.types.contains(&SchemaType::Array) {
            SchemaType::Array
        } else if self.types.contains(&SchemaType::String) {
            SchemaType::String
        } else if self.types.contains(&SchemaType::Integer) {
            SchemaType::Integer
        } else if self.types.contains(&SchemaType::Number) {
            SchemaType::Number
        } else if self.types.contains(&SchemaType::Boolean) {
            SchemaType::Boolean
        } else {
            SchemaType::Null
        };

        let properties = if selected_type == SchemaType::Object {
            let mut out = IndexMap::new();
            for (k, v) in &self.properties {
                let req = v.seen == self.seen;
                out.insert(k.clone(), v.to_schema_node(req));
            }
            Some(out)
        } else {
            None
        };

        let items = if selected_type == SchemaType::Array {
            self.items
                .as_ref()
                .map(|it| Box::new(it.to_schema_node(true)))
        } else {
            None
        };

        let maybe_enum = if selected_type == SchemaType::String && self.string_values.len() <= 12 {
            Some(self.string_values.keys().cloned().collect())
        } else {
            None
        };

        SchemaNode {
            schema_type: selected_type,
            required,
            nullable: self.null_count > 0,
            r#enum: maybe_enum,
            min: self.min,
            max: self.max,
            pattern: None,
            properties,
            items,
        }
    }
}

#[derive(Default)]
struct EndpointAccumulator {
    request: SchemaAccumulator,
    responses: HashMap<u16, SchemaAccumulator>,
    statuses: HashSet<u16>,
    count: u64,
    violations: u64,
    first_observed: Option<chrono::DateTime<Utc>>,
    last_observed: Option<chrono::DateTime<Utc>>,
    latencies: Vec<u64>,
    req_numeric_fields: HashMap<String, (u64, bool)>,
}

pub fn induce_from_events(
    options: &InductionOptions,
    events: &[HttpExchangeEvent],
    imported: Option<&SpeclDocument>,
) -> SpeclDocument {
    let mut by_endpoint: HashMap<(String, String), EndpointAccumulator> = HashMap::new();
    let mut topology_counts: HashMap<(String, String), u64> = HashMap::new();
    let mut traces: HashMap<String, Vec<String>> = HashMap::new();

    for ev in events {
        let path_norm = normalize_path(&ev.path);
        let key = (ev.method.to_uppercase(), path_norm.clone());
        let entry = by_endpoint.entry(key).or_default();
        entry.count += 1;
        entry.statuses.insert(ev.status);
        entry.latencies.push(ev.latency_ms);
        entry.first_observed =
            Some(
                entry
                    .first_observed
                    .map_or(ev.ts, |old| if old < ev.ts { old } else { ev.ts }),
            );
        entry.last_observed =
            Some(
                entry
                    .last_observed
                    .map_or(ev.ts, |old| if old > ev.ts { old } else { ev.ts }),
            );

        if let Some(req) = &ev.request_body {
            entry.request.update(req);
            extract_numeric_invariants(req, "request", &mut entry.req_numeric_fields);
        }
        if let Some(resp) = &ev.response_body {
            entry.responses.entry(ev.status).or_default().update(resp);
        }

        let from = ev
            .consumer_service
            .clone()
            .unwrap_or_else(|| "unknown-consumer".to_string());
        let to = ev
            .upstream_service
            .clone()
            .unwrap_or_else(|| options.service.clone());
        *topology_counts.entry((from, to)).or_insert(0) += 1;

        if let Some(trace_id) = &ev.trace_id {
            let op = ev
                .operation
                .clone()
                .unwrap_or_else(|| format!("{} {}", ev.method.to_uppercase(), path_norm));
            traces.entry(trace_id.clone()).or_default().push(op);
        }
    }

    let mut endpoints = Vec::new();
    for ((method, path), acc) in by_endpoint {
        let confidence = if acc.count == 0 {
            0.0
        } else {
            ((acc.count - acc.violations) as f64) / (acc.count as f64)
        };

        let response_schemas = acc
            .responses
            .iter()
            .map(|(status, schema_acc)| (*status, schema_acc.to_schema_node(true)))
            .collect::<BTreeMap<_, _>>();

        let invariants = build_invariants(acc.count, &acc.req_numeric_fields);
        let latency = compute_latency_norm(&acc.latencies);

        let ep = EndpointContract {
            method,
            path,
            status_codes: acc.statuses.iter().copied().collect(),
            request_schema: Some(acc.request.to_schema_node(true)),
            response_schemas,
            confidence,
            first_observed: acc.first_observed.unwrap_or_else(Utc::now),
            last_observed: acc.last_observed.unwrap_or_else(Utc::now),
            observation_count: acc.count,
            source: SpecSource::Observed,
            source_confidence_weight: 1.0,
            invariants,
            latency,
        };
        endpoints.push(ep);
    }

    if let Some(imported_doc) = imported {
        merge_imported(&mut endpoints, imported_doc);
    }

    let topology = topology_counts
        .into_iter()
        .map(|((from, to), observation_count)| TopologyEdge {
            from,
            to,
            protocol: "http".to_string(),
            observation_count,
        })
        .collect::<Vec<_>>();

    let sequences = mine_sequences(&traces);

    SpeclDocument {
        service: options.service.clone(),
        generated_at: Utc::now(),
        sources: vec![SpecSource::Observed, SpecSource::Imported],
        confidence_policy: ConfidencePolicy {
            hard_threshold: options.hard_threshold,
            warning_threshold: 0.95,
        },
        endpoints,
        topology,
        sequences,
    }
}

fn build_invariants(total_count: u64, fields: &HashMap<String, (u64, bool)>) -> Vec<InvariantItem> {
    let mut out = Vec::new();
    for (field, (seen, always_non_negative)) in fields {
        if *seen > 0 && *always_non_negative {
            out.push(InvariantItem {
                expression: format!("{} >= 0", field),
                confidence: (*seen as f64) / (total_count.max(1) as f64),
            });
        }
    }
    out
}

fn compute_latency_norm(latencies: &[u64]) -> Option<LatencyNorm> {
    if latencies.is_empty() {
        return None;
    }
    let mut v = latencies.to_vec();
    v.sort_unstable();
    let p50 = percentile(&v, 0.50);
    let p95 = percentile(&v, 0.95);
    let p99 = percentile(&v, 0.99);
    Some(LatencyNorm {
        p50_ms: p50,
        p95_ms: p95,
        p99_ms: p99,
    })
}

fn percentile(sorted: &[u64], p: f64) -> u64 {
    let idx = ((sorted.len().saturating_sub(1) as f64) * p).round() as usize;
    sorted[idx.min(sorted.len().saturating_sub(1))]
}

fn mine_sequences(traces: &HashMap<String, Vec<String>>) -> Vec<SequenceRule> {
    let mut pair_counts: HashMap<(String, String), u64> = HashMap::new();
    let mut from_counts: HashMap<String, u64> = HashMap::new();

    for ops in traces.values() {
        for win in ops.windows(2) {
            if let [a, b] = win {
                *pair_counts.entry((a.clone(), b.clone())).or_insert(0) += 1;
                *from_counts.entry(a.clone()).or_insert(0) += 1;
            }
        }
    }

    let mut out = Vec::new();
    for ((from, to), count) in pair_counts {
        let denom = from_counts.get(&from).copied().unwrap_or(1);
        let confidence = (count as f64) / (denom as f64);
        if count >= 2 {
            out.push(SequenceRule {
                from,
                to,
                confidence,
                count,
            });
        }
    }
    out
}

fn extract_numeric_invariants(v: &Value, prefix: &str, out: &mut HashMap<String, (u64, bool)>) {
    match v {
        Value::Object(map) => {
            for (k, val) in map {
                let key = format!("{}.{}", prefix, k);
                extract_numeric_invariants(val, &key, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                extract_numeric_invariants(item, &format!("{}[]", prefix), out);
            }
        }
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                let entry = out.entry(prefix.to_string()).or_insert((0, true));
                entry.0 += 1;
                if f < 0.0 {
                    entry.1 = false;
                }
            }
        }
        _ => {}
    }
}

fn merge_imported(observed: &mut Vec<EndpointContract>, imported_doc: &SpeclDocument) {
    let mut key_to_idx: HashMap<String, usize> = HashMap::new();
    for (idx, ep) in observed.iter().enumerate() {
        key_to_idx.insert(format!("{} {}", ep.method, ep.path), idx);
    }

    for imported_ep in &imported_doc.endpoints {
        let key = format!("{} {}", imported_ep.method, imported_ep.path);
        if let Some(idx) = key_to_idx.get(&key) {
            let observed_ep = &mut observed[*idx];
            observed_ep.source_confidence_weight = 1.0;
            observed_ep.confidence = observed_ep.confidence.max(imported_ep.confidence * 0.5);
        } else {
            let mut seeded = imported_ep.clone();
            seeded.source = SpecSource::Imported;
            seeded.source_confidence_weight = 0.35;
            seeded.observation_count = 0;
            observed.push(seeded);
        }
    }
}

pub fn normalize_path(path: &str) -> String {
    let mut out = String::new();
    for segment in path.split('/') {
        if segment.is_empty() {
            continue;
        }
        if segment.chars().all(|c| c.is_ascii_digit()) {
            out.push_str("/{id}");
        } else {
            out.push('/');
            out.push_str(segment);
        }
    }
    if out.is_empty() {
        "/".to_string()
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use spectra_capture::HttpExchangeEvent;

    #[test]
    fn infers_simple_schema() {
        let e = HttpExchangeEvent {
            ts: Utc::now(),
            method: "POST".into(),
            path: "/a/123".into(),
            status: 200,
            latency_ms: 1,
            request_body: Some(serde_json::json!({"x": 1, "s": "ok"})),
            response_body: Some(serde_json::json!({"ok": true})),
            consumer_service: Some("web".to_string()),
            upstream_service: Some("svc".to_string()),
            trace_id: Some("t1".to_string()),
            operation: Some("create".to_string()),
        };
        let doc = induce_from_events(
            &InductionOptions {
                service: "svc".into(),
                hard_threshold: 0.9995,
            },
            &[e],
            None,
        );
        assert_eq!(doc.endpoints[0].path, "/a/{id}");
        assert!(!doc.topology.is_empty());
    }
}
