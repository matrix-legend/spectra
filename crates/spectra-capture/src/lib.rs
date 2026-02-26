use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpExchangeEvent {
    pub ts: DateTime<Utc>,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub latency_ms: u64,
    pub request_body: Option<Value>,
    pub response_body: Option<Value>,
    #[serde(default)]
    pub consumer_service: Option<String>,
    #[serde(default)]
    pub upstream_service: Option<String>,
    #[serde(default)]
    pub trace_id: Option<String>,
    #[serde(default)]
    pub operation: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CaptureOptions {
    pub service: String,
    pub duration_secs: u64,
    pub input_path: Option<String>,
    pub sample_rate: f64,
    pub max_events: usize,
    pub max_body_bytes: usize,
}

#[derive(Debug, Clone)]
pub struct PiiMasker {
    email_re: Regex,
    cc_re: Regex,
    salt: String,
}

impl PiiMasker {
    pub fn new(salt: impl Into<String>) -> anyhow::Result<Self> {
        Ok(Self {
            email_re: Regex::new(r"(?i)^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$")?,
            cc_re: Regex::new(r"^\d{13,19}$")?,
            salt: salt.into(),
        })
    }

    pub fn mask_value(&self, value: &mut Value) {
        match value {
            Value::String(s) => {
                if self.email_re.is_match(s) {
                    *s = self.synthetic("email", s);
                } else if self.cc_re.is_match(s) {
                    *s = self.synthetic("cc", s);
                }
            }
            Value::Array(arr) => {
                for item in arr {
                    self.mask_value(item);
                }
            }
            Value::Object(map) => {
                for (_k, v) in map.iter_mut() {
                    self.mask_value(v);
                }
            }
            _ => {}
        }
    }

    fn synthetic(&self, kind: &str, original: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.salt.as_bytes());
        hasher.update(kind.as_bytes());
        hasher.update(original.as_bytes());
        let hash = format!("{:x}", hasher.finalize());
        match kind {
            "email" => format!("{}@example.test", &hash[..10]),
            "cc" => hash[..16].to_string(),
            _ => hash[..12].to_string(),
        }
    }
}

pub fn load_events(options: &CaptureOptions) -> anyhow::Result<Vec<HttpExchangeEvent>> {
    let mut events = if let Some(path) = &options.input_path {
        load_events_from_ndjson(Path::new(path))?
    } else {
        sample_events(duration_default(options.duration_secs), &options.service)
    };

    downsample_events(&mut events, options.sample_rate);
    preserve_rare_statuses(&mut events);
    truncate_events(&mut events, options.max_events);
    apply_payload_limits(&mut events, options.max_body_bytes);

    Ok(events)
}

fn duration_default(duration_secs: u64) -> u64 {
    duration_secs.clamp(5, 1000)
}

fn load_events_from_ndjson(path: &Path) -> anyhow::Result<Vec<HttpExchangeEvent>> {
    let file = File::open(path)?;
    let reader = BufReader::new(file);
    let mut events = Vec::new();
    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let event: HttpExchangeEvent = serde_json::from_str(&line)?;
        events.push(event);
    }
    Ok(events)
}

fn sample_events(duration_secs: u64, service: &str) -> Vec<HttpExchangeEvent> {
    let now = Utc::now();
    let n = duration_secs as usize;
    (0..n)
        .map(|idx| HttpExchangeEvent {
            ts: now,
            method: if idx % 7 == 0 { "GET" } else { "POST" }.to_string(),
            path: if idx % 7 == 0 {
                format!("/api/orders/{}", idx + 1)
            } else {
                "/api/orders".to_string()
            },
            status: if idx % 19 == 0 {
                500
            } else if idx % 11 == 0 {
                422
            } else {
                200
            },
            latency_ms: 15 + (idx % 120) as u64,
            request_body: Some(serde_json::json!({
                "user_id": idx + 1,
                "email": format!("user{}@corp.test", idx),
                "items": [{"price": 10.0 + (idx as f64 / 10.0)}],
            })),
            response_body: if idx % 11 == 0 {
                Some(serde_json::json!({"error": "validation", "code": "E_VALIDATION"}))
            } else {
                Some(serde_json::json!({"order_id": format!("ord-{}", idx), "status": "pending", "total": 10.0}))
            },
            consumer_service: Some("storefront-web".to_string()),
            upstream_service: Some(service.to_string()),
            trace_id: Some(format!("trace-{}", idx / 3)),
            operation: Some(if idx % 2 == 0 { "auth" } else { "create_order" }.to_string()),
        })
        .collect()
}

fn downsample_events(events: &mut Vec<HttpExchangeEvent>, sample_rate: f64) {
    if sample_rate >= 0.999 {
        return;
    }

    let keep_every = ((1.0 / sample_rate.max(0.01)).round() as usize).max(1);
    let mut sampled = Vec::with_capacity(events.len());
    for (idx, event) in events.iter().enumerate() {
        if idx % keep_every == 0 || event.status >= 400 {
            sampled.push(event.clone());
        }
    }
    *events = sampled;
}

fn preserve_rare_statuses(events: &mut Vec<HttpExchangeEvent>) {
    let mut counts: HashMap<u16, usize> = HashMap::new();
    for e in events.iter() {
        *counts.entry(e.status).or_insert(0) += 1;
    }

    let mut rare = Vec::new();
    for e in events.iter() {
        if counts.get(&e.status).copied().unwrap_or(0) <= 2 {
            rare.push(e.clone());
        }
    }
    events.extend(rare);
}

fn truncate_events(events: &mut Vec<HttpExchangeEvent>, max_events: usize) {
    if events.len() > max_events {
        events.truncate(max_events);
    }
}

fn apply_payload_limits(events: &mut [HttpExchangeEvent], max_body_bytes: usize) {
    for event in events {
        truncate_value(&mut event.request_body, max_body_bytes);
        truncate_value(&mut event.response_body, max_body_bytes);
    }
}

fn truncate_value(v: &mut Option<Value>, max_body_bytes: usize) {
    if let Some(inner) = v {
        let len = serde_json::to_vec(inner).map(|x| x.len()).unwrap_or(0);
        if len > max_body_bytes {
            *inner = serde_json::json!({"_truncated": true, "original_size": len});
        }
    }
}

pub fn apply_masking(events: &mut [HttpExchangeEvent], masker: &PiiMasker) {
    for event in events {
        if let Some(request) = &mut event.request_body {
            masker.mask_value(request);
        }
        if let Some(response) = &mut event.response_body {
            masker.mask_value(response);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_email() {
        let masker = PiiMasker::new("salt").expect("masker init");
        let mut v = serde_json::json!({"email": "a@b.com"});
        masker.mask_value(&mut v);
        assert_ne!(v["email"], serde_json::json!("a@b.com"));
    }

    #[test]
    fn truncates_large_payloads() {
        let mut events = vec![HttpExchangeEvent {
            ts: Utc::now(),
            method: "POST".to_string(),
            path: "/x".to_string(),
            status: 200,
            latency_ms: 1,
            request_body: Some(serde_json::json!({"big": "x".repeat(1000)})),
            response_body: None,
            consumer_service: None,
            upstream_service: None,
            trace_id: None,
            operation: None,
        }];
        apply_payload_limits(&mut events, 100);
        assert_eq!(events[0].request_body.as_ref().unwrap()["_truncated"], true);
    }
}
