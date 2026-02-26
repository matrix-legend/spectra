use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const DEFAULT_CONFIG_PATH: &str = ".spectra/config.toml";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SpectraConfig {
    #[serde(default)]
    pub defaults: Defaults,
    #[serde(default)]
    pub observe: ObserveConfig,
    #[serde(default)]
    pub monitor: MonitorConfig,
    #[serde(default)]
    pub integrations: IntegrationsConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Defaults {
    pub service: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ObserveConfig {
    pub sample_rate: f64,
    pub max_events: usize,
    pub max_body_bytes: usize,
    pub duration_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MonitorConfig {
    pub latency_factor: f64,
    pub confidence_drop: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct IntegrationsConfig {
    pub timeout_secs: u64,
    pub retry_attempts: u32,
    pub retry_backoff_ms: u64,
}

impl Default for ObserveConfig {
    fn default() -> Self {
        Self {
            sample_rate: 1.0,
            max_events: 20_000,
            max_body_bytes: 32_768,
            duration_secs: 1800,
        }
    }
}

impl Default for MonitorConfig {
    fn default() -> Self {
        Self {
            latency_factor: 1.5,
            confidence_drop: 0.1,
        }
    }
}

impl Default for IntegrationsConfig {
    fn default() -> Self {
        Self {
            timeout_secs: 10,
            retry_attempts: 3,
            retry_backoff_ms: 250,
        }
    }
}

pub fn default_config_path() -> PathBuf {
    PathBuf::from(DEFAULT_CONFIG_PATH)
}

pub fn load_from_path(path: &Path) -> anyhow::Result<SpectraConfig> {
    let content = std::fs::read_to_string(path)?;
    Ok(toml::from_str(&content)?)
}

pub fn load_default_if_exists() -> anyhow::Result<Option<SpectraConfig>> {
    let path = default_config_path();
    if !path.exists() {
        return Ok(None);
    }
    Ok(Some(load_from_path(&path)?))
}

pub fn write_default(path: &Path) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let cfg = SpectraConfig::default();
    let text = toml::to_string_pretty(&cfg)?;
    std::fs::write(path, text)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_roundtrip() {
        let cfg = SpectraConfig::default();
        let text = toml::to_string_pretty(&cfg).expect("serialize");
        let parsed: SpectraConfig = toml::from_str(&text).expect("parse");
        assert_eq!(parsed.observe.max_events, 20_000);
    }
}
