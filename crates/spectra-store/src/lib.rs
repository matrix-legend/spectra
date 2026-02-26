use anyhow::Context;
use rusqlite::{params, Connection};
use spectra_specl::{endpoint_key, EndpointDiff, SpeclDocument};
use std::path::Path;

pub struct SpecStore {
    conn: Connection,
}

#[derive(Debug, Clone)]
pub struct SpecVersionRow {
    pub service: String,
    pub generated_at: String,
    pub spec_path: String,
    pub spec_hash: String,
}

#[derive(Debug, Clone)]
pub struct DiffEventRow {
    pub endpoint_key: String,
    pub change_kind: String,
    pub details: String,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct PortfolioSnapshotInsert {
    pub label: String,
    pub service_count: usize,
    pub failing_gate_count: usize,
    pub total_breaking_changes: usize,
    pub total_anomalies: usize,
    pub average_governance_score: f64,
}

#[derive(Debug, Clone)]
pub struct PortfolioServiceInsert {
    pub service: String,
    pub tier: String,
    pub gate_pass: bool,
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
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct PortfolioSnapshotRow {
    pub id: i64,
    pub label: String,
    pub created_at: String,
    pub service_count: usize,
    pub failing_gate_count: usize,
    pub total_breaking_changes: usize,
    pub total_anomalies: usize,
    pub average_governance_score: f64,
}

#[derive(Debug, Clone)]
pub struct PortfolioServiceRow {
    pub service: String,
    pub tier: String,
    pub gate_pass: bool,
    pub governance_score: f64,
    pub diff_count: usize,
    pub breaking_count: usize,
    pub anomaly_count: usize,
    pub risk_score: f64,
    pub reasons: Vec<String>,
}

impl SpecStore {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        let store = Self { conn };
        store.migrate()?;
        Ok(store)
    }

    fn migrate(&self) -> anyhow::Result<()> {
        self.conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS endpoint_contracts (
                id INTEGER PRIMARY KEY,
                service TEXT NOT NULL,
                endpoint_key TEXT NOT NULL,
                method TEXT NOT NULL,
                path TEXT NOT NULL,
                confidence REAL NOT NULL,
                observation_count INTEGER NOT NULL,
                source TEXT NOT NULL,
                schema_json TEXT NOT NULL,
                generated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS schema_nodes (
                id INTEGER PRIMARY KEY,
                endpoint_key TEXT NOT NULL,
                schema_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS observations (
                id INTEGER PRIMARY KEY,
                service TEXT NOT NULL,
                endpoint_key TEXT NOT NULL,
                observed_at TEXT NOT NULL,
                status_code INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS spec_versions (
                id INTEGER PRIMARY KEY,
                service TEXT NOT NULL,
                generated_at TEXT NOT NULL,
                spec_path TEXT NOT NULL,
                spec_hash TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS diff_events (
                id INTEGER PRIMARY KEY,
                service TEXT NOT NULL,
                endpoint_key TEXT NOT NULL,
                change_kind TEXT NOT NULL,
                details TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS portfolio_snapshots (
                id INTEGER PRIMARY KEY,
                label TEXT NOT NULL,
                created_at TEXT NOT NULL,
                service_count INTEGER NOT NULL,
                failing_gate_count INTEGER NOT NULL,
                total_breaking_changes INTEGER NOT NULL,
                total_anomalies INTEGER NOT NULL,
                average_governance_score REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS portfolio_service_snapshots (
                id INTEGER PRIMARY KEY,
                snapshot_id INTEGER NOT NULL,
                service TEXT NOT NULL,
                tier TEXT NOT NULL,
                gate_pass INTEGER NOT NULL,
                governance_score REAL NOT NULL,
                diff_count INTEGER NOT NULL,
                breaking_count INTEGER NOT NULL,
                anomaly_count INTEGER NOT NULL,
                endpoint_count INTEGER NOT NULL,
                avg_confidence REAL NOT NULL,
                min_confidence REAL NOT NULL,
                max_p95_ms INTEGER NOT NULL,
                risk_score REAL NOT NULL,
                has_registry_entry INTEGER NOT NULL,
                reasons_json TEXT NOT NULL,
                FOREIGN KEY(snapshot_id) REFERENCES portfolio_snapshots(id)
            );
            "#,
        )?;
        Ok(())
    }

    pub fn upsert_spec(
        &mut self,
        service: &str,
        spec_path: &Path,
        spec_hash: &str,
        doc: &SpeclDocument,
    ) -> anyhow::Result<()> {
        let tx = self.conn.transaction()?;

        tx.execute(
            "INSERT INTO spec_versions(service, generated_at, spec_path, spec_hash) VALUES(?1, ?2, ?3, ?4)",
            params![service, doc.generated_at.to_rfc3339(), spec_path.display().to_string(), spec_hash],
        )?;

        for endpoint in &doc.endpoints {
            let key = endpoint_key(endpoint);
            let schema_json = serde_json::to_string(endpoint)?;
            tx.execute(
                "INSERT INTO endpoint_contracts(service, endpoint_key, method, path, confidence, observation_count, source, schema_json, generated_at)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    service,
                    key,
                    endpoint.method,
                    endpoint.path,
                    endpoint.confidence,
                    endpoint.observation_count,
                    format!("{:?}", endpoint.source),
                    schema_json,
                    doc.generated_at.to_rfc3339(),
                ],
            )
            .with_context(|| "failed to insert endpoint contract")?;
        }

        tx.commit()?;
        Ok(())
    }

    pub fn record_diffs(&mut self, service: &str, diffs: &[EndpointDiff]) -> anyhow::Result<()> {
        let tx = self.conn.transaction()?;
        for d in diffs {
            tx.execute(
                "INSERT INTO diff_events(service, endpoint_key, change_kind, details, created_at)
                 VALUES(?1, ?2, ?3, ?4, datetime('now'))",
                params![service, d.key, format!("{:?}", d.change), d.details],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_versions(
        &self,
        service: &str,
        limit: usize,
    ) -> anyhow::Result<Vec<SpecVersionRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT service, generated_at, spec_path, spec_hash
             FROM spec_versions
             WHERE service = ?1
             ORDER BY id DESC
             LIMIT ?2",
        )?;
        let mut rows = stmt.query(params![service, limit as i64])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(SpecVersionRow {
                service: row.get(0)?,
                generated_at: row.get(1)?,
                spec_path: row.get(2)?,
                spec_hash: row.get(3)?,
            });
        }
        Ok(out)
    }

    pub fn recent_diffs(&self, service: &str, limit: usize) -> anyhow::Result<Vec<DiffEventRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT endpoint_key, change_kind, details, created_at
             FROM diff_events
             WHERE service = ?1
             ORDER BY id DESC
             LIMIT ?2",
        )?;
        let mut rows = stmt.query(params![service, limit as i64])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(DiffEventRow {
                endpoint_key: row.get(0)?,
                change_kind: row.get(1)?,
                details: row.get(2)?,
                created_at: row.get(3)?,
            });
        }
        Ok(out)
    }

    pub fn find_endpoint_keys(
        &self,
        service: &str,
        pattern: &str,
        limit: usize,
    ) -> anyhow::Result<Vec<String>> {
        let needle = format!("%{}%", pattern);
        let mut stmt = self.conn.prepare(
            "SELECT DISTINCT endpoint_key
             FROM endpoint_contracts
             WHERE service = ?1 AND endpoint_key LIKE ?2
             ORDER BY id DESC
             LIMIT ?3",
        )?;
        let mut rows = stmt.query(params![service, needle, limit as i64])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(row.get(0)?);
        }
        Ok(out)
    }

    pub fn record_portfolio_snapshot(
        &mut self,
        summary: &PortfolioSnapshotInsert,
        services: &[PortfolioServiceInsert],
    ) -> anyhow::Result<i64> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO portfolio_snapshots(
                label, created_at, service_count, failing_gate_count,
                total_breaking_changes, total_anomalies, average_governance_score
            ) VALUES(?1, datetime('now'), ?2, ?3, ?4, ?5, ?6)",
            params![
                summary.label,
                summary.service_count as i64,
                summary.failing_gate_count as i64,
                summary.total_breaking_changes as i64,
                summary.total_anomalies as i64,
                summary.average_governance_score,
            ],
        )?;
        let snapshot_id = tx.last_insert_rowid();

        for row in services {
            tx.execute(
                "INSERT INTO portfolio_service_snapshots(
                    snapshot_id, service, tier, gate_pass, governance_score,
                    diff_count, breaking_count, anomaly_count, endpoint_count,
                    avg_confidence, min_confidence, max_p95_ms, risk_score,
                    has_registry_entry, reasons_json
                ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                params![
                    snapshot_id,
                    row.service,
                    row.tier,
                    if row.gate_pass { 1i64 } else { 0i64 },
                    row.governance_score,
                    row.diff_count as i64,
                    row.breaking_count as i64,
                    row.anomaly_count as i64,
                    row.endpoint_count as i64,
                    row.avg_confidence,
                    row.min_confidence,
                    row.max_p95_ms as i64,
                    row.risk_score,
                    if row.has_registry_entry { 1i64 } else { 0i64 },
                    serde_json::to_string(&row.reasons)?,
                ],
            )?;
        }

        tx.commit()?;
        Ok(snapshot_id)
    }

    pub fn list_portfolio_snapshots(
        &self,
        limit: usize,
    ) -> anyhow::Result<Vec<PortfolioSnapshotRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, label, created_at, service_count, failing_gate_count,
                    total_breaking_changes, total_anomalies, average_governance_score
             FROM portfolio_snapshots
             ORDER BY id DESC
             LIMIT ?1",
        )?;
        let mut rows = stmt.query(params![limit as i64])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(PortfolioSnapshotRow {
                id: row.get(0)?,
                label: row.get(1)?,
                created_at: row.get(2)?,
                service_count: row.get::<_, i64>(3)? as usize,
                failing_gate_count: row.get::<_, i64>(4)? as usize,
                total_breaking_changes: row.get::<_, i64>(5)? as usize,
                total_anomalies: row.get::<_, i64>(6)? as usize,
                average_governance_score: row.get(7)?,
            });
        }
        Ok(out)
    }

    pub fn list_portfolio_services(
        &self,
        snapshot_id: i64,
        limit: usize,
    ) -> anyhow::Result<Vec<PortfolioServiceRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT service, tier, gate_pass, governance_score, diff_count,
                    breaking_count, anomaly_count, risk_score, reasons_json
             FROM portfolio_service_snapshots
             WHERE snapshot_id = ?1
             ORDER BY risk_score DESC, service ASC
             LIMIT ?2",
        )?;
        let mut rows = stmt.query(params![snapshot_id, limit as i64])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let reasons_json: String = row.get(8)?;
            let reasons: Vec<String> = serde_json::from_str(&reasons_json).unwrap_or_default();
            out.push(PortfolioServiceRow {
                service: row.get(0)?,
                tier: row.get(1)?,
                gate_pass: row.get::<_, i64>(2)? == 1,
                governance_score: row.get(3)?,
                diff_count: row.get::<_, i64>(4)? as usize,
                breaking_count: row.get::<_, i64>(5)? as usize,
                anomaly_count: row.get::<_, i64>(6)? as usize,
                risk_score: row.get(7)?,
                reasons,
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_and_reads_portfolio_snapshots() {
        let uniq = chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default();
        let db_path = std::env::temp_dir().join(format!("spectra-store-test-{}.db", uniq));
        let mut store = SpecStore::open(&db_path).expect("open store");

        let snapshot_id = store
            .record_portfolio_snapshot(
                &PortfolioSnapshotInsert {
                    label: "nightly".to_string(),
                    service_count: 2,
                    failing_gate_count: 1,
                    total_breaking_changes: 3,
                    total_anomalies: 4,
                    average_governance_score: 87.2,
                },
                &[
                    PortfolioServiceInsert {
                        service: "svc-a".to_string(),
                        tier: "high".to_string(),
                        gate_pass: false,
                        governance_score: 70.0,
                        diff_count: 4,
                        breaking_count: 3,
                        anomaly_count: 4,
                        endpoint_count: 20,
                        avg_confidence: 0.91,
                        min_confidence: 0.74,
                        max_p95_ms: 240,
                        risk_score: 80.1,
                        has_registry_entry: true,
                        reasons: vec!["breaking changes exceeded threshold".to_string()],
                    },
                    PortfolioServiceInsert {
                        service: "svc-b".to_string(),
                        tier: "low".to_string(),
                        gate_pass: true,
                        governance_score: 95.0,
                        diff_count: 0,
                        breaking_count: 0,
                        anomaly_count: 0,
                        endpoint_count: 9,
                        avg_confidence: 0.99,
                        min_confidence: 0.96,
                        max_p95_ms: 88,
                        risk_score: 3.2,
                        has_registry_entry: true,
                        reasons: vec![],
                    },
                ],
            )
            .expect("record portfolio");

        let snapshots = store.list_portfolio_snapshots(5).expect("read snapshots");
        assert!(!snapshots.is_empty());
        assert_eq!(snapshots[0].id, snapshot_id);

        let services = store
            .list_portfolio_services(snapshot_id, 10)
            .expect("read services");
        assert_eq!(services.len(), 2);
        assert_eq!(services[0].service, "svc-a");

        let _ = std::fs::remove_file(db_path);
    }
}
