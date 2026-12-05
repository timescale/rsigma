use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use rsigma_eval::CorrelationSnapshot;
use rsigma_runtime::{AlertPipelineSnapshot, DispositionSnapshot, RiskStateSnapshot};

/// Position of the last acked event from the source stream.
///
/// Stored alongside the correlation snapshot so the daemon can make an
/// informed decision about whether to restore state during replay:
/// restoring is safe when the replay starts *after* the stored position,
/// but would cause double-counting when replaying backwards.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SourcePosition {
    /// JetStream stream sequence of the last acked message.
    pub sequence: u64,
    /// Unix timestamp (seconds) of the last acked message's `published` time.
    pub timestamp: i64,
}

/// One cut of the daemon's persisted state, written together by
/// [`SqliteStateStore::save_all`]. A `None` snapshot leaves its table as is.
#[derive(Debug, Default)]
pub struct StateCut {
    pub correlation: Option<CorrelationSnapshot>,
    /// Source position the correlation snapshot covers, stored with it.
    pub position: Option<SourcePosition>,
    /// The position in each JetStream stream the snapshot covers, by stream
    /// name, when the daemon reads several (`daemon.input.nats_tenants`).
    /// Each stream numbers its messages on its own, so `position`, the
    /// highest of them, cannot place any one stream.
    pub stream_positions: BTreeMap<String, SourcePosition>,
    pub alert_pipeline: Option<AlertPipelineSnapshot>,
    pub risk: Option<RiskStateSnapshot>,
    pub dispositions: Option<DispositionSnapshot>,
}

fn watchlist_stamp(time: chrono::DateTime<chrono::Utc>) -> String {
    time.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn parse_watchlist_stamp(text: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    chrono::DateTime::parse_from_rfc3339(text)
        .ok()
        .map(|time| time.with_timezone(&chrono::Utc))
}

/// The tables and index the state store creates.
const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS rsigma_correlation_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    snapshot TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS rsigma_alert_pipeline_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    snapshot TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS rsigma_disposition_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    snapshot TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS rsigma_risk_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    snapshot TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS rsigma_input_stall (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    stalls TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS rsigma_audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    method TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    token TEXT,
    tenant TEXT,
    payload_digest TEXT,
    status INTEGER NOT NULL,
    rejected INTEGER
);
CREATE INDEX IF NOT EXISTS idx_rsigma_audit_ts ON rsigma_audit_log(ts);
CREATE TABLE IF NOT EXISTS rsigma_watchlist_indicators (
    source_id TEXT NOT NULL,
    value TEXT NOT NULL,
    added_at TEXT NOT NULL,
    expires_at TEXT,
    PRIMARY KEY (source_id, value)
);
CREATE TABLE IF NOT EXISTS rsigma_watchlist_removed_indicators (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_id TEXT NOT NULL,
    value TEXT NOT NULL,
    added_at TEXT NOT NULL,
    expires_at TEXT,
    removed_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rsigma_watchlist_removed_at ON rsigma_watchlist_removed_indicators(removed_at);
"#;

/// The audit table as builds before tenant binding created it; `migrate`
/// appends the `tenant` column.
const AUDIT_LOG_WITHOUT_TENANT: &str = "CREATE TABLE rsigma_audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    method TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    token TEXT,
    payload_digest TEXT,
    status INTEGER NOT NULL
)";

/// Every definition of an rsigma table or index this or an earlier build
/// leaves in `sqlite_master`, normalized with
/// [`crate::fsutil::project_files::normalize_sql`], by object name.
fn expected_definitions() -> std::collections::HashMap<String, Vec<String>> {
    use crate::fsutil::project_files::normalize_sql;
    let append = |base: &str, columns: &str| {
        let mut sql = base.to_string();
        sql.pop();
        format!("{sql},{columns})")
    };
    let mut expected: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    for statement in SCHEMA.split(';') {
        let statement = normalize_sql(&statement.replace("IF NOT EXISTS ", ""));
        let Some(name) = statement
            .strip_prefix("create table ")
            .or_else(|| statement.strip_prefix("create index "))
            .and_then(|rest| rest.split(['(', ' ']).next())
        else {
            continue;
        };
        expected.insert(name.to_string(), vec![statement.clone()]);
    }
    if let Some(forms) = expected.get_mut("rsigma_correlation_state") {
        let base = forms[0].clone();
        forms.push(append(&base, "source_sequence integer"));
        forms.push(append(
            &base,
            "source_sequence integer,source_timestamp integer",
        ));
        forms.push(append(
            &base,
            "source_sequence integer,source_timestamp integer,source_positions text",
        ));
    }
    if let Some(forms) = expected.get_mut("rsigma_audit_log") {
        let old = normalize_sql(AUDIT_LOG_WITHOUT_TENANT);
        let current = forms[0].clone();
        let without_rejected = current.replace(",rejected integer", "");
        let migrated = append(&old, "tenant text");
        forms.push(without_rejected);
        forms.push(append(&migrated, "rejected integer"));
        forms.push(migrated);
        forms.push(old);
    }
    expected
}

/// Refuse a database whose schema could change what rsigma reads or writes
/// (see [`SqliteStateStore::open`]).
fn verify_schema(conn: &rusqlite::Connection) -> Result<(), String> {
    let expected = expected_definitions();
    let mut stmt = conn
        .prepare("SELECT type, name, tbl_name, sql FROM sqlite_master")
        .map_err(|e| format!("read schema: {e}"))?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
            ))
        })
        .map_err(|e| format!("read schema: {e}"))?;
    for row in rows {
        let (kind, name, table, sql) = row.map_err(|e| format!("read schema: {e}"))?;
        let ours = |object: &str| object.to_ascii_lowercase().starts_with("rsigma_");
        match kind.as_str() {
            "trigger" | "view" => {
                return Err(format!(
                    "it has a {kind} named '{name}'; the state database holds only rsigma's tables"
                ));
            }
            "table" if ours(&name) => {
                let matches = sql.as_deref().is_some_and(|sql| {
                    expected
                        .get(&name.to_ascii_lowercase())
                        .is_some_and(|forms| {
                            forms.contains(&crate::fsutil::project_files::normalize_sql(sql))
                        })
                });
                if !matches {
                    return Err(format!(
                        "table '{name}' is not defined the way rsigma defines it"
                    ));
                }
            }
            "index" if ours(&table) => {
                let automatic = sql.is_none() && name.starts_with("sqlite_autoindex_");
                let matches = sql.as_deref().is_some_and(|sql| {
                    expected
                        .get(&name.to_ascii_lowercase())
                        .is_some_and(|forms| {
                            forms.contains(&crate::fsutil::project_files::normalize_sql(sql))
                        })
                });
                if !automatic && !matches {
                    return Err(format!(
                        "index '{name}' on '{table}' is not one rsigma creates"
                    ));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Refuse to open `path` when its write-ahead log, shared-memory index, or
/// rollback journal is a symlink: SQLite would write through it.
fn refuse_linked_sidecars(path: &Path) -> Result<(), String> {
    let mut bases = vec![path.to_path_buf()];
    if let Ok(real) = std::fs::canonicalize(path) {
        bases.push(real);
    }
    for base in &bases {
        for suffix in ["-wal", "-shm", "-journal"] {
            let sidecar = crate::fsutil::with_suffix(base, suffix);
            if std::fs::symlink_metadata(&sidecar).is_ok_and(|m| m.file_type().is_symlink()) {
                return Err(format!(
                    "refusing state database {path:?}: {} is a symbolic link",
                    sidecar.display()
                ));
            }
        }
    }
    Ok(())
}

/// Rows an audit prune removed, and how many principals had records.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AuditPrune {
    /// Rows older than `max_age`.
    pub by_age: u64,
    /// Rows past a principal's share of `max_entries`.
    pub by_count: u64,
    /// Principals (acting tokens) with records after the age prune.
    pub principals: usize,
}

/// How `max_entries` rows are shared among principals with `counts` rows
/// each: every principal keeps up to `cap` rows, and `extra` of those over the
/// cap keep one more, or `None` when every principal fits as it is.
///
/// `cap` is the largest value at which the principals' capped counts fit in
/// `max_entries`, so a principal with fewer rows keeps all of them and passes
/// its unused share on, and every principal keeps at least
/// `max_entries / principals` rows (or all of its own). `extra` is what the
/// cap leaves over, so the total is exactly `max_entries`.
pub(crate) fn audit_principal_cap(counts: &mut [u64], max_entries: u64) -> Option<(u64, u64)> {
    if counts.iter().sum::<u64>() <= max_entries {
        return None;
    }
    counts.sort_unstable();
    let mut remaining = max_entries;
    for (i, &count) in counts.iter().enumerate() {
        let over = (counts.len() - i) as u64;
        let share = remaining / over;
        if count > share {
            return Some((share, remaining - share * over));
        }
        remaining -= count;
    }
    None
}

/// Share `max_entries` among the principals that have audit records (see
/// [`SqliteStateStore::prune_audit`]).
fn prune_audit_by_count(
    tx: &rusqlite::Transaction<'_>,
    max_entries: u64,
) -> Result<AuditPrune, String> {
    let mut counts: Vec<u64> = {
        let mut stmt = tx
            .prepare("SELECT COUNT(*) FROM rsigma_audit_log GROUP BY token")
            .map_err(|e| format!("count audit principals: {e}"))?;
        stmt.query_map([], |row| row.get::<_, i64>(0))
            .map_err(|e| format!("count audit principals: {e}"))?
            .map(|count| count.map(|n| u64::try_from(n).unwrap_or_default()))
            .collect::<Result<_, _>>()
            .map_err(|e| format!("count audit principals: {e}"))?
    };
    let principals = counts.len();
    let mut by_count = 0;
    if let Some((cap, extra)) = audit_principal_cap(&mut counts, max_entries) {
        let to_sql = |n: u64| i64::try_from(n).unwrap_or(i64::MAX);
        by_count = tx
            .execute(
                "WITH ranked AS (
                    SELECT id, ROW_NUMBER() OVER (
                        PARTITION BY token ORDER BY id DESC
                    ) AS newest
                    FROM rsigma_audit_log
                 ),
                 extra AS (
                    SELECT id FROM ranked WHERE newest = ?1 + 1
                    ORDER BY id DESC LIMIT ?2
                 )
                 DELETE FROM rsigma_audit_log
                 WHERE id IN (SELECT id FROM ranked WHERE newest > ?1)
                   AND id NOT IN (SELECT id FROM extra)",
                rusqlite::params![to_sql(cap), to_sql(extra)],
            )
            .map_err(|e| format!("prune audit by count: {e}"))?;
    }
    Ok(AuditPrune {
        by_age: 0,
        by_count: by_count as u64,
        principals,
    })
}

/// SQLite-backed state store for persisting correlation state across restarts.
///
/// Follows the same pattern as helr's `SqliteStateStore`: a single
/// `rusqlite::Connection` behind `Arc<Mutex<_>>`, with all DB work running
/// in `tokio::task::spawn_blocking` to avoid blocking the async runtime.
pub struct SqliteStateStore {
    conn: Arc<Mutex<rusqlite::Connection>>,
}

impl SqliteStateStore {
    /// Open (or create) a SQLite database at `path` and initialize the schema.
    ///
    /// The database is refused when it holds anything that could change what
    /// rsigma reads or writes: a trigger, a view, an index on an rsigma
    /// table other than its own, or an rsigma table whose definition is not
    /// one this or an earlier build created. Its write-ahead log,
    /// shared-memory, and journal files may not be symlinks. Functions in the
    /// schema run as untrusted (`PRAGMA trusted_schema = OFF`).
    pub fn open(path: &Path) -> Result<Self, String> {
        let started = std::time::Instant::now();
        refuse_linked_sidecars(path)?;
        let mut conn =
            rusqlite::Connection::open(path).map_err(|e| format!("open sqlite {path:?}: {e}"))?;
        conn.execute_batch("PRAGMA trusted_schema = OFF;")
            .map_err(|e| format!("open sqlite {path:?}: {e}"))?;
        verify_schema(&conn).map_err(|e| format!("refusing state database {path:?}: {e}"))?;

        conn.execute_batch("PRAGMA journal_mode = WAL;")
            .map_err(|e| format!("init sqlite schema: {e}"))?;

        // One transaction: every commit flushes to disk, which is slow on
        // Windows.
        let tx = conn
            .transaction()
            .map_err(|e| format!("init sqlite schema: {e}"))?;
        tx.execute_batch(SCHEMA)
            .map_err(|e| format!("init sqlite schema: {e}"))?;
        Self::migrate(&tx)?;
        verify_schema(&tx).map_err(|e| format!("refusing state database {path:?}: {e}"))?;
        tx.commit()
            .map_err(|e| format!("init sqlite schema: {e}"))?;

        tracing::debug!(
            path = %path.display(),
            duration_ms = started.elapsed().as_millis() as u64,
            "State store opened"
        );

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Add columns introduced after the initial schema.
    fn migrate(conn: &rusqlite::Connection) -> Result<(), String> {
        let has_column = |col: &str| -> Result<bool, String> {
            let mut stmt = conn
                .prepare("PRAGMA table_info(rsigma_correlation_state)")
                .map_err(|e| format!("pragma table_info: {e}"))?;
            let names: Vec<String> = stmt
                .query_map([], |row| row.get::<_, String>(1))
                .map_err(|e| format!("query pragma: {e}"))?
                .filter_map(|r| r.ok())
                .collect();
            Ok(names.iter().any(|n| n == col))
        };

        if !has_column("source_sequence")? {
            conn.execute_batch(
                r#"
                ALTER TABLE rsigma_correlation_state
                    ADD COLUMN source_sequence INTEGER;
                ALTER TABLE rsigma_correlation_state
                    ADD COLUMN source_timestamp INTEGER;
                "#,
            )
            .map_err(|e| format!("migrate source position columns: {e}"))?;
            tracing::debug!(
                added_columns = "source_sequence,source_timestamp",
                "State store schema migrated",
            );
        }
        if !has_column("source_positions")? {
            conn.execute_batch(
                "ALTER TABLE rsigma_correlation_state ADD COLUMN source_positions TEXT;",
            )
            .map_err(|e| format!("migrate source positions column: {e}"))?;
            tracing::debug!(
                added_columns = "source_positions",
                "State store schema migrated",
            );
        }

        let audit_has_tenant = {
            let mut stmt = conn
                .prepare("PRAGMA table_info(rsigma_audit_log)")
                .map_err(|e| format!("pragma table_info audit: {e}"))?;
            let names: Vec<String> = stmt
                .query_map([], |row| row.get::<_, String>(1))
                .map_err(|e| format!("query pragma audit: {e}"))?
                .filter_map(|r| r.ok())
                .collect();
            names.iter().any(|name| name == "tenant")
        };
        if !audit_has_tenant {
            conn.execute_batch("ALTER TABLE rsigma_audit_log ADD COLUMN tenant TEXT;")
                .map_err(|e| format!("migrate audit tenant column: {e}"))?;
            tracing::debug!(added_columns = "tenant", "Audit log schema migrated");
        }
        let audit_has_rejected = {
            let mut stmt = conn
                .prepare("PRAGMA table_info(rsigma_audit_log)")
                .map_err(|e| format!("pragma table_info audit: {e}"))?;
            let names: Vec<String> = stmt
                .query_map([], |row| row.get::<_, String>(1))
                .map_err(|e| format!("query pragma audit: {e}"))?
                .filter_map(|r| r.ok())
                .collect();
            names.iter().any(|name| name == "rejected")
        };
        if !audit_has_rejected {
            conn.execute_batch("ALTER TABLE rsigma_audit_log ADD COLUMN rejected INTEGER;")
                .map_err(|e| format!("migrate audit rejected column: {e}"))?;
            tracing::debug!(added_columns = "rejected", "Audit log schema migrated");
        }

        Ok(())
    }

    /// Write every snapshot present in `state` in one transaction, replacing
    /// the stored ones (single-row tables). Either every table is updated or,
    /// on error, none is. Returns the total serialized size in bytes.
    pub async fn save_all(&self, state: &StateCut) -> Result<usize, String> {
        fn to_json<T: serde::Serialize>(
            snapshot: Option<&T>,
            what: &str,
        ) -> Result<Option<String>, String> {
            snapshot
                .map(serde_json::to_string)
                .transpose()
                .map_err(|e| format!("serialize {what} snapshot: {e}"))
        }
        let correlation = to_json(state.correlation.as_ref(), "correlation")?;
        let alert_pipeline = to_json(state.alert_pipeline.as_ref(), "alert-pipeline")?;
        let risk = to_json(state.risk.as_ref(), "risk")?;
        let dispositions = to_json(state.dispositions.as_ref(), "disposition")?;
        let bytes = [&correlation, &alert_pipeline, &risk, &dispositions]
            .into_iter()
            .flatten()
            .map(String::len)
            .sum();
        let seq = state.position.map(|p| p.sequence as i64);
        let ts = state.position.map(|p| p.timestamp);
        let positions = if state.stream_positions.is_empty() {
            None
        } else {
            Some(
                serde_json::to_string(&state.stream_positions)
                    .map_err(|e| format!("serialize source positions: {e}"))?,
            )
        };
        let conn = self.conn.clone();
        let updated_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        tokio::task::spawn_blocking(move || {
            let mut c = conn.lock().map_err(|_| "state store lock poisoned")?;
            let tx = c
                .transaction()
                .map_err(|e| format!("begin state save: {e}"))?;
            if let Some(json) = &correlation {
                tx.execute(
                    "INSERT INTO rsigma_correlation_state
                        (id, snapshot, updated_at, source_sequence, source_timestamp,
                         source_positions)
                     VALUES (1, ?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT (id) DO UPDATE SET
                        snapshot = ?1, updated_at = ?2,
                        source_sequence = ?3, source_timestamp = ?4,
                        source_positions = ?5",
                    rusqlite::params![json, updated_at, seq, ts, positions],
                )
                .map_err(|e| format!("save snapshot: {e}"))?;
            }
            for (table, json) in [
                ("rsigma_alert_pipeline_state", &alert_pipeline),
                ("rsigma_risk_state", &risk),
                ("rsigma_disposition_state", &dispositions),
            ] {
                if let Some(json) = json {
                    tx.execute(
                        &format!(
                            "INSERT INTO {table} (id, snapshot, updated_at)
                             VALUES (1, ?1, ?2)
                             ON CONFLICT (id) DO UPDATE SET snapshot = ?1, updated_at = ?2"
                        ),
                        rusqlite::params![json, updated_at],
                    )
                    .map_err(|e| format!("save {table}: {e}"))?;
                }
            }
            tx.commit().map_err(|e| format!("commit state save: {e}"))?;
            Ok(bytes)
        })
        .await
        .map_err(|e| format!("spawn_blocking: {e}"))?
    }

    /// Persist the input stall records as JSON.
    pub async fn save_input_stalls(&self, stalls: &str) -> Result<(), String> {
        let conn = self.conn.clone();
        let stalls = stalls.to_string();
        let updated_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        tokio::task::spawn_blocking(move || {
            let c = conn.lock().map_err(|_| "state store lock poisoned")?;
            c.execute(
                "INSERT INTO rsigma_input_stall (id, stalls, updated_at)
                 VALUES (1, ?1, ?2)
                 ON CONFLICT (id) DO UPDATE SET stalls = ?1, updated_at = ?2",
                rusqlite::params![stalls, updated_at],
            )
            .map_err(|e| format!("save input stalls: {e}"))?;
            Ok(())
        })
        .await
        .map_err(|e| format!("spawn_blocking: {e}"))?
    }

    /// Load the persisted input stall records.
    pub async fn load_input_stalls(&self) -> Result<Option<String>, String> {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let c = conn.lock().map_err(|_| "state store lock poisoned")?;
            let mut stmt = c
                .prepare("SELECT stalls FROM rsigma_input_stall WHERE id = 1")
                .map_err(|e| format!("prepare input stalls: {e}"))?;
            let mut rows = stmt.query([]).map_err(|e| format!("query: {e}"))?;
            let Some(row) = rows.next().map_err(|e| format!("next: {e}"))? else {
                return Ok(None);
            };
            let json: String = row.get(0).map_err(|e| format!("get stalls: {e}"))?;
            Ok(Some(json))
        })
        .await
        .map_err(|e| format!("spawn_blocking: {e}"))?
    }

    /// Load the most recent correlation snapshot and source position from the database.
    /// Returns `None` if no snapshot has been saved yet.
    pub async fn load(
        &self,
    ) -> Result<Option<(CorrelationSnapshot, Option<SourcePosition>)>, String> {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let c = conn.lock().map_err(|_| "state store lock poisoned")?;
            let mut stmt = c
                .prepare(
                    "SELECT snapshot, source_sequence, source_timestamp
                     FROM rsigma_correlation_state WHERE id = 1",
                )
                .map_err(|e| format!("prepare load: {e}"))?;
            let mut rows = stmt.query([]).map_err(|e| format!("query: {e}"))?;
            if let Some(row) = rows.next().map_err(|e| format!("next: {e}"))? {
                let json: String = row.get(0).map_err(|e| format!("get snapshot: {e}"))?;
                let snapshot: CorrelationSnapshot = serde_json::from_str(&json)
                    .map_err(|e| format!("deserialize snapshot: {e}"))?;

                let seq: Option<i64> = row
                    .get(1)
                    .map_err(|e| format!("get source_sequence: {e}"))?;
                let ts: Option<i64> = row
                    .get(2)
                    .map_err(|e| format!("get source_timestamp: {e}"))?;

                let position = match (seq, ts) {
                    (Some(s), Some(t)) => Some(SourcePosition {
                        sequence: s as u64,
                        timestamp: t,
                    }),
                    _ => None,
                };

                Ok(Some((snapshot, position)))
            } else {
                Ok(None)
            }
        })
        .await
        .map_err(|e| format!("spawn_blocking: {e}"))?
    }

    /// Load the position in each stream the stored correlation snapshot
    /// covers, by stream name. Empty when nothing is saved, or when the
    /// snapshot was saved from a single source or by an earlier build.
    #[cfg_attr(not(feature = "daemon-nats"), allow(dead_code))]
    pub async fn load_stream_positions(&self) -> Result<BTreeMap<String, SourcePosition>, String> {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let c = conn.lock().map_err(|_| "state store lock poisoned")?;
            let json: Option<String> = c
                .query_row(
                    "SELECT source_positions FROM rsigma_correlation_state WHERE id = 1",
                    [],
                    |row| row.get(0),
                )
                .or_else(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => Ok(None),
                    e => Err(e),
                })
                .map_err(|e| format!("load source positions: {e}"))?;
            match json {
                Some(json) => serde_json::from_str(&json)
                    .map_err(|e| format!("deserialize source positions: {e}")),
                None => Ok(BTreeMap::new()),
            }
        })
        .await
        .map_err(|e| format!("spawn_blocking: {e}"))?
    }

    /// Load the most recent alert-pipeline snapshot, if any, with the entries
    /// that could not be read and were left out.
    pub async fn load_alert_pipeline(
        &self,
    ) -> Result<Option<(AlertPipelineSnapshot, rsigma_runtime::SnapshotSkips)>, String> {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let c = conn.lock().map_err(|_| "state store lock poisoned")?;
            let mut stmt = c
                .prepare("SELECT snapshot FROM rsigma_alert_pipeline_state WHERE id = 1")
                .map_err(|e| format!("prepare load alert-pipeline: {e}"))?;
            let mut rows = stmt.query([]).map_err(|e| format!("query: {e}"))?;
            if let Some(row) = rows.next().map_err(|e| format!("next: {e}"))? {
                let json: String = row.get(0).map_err(|e| format!("get snapshot: {e}"))?;
                AlertPipelineSnapshot::from_json(&json).map(Some)
            } else {
                Ok(None)
            }
        })
        .await
        .map_err(|e| format!("spawn_blocking: {e}"))?
    }

    /// Load the most recent disposition snapshot, if any.
    pub async fn load_dispositions(&self) -> Result<Option<DispositionSnapshot>, String> {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let c = conn.lock().map_err(|_| "state store lock poisoned")?;
            let mut stmt = c
                .prepare("SELECT snapshot FROM rsigma_disposition_state WHERE id = 1")
                .map_err(|e| format!("prepare load dispositions: {e}"))?;
            let mut rows = stmt.query([]).map_err(|e| format!("query: {e}"))?;
            if let Some(row) = rows.next().map_err(|e| format!("next: {e}"))? {
                let json: String = row.get(0).map_err(|e| format!("get snapshot: {e}"))?;
                let snapshot: DispositionSnapshot = serde_json::from_str(&json)
                    .map_err(|e| format!("deserialize disposition snapshot: {e}"))?;
                Ok(Some(snapshot))
            } else {
                Ok(None)
            }
        })
        .await
        .map_err(|e| format!("spawn_blocking: {e}"))?
    }

    /// Append one control-plane API audit record, then share `max_entries`
    /// among the principals as [`prune_audit`](Self::prune_audit) does when
    /// the table holds more, in the same transaction.
    pub async fn insert_audit(
        &self,
        rec: &super::audit::AuditRecord,
        max_entries: u64,
    ) -> Result<AuditPrune, String> {
        let conn = self.conn.clone();
        let method = rec.method.clone();
        let endpoint = rec.endpoint.clone();
        let token = rec.token.clone();
        let tenant = rec.tenant.clone();
        let payload_digest = rec.payload_digest.clone();
        let ts = rec.ts;
        let status = i64::from(rec.status);
        let rejected = rec.rejected.map(|n| i64::try_from(n).unwrap_or(i64::MAX));
        tokio::task::spawn_blocking(move || {
            let mut c = conn.lock().map_err(|_| "state store lock poisoned")?;
            let tx = c
                .transaction()
                .map_err(|e| format!("begin audit insert: {e}"))?;
            let written = tx
                .execute(
                    "INSERT INTO rsigma_audit_log
                    (ts, method, endpoint, token, tenant, payload_digest, status, rejected)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    rusqlite::params![
                        ts,
                        method,
                        endpoint,
                        token,
                        tenant,
                        payload_digest,
                        status,
                        rejected
                    ],
                )
                .map_err(|e| format!("insert audit record: {e}"))?;
            if written != 1 {
                return Err(format!(
                    "insert audit record: {written} rows were written instead of one"
                ));
            }
            let rows: i64 = tx
                .query_row("SELECT COUNT(*) FROM rsigma_audit_log", [], |row| {
                    row.get(0)
                })
                .map_err(|e| format!("count audit records: {e}"))?;
            let pruned = if u64::try_from(rows).unwrap_or_default() > max_entries {
                prune_audit_by_count(&tx, max_entries)?
            } else {
                AuditPrune::default()
            };
            tx.commit()
                .map_err(|e| format!("commit audit insert: {e}"))?;
            Ok(pruned)
        })
        .await
        .map_err(|e| format!("spawn_blocking: {e}"))?
    }

    /// Query audit records newest-first. Returns `(total_matching, page)`.
    pub async fn query_audit(
        &self,
        limit: u64,
        offset: u64,
        since: Option<i64>,
        until: Option<i64>,
        tenant: Option<String>,
    ) -> Result<(u64, Vec<super::audit::AuditRecord>), String> {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let c = conn.lock().map_err(|_| "state store lock poisoned")?;
            let mut clauses = Vec::new();
            let mut params: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
            if let Some(tenant) = tenant {
                clauses.push("tenant = ?");
                params.push(Box::new(tenant));
            }
            if let Some(s) = since {
                clauses.push("ts >= ?");
                params.push(Box::new(s));
            }
            if let Some(u) = until {
                clauses.push("ts <= ?");
                params.push(Box::new(u));
            }
            let where_sql = if clauses.is_empty() {
                String::new()
            } else {
                format!(" WHERE {}", clauses.join(" AND "))
            };
            let count_sql = format!("SELECT COUNT(*) FROM rsigma_audit_log{where_sql}");
            let count: i64 = {
                let mut stmt = c
                    .prepare(&count_sql)
                    .map_err(|e| format!("prepare audit count: {e}"))?;
                let params_ref: Vec<&dyn rusqlite::ToSql> =
                    params.iter().map(|p| p.as_ref()).collect();
                stmt.query_row(params_ref.as_slice(), |row| row.get(0))
                    .map_err(|e| format!("query audit count: {e}"))?
            };
            let count = count as u64;
            let select_sql = format!(
                "SELECT id, ts, method, endpoint, token, tenant, payload_digest, status, rejected
                 FROM rsigma_audit_log{where_sql}
                 ORDER BY id DESC
                 LIMIT ? OFFSET ?"
            );
            let mut stmt = c
                .prepare(&select_sql)
                .map_err(|e| format!("prepare audit query: {e}"))?;
            let mut select_params: Vec<Box<dyn rusqlite::ToSql>> = params;
            select_params.push(Box::new(limit as i64));
            select_params.push(Box::new(offset as i64));
            let select_ref: Vec<&dyn rusqlite::ToSql> =
                select_params.iter().map(|p| p.as_ref()).collect();
            let rows = stmt
                .query_map(select_ref.as_slice(), |row| {
                    Ok(super::audit::AuditRecord {
                        id: Some(row.get(0)?),
                        ts: row.get(1)?,
                        method: row.get(2)?,
                        endpoint: row.get(3)?,
                        token: row.get(4)?,
                        tenant: row.get(5)?,
                        payload_digest: row.get(6)?,
                        status: row.get::<_, i64>(7)? as u16,
                        rejected: row
                            .get::<_, Option<i64>>(8)?
                            .map(|n| u64::try_from(n).unwrap_or_default()),
                    })
                })
                .map_err(|e| format!("query audit rows: {e}"))?;
            let mut entries = Vec::new();
            for row in rows {
                entries.push(row.map_err(|e| format!("read audit row: {e}"))?);
            }
            Ok((count, entries))
        })
        .await
        .map_err(|e| format!("spawn_blocking: {e}"))?
    }

    /// Drop records older than `age_cutoff_ts`, then share `max_entries`
    /// among the principals (acting tokens) that have records, so the table
    /// never holds more than `max_entries` rows. A token's rows share one
    /// principal whatever tenant each names, so writes aimed at many tenants
    /// cannot crowd out other tokens.
    ///
    /// Each principal keeps its newest records up to a common cap (see
    /// [`audit_principal_cap`]). A principal with fewer records than the cap
    /// keeps them all and its unused share goes to the others, so a caller
    /// writing far more than `max_entries` evicts only its own records. The
    /// rows the cap leaves over go, one each, to the principals over the cap
    /// whose next row is the most recent.
    pub async fn prune_audit(
        &self,
        max_entries: u64,
        age_cutoff_ts: i64,
    ) -> Result<AuditPrune, String> {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let mut c = conn.lock().map_err(|_| "state store lock poisoned")?;
            let tx = c
                .transaction()
                .map_err(|e| format!("begin audit prune: {e}"))?;
            let by_age = tx
                .execute(
                    "DELETE FROM rsigma_audit_log WHERE ts < ?1",
                    rusqlite::params![age_cutoff_ts],
                )
                .map_err(|e| format!("prune audit by age: {e}"))?;
            let pruned = prune_audit_by_count(&tx, max_entries)?;
            tx.commit()
                .map_err(|e| format!("commit audit prune: {e}"))?;
            Ok(AuditPrune {
                by_age: by_age as u64,
                ..pruned
            })
        })
        .await
        .map_err(|e| format!("spawn_blocking: {e}"))?
    }

    /// Replace every stored indicator for `source_id` with `rows`.
    ///
    /// One transaction: a failure leaves the previous rows in place.
    pub async fn replace_watchlist_rows(
        &self,
        source_id: &str,
        rows: &[rsigma_runtime::sources::WatchlistRow],
    ) -> Result<(), String> {
        let source_id = source_id.to_string();
        let stored: Vec<(String, String, Option<String>)> = rows
            .iter()
            .filter(|row| row.source_id == source_id)
            .map(|row| {
                (
                    row.value.clone(),
                    watchlist_stamp(row.added_at),
                    row.expires_at.map(watchlist_stamp),
                )
            })
            .collect();
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let mut c = conn.lock().map_err(|_| "state store lock poisoned")?;
            let tx = c
                .transaction()
                .map_err(|e| format!("begin watchlist save: {e}"))?;
            tx.execute(
                "DELETE FROM rsigma_watchlist_indicators WHERE source_id = ?1",
                rusqlite::params![source_id],
            )
            .map_err(|e| format!("clear watchlist rows: {e}"))?;
            for (value, added_at, expires_at) in &stored {
                tx.execute(
                    "INSERT INTO rsigma_watchlist_indicators
                        (source_id, value, added_at, expires_at)
                     VALUES (?1, ?2, ?3, ?4)",
                    rusqlite::params![source_id, value, added_at, expires_at],
                )
                .map_err(|e| format!("insert watchlist row: {e}"))?;
            }
            tx.commit()
                .map_err(|e| format!("commit watchlist save: {e}"))?;
            Ok(())
        })
        .await
        .map_err(|e| format!("spawn_blocking: {e}"))?
    }

    /// Every indicator row, including ones past their expiry.
    pub async fn load_watchlist_rows(
        &self,
    ) -> Result<Vec<rsigma_runtime::sources::WatchlistRow>, String> {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let c = conn.lock().map_err(|_| "state store lock poisoned")?;
            let mut stmt = c
                .prepare(
                    "SELECT source_id, value, added_at, expires_at
                     FROM rsigma_watchlist_indicators
                     ORDER BY source_id, value",
                )
                .map_err(|e| format!("prepare load watchlist: {e}"))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Option<String>>(3)?,
                    ))
                })
                .map_err(|e| format!("query watchlist: {e}"))?;
            let mut loaded = Vec::new();
            for row in rows {
                let (source_id, value, added_at, expires_at) =
                    row.map_err(|e| format!("read watchlist row: {e}"))?;
                let Some(added_at) = parse_watchlist_stamp(&added_at) else {
                    tracing::warn!(
                        source_id,
                        value,
                        "skipping watchlist row with a bad added_at"
                    );
                    continue;
                };
                let expires_at = match expires_at {
                    Some(text) => match parse_watchlist_stamp(&text) {
                        Some(time) => Some(time),
                        None => {
                            tracing::warn!(
                                source_id,
                                value,
                                "skipping watchlist row with a bad expires_at"
                            );
                            continue;
                        }
                    },
                    None => None,
                };
                loaded.push(rsigma_runtime::sources::WatchlistRow {
                    source_id,
                    value,
                    added_at,
                    expires_at,
                });
            }
            Ok(loaded)
        })
        .await
        .map_err(|e| format!("spawn_blocking: {e}"))?
    }

    /// Delete rows whose `expires_at` is at or before `now`. Returns how many went.
    pub async fn delete_expired_watchlist_rows(
        &self,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<usize, String> {
        let cutoff = watchlist_stamp(now);
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let c = conn.lock().map_err(|_| "state store lock poisoned")?;
            let deleted = c
                .execute(
                    "DELETE FROM rsigma_watchlist_indicators
                     WHERE expires_at IS NOT NULL AND expires_at <= ?1",
                    rusqlite::params![cutoff],
                )
                .map_err(|e| format!("delete expired watchlist rows: {e}"))?;
            Ok(deleted)
        })
        .await
        .map_err(|e| format!("spawn_blocking: {e}"))?
    }

    /// Move every saved row of `source_ids` into the removed-indicator archive.
    ///
    /// One transaction: the rows are copied into the archive and deleted from
    /// the live table together. Returns how many rows moved.
    pub async fn archive_watchlist_rows(
        &self,
        source_ids: &[String],
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<usize, String> {
        let source_ids = source_ids.to_vec();
        let removed_at = watchlist_stamp(now);
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let mut c = conn.lock().map_err(|_| "state store lock poisoned")?;
            let tx = c
                .transaction()
                .map_err(|e| format!("begin watchlist archive: {e}"))?;
            let mut moved = 0usize;
            for source_id in source_ids {
                moved += tx
                    .execute(
                        "INSERT INTO rsigma_watchlist_removed_indicators
                            (source_id, value, added_at, expires_at, removed_at)
                         SELECT source_id, value, added_at, expires_at, ?1
                         FROM rsigma_watchlist_indicators WHERE source_id = ?2",
                        rusqlite::params![removed_at, source_id],
                    )
                    .map_err(|e| format!("archive watchlist row: {e}"))?;
                tx.execute(
                    "DELETE FROM rsigma_watchlist_indicators WHERE source_id = ?1",
                    rusqlite::params![source_id],
                )
                .map_err(|e| format!("delete archived watchlist row: {e}"))?;
            }
            tx.commit()
                .map_err(|e| format!("commit watchlist archive: {e}"))?;
            Ok(moved)
        })
        .await
        .map_err(|e| format!("spawn_blocking: {e}"))?
    }

    /// Delete archived rows past their expiry or older than `max_age`.
    pub async fn prune_watchlist_archive(
        &self,
        now: chrono::DateTime<chrono::Utc>,
        max_age: std::time::Duration,
    ) -> Result<usize, String> {
        let now_stamp = watchlist_stamp(now);
        let age_cutoff = chrono::Duration::from_std(max_age)
            .ok()
            .and_then(|max_age| now.checked_sub_signed(max_age))
            .map(watchlist_stamp)
            .unwrap_or_default();
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let c = conn.lock().map_err(|_| "state store lock poisoned")?;
            let deleted = c
                .execute(
                    "DELETE FROM rsigma_watchlist_removed_indicators
                     WHERE (expires_at IS NOT NULL AND expires_at <= ?1)
                        OR removed_at <= ?2",
                    rusqlite::params![now_stamp, age_cutoff],
                )
                .map_err(|e| format!("prune watchlist archive: {e}"))?;
            Ok(deleted)
        })
        .await
        .map_err(|e| format!("spawn_blocking: {e}"))?
    }

    /// Remove every watchlist indicator, live and archived. Used by `--clear-state`.
    pub async fn clear_watchlist_indicators(&self) -> Result<(), String> {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let mut c = conn.lock().map_err(|_| "state store lock poisoned")?;
            let tx = c
                .transaction()
                .map_err(|e| format!("begin clear watchlist: {e}"))?;
            tx.execute("DELETE FROM rsigma_watchlist_indicators", [])
                .map_err(|e| format!("clear watchlist indicators: {e}"))?;
            tx.execute("DELETE FROM rsigma_watchlist_removed_indicators", [])
                .map_err(|e| format!("clear watchlist archive: {e}"))?;
            tx.commit()
                .map_err(|e| format!("commit clear watchlist: {e}"))?;
            Ok(())
        })
        .await
        .map_err(|e| format!("spawn_blocking: {e}"))?
    }

    /// Load the most recent risk-accumulator snapshot, if any, with the
    /// entities and samples that could not be read and were left out.
    pub async fn load_risk(
        &self,
    ) -> Result<Option<(RiskStateSnapshot, rsigma_runtime::RiskSnapshotSkips)>, String> {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let c = conn.lock().map_err(|_| "state store lock poisoned")?;
            let mut stmt = c
                .prepare("SELECT snapshot FROM rsigma_risk_state WHERE id = 1")
                .map_err(|e| format!("prepare load risk: {e}"))?;
            let mut rows = stmt.query([]).map_err(|e| format!("query: {e}"))?;
            if let Some(row) = rows.next().map_err(|e| format!("next: {e}"))? {
                let json: String = row.get(0).map_err(|e| format!("get snapshot: {e}"))?;
                RiskStateSnapshot::from_json(&json).map(Some)
            } else {
                Ok(None)
            }
        })
        .await
        .map_err(|e| format!("spawn_blocking: {e}"))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, HashMap};

    fn empty_snapshot() -> CorrelationSnapshot {
        CorrelationSnapshot {
            version: 1,
            windows: HashMap::new(),
            last_alert: HashMap::new(),
            event_buffers: HashMap::new(),
            event_ref_buffers: HashMap::new(),
            tenants: Vec::new(),
            rulesets: BTreeMap::new(),
            maintenance: Vec::new(),
        }
    }

    async fn save_correlation(
        store: &SqliteStateStore,
        snapshot: CorrelationSnapshot,
        position: Option<SourcePosition>,
    ) {
        store
            .save_all(&StateCut {
                correlation: Some(snapshot),
                position,
                ..StateCut::default()
            })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn round_trip_without_position() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("test.db");
        let store = SqliteStateStore::open(&db).unwrap();

        let snap = empty_snapshot();
        save_correlation(&store, snap, None).await;

        let (loaded, pos) = store.load().await.unwrap().unwrap();
        assert_eq!(loaded.version, 1);
        assert!(pos.is_none());
    }

    #[tokio::test]
    async fn round_trip_with_position() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("test.db");
        let store = SqliteStateStore::open(&db).unwrap();

        let snap = empty_snapshot();
        let pos = SourcePosition {
            sequence: 42,
            timestamp: 1714500000,
        };
        save_correlation(&store, snap, Some(pos)).await;

        let (loaded, loaded_pos) = store.load().await.unwrap().unwrap();
        assert_eq!(loaded.version, 1);
        let p = loaded_pos.unwrap();
        assert_eq!(p.sequence, 42);
        assert_eq!(p.timestamp, 1714500000);
    }

    #[tokio::test]
    async fn each_stream_keeps_its_own_position() {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStateStore::open(&dir.path().join("test.db")).unwrap();
        assert!(store.load_stream_positions().await.unwrap().is_empty());

        let acme = SourcePosition {
            sequence: 50_000,
            timestamp: 5000,
        };
        let globex = SourcePosition {
            sequence: 900,
            timestamp: 4000,
        };
        let positions = BTreeMap::from([
            ("rsigma-tenants-acme-events".to_string(), acme),
            ("rsigma-tenants-globex-events".to_string(), globex),
        ]);
        store
            .save_all(&StateCut {
                correlation: Some(empty_snapshot()),
                position: Some(acme),
                stream_positions: positions.clone(),
                ..StateCut::default()
            })
            .await
            .unwrap();
        assert_eq!(store.load_stream_positions().await.unwrap(), positions);

        // A save from a single source clears them.
        save_correlation(&store, empty_snapshot(), Some(acme)).await;
        assert!(store.load_stream_positions().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn position_updates_on_subsequent_save() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("test.db");
        let store = SqliteStateStore::open(&db).unwrap();

        let snap = empty_snapshot();
        let pos1 = SourcePosition {
            sequence: 10,
            timestamp: 1000,
        };
        save_correlation(&store, snap, Some(pos1)).await;

        let pos2 = SourcePosition {
            sequence: 50,
            timestamp: 5000,
        };
        save_correlation(&store, empty_snapshot(), Some(pos2)).await;

        let (_, loaded_pos) = store.load().await.unwrap().unwrap();
        let p = loaded_pos.unwrap();
        assert_eq!(p.sequence, 50);
        assert_eq!(p.timestamp, 5000);
    }

    fn planted(sql: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("state.db");
        drop(SqliteStateStore::open(&db).unwrap());
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(sql).unwrap();
        drop(conn);
        (dir, db)
    }

    #[test]
    fn a_database_with_a_trigger_or_view_is_refused() {
        for sql in [
            "CREATE TRIGGER drop_audit BEFORE INSERT ON rsigma_audit_log BEGIN SELECT RAISE(IGNORE); END;",
            "CREATE TRIGGER t AFTER INSERT ON rsigma_risk_state BEGIN DELETE FROM rsigma_risk_state; END;",
            "CREATE TABLE other (x); CREATE TRIGGER t AFTER INSERT ON other BEGIN SELECT 1; END;",
            "CREATE VIEW v AS SELECT * FROM rsigma_audit_log;",
        ] {
            let (_dir, db) = planted(sql);
            let error = SqliteStateStore::open(&db).err().unwrap();
            assert!(
                error.starts_with("refusing state database"),
                "{sql}: {error}"
            );
        }
    }

    #[test]
    fn a_database_with_altered_rsigma_tables_is_refused() {
        let (_dir, db) = planted(
            "DROP TABLE rsigma_audit_log; CREATE TABLE rsigma_audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, method TEXT NOT NULL, endpoint TEXT NOT NULL, token TEXT, tenant TEXT, payload_digest TEXT, status INTEGER NOT NULL ON CONFLICT IGNORE);",
        );
        let error = SqliteStateStore::open(&db).err().unwrap();
        assert!(
            error.contains("table 'rsigma_audit_log' is not defined"),
            "{error}"
        );

        let (_dir, db) = planted("CREATE UNIQUE INDEX one_per_method ON rsigma_audit_log(method);");
        let error = SqliteStateStore::open(&db).err().unwrap();
        assert!(error.contains("index 'one_per_method'"), "{error}");

        let (_dir, db) = planted("CREATE TABLE rsigma_extra (x);");
        assert!(SqliteStateStore::open(&db).is_err());

        let (_dir, db) = planted("CREATE TABLE unrelated (x); CREATE INDEX u ON unrelated(x);");
        assert!(SqliteStateStore::open(&db).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn a_linked_sidecar_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let db = dir.path().join("state.db");
        for sidecar in ["-wal", "-shm", "-journal"] {
            let link = crate::fsutil::with_suffix(&db, sidecar);
            std::os::unix::fs::symlink(outside.path().join("victim"), &link).unwrap();
            let error = SqliteStateStore::open(&db).err().unwrap();
            assert!(error.contains("is a symbolic link"), "{sidecar}: {error}");
            std::fs::remove_file(&link).unwrap();
        }
        assert!(std::fs::read_dir(outside.path()).unwrap().next().is_none());
    }

    /// Commits in `db`'s write-ahead log: frames whose header records the
    /// database size after the commit.
    fn wal_commits(db: &std::path::Path) -> usize {
        let wal = std::fs::read(crate::fsutil::with_suffix(db, "-wal")).unwrap_or_default();
        if wal.len() < 32 {
            return 0;
        }
        let page_size = u32::from_be_bytes(wal[8..12].try_into().unwrap()) as usize;
        wal[32..]
            .chunks_exact(24 + page_size)
            .filter(|frame| frame[4..8] != [0; 4])
            .count()
    }

    #[test]
    fn opening_commits_once_to_create_or_migrate_and_never_otherwise() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("state.db");
        let store = SqliteStateStore::open(&db).unwrap();
        assert_eq!(wal_commits(&db), 1, "creating the schema");
        drop(store);
        let _store = SqliteStateStore::open(&db).unwrap();
        assert_eq!(wal_commits(&db), 0, "reopening a current database");

        let old = dir.path().join("old.db");
        let conn = rusqlite::Connection::open(&old).unwrap();
        conn.execute_batch(&format!(
            "PRAGMA journal_mode = WAL; {AUDIT_LOG_WITHOUT_TENANT}; \
             CREATE TABLE rsigma_correlation_state (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 snapshot TEXT NOT NULL,
                 updated_at INTEGER NOT NULL
             );"
        ))
        .unwrap();
        drop(conn);
        let _store = SqliteStateStore::open(&old).unwrap();
        assert_eq!(wal_commits(&old), 1, "migrating an earlier schema");
    }

    #[tokio::test]
    async fn an_audit_insert_that_writes_nothing_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStateStore::open(&dir.path().join("state.db")).unwrap();
        store
            .conn
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER drop_audit BEFORE INSERT ON rsigma_audit_log BEGIN SELECT RAISE(IGNORE); END;",
            )
            .unwrap();
        let rec = super::super::audit::AuditRecord {
            id: None,
            ts: 1,
            method: "POST".into(),
            endpoint: "/api/v1/reload".into(),
            token: None,
            tenant: None,
            payload_digest: None,
            status: 200,
            rejected: None,
        };
        let error = store.insert_audit(&rec, u64::MAX).await.unwrap_err();
        assert!(error.contains("0 rows were written"), "{error}");
    }

    #[tokio::test]
    async fn migration_from_old_schema() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("test.db");

        // Create old-format database without source position columns.
        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute_batch(
                r#"
                PRAGMA journal_mode = WAL;
                CREATE TABLE rsigma_correlation_state (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    snapshot TEXT NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                "#,
            )
            .unwrap();
            let snap = empty_snapshot();
            let json = serde_json::to_string(&snap).unwrap();
            conn.execute(
                "INSERT INTO rsigma_correlation_state (id, snapshot, updated_at) VALUES (1, ?1, ?2)",
                rusqlite::params![&json, 1000i64],
            )
            .unwrap();
        }

        // Open with SqliteStateStore, which should auto-migrate.
        let store = SqliteStateStore::open(&db_path).unwrap();
        let (loaded, pos) = store.load().await.unwrap().unwrap();
        assert_eq!(loaded.version, 1);
        assert!(pos.is_none(), "old rows should have NULL source columns");

        // Saving with position should work on the migrated schema.
        let new_pos = SourcePosition {
            sequence: 99,
            timestamp: 9999,
        };
        save_correlation(&store, loaded, Some(new_pos)).await;
        let (_, loaded_pos) = store.load().await.unwrap().unwrap();
        assert_eq!(loaded_pos.unwrap().sequence, 99);
    }

    #[tokio::test]
    async fn empty_database_returns_none() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("test.db");
        let store = SqliteStateStore::open(&db).unwrap();

        assert!(store.load().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn alert_pipeline_snapshot_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("test.db");
        let store = SqliteStateStore::open(&db).unwrap();

        // No snapshot yet.
        assert!(store.load_alert_pipeline().await.unwrap().is_none());

        // Build a snapshot via the public API and round-trip it through SQLite.
        let pipeline = rsigma_runtime::parse_alert_pipeline_config(
            "dedup:\n  fingerprint: [rule]\n  resolve_timeout: 1h\n",
        )
        .unwrap();
        let state = rsigma_runtime::AlertPipelineState::default();
        let snap = pipeline.snapshot(&state);
        store
            .save_all(&StateCut {
                alert_pipeline: Some(snap),
                ..StateCut::default()
            })
            .await
            .unwrap();

        let (loaded, skips) = store.load_alert_pipeline().await.unwrap().unwrap();
        assert_eq!(loaded.version, rsigma_runtime::SNAPSHOT_VERSION);
        assert_eq!(skips.total(), 0);
    }

    #[tokio::test]
    async fn disposition_snapshot_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("test.db");
        let store = SqliteStateStore::open(&db).unwrap();

        assert!(store.load_dispositions().await.unwrap().is_none());

        let mut disp_store =
            rsigma_runtime::DispositionStore::new(rsigma_runtime::DispositionConfig::default());
        let raw: rsigma_runtime::RawDisposition =
            serde_json::from_str(r#"{"rule_id":"r1","verdict":"false_positive"}"#).unwrap();
        let d = rsigma_runtime::Disposition::from_raw(raw, 1000).unwrap();
        disp_store.apply(&d, 1000);
        let snap = disp_store.snapshot();
        store
            .save_all(&StateCut {
                dispositions: Some(snap),
                ..StateCut::default()
            })
            .await
            .unwrap();

        let loaded = store.load_dispositions().await.unwrap().unwrap();
        assert_eq!(
            loaded.version,
            rsigma_runtime::dispositions::SNAPSHOT_VERSION
        );
        assert_eq!(loaded.rules.len(), 1);
        assert_eq!(loaded.rules[0].rule_id, "r1");
    }

    #[tokio::test]
    async fn risk_snapshot_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("test.db");
        let store = SqliteStateStore::open(&db).unwrap();

        assert!(store.load_risk().await.unwrap().is_none());

        let layer = rsigma_runtime::parse_risk_config(
            "score:\n  default_score: 60\nobjects:\n  - type: user\n    selector: enrichment.user\nincident:\n  score_threshold: 100\n  window: 1h\n",
        )
        .unwrap();
        let snap = layer.snapshot(&rsigma_runtime::RiskState::default());
        store
            .save_all(&StateCut {
                risk: Some(snap),
                ..StateCut::default()
            })
            .await
            .unwrap();

        let (loaded, skips) = store.load_risk().await.unwrap().unwrap();
        assert_eq!(loaded.version, rsigma_runtime::RISK_SNAPSHOT_VERSION);
        assert_eq!(skips, rsigma_runtime::RiskSnapshotSkips::default());
    }

    fn risk_snapshot() -> RiskStateSnapshot {
        rsigma_runtime::parse_risk_config(
            "score:\n  default_score: 60\nobjects:\n  - type: user\n    selector: enrichment.user\nincident:\n  score_threshold: 100\n  window: 1h\n",
        )
        .unwrap()
        .snapshot(&rsigma_runtime::RiskState::default())
    }

    #[tokio::test]
    async fn save_all_writes_every_table_in_one_call() {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStateStore::open(&dir.path().join("test.db")).unwrap();
        let alert_pipeline =
            rsigma_runtime::parse_alert_pipeline_config("dedup:\n  fingerprint: [rule]\n")
                .unwrap()
                .snapshot(&rsigma_runtime::AlertPipelineState::default());
        let dispositions =
            rsigma_runtime::DispositionStore::new(rsigma_runtime::DispositionConfig::default())
                .snapshot();
        let cut = StateCut {
            correlation: Some(empty_snapshot()),
            position: Some(SourcePosition {
                sequence: 7,
                timestamp: 70,
            }),
            stream_positions: BTreeMap::new(),
            alert_pipeline: Some(alert_pipeline),
            risk: Some(risk_snapshot()),
            dispositions: Some(dispositions),
        };
        let expected_bytes = serde_json::to_string(cut.correlation.as_ref().unwrap())
            .unwrap()
            .len()
            + serde_json::to_string(cut.alert_pipeline.as_ref().unwrap())
                .unwrap()
                .len()
            + serde_json::to_string(cut.risk.as_ref().unwrap())
                .unwrap()
                .len()
            + serde_json::to_string(cut.dispositions.as_ref().unwrap())
                .unwrap()
                .len();

        assert_eq!(store.save_all(&cut).await.unwrap(), expected_bytes);
        let (_, pos) = store.load().await.unwrap().unwrap();
        assert_eq!(pos.unwrap().sequence, 7);
        assert!(store.load_alert_pipeline().await.unwrap().is_some());
        assert!(store.load_risk().await.unwrap().is_some());
        assert!(store.load_dispositions().await.unwrap().is_some());
    }

    #[tokio::test]
    async fn a_failed_save_leaves_every_table_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStateStore::open(&dir.path().join("test.db")).unwrap();
        let old = SourcePosition {
            sequence: 10,
            timestamp: 100,
        };
        save_correlation(&store, empty_snapshot(), Some(old)).await;

        // The risk write runs after the correlation write; make it fail.
        store
            .conn
            .lock()
            .unwrap()
            .execute_batch("DROP TABLE rsigma_risk_state")
            .unwrap();
        let err = store
            .save_all(&StateCut {
                correlation: Some(empty_snapshot()),
                position: Some(SourcePosition {
                    sequence: 50,
                    timestamp: 500,
                }),
                risk: Some(risk_snapshot()),
                ..StateCut::default()
            })
            .await
            .unwrap_err();
        assert!(err.contains("rsigma_risk_state"), "{err}");

        let (_, pos) = store.load().await.unwrap().unwrap();
        assert_eq!(
            pos.unwrap().sequence,
            10,
            "the correlation write rolled back"
        );
    }

    #[tokio::test]
    async fn audit_insert_query_and_prune() {
        use super::super::audit::AuditRecord;

        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("test.db");
        let store = SqliteStateStore::open(&db).unwrap();

        let rec = AuditRecord {
            id: None,
            ts: 1000,
            method: "POST".into(),
            endpoint: "/api/v1/silences".into(),
            token: Some("op".into()),
            tenant: None,
            payload_digest: Some("abc123".into()),
            status: 201,
            rejected: None,
        };
        store.insert_audit(&rec, u64::MAX).await.unwrap();

        let (count, entries) = store.query_audit(10, 0, None, None, None).await.unwrap();
        assert_eq!(count, 1);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].method, "POST");
        assert_eq!(entries[0].token.as_deref(), Some("op"));
        assert_eq!(entries[0].status, 201);

        let old = AuditRecord {
            id: None,
            ts: 1,
            method: "POST".into(),
            endpoint: "/api/v1/reload".into(),
            token: None,
            tenant: None,
            payload_digest: None,
            status: 200,
            rejected: None,
        };
        store.insert_audit(&old, u64::MAX).await.unwrap();
        let pruned = store.prune_audit(1, 500).await.unwrap();
        assert_eq!(pruned.by_age, 1);

        let (count, entries) = store.query_audit(10, 0, None, None, None).await.unwrap();
        assert_eq!(count, 1);
        assert_eq!(entries[0].endpoint, "/api/v1/silences");
    }

    fn audit_row(
        ts: i64,
        token: Option<&str>,
        tenant: Option<&str>,
    ) -> super::super::audit::AuditRecord {
        super::super::audit::AuditRecord {
            id: None,
            ts,
            method: "POST".into(),
            endpoint: "/api/v1/silences".into(),
            token: token.map(str::to_string),
            tenant: tenant.map(str::to_string),
            payload_digest: None,
            status: 201,
            rejected: None,
        }
    }

    #[tokio::test]
    async fn one_principal_over_max_entries_evicts_only_its_own_rows() {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStateStore::open(&dir.path().join("state.db")).unwrap();
        for ts in 0..10 {
            store
                .insert_audit(
                    &audit_row(1_000 + ts, Some("b-op"), Some("tenant-b")),
                    u64::MAX,
                )
                .await
                .unwrap();
            store
                .insert_audit(
                    &audit_row(1_000 + ts, Some("admin"), Some("tenant-b")),
                    u64::MAX,
                )
                .await
                .unwrap();
        }
        for ts in 0..500 {
            store
                .insert_audit(
                    &audit_row(2_000 + ts, Some("a-op"), Some("tenant-a")),
                    u64::MAX,
                )
                .await
                .unwrap();
        }

        let pruned = store.prune_audit(100, 0).await.unwrap();
        assert_eq!(pruned.by_age, 0);
        assert_eq!(pruned.principals, 3);
        assert_eq!(pruned.by_count, 420);

        let (kept_b, _) = store
            .query_audit(1, 0, None, None, Some("tenant-b".into()))
            .await
            .unwrap();
        assert_eq!(kept_b, 20);
        let (kept, rows) = store
            .query_audit(1, 0, None, None, Some("tenant-a".into()))
            .await
            .unwrap();
        assert_eq!(kept, 80);
        assert_eq!(rows[0].ts, 2_499, "the newest rows are kept");

        // A second prune with nothing new changes nothing.
        assert_eq!(store.prune_audit(100, 0).await.unwrap().by_count, 0);
    }

    #[tokio::test]
    async fn flood_across_many_targets_does_not_evict_others() {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStateStore::open(&dir.path().join("state.db")).unwrap();
        for ts in 0..5 {
            store
                .insert_audit(&audit_row(ts, Some("a-op"), Some("tenant-a")), 20)
                .await
                .unwrap();
        }
        for ts in 0..200 {
            let target = format!("target-{ts}");
            let pruned = store
                .insert_audit(&audit_row(100 + ts, Some("admin"), Some(&target)), 20)
                .await
                .unwrap();
            assert!(pruned.principals <= 2, "{pruned:?}");
        }
        let (kept_a, _) = store
            .query_audit(1, 0, None, None, Some("tenant-a".into()))
            .await
            .unwrap();
        assert_eq!(kept_a, 5, "one token's writes share one principal");
        let (total, rows) = store.query_audit(1, 0, None, None, None).await.unwrap();
        assert_eq!(total, 20);
        assert_eq!(rows[0].tenant.as_deref(), Some("target-199"));
    }

    #[tokio::test]
    async fn an_insert_past_max_entries_evicts_before_any_prune() {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStateStore::open(&dir.path().join("state.db")).unwrap();
        for ts in 0..3 {
            let pruned = store
                .insert_audit(&audit_row(ts, Some("admin"), Some("tenant-b")), 20)
                .await
                .unwrap();
            assert_eq!(pruned, AuditPrune::default());
        }
        let mut evicted = 0;
        for ts in 0..60 {
            let pruned = store
                .insert_audit(&audit_row(100 + ts, Some("a-op"), Some("tenant-a")), 20)
                .await
                .unwrap();
            evicted += pruned.by_count;
            let (rows, _) = store.query_audit(1, 0, None, None, None).await.unwrap();
            assert!(rows <= 20, "{rows} rows after insert {ts}");
        }
        assert_eq!(evicted, 43);
        let (kept_b, _) = store
            .query_audit(1, 0, None, None, Some("tenant-b".into()))
            .await
            .unwrap();
        assert_eq!(kept_b, 3);
        let (kept_a, newest) = store
            .query_audit(1, 0, None, None, Some("tenant-a".into()))
            .await
            .unwrap();
        assert_eq!(kept_a, 17);
        assert_eq!(newest[0].ts, 159);
    }

    #[tokio::test]
    async fn the_table_never_holds_more_than_max_entries() {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStateStore::open(&dir.path().join("state.db")).unwrap();
        // 30 principals, 5 rows each, and a flood from one more: far more
        // principals than 20 rows can give 100 each.
        let mut ts = 1_000;
        for round in 0..5 {
            for principal in 0..30 {
                ts += 1;
                let token = format!("t{principal}");
                store
                    .insert_audit(&audit_row(ts, Some(&token), Some("tenant-x")), u64::MAX)
                    .await
                    .unwrap();
            }
            for _ in 0..(round * 40) {
                ts += 1;
                store
                    .insert_audit(&audit_row(ts, Some("flood"), Some("tenant-f")), u64::MAX)
                    .await
                    .unwrap();
            }
        }
        let pruned = store.prune_audit(20, 0).await.unwrap();
        assert_eq!(pruned.principals, 31);
        let (total, rows) = store.query_audit(1000, 0, None, None, None).await.unwrap();
        assert_eq!(total, 20);
        let mut per_principal = std::collections::HashMap::new();
        for row in &rows {
            *per_principal.entry(row.token.clone().unwrap()).or_insert(0) += 1;
        }
        assert!(per_principal.values().all(|&n| n == 1), "{per_principal:?}");

        // With room for every principal, each keeps its rows and the flood
        // keeps what is left.
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStateStore::open(&dir.path().join("state.db")).unwrap();
        for principal in 0..30 {
            store
                .insert_audit(
                    &audit_row(10, Some(&format!("t{principal}")), None),
                    u64::MAX,
                )
                .await
                .unwrap();
        }
        for ts in 0..500 {
            store
                .insert_audit(&audit_row(20 + ts, Some("flood"), None), u64::MAX)
                .await
                .unwrap();
        }
        store.prune_audit(100, 0).await.unwrap();
        let (total, _) = store.query_audit(1, 0, None, None, None).await.unwrap();
        assert_eq!(total, 100);
        let (_, rows) = store.query_audit(1000, 0, None, None, None).await.unwrap();
        assert_eq!(
            rows.iter()
                .filter(|r| r.token.as_deref() == Some("flood"))
                .count(),
            70
        );
    }

    #[test]
    fn the_principal_cap_shares_max_entries_fairly() {
        assert_eq!(audit_principal_cap(&mut [3, 4], 10), None);
        assert_eq!(audit_principal_cap(&mut [1000, 10, 10], 100), Some((80, 0)));
        assert_eq!(audit_principal_cap(&mut [60, 60], 100), Some((50, 0)));
        assert_eq!(
            audit_principal_cap(&mut [1000, 1000, 1000], 10),
            Some((3, 1))
        );
        assert_eq!(audit_principal_cap(&mut [5; 30], 20), Some((0, 20)));
        assert_eq!(audit_principal_cap(&mut [7], 0), Some((0, 0)));
        for (counts, max) in [
            (vec![9, 1, 4, 100, 3], 17),
            (vec![2; 50], 7),
            (vec![1, 50, 50], 60),
        ] {
            let mut sorted = counts.clone();
            let (cap, extra) = audit_principal_cap(&mut sorted, max).unwrap();
            let kept: u64 = counts.iter().map(|&n| n.min(cap)).sum::<u64>() + extra;
            assert_eq!(kept, max, "{counts:?}");
        }
    }

    #[tokio::test]
    async fn an_audit_table_from_an_earlier_build_gains_the_rejected_column() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("state.db");
        for table in [
            AUDIT_LOG_WITHOUT_TENANT.to_string(),
            AUDIT_LOG_WITHOUT_TENANT.replace(
                "payload_digest TEXT,",
                "tenant TEXT,\n    payload_digest TEXT,",
            ),
        ] {
            let _ = std::fs::remove_file(&db);
            rusqlite::Connection::open(&db)
                .unwrap()
                .execute_batch(&table)
                .unwrap();
            let store = SqliteStateStore::open(&db).unwrap();
            let mut row = audit_row(5, Some("t"), None);
            row.rejected = Some(3);
            store.insert_audit(&row, u64::MAX).await.unwrap();
            let (_, rows) = store.query_audit(1, 0, None, None, None).await.unwrap();
            assert_eq!(rows[0].rejected, Some(3));
            drop(store);
            SqliteStateStore::open(&db).unwrap();
        }
    }

    fn indicator(
        source_id: &str,
        value: &str,
        expires_at: Option<&str>,
    ) -> rsigma_runtime::sources::WatchlistRow {
        rsigma_runtime::sources::WatchlistRow {
            source_id: source_id.into(),
            value: value.into(),
            added_at: chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
                .unwrap()
                .with_timezone(&chrono::Utc),
            expires_at: expires_at.map(|text| {
                chrono::DateTime::parse_from_rfc3339(text)
                    .unwrap()
                    .with_timezone(&chrono::Utc)
            }),
        }
    }

    #[tokio::test]
    async fn watchlist_rows_round_trip_and_drop_expired() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("test.db");
        let store = SqliteStateStore::open(&db).unwrap();
        let kept = indicator("c2_ips", "198.51.100.7", None);
        let expiring = indicator("c2_ips", "203.0.113.9", Some("2026-06-01T00:00:00Z"));
        let other = indicator("other", "198.51.100.8", None);
        store
            .replace_watchlist_rows("c2_ips", &[kept.clone(), expiring])
            .await
            .unwrap();
        store
            .replace_watchlist_rows("other", std::slice::from_ref(&other))
            .await
            .unwrap();

        let now = chrono::DateTime::parse_from_rfc3339("2026-07-01T00:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let removed = store.delete_expired_watchlist_rows(now).await.unwrap();
        assert_eq!(removed, 1);

        let loaded = store.load_watchlist_rows().await.unwrap();
        assert_eq!(loaded, vec![kept, other]);

        store.clear_watchlist_indicators().await.unwrap();
        assert!(store.load_watchlist_rows().await.unwrap().is_empty());
    }

    fn archive_rows(store: &SqliteStateStore) -> Vec<(String, String, String)> {
        let conn = store.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT source_id, value, removed_at
                 FROM rsigma_watchlist_removed_indicators ORDER BY source_id, value",
            )
            .unwrap();
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .unwrap();
        rows.map(Result::unwrap).collect()
    }

    #[tokio::test]
    async fn archiving_moves_only_the_named_watchlists() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("test.db");
        let store = SqliteStateStore::open(&db).unwrap();
        store
            .replace_watchlist_rows(
                "gone",
                &[
                    indicator("gone", "198.51.100.7", None),
                    indicator("gone", "203.0.113.9", None),
                ],
            )
            .await
            .unwrap();
        store
            .replace_watchlist_rows("kept", &[indicator("kept", "192.0.2.1", None)])
            .await
            .unwrap();

        let now = chrono::DateTime::parse_from_rfc3339("2026-07-01T00:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let moved = store
            .archive_watchlist_rows(&["gone".to_string()], now)
            .await
            .unwrap();
        assert_eq!(moved, 2);

        let live = store.load_watchlist_rows().await.unwrap();
        assert_eq!(live, vec![indicator("kept", "192.0.2.1", None)]);
        let archived = archive_rows(&store);
        assert_eq!(archived.len(), 2);
        assert!(
            archived.iter().all(|(id, _, removed_at)| {
                id == "gone" && removed_at == "2026-07-01T00:00:00Z"
            })
        );

        // The same value can be saved again for a re-added watchlist.
        store
            .replace_watchlist_rows("gone", &[indicator("gone", "198.51.100.7", None)])
            .await
            .unwrap();
        assert_eq!(store.load_watchlist_rows().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn pruning_the_archive_drops_expired_and_old_rows() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("test.db");
        let store = SqliteStateStore::open(&db).unwrap();
        store
            .replace_watchlist_rows(
                "gone",
                &[
                    indicator("gone", "198.51.100.7", Some("2026-06-01T00:00:00Z")),
                    indicator("gone", "203.0.113.9", None),
                ],
            )
            .await
            .unwrap();
        let now = chrono::DateTime::parse_from_rfc3339("2026-07-01T00:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        store
            .archive_watchlist_rows(&["gone".to_string()], now)
            .await
            .unwrap();

        let pruned = store
            .prune_watchlist_archive(now, std::time::Duration::from_secs(90 * 24 * 3600))
            .await
            .unwrap();
        assert_eq!(pruned, 1, "the expired row is gone");
        assert_eq!(archive_rows(&store).len(), 1);

        let later = now + chrono::Duration::days(91);
        let pruned = store
            .prune_watchlist_archive(later, std::time::Duration::from_secs(90 * 24 * 3600))
            .await
            .unwrap();
        assert_eq!(pruned, 1, "the aged row is gone");
        assert!(archive_rows(&store).is_empty());
    }

    #[tokio::test]
    async fn an_unrepresentable_archive_age_keeps_rows() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("test.db");
        let store = SqliteStateStore::open(&db).unwrap();
        store
            .replace_watchlist_rows("gone", &[indicator("gone", "203.0.113.9", None)])
            .await
            .unwrap();
        let now = chrono::Utc::now();
        store
            .archive_watchlist_rows(&["gone".to_string()], now)
            .await
            .unwrap();
        let max_age = humantime::parse_duration("1000000years").unwrap();
        let pruned = store.prune_watchlist_archive(now, max_age).await.unwrap();
        assert_eq!(pruned, 0);
        assert_eq!(archive_rows(&store).len(), 1);
    }

    #[tokio::test]
    async fn clearing_empties_the_live_table_and_the_archive() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("test.db");
        let store = SqliteStateStore::open(&db).unwrap();
        store
            .replace_watchlist_rows("kept", &[indicator("kept", "192.0.2.1", None)])
            .await
            .unwrap();
        store
            .replace_watchlist_rows("gone", &[indicator("gone", "198.51.100.7", None)])
            .await
            .unwrap();
        store
            .archive_watchlist_rows(&["gone".to_string()], chrono::Utc::now())
            .await
            .unwrap();
        store.clear_watchlist_indicators().await.unwrap();
        assert!(store.load_watchlist_rows().await.unwrap().is_empty());
        assert!(archive_rows(&store).is_empty());
    }

    #[tokio::test]
    async fn a_database_from_before_the_archive_table_opens() {
        let old_schema = SCHEMA
            .replace(
                "CREATE TABLE IF NOT EXISTS rsigma_watchlist_removed_indicators (\n    id INTEGER PRIMARY KEY AUTOINCREMENT,\n    source_id TEXT NOT NULL,\n    value TEXT NOT NULL,\n    added_at TEXT NOT NULL,\n    expires_at TEXT,\n    removed_at TEXT NOT NULL\n);\n",
                "",
            )
            .replace(
                "CREATE INDEX IF NOT EXISTS idx_rsigma_watchlist_removed_at ON rsigma_watchlist_removed_indicators(removed_at);\n",
                "",
            );
        assert!(!old_schema.contains("rsigma_watchlist_removed_indicators"));
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("old.db");
        rusqlite::Connection::open(&db)
            .unwrap()
            .execute_batch(&old_schema)
            .unwrap();
        let store = SqliteStateStore::open(&db).unwrap();
        store
            .replace_watchlist_rows("gone", &[indicator("gone", "198.51.100.7", None)])
            .await
            .unwrap();
        let moved = store
            .archive_watchlist_rows(&["gone".to_string()], chrono::Utc::now())
            .await
            .unwrap();
        assert_eq!(moved, 1);
        drop(store);

        let db = dir.path().join("new.db");
        let store = SqliteStateStore::open(&db).unwrap();
        drop(store);
        SqliteStateStore::open(&db).unwrap();
    }

    #[tokio::test]
    async fn watchlist_replace_drops_values_that_left_the_set() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("test.db");
        let store = SqliteStateStore::open(&db).unwrap();
        store
            .replace_watchlist_rows(
                "c2_ips",
                &[
                    indicator("c2_ips", "198.51.100.7", None),
                    indicator("c2_ips", "203.0.113.9", None),
                ],
            )
            .await
            .unwrap();
        store
            .replace_watchlist_rows("c2_ips", &[indicator("c2_ips", "203.0.113.9", None)])
            .await
            .unwrap();
        let loaded = store.load_watchlist_rows().await.unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].value, "203.0.113.9");
    }
}
