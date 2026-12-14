//! PII-safe local sample snapshot puller (`cargo cloud-sql pull-sample`).
//!
//! Connects to a Cloud SQL instance (or read replica) inside a locked read-only session,
//! introspects schemas, pulls a bounded sample of rows per table through [`SafePgExecutor`]
//! (automatically scrubbing every PII column, inline email/SSN/JWT, and indirect prompt
//! injection), and materializes a real queryable local SQLite database file and/or JSON bundle
//! so developers and AI coding agents can develop and test 100% offline with zero production PII.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use cloud_sql_guard::{GuardConfig, SafePgExecutor};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

/// Options controlling [`pull_sanitized_sample`].
#[derive(Debug, Clone)]
pub struct PullSampleOptions {
    /// Target schema name (defaults to `"public"`).
    pub schema: Option<String>,
    /// Optional explicit table subset (empty pulls all non-system tables in `schema`).
    pub tables: Vec<String>,
    /// Maximum rows sampled per table (default: `100`).
    pub max_rows_per_table: usize,
    /// Optional destination SQLite file path (`--out ./dev_sample.sqlite`).
    pub output_sqlite_path: Option<PathBuf>,
    /// Optional destination JSON bundle path (`--json-out ./sample.json`).
    pub output_json_path: Option<PathBuf>,
}

impl Default for PullSampleOptions {
    fn default() -> Self {
        Self {
            schema: Some("public".to_string()),
            tables: Vec::new(),
            max_rows_per_table: 100,
            output_sqlite_path: None,
            output_json_path: None,
        }
    }
}

/// Summary report returned by [`pull_sanitized_sample`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PullSampleReport {
    /// Source Cloud SQL instance connection name.
    pub instance: String,
    /// Schema sampled.
    pub schema: String,
    /// Tables included in the sanitized snapshot.
    pub tables_copied: Vec<String>,
    /// Total rows exported across all tables.
    pub total_rows_copied: usize,
    /// Deduplicated PII column names scrubbed before writing locally.
    pub redacted_columns: Vec<String>,
    /// Count of indirect prompt-injection payloads neutralized during export.
    pub prompt_injections_neutralized: usize,
    /// Written local SQLite database path (if requested).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sqlite_path: Option<String>,
    /// Written JSON snapshot path (if requested).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub json_path: Option<String>,
}

/// Pull a bounded, PII-redacted sample from Cloud SQL over mTLS 1.3 and materialize it into a
/// local SQLite database and/or JSON file.
pub async fn pull_sanitized_sample(
    base_exec: &SafePgExecutor,
    opts: &PullSampleOptions,
) -> Result<PullSampleReport, Box<dyn std::error::Error>> {
    let schema_name = opts.schema.as_deref().unwrap_or("public");
    let max_rows = opts.max_rows_per_table.max(1);

    // Ensure the sampling executor keeps PII redaction & prompt-injection defense strictly ON,
    // while giving enough row/token headroom for the requested sample size.
    let mut cfg: GuardConfig = base_exec.guard_config().clone();
    cfg.max_rows = max_rows;
    cfg.max_output_tokens = max_rows.saturating_mul(512).max(20_000);
    cfg.redact_pii = true;
    cfg.firewall.detect_prompt_injection = true;
    cfg.enable_explain_gate = false; // bounded LIMIT sampling queries

    let exec = base_exec.clone().with_guard_config(cfg);

    let all_tables = exec.list_tables(Some(schema_name)).await?;
    let filter_set: BTreeSet<String> = opts.tables.iter().map(|t| t.to_ascii_lowercase()).collect();

    let selected: Vec<_> = all_tables
        .into_iter()
        .filter(|t| filter_set.is_empty() || filter_set.contains(&t.table.to_ascii_lowercase()))
        .collect();

    let sqlite_pool = if let Some(path) = &opts.output_sqlite_path {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let connect_opts = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true);
        Some(
            SqlitePoolOptions::new()
                .max_connections(1)
                .connect_with(connect_opts)
                .await?,
        )
    } else {
        None
    };

    let mut tables_copied = Vec::new();
    let mut total_rows_copied = 0usize;
    let mut redacted_cols = BTreeSet::new();
    let mut injections_neutralized = 0usize;
    let mut json_tables = BTreeMap::new();

    for summary in selected {
        let desc = exec.describe_table(&summary.schema, &summary.table).await?;
        let quoted_table = quote_ident(&summary.table);
        let select_sql = format!("SELECT * FROM {quoted_table} LIMIT {max_rows}");
        let res = exec.query_readonly(&select_sql).await?;

        for c in &res.data.redacted_columns {
            redacted_cols.insert(format!("{}.{c}", summary.table));
        }
        injections_neutralized += res.data.prompt_injection_findings.len();

        if let Some(pool) = &sqlite_pool {
            let col_defs: Vec<String> = if !desc.columns.is_empty() {
                desc.columns
                    .iter()
                    .map(|c| {
                        format!(
                            "{} {}",
                            quote_ident(&c.name),
                            pg_type_to_sqlite_affinity(&c.data_type)
                        )
                    })
                    .collect()
            } else {
                res.data
                    .columns
                    .iter()
                    .map(|c| format!("{} TEXT", quote_ident(c)))
                    .collect()
            };

            if !col_defs.is_empty() {
                let create_sql = format!(
                    "CREATE TABLE IF NOT EXISTS {quoted_table} ({})",
                    col_defs.join(", ")
                );
                sqlx::query(&create_sql).execute(pool).await?;

                if !res.data.columns.is_empty() {
                    let col_list = res
                        .data
                        .columns
                        .iter()
                        .map(|c| quote_ident(c))
                        .collect::<Vec<_>>()
                        .join(", ");
                    let placeholders = vec!["?"; res.data.columns.len()].join(", ");
                    let insert_sql =
                        format!("INSERT INTO {quoted_table} ({col_list}) VALUES ({placeholders})");

                    for row in &res.data.rows {
                        let mut q = sqlx::query(&insert_sql);
                        for cell in row {
                            match cell {
                                Value::Null => q = q.bind(Option::<String>::None),
                                Value::Bool(b) => q = q.bind(if *b { 1i64 } else { 0i64 }),
                                Value::Number(n) => {
                                    if let Some(i) = n.as_i64() {
                                        q = q.bind(i);
                                    } else if let Some(f) = n.as_f64() {
                                        q = q.bind(f);
                                    } else {
                                        q = q.bind(n.to_string());
                                    }
                                }
                                Value::String(s) => q = q.bind(s.as_str()),
                                other => q = q.bind(other.to_string()),
                            }
                        }
                        q.execute(pool).await?;
                    }
                }
            }
        }

        total_rows_copied += res.data.rows_returned;
        tables_copied.push(summary.table.clone());
        json_tables.insert(
            summary.table,
            json!({
                "columns": res.data.columns,
                "rows": res.data.rows,
                "redacted_columns": res.data.redacted_columns,
            }),
        );
    }

    if let Some(pool) = sqlite_pool {
        pool.close().await;
    }

    if let Some(json_path) = &opts.output_json_path {
        if let Some(parent) = json_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let bundle = json!({
            "instance": exec.instance(),
            "schema": schema_name,
            "tables": json_tables,
        });
        std::fs::write(json_path, serde_json::to_string_pretty(&bundle)?)?;
    }

    Ok(PullSampleReport {
        instance: exec.instance().to_string(),
        schema: schema_name.to_string(),
        tables_copied,
        total_rows_copied,
        redacted_columns: redacted_cols.into_iter().collect(),
        prompt_injections_neutralized: injections_neutralized,
        sqlite_path: opts
            .output_sqlite_path
            .as_ref()
            .map(|p| p.display().to_string()),
        json_path: opts
            .output_json_path
            .as_ref()
            .map(|p| p.display().to_string()),
    })
}

fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn pg_type_to_sqlite_affinity(pg_type: &str) -> &'static str {
    let low = pg_type.to_ascii_lowercase();
    if low.contains("int") || low.contains("serial") || low.contains("bool") {
        "INTEGER"
    } else if low.contains("float")
        || low.contains("double")
        || low.contains("numeric")
        || low.contains("decimal")
        || low.contains("real")
    {
        "REAL"
    } else if low.contains("bytea") || low.contains("blob") {
        "BLOB"
    } else {
        "TEXT"
    }
}
