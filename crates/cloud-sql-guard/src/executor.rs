//! Agent-safe Cloud SQL PostgreSQL executor combining:
//! 1. Cloud SQL engine-locked read-only sessions (`-c cloudsql_session_read_only=locked`),
//! 2. Local AST read-only validation (`sqlparser`),
//! 3. Pre-flight `EXPLAIN (FORMAT JSON)` cost & sequential-scan budget gate,
//! 4. W3C `sqlcommenter` agent attribution for Cloud SQL Query Insights,
//! 5. Columnar token-budgeted formatting & PII redaction,
//! 6. Progressive schema discovery (`list_tables`, `describe_table`), and
//! 7. Opt-in transactional dry-run validation (`BEGIN ... ROLLBACK`).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use chrono::Utc;
use cloud_sql_connector::{format_postgres_iam_user, DialOptions, Dialer, ReplicaRouter};
use cloud_sql_tokio_postgres::connect_with_config;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio_postgres::{Client, Config, SimpleQueryMessage};
use tracing::{debug, info};

use crate::ast::{classify_sql, validate_readonly_sql, SqlClassification};
use crate::budget::{format_columnar_result, ColumnarResult, PiiRedactor};
use crate::error::{GuardError, Result};
use crate::explain::{evaluate_explain_json, ExplainVerdict};
use crate::firewall::{
    validate_firewall_sql, AgentQuotaTracker, AuditDecision, AuditEvent, AuditSink,
};
use crate::insights::{
    analyze_insights, ActivitySummary, IndexStatRow, InsightsConfig, InsightsReport,
    SlowQueryDigest, TableStatRow,
};
use crate::migration_lint::{lint_migration_sql, MigrationLintOptions, MigrationLintReport};
use crate::policy::{GuardConfig, SessionPolicy};
use crate::schema_diff::SchemaSnapshot;
use crate::telemetry::append_sqlcommenter;

/// Compact table metadata returned by [`SafePgExecutor::list_tables`] (designed to eliminate
/// schema "token anxiety").
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TableSummary {
    /// Schema name (e.g., `public`).
    pub schema: String,
    /// Table name.
    pub table: String,
    /// Approximate row count from `pg_class.reltuples`.
    pub estimated_rows: i64,
    /// Pretty-printed total relation size (`pg_size_pretty(pg_total_relation_size(...))`).
    pub total_size: String,
}

/// Column definition within [`TableSchema`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ColumnInfo {
    /// Column name.
    pub name: String,
    /// PostgreSQL data type.
    pub data_type: String,
    /// Whether the column allows `NULL`.
    pub nullable: bool,
    /// Optional default expression.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_expr: Option<String>,
}

/// Index definition within [`TableSchema`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexInfo {
    /// Index name.
    pub name: String,
    /// Full `pg_get_indexdef` DDL definition.
    pub definition: String,
}

/// Detailed schema description for a single table returned by [`SafePgExecutor::describe_table`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TableSchema {
    /// Schema name.
    pub schema: String,
    /// Table name.
    pub table: String,
    /// Ordered columns.
    pub columns: Vec<ColumnInfo>,
    /// Indexes defined on the table.
    pub indexes: Vec<IndexInfo>,
}

/// Result of a guarded read-only query execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardedQueryResult {
    /// Optional pre-flight `EXPLAIN` verdict (present when `enable_explain_gate == true`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub explain: Option<ExplainVerdict>,
    /// Compact, token-budgeted, PII-redacted columnar output.
    pub data: ColumnarResult,
    /// Final SQL executed (including W3C `sqlcommenter` tags when configured).
    pub executed_sql: String,
}

/// Result of a transactional `BEGIN ... ROLLBACK` dry-run validation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DryRunResult {
    /// `true` if all statements succeeded inside the rolled-back transaction.
    pub valid: bool,
    /// High-level classification of the submitted SQL.
    pub classification: SqlClassification,
    /// Number of rows reported affected by PostgreSQL (if applicable).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rows_affected: Option<u64>,
    /// Always `true`—confirms the transaction was unconditionally rolled back.
    pub rolled_back: bool,
    /// Error message if PostgreSQL rejected the DDL/DML inside the dry-run transaction.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Agent-safe executor for Cloud SQL for PostgreSQL.
#[derive(Clone, Debug)]
pub struct SafePgExecutor {
    dialer: Dialer,
    instance: String,
    replica_router: Option<ReplicaRouter>,
    user: String,
    password: Option<String>,
    dbname: String,
    dial_options: DialOptions,
    config: GuardConfig,
    redactor: PiiRedactor,
    quota_tracker: AgentQuotaTracker,
    audit_sink: Option<Arc<dyn AuditSink>>,
}

impl SafePgExecutor {
    /// Construct a new [`SafePgExecutor`] targeting `instance` with [`GuardConfig::default`]
    /// (engine-locked read-only, EXPLAIN cost gate, 50-row / 2000-token budget, PII redaction).
    pub fn new(
        dialer: Dialer,
        instance: impl Into<String>,
        user: impl Into<String>,
        dbname: impl Into<String>,
    ) -> Self {
        Self {
            dialer,
            instance: instance.into(),
            replica_router: None,
            user: user.into(),
            password: None,
            dbname: dbname.into(),
            dial_options: DialOptions::default(),
            config: GuardConfig::default(),
            redactor: PiiRedactor::new(),
            quota_tracker: AgentQuotaTracker::new(),
            audit_sink: None,
        }
    }

    /// Route all read-only queries (`query_readonly`, `explain_query`, `list_tables`,
    /// `describe_table`) through a [`ReplicaRouter`] so AI agent analytics stay isolated from
    /// the write primary.
    pub fn with_replica_router(mut self, router: ReplicaRouter) -> Self {
        self.replica_router = Some(router);
        self
    }

    /// Set a database password (omit when using IAM database authentication).
    pub fn with_password(mut self, password: impl Into<String>) -> Self {
        self.password = Some(password.into());
        self
    }

    /// Override per-dial options (`IpType`, `AuthType`, timeout).
    pub fn with_dial_options(mut self, options: DialOptions) -> Self {
        self.dial_options = options;
        self
    }

    /// Supply a custom [`GuardConfig`].
    pub fn with_guard_config(mut self, config: GuardConfig) -> Self {
        self.config = config;
        self
    }

    /// Supply a custom [`PiiRedactor`].
    pub fn with_redactor(mut self, redactor: PiiRedactor) -> Self {
        self.redactor = redactor;
        self
    }

    /// Attach a structured [`AuditSink`] (e.g., [`crate::InMemoryAuditSink`] or
    /// [`crate::JsonlFileAuditSink`]) recording every allowed and blocked query.
    pub fn with_audit_sink(mut self, sink: Arc<dyn AuditSink>) -> Self {
        self.audit_sink = Some(sink);
        self
    }

    fn agent_id(&self) -> String {
        self.config
            .agent_context
            .as_ref()
            .map(|c| c.agent.clone())
            .unwrap_or_else(|| "anonymous".to_string())
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_audit(
        &self,
        action: &str,
        decision: AuditDecision,
        tables: Vec<String>,
        rows_returned: usize,
        redacted_columns: Vec<String>,
        prompt_injection_hits: usize,
        started: Instant,
        reason: Option<String>,
    ) {
        if let Some(sink) = &self.audit_sink {
            sink.record(AuditEvent {
                timestamp: Utc::now(),
                agent: self.agent_id(),
                model: self
                    .config
                    .agent_context
                    .as_ref()
                    .and_then(|c| c.model.clone()),
                instance: self.instance.clone(),
                action: action.to_string(),
                decision,
                tables,
                rows_returned,
                redacted_columns,
                prompt_injection_hits,
                duration_ms: started.elapsed().as_millis() as u64,
                reason,
            });
        }
    }

    /// Access the active [`GuardConfig`].
    pub fn guard_config(&self) -> &GuardConfig {
        &self.config
    }

    /// Access the underlying [`Dialer`].
    pub fn dialer(&self) -> &Dialer {
        &self.dialer
    }

    /// Target Cloud SQL instance connection name.
    pub fn instance(&self) -> &str {
        &self.instance
    }

    async fn connect_client(&self, policy: &SessionPolicy, use_replica: bool) -> Result<Client> {
        let target_instance = if use_replica {
            match &self.replica_router {
                Some(router) => router.select_read_target().await?,
                None => self.instance.clone(),
            }
        } else {
            self.instance.clone()
        };

        let mut pg_cfg = Config::new();
        let formatted_user = if self.password.is_none() {
            format_postgres_iam_user(&self.user)
        } else {
            self.user.clone()
        };
        pg_cfg.user(formatted_user);
        if let Some(pw) = &self.password {
            pg_cfg.password(pw);
        }
        pg_cfg.dbname(&self.dbname);
        pg_cfg.options(policy.postgres_startup_options());

        let (client, connection) =
            connect_with_config(&self.dialer, &target_instance, &pg_cfg, &self.dial_options)
                .await?;

        tokio::spawn(async move {
            if let Err(err) = connection.await {
                debug!(error = %err, "guarded Cloud SQL PostgreSQL connection closed");
            }
        });

        Ok(client)
    }

    fn tag_sql(&self, sql: &str, tool_override: Option<&str>) -> String {
        match &self.config.agent_context {
            Some(ctx) => {
                let mut cloned = ctx.clone();
                if let Some(tool) = tool_override {
                    cloned.tool = Some(tool.to_string());
                }
                append_sqlcommenter(sql, &cloned)
            }
            None => sql.to_string(),
        }
    }

    /// Run `EXPLAIN (FORMAT JSON)` on a validated read-only SQL statement and evaluate it against
    /// cost, estimated row, and sequential-scan budgets.
    pub async fn explain_query(&self, sql: &str) -> Result<ExplainVerdict> {
        let classification = validate_readonly_sql(sql, self.config.dialect)?;
        if classification == SqlClassification::Explain {
            return Err(GuardError::ReadOnlyViolation {
                statement_kind: "EXPLAIN".to_string(),
                reason: "pass the inner SELECT query to explain_query without a leading EXPLAIN"
                    .to_string(),
            });
        }

        let client = self
            .connect_client(&self.config.session_policy, true)
            .await?;
        self.explain_on_client(&client, sql).await
    }

    async fn explain_on_client(&self, client: &Client, sql: &str) -> Result<ExplainVerdict> {
        let clean = sql.trim().trim_end_matches(';');
        let explain_sql = self.tag_sql(
            &format!("EXPLAIN (FORMAT JSON) {clean}"),
            Some("explain_query"),
        );
        let messages = client.simple_query(&explain_sql).await?;

        let mut json_chunks = Vec::new();
        for msg in messages {
            if let SimpleQueryMessage::Row(row) = msg {
                if let Some(val) = row.get(0) {
                    json_chunks.push(val.to_string());
                }
            }
        }
        let combined = json_chunks.join("\n");
        evaluate_explain_json(&combined, &self.config)
    }

    /// Execute a read-only SQL query through the full defense-in-depth pipeline:
    /// 1. Local AST validation (`sqlparser`)
    /// 2. Engine-locked session (`-c cloudsql_session_read_only=locked`)
    /// 3. Pre-flight `EXPLAIN (FORMAT JSON)` cost/SeqScan gate (when enabled)
    /// 4. W3C `sqlcommenter` agent attribution
    /// 5. PII redaction + compact token-budgeted columnar output
    pub async fn query_readonly(&self, sql: &str) -> Result<GuardedQueryResult> {
        let started = Instant::now();
        let agent = self.agent_id();

        let classification = match validate_readonly_sql(sql, self.config.dialect) {
            Ok(c) => c,
            Err(err) => {
                self.emit_audit(
                    "query_readonly",
                    AuditDecision::Deny,
                    Vec::new(),
                    0,
                    Vec::new(),
                    0,
                    started,
                    Some(err.to_string()),
                );
                return Err(err);
            }
        };

        let referenced_tables =
            match validate_firewall_sql(sql, self.config.dialect, &self.config.firewall) {
                Ok(t) => t.into_iter().map(|r| r.display_name()).collect::<Vec<_>>(),
                Err(err) => {
                    self.emit_audit(
                        "query_readonly",
                        AuditDecision::Deny,
                        Vec::new(),
                        0,
                        Vec::new(),
                        0,
                        started,
                        Some(err.to_string()),
                    );
                    return Err(err);
                }
            };

        if let Err(err) = self
            .quota_tracker
            .check_and_record_query(&agent, self.config.firewall.max_queries_per_minute)
        {
            self.emit_audit(
                "query_readonly",
                AuditDecision::Deny,
                referenced_tables,
                0,
                Vec::new(),
                0,
                started,
                Some(err.to_string()),
            );
            return Err(err);
        }

        let client = self
            .connect_client(&self.config.session_policy, true)
            .await?;

        let explain_verdict =
            if self.config.enable_explain_gate && classification == SqlClassification::ReadOnly {
                let verdict = self.explain_on_client(&client, sql).await?;
                if !verdict.allowed {
                    let reason = verdict.rejection_reason.clone();
                    self.emit_audit(
                        "query_readonly",
                        AuditDecision::Deny,
                        referenced_tables,
                        0,
                        Vec::new(),
                        0,
                        started,
                        reason,
                    );
                    return Err(GuardError::CostBudgetExceeded {
                        verdict: Box::new(verdict),
                    });
                }
                Some(verdict)
            } else {
                None
            };

        let tagged_sql = self.tag_sql(sql, Some("query_readonly"));
        let messages = client.simple_query(&tagged_sql).await?;

        let mut columns: Vec<String> = Vec::new();
        let mut raw_rows: Vec<Vec<Value>> = Vec::new();

        for msg in messages {
            if let SimpleQueryMessage::Row(row) = msg {
                if columns.is_empty() {
                    columns = row.columns().iter().map(|c| c.name().to_string()).collect();
                }
                let values: Vec<Value> = (0..row.len())
                    .map(|idx| match row.get(idx) {
                        Some(s) => Value::String(s.to_string()),
                        None => Value::Null,
                    })
                    .collect();
                raw_rows.push(values);
            }
        }

        let data = format_columnar_result(columns, raw_rows, &self.config, &self.redactor);
        if let Err(err) = self.quota_tracker.check_and_record_rows(
            &agent,
            data.rows_returned,
            self.config.firewall.max_rows_per_minute,
        ) {
            self.emit_audit(
                "query_readonly",
                AuditDecision::Deny,
                referenced_tables,
                data.rows_returned,
                data.redacted_columns.clone(),
                data.prompt_injection_findings.len(),
                started,
                Some(err.to_string()),
            );
            return Err(err);
        }

        self.emit_audit(
            "query_readonly",
            AuditDecision::Allow,
            referenced_tables,
            data.rows_returned,
            data.redacted_columns.clone(),
            data.prompt_injection_findings.len(),
            started,
            None,
        );

        Ok(GuardedQueryResult {
            explain: explain_verdict,
            data,
            executed_sql: tagged_sql,
        })
    }

    /// Progressive schema discovery: list tables in `schema` (defaults to all non-system schemas)
    /// with approximate row counts and sizes—avoiding full-schema token blowups.
    pub async fn list_tables(&self, schema: Option<&str>) -> Result<Vec<TableSummary>> {
        let client = self
            .connect_client(&self.config.session_policy, true)
            .await?;
        let filter = match schema {
            Some(s) => {
                let escaped = s.replace('\'', "''");
                format!("n.nspname = '{escaped}'")
            }
            None => "n.nspname NOT IN ('pg_catalog', 'information_schema')".to_string(),
        };

        let sql = format!(
            "SELECT n.nspname AS schema_name, c.relname AS table_name, \
             COALESCE(c.reltuples::bigint, 0) AS est_rows, \
             pg_size_pretty(pg_total_relation_size(c.oid)) AS total_size \
             FROM pg_class c \
             JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE c.relkind IN ('r', 'p', 'v', 'm') AND {filter} \
             ORDER BY n.nspname, c.relname \
             LIMIT 200"
        );
        let tagged = self.tag_sql(&sql, Some("list_tables"));
        let messages = client.simple_query(&tagged).await?;

        let mut tables = Vec::new();
        for msg in messages {
            if let SimpleQueryMessage::Row(row) = msg {
                let tbl_schema = row.get(0).unwrap_or_default().to_string();
                let tbl_name = row.get(1).unwrap_or_default().to_string();
                if self
                    .config
                    .firewall
                    .check_table(Some(&tbl_schema), &tbl_name)
                    .is_err()
                {
                    continue;
                }
                tables.push(TableSummary {
                    schema: tbl_schema,
                    table: tbl_name,
                    estimated_rows: row.get(2).and_then(|s| s.parse::<i64>().ok()).unwrap_or(0),
                    total_size: row.get(3).unwrap_or("0 bytes").to_string(),
                });
            }
        }

        Ok(tables)
    }

    /// Progressive schema discovery: return columns and indexes for a single `(schema, table)`.
    pub async fn describe_table(&self, schema: &str, table: &str) -> Result<TableSchema> {
        self.config.firewall.check_table(Some(schema), table)?;
        let client = self
            .connect_client(&self.config.session_policy, true)
            .await?;
        let s_esc = schema.replace('\'', "''");
        let t_esc = table.replace('\'', "''");

        let cols_sql = self.tag_sql(
            &format!(
                "SELECT column_name, data_type, is_nullable, column_default \
                 FROM information_schema.columns \
                 WHERE table_schema = '{s_esc}' AND table_name = '{t_esc}' \
                 ORDER BY ordinal_position"
            ),
            Some("describe_table"),
        );

        let mut columns = Vec::new();
        for msg in client.simple_query(&cols_sql).await? {
            if let SimpleQueryMessage::Row(row) = msg {
                columns.push(ColumnInfo {
                    name: row.get(0).unwrap_or_default().to_string(),
                    data_type: row.get(1).unwrap_or_default().to_string(),
                    nullable: row
                        .get(2)
                        .map(|v| v.eq_ignore_ascii_case("YES"))
                        .unwrap_or(true),
                    default_expr: row.get(3).map(str::to_string),
                });
            }
        }

        let idx_sql = self.tag_sql(
            &format!(
                "SELECT indexname, indexdef FROM pg_indexes \
                 WHERE schemaname = '{s_esc}' AND tablename = '{t_esc}' \
                 ORDER BY indexname"
            ),
            Some("describe_table"),
        );

        let mut indexes = Vec::new();
        for msg in client.simple_query(&idx_sql).await? {
            if let SimpleQueryMessage::Row(row) = msg {
                indexes.push(IndexInfo {
                    name: row.get(0).unwrap_or_default().to_string(),
                    definition: row.get(1).unwrap_or_default().to_string(),
                });
            }
        }

        Ok(TableSchema {
            schema: schema.to_string(),
            table: table.to_string(),
            columns,
            indexes,
        })
    }

    /// Validate DDL or DML statements inside a transaction that is **unconditionally rolled back**
    /// (`BEGIN; SET LOCAL lock_timeout = '2s'; <sql>; ROLLBACK;`).
    ///
    /// Requires `GuardConfig::allow_dry_run == true`.
    pub async fn dry_run_sql(&self, sql: &str) -> Result<DryRunResult> {
        if !self.config.allow_dry_run {
            return Err(GuardError::DryRunDisabled);
        }

        let classification = classify_sql(sql, self.config.dialect)?;
        let client = self
            .connect_client(&SessionPolicy::standard(), false)
            .await?;

        client
            .batch_execute("BEGIN; SET LOCAL lock_timeout = '2s';")
            .await?;

        let tagged = self.tag_sql(sql, Some("dry_run_migration"));
        let exec_res = client.simple_query(&tagged).await;

        // Always rollback unconditionally before inspecting or returning errors!
        let _ = client.batch_execute("ROLLBACK;").await;

        info!(
            instance = %self.instance,
            classification = ?classification,
            ok = exec_res.is_ok(),
            "completed transactional dry-run (rolled back)"
        );

        match exec_res {
            Ok(messages) => {
                let rows_affected = messages.iter().find_map(|m| match m {
                    SimpleQueryMessage::CommandComplete(n) => Some(*n),
                    _ => None,
                });
                Ok(DryRunResult {
                    valid: true,
                    classification,
                    rows_affected,
                    rolled_back: true,
                    error: None,
                })
            }
            Err(err) => Ok(DryRunResult {
                valid: false,
                classification,
                rows_affected: None,
                rolled_back: true,
                error: Some(err.to_string()),
            }),
        }
    }

    /// Collect a complete [`SchemaSnapshot`] for `schema` (defaults to `"public"`) over mTLS 1.3,
    /// ready to pass into [`crate::diff_schemas`].
    pub async fn snapshot_schema(&self, schema: Option<&str>) -> Result<SchemaSnapshot> {
        let target_schema = schema.unwrap_or("public");
        let summaries = self.list_tables(Some(target_schema)).await?;
        let mut tables = Vec::with_capacity(summaries.len());
        for summary in summaries {
            let desc = self.describe_table(&summary.schema, &summary.table).await?;
            tables.push(desc);
        }
        Ok(SchemaSnapshot {
            instance: self.instance.clone(),
            schema: target_schema.to_string(),
            tables,
        })
    }

    /// Lint a DDL/DML migration script while automatically enriching findings with live table row
    /// counts collected from Cloud SQL over mTLS (`list_tables`).
    pub async fn lint_migration_live(
        &self,
        sql: &str,
        fail_on_warning: bool,
    ) -> Result<MigrationLintReport> {
        let mut row_counts = HashMap::new();
        if let Ok(tables) = self.list_tables(None).await {
            for t in tables {
                row_counts.insert(t.table.to_ascii_lowercase(), t.estimated_rows);
                row_counts.insert(
                    format!("{}.{}", t.schema, t.table).to_ascii_lowercase(),
                    t.estimated_rows,
                );
            }
        }
        let opts = MigrationLintOptions {
            dialect: self.config.dialect,
            fail_on_warning,
            table_row_counts: row_counts,
            ..Default::default()
        };
        lint_migration_sql(sql, &opts)
    }

    /// Collect live Query Insights, missing/unused index telemetry, dead-tuple bloat, and lock
    /// contention from Cloud SQL PostgreSQL inside a locked read-only session.
    pub async fn collect_insights(&self, cfg: &InsightsConfig) -> Result<InsightsReport> {
        let client = self
            .connect_client(&self.config.session_policy, true)
            .await?;

        let mut warnings = Vec::new();

        // 1. Top slow queries from pg_stat_statements (graceful degrade if extension disabled)
        let slow_sql = self.tag_sql(
            &format!(
                "SELECT query, calls, total_exec_time, mean_exec_time, rows \
                 FROM pg_stat_statements \
                 ORDER BY total_exec_time DESC \
                 LIMIT {}",
                cfg.top_queries.max(1)
            ),
            Some("diagnose_performance"),
        );
        let mut slow_queries = Vec::new();
        match client.simple_query(&slow_sql).await {
            Ok(msgs) => {
                for msg in msgs {
                    if let SimpleQueryMessage::Row(row) = msg {
                        slow_queries.push(SlowQueryDigest {
                            query: row.get(0).unwrap_or_default().to_string(),
                            calls: row.get(1).and_then(|s| s.parse().ok()).unwrap_or(0),
                            total_exec_time_ms: row
                                .get(2)
                                .and_then(|s| s.parse().ok())
                                .unwrap_or(0.0),
                            mean_exec_time_ms: row
                                .get(3)
                                .and_then(|s| s.parse().ok())
                                .unwrap_or(0.0),
                            rows: row.get(4).and_then(|s| s.parse().ok()).unwrap_or(0),
                        });
                    }
                }
            }
            Err(err) => {
                warnings.push(format!(
                    "pg_stat_statements unavailable (enable `cloudsql.enable_pg_stat_statements` flag for slow query digests): {err}"
                ));
            }
        }

        // 2. Table scan & bloat stats from pg_stat_user_tables
        let tbl_sql = self.tag_sql(
            "SELECT schemaname, relname, COALESCE(seq_scan, 0), COALESCE(idx_scan, 0), \
             COALESCE(n_live_tup, 0), COALESCE(n_dead_tup, 0) \
             FROM pg_stat_user_tables \
             ORDER BY seq_scan DESC \
             LIMIT 100",
            Some("diagnose_performance"),
        );
        let mut table_stats = Vec::new();
        if let Ok(msgs) = client.simple_query(&tbl_sql).await {
            for msg in msgs {
                if let SimpleQueryMessage::Row(row) = msg {
                    table_stats.push(TableStatRow {
                        schema: row.get(0).unwrap_or("public").to_string(),
                        table: row.get(1).unwrap_or_default().to_string(),
                        seq_scan: row.get(2).and_then(|s| s.parse().ok()).unwrap_or(0),
                        idx_scan: row.get(3).and_then(|s| s.parse().ok()).unwrap_or(0),
                        n_live_tup: row.get(4).and_then(|s| s.parse().ok()).unwrap_or(0),
                        n_dead_tup: row.get(5).and_then(|s| s.parse().ok()).unwrap_or(0),
                    });
                }
            }
        }

        // 3. Unused index stats from pg_stat_user_indexes
        let idx_sql = self.tag_sql(
            "SELECT s.schemaname, s.relname, s.indexrelname, COALESCE(s.idx_scan, 0), \
             pg_size_pretty(pg_relation_size(s.indexrelid)), \
             (i.indisunique OR i.indisprimary) \
             FROM pg_stat_user_indexes s \
             JOIN pg_index i ON i.indexrelid = s.indexrelid \
             ORDER BY s.idx_scan ASC \
             LIMIT 100",
            Some("diagnose_performance"),
        );
        let mut index_stats = Vec::new();
        if let Ok(msgs) = client.simple_query(&idx_sql).await {
            for msg in msgs {
                if let SimpleQueryMessage::Row(row) = msg {
                    index_stats.push(IndexStatRow {
                        schema: row.get(0).unwrap_or("public").to_string(),
                        table: row.get(1).unwrap_or_default().to_string(),
                        index_name: row.get(2).unwrap_or_default().to_string(),
                        idx_scan: row.get(3).and_then(|s| s.parse().ok()).unwrap_or(0),
                        index_size: row.get(4).unwrap_or("0 bytes").to_string(),
                        is_unique_or_pk: row
                            .get(5)
                            .map(|v| matches!(v, "t" | "true" | "1"))
                            .unwrap_or(false),
                    });
                }
            }
        }

        // 4. Connection & lock contention summary from pg_stat_activity
        let act_sql = self.tag_sql(
            "SELECT COUNT(*), \
             COUNT(*) FILTER (WHERE state = 'active'), \
             COUNT(*) FILTER (WHERE state = 'idle in transaction'), \
             COUNT(*) FILTER (WHERE wait_event_type = 'Lock') \
             FROM pg_stat_activity",
            Some("diagnose_performance"),
        );
        let mut activity = ActivitySummary::default();
        if let Ok(msgs) = client.simple_query(&act_sql).await {
            for msg in msgs {
                if let SimpleQueryMessage::Row(row) = msg {
                    activity = ActivitySummary {
                        total_connections: row.get(0).and_then(|s| s.parse().ok()).unwrap_or(0),
                        active_queries: row.get(1).and_then(|s| s.parse().ok()).unwrap_or(0),
                        idle_in_transaction: row.get(2).and_then(|s| s.parse().ok()).unwrap_or(0),
                        waiting_on_locks: row.get(3).and_then(|s| s.parse().ok()).unwrap_or(0),
                    };
                }
            }
        }

        Ok(analyze_insights(
            &self.instance,
            slow_queries,
            &table_stats,
            &index_stats,
            activity,
            warnings,
            cfg,
        ))
    }
}
