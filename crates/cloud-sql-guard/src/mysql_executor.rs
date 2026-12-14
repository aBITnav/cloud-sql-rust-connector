//! Agent-safe Cloud SQL for MySQL 8.0 / 8.4 executor combining:
//! 1. Local MySQL AST read-only validation (`sqlparser::dialect::MySqlDialect`),
//! 2. Session-level read-only & timeout enforcement (`SET SESSION transaction_read_only = 1`, `max_execution_time`),
//! 3. Pre-flight MySQL `EXPLAIN FORMAT=JSON` cost & full-table-scan (`ALL`) gate,
//! 4. W3C `sqlcommenter` agent attribution for Cloud SQL Query Insights,
//! 5. PII redaction & compact columnar token budgeting, and
//! 6. Progressive schema discovery (`list_tables`, `describe_table`) & `BEGIN…ROLLBACK` dry-runs.

use cloud_sql_connector::{Dialer, IpType, ReplicaRouter};
use cloud_sql_sqlx::CloudSqlMySqlPool;
use serde_json::Value;
use sqlx::{Column, Executor, Row};

use crate::ast::{classify_sql, validate_readonly_sql, SqlClassification};
use crate::budget::{format_columnar_result, PiiRedactor};
use crate::error::{GuardError, Result};
use crate::executor::{
    ColumnInfo, DryRunResult, GuardedQueryResult, IndexInfo, TableSchema, TableSummary,
};
use crate::explain::{ExplainVerdict, SeqScanFinding};
use crate::firewall::validate_firewall_sql;
use crate::policy::{GuardConfig, SqlDialectKind};
use crate::telemetry::append_sqlcommenter;

/// Evaluate MySQL `EXPLAIN FORMAT=JSON` output against [`GuardConfig`] cost and full-table-scan
/// (`access_type == "ALL"`) thresholds.
pub fn evaluate_mysql_explain_json(
    explain_json: &str,
    config: &GuardConfig,
) -> Result<ExplainVerdict> {
    let parsed: Value = serde_json::from_str(explain_json)
        .map_err(|e| GuardError::SqlParse(format!("invalid MySQL EXPLAIN JSON: {e}")))?;

    let query_block = parsed.get("query_block").unwrap_or(&parsed);
    let total_cost = query_block
        .pointer("/cost_info/query_cost")
        .and_then(|v| {
            v.as_f64()
                .or_else(|| v.as_str().and_then(|s| s.parse::<f64>().ok()))
        })
        .unwrap_or(0.0);

    let mut max_rows = 0u64;
    let mut seq_scans = Vec::new();
    let mut indexes_used = Vec::new();

    walk_mysql_plan(
        query_block,
        &mut max_rows,
        &mut seq_scans,
        &mut indexes_used,
    );

    let mut rejection_reasons = Vec::new();
    let mut hints = Vec::new();

    if total_cost > config.max_estimated_cost {
        rejection_reasons.push(format!(
            "MySQL query_cost ({total_cost:.1}) exceeds budget ({:.1})",
            config.max_estimated_cost
        ));
        hints.push("Add selective indexed WHERE predicates or LIMIT.".to_string());
    }
    if max_rows > config.max_estimated_rows {
        rejection_reasons.push(format!(
            "MySQL estimated rows ({max_rows}) exceeds budget ({})",
            config.max_estimated_rows
        ));
        hints.push("Narrow the query with an indexed key or date range.".to_string());
    }
    if let Some(seq_limit) = config.block_large_seq_scan_rows {
        for scan in &seq_scans {
            if scan.estimated_rows >= seq_limit {
                rejection_reasons.push(format!(
                    "MySQL full-table scan (access_type=ALL) on '{}' (~{} rows >= {})",
                    scan.relation, scan.estimated_rows, seq_limit
                ));
                hints.push(format!(
                    "Check indexes on '{}' with describe_table to avoid access_type=ALL.",
                    scan.relation
                ));
            }
        }
    }

    let allowed = rejection_reasons.is_empty();
    Ok(ExplainVerdict {
        allowed,
        root_node_type: "mysql_query_block".to_string(),
        total_cost,
        max_estimated_rows: max_rows,
        seq_scans,
        indexes_used,
        rejection_reason: (!allowed).then(|| rejection_reasons.join("; ")),
        optimization_hints: hints,
    })
}

fn walk_mysql_plan(
    val: &Value,
    max_rows: &mut u64,
    seq_scans: &mut Vec<SeqScanFinding>,
    indexes_used: &mut Vec<String>,
) {
    match val {
        Value::Object(map) => {
            if let Some(table_name) = map.get("table_name").and_then(Value::as_str) {
                let rows = map
                    .get("rows_examined_per_scan")
                    .or_else(|| map.get("rows_produced_per_join"))
                    .and_then(|v| v.as_u64().or_else(|| v.as_f64().map(|f| f.max(0.0) as u64)))
                    .unwrap_or(0);
                if rows > *max_rows {
                    *max_rows = rows;
                }
                if let Some(key) = map.get("key").and_then(Value::as_str) {
                    if !indexes_used.iter().any(|k| k == key) {
                        indexes_used.push(key.to_string());
                    }
                }
                if map.get("access_type").and_then(Value::as_str) == Some("ALL") {
                    let read_cost = map
                        .get("cost_info")
                        .and_then(|c| c.get("read_cost"))
                        .and_then(|v| {
                            v.as_f64()
                                .or_else(|| v.as_str().and_then(|s| s.parse::<f64>().ok()))
                        })
                        .unwrap_or(0.0);
                    seq_scans.push(SeqScanFinding {
                        relation: table_name.to_string(),
                        estimated_rows: rows,
                        total_cost: read_cost,
                        filter: map
                            .get("attached_condition")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                    });
                }
            }
            for child in map.values() {
                walk_mysql_plan(child, max_rows, seq_scans, indexes_used);
            }
        }
        Value::Array(items) => {
            for item in items {
                walk_mysql_plan(item, max_rows, seq_scans, indexes_used);
            }
        }
        _ => {}
    }
}

/// Agent-safe executor for Cloud SQL for MySQL (8.0 / 8.4) over mTLS 1.3 + IAM.
#[derive(Clone, Debug)]
pub struct SafeMySqlExecutor {
    dialer: Dialer,
    instance: String,
    replica_router: Option<ReplicaRouter>,
    user: String,
    password: Option<String>,
    database: String,
    iam_auth: bool,
    ip_type: Option<IpType>,
    config: GuardConfig,
    redactor: PiiRedactor,
}

impl SafeMySqlExecutor {
    /// Create a new [`SafeMySqlExecutor`] with MySQL AST dialect & default guardrails.
    pub fn new(
        dialer: Dialer,
        instance: impl Into<String>,
        user: impl Into<String>,
        database: impl Into<String>,
    ) -> Self {
        let cfg = GuardConfig {
            dialect: SqlDialectKind::Mysql,
            ..Default::default()
        };
        Self {
            dialer,
            instance: instance.into(),
            replica_router: None,
            user: user.into(),
            password: None,
            database: database.into(),
            iam_auth: true,
            ip_type: None,
            config: cfg,
            redactor: PiiRedactor::new(),
        }
    }

    /// Set a database password (disables IAM auth unless explicitly overridden).
    pub fn with_password(mut self, password: impl Into<String>) -> Self {
        self.password = Some(password.into());
        self
    }

    /// Enable or disable IAM database authentication.
    pub fn with_iam_auth(mut self, enabled: bool) -> Self {
        self.iam_auth = enabled;
        self
    }

    /// Override IP type (`Public`, `Private`, `Psc`).
    pub fn with_ip_type(mut self, ip_type: IpType) -> Self {
        self.ip_type = Some(ip_type);
        self
    }

    /// Route read-only queries through a [`ReplicaRouter`].
    pub fn with_replica_router(mut self, router: ReplicaRouter) -> Self {
        self.replica_router = Some(router);
        self
    }

    /// Customize [`GuardConfig`] (enforces `SqlDialectKind::Mysql`).
    pub fn with_guard_config(mut self, mut config: GuardConfig) -> Self {
        config.dialect = SqlDialectKind::Mysql;
        self.config = config;
        self
    }

    /// Access active [`GuardConfig`].
    pub fn guard_config(&self) -> &GuardConfig {
        &self.config
    }

    /// Access underlying [`Dialer`].
    pub fn dialer(&self) -> &Dialer {
        &self.dialer
    }

    /// Target instance name.
    pub fn instance(&self) -> &str {
        &self.instance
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

    async fn open_pool(&self, use_replica: bool) -> Result<CloudSqlMySqlPool> {
        let target = if use_replica {
            match &self.replica_router {
                Some(router) => router.select_read_target().await?,
                None => self.instance.clone(),
            }
        } else {
            self.instance.clone()
        };

        let mut builder = CloudSqlMySqlPool::builder(self.dialer.clone(), target)
            .iam_auth(self.iam_auth)
            .username(&self.user)
            .database(&self.database)
            .cloud_run_defaults();

        if let Some(pw) = &self.password {
            builder = builder.password(pw);
        }
        if let Some(ip) = self.ip_type {
            builder = builder.ip_type(ip);
        }

        builder
            .connect()
            .await
            .map_err(|e| GuardError::Mysql(e.to_string()))
    }

    /// Run MySQL `EXPLAIN FORMAT=JSON` on a validated read-only SQL statement.
    pub async fn explain_query(&self, sql: &str) -> Result<ExplainVerdict> {
        validate_readonly_sql(sql, SqlDialectKind::Mysql)?;
        validate_firewall_sql(sql, SqlDialectKind::Mysql, &self.config.firewall)?;
        let pool = self.open_pool(true).await?;
        let mut conn = pool
            .acquire()
            .await
            .map_err(|e| GuardError::Mysql(e.to_string()))?;

        let init = self.config.session_policy.mysql_init_sql();
        let _ = conn.execute(init.as_str()).await;

        let clean = sql.trim().trim_end_matches(';');
        let explain_sql = self.tag_sql(
            &format!("EXPLAIN FORMAT=JSON {clean}"),
            Some("explain_query"),
        );
        let row = sqlx::query(&explain_sql)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| GuardError::Mysql(e.to_string()))?;
        let json_str: String = row
            .try_get(0)
            .map_err(|e| GuardError::Mysql(e.to_string()))?;
        drop(conn);
        pool.close().await;

        evaluate_mysql_explain_json(&json_str, &self.config)
    }

    /// Execute a strictly validated read-only MySQL query with session read-only lock, EXPLAIN
    /// cost gate, SQLCommenter attribution, PII redaction, and token-budgeted columnar output.
    pub async fn query_readonly(&self, sql: &str) -> Result<GuardedQueryResult> {
        let classification = validate_readonly_sql(sql, SqlDialectKind::Mysql)?;
        validate_firewall_sql(sql, SqlDialectKind::Mysql, &self.config.firewall)?;
        let pool = self.open_pool(true).await?;
        let mut conn = pool
            .acquire()
            .await
            .map_err(|e| GuardError::Mysql(e.to_string()))?;

        let init = self.config.session_policy.mysql_init_sql();
        conn.execute(init.as_str())
            .await
            .map_err(|e| GuardError::Mysql(e.to_string()))?;

        let explain_verdict =
            if self.config.enable_explain_gate && classification == SqlClassification::ReadOnly {
                let clean = sql.trim().trim_end_matches(';');
                let explain_sql = self.tag_sql(
                    &format!("EXPLAIN FORMAT=JSON {clean}"),
                    Some("explain_query"),
                );
                let row = sqlx::query(&explain_sql)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(|e| GuardError::Mysql(e.to_string()))?;
                let json_str: String = row
                    .try_get(0)
                    .map_err(|e| GuardError::Mysql(e.to_string()))?;
                let verdict = evaluate_mysql_explain_json(&json_str, &self.config)?;
                if !verdict.allowed {
                    drop(conn);
                    pool.close().await;
                    return Err(GuardError::CostBudgetExceeded {
                        verdict: Box::new(verdict),
                    });
                }
                Some(verdict)
            } else {
                None
            };

        let tagged = self.tag_sql(sql, Some("query_readonly"));
        let rows = sqlx::query(&tagged)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| GuardError::Mysql(e.to_string()))?;

        let mut columns = Vec::new();
        let mut raw_rows = Vec::with_capacity(rows.len());
        for row in &rows {
            if columns.is_empty() {
                columns = row.columns().iter().map(|c| c.name().to_string()).collect();
            }
            let mut vals = Vec::with_capacity(columns.len());
            for idx in 0..columns.len() {
                let cell = if let Ok(v) = row.try_get::<Option<String>, _>(idx) {
                    v.map(Value::String).unwrap_or(Value::Null)
                } else if let Ok(v) = row.try_get::<Option<i64>, _>(idx) {
                    v.map(Value::from).unwrap_or(Value::Null)
                } else if let Ok(v) = row.try_get::<Option<f64>, _>(idx) {
                    v.map(Value::from).unwrap_or(Value::Null)
                } else if let Ok(v) = row.try_get::<Option<bool>, _>(idx) {
                    v.map(Value::Bool).unwrap_or(Value::Null)
                } else {
                    Value::String("<binary>".to_string())
                };
                vals.push(cell);
            }
            raw_rows.push(vals);
        }

        drop(conn);
        pool.close().await;

        let data = format_columnar_result(columns, raw_rows, &self.config, &self.redactor);
        Ok(GuardedQueryResult {
            explain: explain_verdict,
            data,
            executed_sql: tagged,
        })
    }

    /// Progressive MySQL schema discovery: list tables with approximate row counts and sizes.
    pub async fn list_tables(&self, schema: Option<&str>) -> Result<Vec<TableSummary>> {
        let pool = self.open_pool(true).await?;
        let target_schema = schema.unwrap_or(&self.database).replace('\'', "''");
        let sql = self.tag_sql(
            &format!(
                "SELECT TABLE_SCHEMA, TABLE_NAME, COALESCE(TABLE_ROWS, 0), \
                 CONCAT(ROUND(COALESCE(DATA_LENGTH + INDEX_LENGTH, 0) / 1024, 1), ' KB') \
                 FROM information_schema.tables \
                 WHERE TABLE_SCHEMA = '{target_schema}' \
                 ORDER BY TABLE_NAME LIMIT 200"
            ),
            Some("list_tables"),
        );

        let rows = sqlx::query(&sql)
            .fetch_all(&*pool)
            .await
            .map_err(|e| GuardError::Mysql(e.to_string()))?;

        let tables = rows
            .into_iter()
            .map(|r| TableSummary {
                schema: r.try_get::<String, _>(0).unwrap_or_default(),
                table: r.try_get::<String, _>(1).unwrap_or_default(),
                estimated_rows: r.try_get::<i64, _>(2).unwrap_or(0),
                total_size: r
                    .try_get::<String, _>(3)
                    .unwrap_or_else(|_| "0 KB".to_string()),
            })
            .collect();

        pool.close().await;
        Ok(tables)
    }

    /// Progressive MySQL schema discovery: describe columns and indexes for a single table.
    pub async fn describe_table(&self, schema: Option<&str>, table: &str) -> Result<TableSchema> {
        let pool = self.open_pool(true).await?;
        let s_name = schema.unwrap_or(&self.database);
        let s_esc = s_name.replace('\'', "''");
        let t_esc = table.replace('\'', "''");

        let cols_sql = self.tag_sql(
            &format!(
                "SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, COLUMN_DEFAULT \
                 FROM information_schema.columns \
                 WHERE TABLE_SCHEMA = '{s_esc}' AND TABLE_NAME = '{t_esc}' \
                 ORDER BY ORDINAL_POSITION"
            ),
            Some("describe_table"),
        );
        let col_rows = sqlx::query(&cols_sql)
            .fetch_all(&*pool)
            .await
            .map_err(|e| GuardError::Mysql(e.to_string()))?;

        let columns = col_rows
            .into_iter()
            .map(|r| ColumnInfo {
                name: r.try_get::<String, _>(0).unwrap_or_default(),
                data_type: r.try_get::<String, _>(1).unwrap_or_default(),
                nullable: r
                    .try_get::<String, _>(2)
                    .map(|v| v.eq_ignore_ascii_case("YES"))
                    .unwrap_or(true),
                default_expr: r.try_get::<Option<String>, _>(3).ok().flatten(),
            })
            .collect();

        let idx_sql = self.tag_sql(
            &format!(
                "SELECT INDEX_NAME, GROUP_CONCAT(COLUMN_NAME ORDER BY SEQ_IN_INDEX) \
                 FROM information_schema.statistics \
                 WHERE TABLE_SCHEMA = '{s_esc}' AND TABLE_NAME = '{t_esc}' \
                 GROUP BY INDEX_NAME ORDER BY INDEX_NAME"
            ),
            Some("describe_table"),
        );
        let idx_rows = sqlx::query(&idx_sql)
            .fetch_all(&*pool)
            .await
            .map_err(|e| GuardError::Mysql(e.to_string()))?;

        let indexes = idx_rows
            .into_iter()
            .map(|r| IndexInfo {
                name: r.try_get::<String, _>(0).unwrap_or_default(),
                definition: r.try_get::<String, _>(1).unwrap_or_default(),
            })
            .collect();

        pool.close().await;
        Ok(TableSchema {
            schema: s_name.to_string(),
            table: table.to_string(),
            columns,
            indexes,
        })
    }

    /// Validate MySQL DML inside a rolled-back transaction (`START TRANSACTION; ...; ROLLBACK;`).
    /// Note: MySQL implicitly commits DDL (`ALTER TABLE`, `CREATE TABLE`), so DDL is explicitly
    /// rejected in MySQL dry-runs to guarantee zero persistent side effects!
    pub async fn dry_run_sql(&self, sql: &str) -> Result<DryRunResult> {
        if !self.config.allow_dry_run {
            return Err(GuardError::DryRunDisabled);
        }
        let classification = classify_sql(sql, SqlDialectKind::Mysql)?;
        if classification == SqlClassification::Ddl {
            return Ok(DryRunResult {
                valid: false,
                classification,
                rows_affected: None,
                rolled_back: true,
                error: Some(
                    "MySQL implicitly commits DDL statements; dry_run_sql blocks DDL on MySQL to guarantee zero side effects"
                        .to_string(),
                ),
            });
        }

        let pool = self.open_pool(false).await?;
        let mut conn = pool
            .acquire()
            .await
            .map_err(|e| GuardError::Mysql(e.to_string()))?;

        conn.execute("START TRANSACTION")
            .await
            .map_err(|e| GuardError::Mysql(e.to_string()))?;

        let tagged = self.tag_sql(sql, Some("dry_run_migration"));
        let exec_res = conn.execute(tagged.as_str()).await;
        let _ = conn.execute("ROLLBACK").await;

        drop(conn);
        pool.close().await;

        match exec_res {
            Ok(done) => Ok(DryRunResult {
                valid: true,
                classification,
                rows_affected: Some(done.rows_affected()),
                rolled_back: true,
                error: None,
            }),
            Err(err) => Ok(DryRunResult {
                valid: false,
                classification,
                rows_affected: None,
                rolled_back: true,
                error: Some(err.to_string()),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_mysql_explain_json_and_blocks_large_full_scan() {
        let cfg = GuardConfig::default();

        let good = r#"{
            "query_block": {
                "cost_info": { "query_cost": "12.50" },
                "table": {
                    "table_name": "orders",
                    "access_type": "ref",
                    "key": "idx_customer_id",
                    "rows_examined_per_scan": 15
                }
            }
        }"#;
        let ok = evaluate_mysql_explain_json(good, &cfg).unwrap();
        assert!(ok.allowed);
        assert_eq!(ok.indexes_used, vec!["idx_customer_id"]);

        let bad = r#"{
            "query_block": {
                "cost_info": { "query_cost": "250000.00" },
                "table": {
                    "table_name": "audit_logs",
                    "access_type": "ALL",
                    "rows_examined_per_scan": 900000
                }
            }
        }"#;
        let blocked = evaluate_mysql_explain_json(bad, &cfg).unwrap();
        assert!(!blocked.allowed);
        assert_eq!(blocked.seq_scans.len(), 1);
        assert_eq!(blocked.seq_scans[0].relation, "audit_logs");
    }
}
