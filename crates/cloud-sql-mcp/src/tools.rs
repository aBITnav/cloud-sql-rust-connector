//! Framework-agnostic Rust agent tool registry for Google Cloud SQL (PostgreSQL & MySQL).
//!
//! [`CloudSqlToolbox`] powers [`crate::McpServer`] and can also be embedded directly inside
//! Rust AI agent loops (`rig-core`, `adk-rust`, or custom Tokio agents) with zero subprocess
//! overhead.

use std::sync::Arc;

use cloud_sql_connector::{DiagOptions, Dialer};
use cloud_sql_guard::{
    lint_migration_sql, GuardError, GuardedQueryResult, InsightsConfig, MigrationLintOptions,
    SafeMySqlExecutor, SafePgExecutor, SqlDialectKind,
};
use serde_json::{json, Value};

use crate::protocol::{McpCallResult, McpToolDefinition};

#[derive(Debug)]
enum GuardedBackend {
    Postgres(SafePgExecutor),
    Mysql(SafeMySqlExecutor),
}

impl GuardedBackend {
    fn instance(&self) -> &str {
        match self {
            GuardedBackend::Postgres(e) => e.instance(),
            GuardedBackend::Mysql(e) => e.instance(),
        }
    }

    fn allow_dry_run(&self) -> bool {
        match self {
            GuardedBackend::Postgres(e) => e.guard_config().allow_dry_run,
            GuardedBackend::Mysql(e) => e.guard_config().allow_dry_run,
        }
    }
}

/// Embeddable, guardrailed Cloud SQL agent toolbox exposing progressive schema discovery,
/// pre-flight `EXPLAIN` cost analysis, engine-locked read-only SQL execution, diagnostics,
/// instance discovery, and optional transactional dry-run validation.
#[derive(Clone, Debug)]
pub struct CloudSqlToolbox {
    dialer: Dialer,
    backend: Option<Arc<GuardedBackend>>,
}

impl CloudSqlToolbox {
    /// Create a toolbox bound to a target PostgreSQL [`SafePgExecutor`].
    pub fn with_executor(executor: SafePgExecutor) -> Self {
        let dialer = executor.dialer().clone();
        Self {
            dialer,
            backend: Some(Arc::new(GuardedBackend::Postgres(executor))),
        }
    }

    /// Create a toolbox bound to a target MySQL [`SafeMySqlExecutor`].
    pub fn with_mysql_executor(executor: SafeMySqlExecutor) -> Self {
        let dialer = executor.dialer().clone();
        Self {
            dialer,
            backend: Some(Arc::new(GuardedBackend::Mysql(executor))),
        }
    }

    /// Create an Admin-API-only toolbox (`list_instances` and `diagnose_connection`) without
    /// configuring a default database connection.
    pub fn dialer_only(dialer: Dialer) -> Self {
        Self {
            dialer,
            backend: None,
        }
    }

    /// Execute a guarded read-only SQL query directly (used by the Stateless HTTP Data API).
    pub async fn execute_readonly_sql(
        &self,
        sql: &str,
    ) -> std::result::Result<GuardedQueryResult, GuardError> {
        let Some(backend) = &self.backend else {
            return Err(GuardError::SqlParse(
                "no database instance configured on toolbox".to_string(),
            ));
        };
        match backend.as_ref() {
            GuardedBackend::Postgres(e) => e.query_readonly(sql).await,
            GuardedBackend::Mysql(e) => e.query_readonly(sql).await,
        }
    }

    /// Return JSON Schema definitions for all enabled tools.
    pub fn tool_definitions(&self) -> Vec<McpToolDefinition> {
        let mut tools = vec![
            McpToolDefinition {
                name: "list_instances".to_string(),
                description: "List Google Cloud SQL instances in a GCP project with region, version, IP types, state, and backup/PITR status.".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "project": {
                            "type": "string",
                            "description": "GCP project ID to list Cloud SQL instances from."
                        }
                    },
                    "required": ["project"]
                }),
            },
            McpToolDefinition {
                name: "diagnose_connection".to_string(),
                description: "Run structured Cloud SQL connectivity diagnostics (ADC auth, connectSettings, IAM DB flag, backup/PITR readiness, and mTLS 1.3 handshake) returning machine-readable CSQL_* checks and remediation commands.".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "instance": {
                            "type": "string",
                            "description": "Cloud SQL instance connection name (project:region:instance) or DNS TXT alias. Defaults to the configured instance if omitted."
                        },
                        "iam_auth": {
                            "type": "boolean",
                            "description": "Check IAM database authentication and flag status."
                        },
                        "check_backup": {
                            "type": "boolean",
                            "description": "Verify automated backups and PITR readiness (default: true)."
                        }
                    }
                }),
            },
        ];

        if let Some(backend) = &self.backend {
            tools.extend([
                McpToolDefinition {
                    name: "list_tables".to_string(),
                    description: "Progressive schema discovery: list tables with approximate row counts and sizes without dumping full DDL (prevents context token bloat).".to_string(),
                    input_schema: json!({
                        "type": "object",
                        "properties": {
                            "schema": {
                                "type": "string",
                                "description": "Optional schema/database name (e.g., 'public' for Postgres). Omit for default."
                            }
                        }
                    }),
                },
                McpToolDefinition {
                    name: "describe_table".to_string(),
                    description: "Inspect columns, data types, nullability, defaults, and indexes for a single database table.".to_string(),
                    input_schema: json!({
                        "type": "object",
                        "properties": {
                            "schema": {
                                "type": "string",
                                "description": "Schema/database name (defaults to 'public' for Postgres or connected database for MySQL)."
                            },
                            "table": {
                                "type": "string",
                                "description": "Exact table name to describe."
                            }
                        },
                        "required": ["table"]
                    }),
                },
                McpToolDefinition {
                    name: "explain_query".to_string(),
                    description: "Run EXPLAIN (FORMAT JSON) on a read-only SELECT query to check estimated cost, row count, full-table scans, and optimization hints before executing.".to_string(),
                    input_schema: json!({
                        "type": "object",
                        "properties": {
                            "sql": {
                                "type": "string",
                                "description": "Single read-only SELECT/WITH SQL query to analyze."
                            }
                        },
                        "required": ["sql"]
                    }),
                },
                McpToolDefinition {
                    name: "query_readonly".to_string(),
                    description: "Execute a single read-only SQL query over mTLS 1.3 inside an engine-locked read-only session with EXPLAIN cost gating, AI firewall policy, PII redaction, prompt-injection defense, SQLCommenter attribution, and token-budgeted columnar output.".to_string(),
                    input_schema: json!({
                        "type": "object",
                        "properties": {
                            "sql": {
                                "type": "string",
                                "description": "Single read-only SELECT or WITH ... SELECT query."
                            }
                        },
                        "required": ["sql"]
                    }),
                },
                McpToolDefinition {
                    name: "lint_migration".to_string(),
                    description: "Lint DDL/DML migration SQL for zero-downtime production lock hazards (CREATE INDEX without CONCURRENTLY, ALTER COLUMN TYPE rewrite, ADD CONSTRAINT without NOT VALID, missing lock_timeout, destructive drops) enriched with live Cloud SQL table row counts.".to_string(),
                    input_schema: json!({
                        "type": "object",
                        "properties": {
                            "sql": {
                                "type": "string",
                                "description": "Migration SQL script to lint."
                            },
                            "fail_on_warning": {
                                "type": "boolean",
                                "description": "Treat warnings as blocking failures (default: false)."
                            }
                        },
                        "required": ["sql"]
                    }),
                },
                McpToolDefinition {
                    name: "diagnose_performance".to_string(),
                    description: "PlanetScale-style Query Insights & Index Advisor: safely inspect pg_stat_statements, sequential-scan missing-index candidates, unused indexes, dead-tuple bloat, and lock contention inside a locked read-only session.".to_string(),
                    input_schema: json!({
                        "type": "object",
                        "properties": {
                            "top_queries": {
                                "type": "integer",
                                "description": "Maximum slow query digests to return (default: 10)."
                            },
                            "min_seq_scans": {
                                "type": "integer",
                                "description": "Minimum sequential scans before flagging a missing-index candidate (default: 50)."
                            },
                            "min_live_rows": {
                                "type": "integer",
                                "description": "Minimum live rows before flagging table scans or bloat (default: 1000)."
                            }
                        }
                    }),
                },
            ]);

            if backend.allow_dry_run() {
                tools.push(McpToolDefinition {
                    name: "dry_run_migration".to_string(),
                    description: "Validate SQL inside a transaction that is unconditionally rolled back (BEGIN ... ROLLBACK), leaving zero persistent state changes.".to_string(),
                    input_schema: json!({
                        "type": "object",
                        "properties": {
                            "sql": {
                                "type": "string",
                                "description": "SQL statement(s) to dry-run inside a rolled-back transaction."
                            }
                        },
                        "required": ["sql"]
                    }),
                });
            }
        }

        tools
    }

    /// Dispatch a tool invocation by name with JSON arguments.
    pub async fn call_tool(&self, name: &str, args: &Value) -> McpCallResult {
        match name {
            "list_instances" => self.handle_list_instances(args).await,
            "diagnose_connection" => self.handle_diagnose(args).await,
            "list_tables" => self.handle_list_tables(args).await,
            "describe_table" => self.handle_describe_table(args).await,
            "explain_query" => self.handle_explain_query(args).await,
            "query_readonly" => self.handle_query_readonly(args).await,
            "lint_migration" => self.handle_lint_migration(args).await,
            "diagnose_performance" => self.handle_diagnose_performance(args).await,
            "dry_run_migration" => self.handle_dry_run(args).await,
            other => McpCallResult::json_err(&json!({
                "error": format!("unknown tool '{other}'"),
                "available_tools": self.tool_definitions().into_iter().map(|t| t.name).collect::<Vec<_>>()
            })),
        }
    }

    async fn handle_list_instances(&self, args: &Value) -> McpCallResult {
        let Some(project) = args.get("project").and_then(Value::as_str) else {
            return McpCallResult::json_err(
                &json!({ "error": "missing required argument 'project'" }),
            );
        };
        match self.dialer.list_instances(project).await {
            Ok(instances) => {
                let compact: Vec<Value> = instances
                    .into_iter()
                    .map(|inst| {
                        let backup_cfg = inst
                            .settings
                            .as_ref()
                            .and_then(|s| s.backup_configuration.as_ref());
                        json!({
                            "connection_name": inst.canonical_connection_name(),
                            "region": inst.region,
                            "database_version": inst.database_version,
                            "state": inst.state,
                            "ip_types": inst.ip_addresses.iter().map(|i| &i.ip_type).collect::<Vec<_>>(),
                            "replicas": inst.replica_names,
                            "backups_enabled": backup_cfg.map(|b| b.enabled).unwrap_or(false),
                            "pitr_enabled": backup_cfg.map(|b| b.point_in_time_recovery_enabled || b.binary_log_enabled).unwrap_or(false),
                        })
                    })
                    .collect();
                McpCallResult::json_ok(&json!({ "project": project, "instances": compact }))
            }
            Err(err) => McpCallResult::json_err(&err.to_structured()),
        }
    }

    async fn handle_diagnose(&self, args: &Value) -> McpCallResult {
        let instance = args
            .get("instance")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| self.backend.as_ref().map(|b| b.instance().to_string()));

        let Some(instance) = instance else {
            return McpCallResult::json_err(
                &json!({ "error": "missing 'instance' argument and no default instance configured" }),
            );
        };

        let opts = DiagOptions {
            iam_auth: args.get("iam_auth").and_then(Value::as_bool),
            check_backup: args
                .get("check_backup")
                .and_then(Value::as_bool)
                .unwrap_or(true),
            ..Default::default()
        };

        let report = self.dialer.diagnose(&instance, &opts).await;
        if report.is_healthy() {
            McpCallResult::json_ok(&report)
        } else {
            McpCallResult::json_err(&report)
        }
    }

    async fn handle_list_tables(&self, args: &Value) -> McpCallResult {
        let Some(backend) = &self.backend else {
            return McpCallResult::json_err(&json!({ "error": "no database instance configured" }));
        };
        let schema = args.get("schema").and_then(Value::as_str);
        let res = match backend.as_ref() {
            GuardedBackend::Postgres(e) => e.list_tables(schema).await,
            GuardedBackend::Mysql(e) => e.list_tables(schema).await,
        };
        match res {
            Ok(tables) => McpCallResult::json_ok(&json!({ "tables": tables })),
            Err(err) => guard_err_to_mcp(err),
        }
    }

    async fn handle_describe_table(&self, args: &Value) -> McpCallResult {
        let Some(backend) = &self.backend else {
            return McpCallResult::json_err(&json!({ "error": "no database instance configured" }));
        };
        let Some(table) = args.get("table").and_then(Value::as_str) else {
            return McpCallResult::json_err(
                &json!({ "error": "missing required argument 'table'" }),
            );
        };
        let schema = args.get("schema").and_then(Value::as_str);
        let res = match backend.as_ref() {
            GuardedBackend::Postgres(e) => {
                e.describe_table(schema.unwrap_or("public"), table).await
            }
            GuardedBackend::Mysql(e) => e.describe_table(schema, table).await,
        };
        match res {
            Ok(desc) => McpCallResult::json_ok(&desc),
            Err(err) => guard_err_to_mcp(err),
        }
    }

    async fn handle_explain_query(&self, args: &Value) -> McpCallResult {
        let Some(backend) = &self.backend else {
            return McpCallResult::json_err(&json!({ "error": "no database instance configured" }));
        };
        let Some(sql) = args.get("sql").and_then(Value::as_str) else {
            return McpCallResult::json_err(&json!({ "error": "missing required argument 'sql'" }));
        };
        let res = match backend.as_ref() {
            GuardedBackend::Postgres(e) => e.explain_query(sql).await,
            GuardedBackend::Mysql(e) => e.explain_query(sql).await,
        };
        match res {
            Ok(verdict) => McpCallResult::json_ok(&verdict),
            Err(err) => guard_err_to_mcp(err),
        }
    }

    async fn handle_query_readonly(&self, args: &Value) -> McpCallResult {
        let Some(backend) = &self.backend else {
            return McpCallResult::json_err(&json!({ "error": "no database instance configured" }));
        };
        let Some(sql) = args.get("sql").and_then(Value::as_str) else {
            return McpCallResult::json_err(&json!({ "error": "missing required argument 'sql'" }));
        };
        let res = match backend.as_ref() {
            GuardedBackend::Postgres(e) => e.query_readonly(sql).await,
            GuardedBackend::Mysql(e) => e.query_readonly(sql).await,
        };
        match res {
            Ok(result) => McpCallResult::json_ok(&result),
            Err(err) => guard_err_to_mcp(err),
        }
    }

    async fn handle_lint_migration(&self, args: &Value) -> McpCallResult {
        let Some(sql) = args.get("sql").and_then(Value::as_str) else {
            return McpCallResult::json_err(&json!({ "error": "missing required argument 'sql'" }));
        };
        let fail_on_warning = args
            .get("fail_on_warning")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let res = match self.backend.as_deref() {
            Some(GuardedBackend::Postgres(e)) => e.lint_migration_live(sql, fail_on_warning).await,
            Some(GuardedBackend::Mysql(_)) => lint_migration_sql(
                sql,
                &MigrationLintOptions {
                    dialect: SqlDialectKind::Mysql,
                    fail_on_warning,
                    ..Default::default()
                },
            ),
            None => lint_migration_sql(
                sql,
                &MigrationLintOptions {
                    fail_on_warning,
                    ..Default::default()
                },
            ),
        };

        match res {
            Ok(report) => {
                if report.passed {
                    McpCallResult::json_ok(&report)
                } else {
                    McpCallResult::json_err(&report)
                }
            }
            Err(err) => guard_err_to_mcp(err),
        }
    }

    async fn handle_diagnose_performance(&self, args: &Value) -> McpCallResult {
        let Some(backend) = &self.backend else {
            return McpCallResult::json_err(&json!({ "error": "no database instance configured" }));
        };
        let mut cfg = InsightsConfig::default();
        if let Some(n) = args.get("top_queries").and_then(Value::as_u64) {
            cfg.top_queries = n as usize;
        }
        if let Some(n) = args.get("min_seq_scans").and_then(Value::as_i64) {
            cfg.min_seq_scans = n;
        }
        if let Some(n) = args.get("min_live_rows").and_then(Value::as_i64) {
            cfg.min_live_rows = n;
        }

        match backend.as_ref() {
            GuardedBackend::Postgres(e) => match e.collect_insights(&cfg).await {
                Ok(report) => McpCallResult::json_ok(&report),
                Err(err) => guard_err_to_mcp(err),
            },
            GuardedBackend::Mysql(_) => McpCallResult::json_err(&json!({
                "error_code": "INSIGHTS_MYSQL_NOT_YET_SUPPORTED",
                "message": "diagnose_performance currently targets PostgreSQL (pg_stat_statements / pg_stat_user_tables / pg_stat_user_indexes)."
            })),
        }
    }

    async fn handle_dry_run(&self, args: &Value) -> McpCallResult {
        let Some(backend) = &self.backend else {
            return McpCallResult::json_err(&json!({ "error": "no database instance configured" }));
        };
        let Some(sql) = args.get("sql").and_then(Value::as_str) else {
            return McpCallResult::json_err(&json!({ "error": "missing required argument 'sql'" }));
        };
        let res = match backend.as_ref() {
            GuardedBackend::Postgres(e) => e.dry_run_sql(sql).await,
            GuardedBackend::Mysql(e) => e.dry_run_sql(sql).await,
        };
        match res {
            Ok(res) => {
                if res.valid {
                    McpCallResult::json_ok(&res)
                } else {
                    McpCallResult::json_err(&res)
                }
            }
            Err(err) => guard_err_to_mcp(err),
        }
    }
}

fn guard_err_to_mcp(err: GuardError) -> McpCallResult {
    match err {
        GuardError::CostBudgetExceeded { verdict } => McpCallResult::json_err(&json!({
            "error_code": "GUARD_COST_BUDGET_EXCEEDED",
            "message": verdict.rejection_reason,
            "explain_verdict": verdict,
        })),
        GuardError::ReadOnlyViolation {
            statement_kind,
            reason,
        } => McpCallResult::json_err(&json!({
            "error_code": "GUARD_READ_ONLY_VIOLATION",
            "statement_kind": statement_kind,
            "message": reason,
        })),
        GuardError::MultiStatementBlocked { count } => McpCallResult::json_err(&json!({
            "error_code": "GUARD_MULTI_STATEMENT_BLOCKED",
            "statement_count": count,
            "message": "Submit one read-only SQL statement per call.",
        })),
        GuardError::PolicyViolation { rule, detail } => McpCallResult::json_err(&json!({
            "error_code": "GUARD_POLICY_VIOLATION",
            "rule": rule,
            "message": detail,
        })),
        GuardError::TenantScopeViolation { column, detail } => McpCallResult::json_err(&json!({
            "error_code": "GUARD_TENANT_SCOPE_VIOLATION",
            "column": column,
            "message": detail,
        })),
        GuardError::QuotaExceeded {
            agent,
            limit_kind,
            limit,
            retry_after_secs,
        } => McpCallResult::json_err(&json!({
            "error_code": "GUARD_QUOTA_EXCEEDED",
            "agent": agent,
            "limit_kind": limit_kind,
            "limit": limit,
            "retry_after_secs": retry_after_secs,
        })),
        GuardError::Connector(conn_err) => McpCallResult::json_err(&conn_err.to_structured()),
        GuardError::PgConnect(cloud_sql_tokio_postgres::Error::Connector(conn_err)) => {
            McpCallResult::json_err(&conn_err.to_structured())
        }
        other => McpCallResult::json_err(&json!({
            "error_code": "GUARD_EXECUTION_ERROR",
            "message": other.to_string(),
        })),
    }
}
