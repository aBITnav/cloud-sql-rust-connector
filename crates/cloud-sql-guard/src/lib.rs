//! Agent-safe SQL execution guardrails for Google Cloud SQL.
//!
//! `cloud-sql-guard` implements defense-in-depth below the LLM prompt layer so AI coding agents,
//! MCP servers, and autonomous runtime agents can safely inspect schemas, analyze query plans,
//! run read-only analytics, and dry-run migrations against Google Cloud SQL:
//!
//! - **Irreversible Engine Lock:** Injects Cloud SQL's `-c cloudsql_session_read_only=locked`
//!   startup option (`SQLSTATE 25006`) plus `statement_timeout` and `lock_timeout`.
//! - **Local AST Gate (`sqlparser`):** Blocks mutations, DDL, `SET` escapes, multi-statement
//!   smuggling, and write-capable CTEs (`WITH d AS (DELETE ...) SELECT ...`) before touching the
//!   network.
//! - **Pre-Flight `EXPLAIN (FORMAT JSON)` Cost Gate:** Rejects runaway queries and large
//!   sequential scans while returning structured optimization hints to the agent.
//! - **Token-Budgeted Columnar Output & PII Redaction:** Enforces `max_rows`, `max_cell_chars`,
//!   and `max_output_tokens`, while masking sensitive columns and inline emails/SSNs/JWTs.
//! - **W3C `sqlcommenter` Attribution:** Tags every query with `agent`, `model`, `tool`, and
//!   `traceparent` for Google Cloud SQL Query Insights.
//! - **Transactional Dry-Run:** Opt-in `BEGIN ... ROLLBACK` validation for DDL/DML migrations.

pub mod ast;
pub mod budget;
pub mod error;
pub mod executor;
pub mod explain;
pub mod firewall;
pub mod insights;
pub mod migration_lint;
#[cfg(feature = "mysql")]
pub mod mysql_executor;
pub mod policy;
pub mod schema_diff;
pub mod telemetry;

pub use ast::{classify_sql, validate_readonly_sql, SqlClassification};
pub use budget::{format_columnar_result, ColumnarResult, PiiRedactor};
pub use error::{GuardError, Result};
pub use executor::{
    ColumnInfo, DryRunResult, GuardedQueryResult, IndexInfo, SafePgExecutor, TableSchema,
    TableSummary,
};
pub use explain::{evaluate_explain_json, ExplainVerdict, SeqScanFinding};
pub use firewall::{
    validate_firewall_sql, AgentQuotaTracker, AuditDecision, AuditEvent, AuditSink, FirewallPolicy,
    InMemoryAuditSink, InjectionFinding, JsonlFileAuditSink, PromptInjectionScanner, TableRef,
};
pub use insights::{
    analyze_insights, format_insights_human, ActivitySummary, BloatFinding, IndexStatRow,
    InsightRecommendation, InsightsConfig, InsightsReport, MissingIndexCandidate, SlowQueryDigest,
    TableStatRow, UnusedIndexFinding,
};
pub use migration_lint::{
    format_lint_report_human, lint_migration_sql, LintFinding, LintSeverity, MigrationLintOptions,
    MigrationLintReport,
};
#[cfg(feature = "mysql")]
pub use mysql_executor::{evaluate_mysql_explain_json, SafeMySqlExecutor};
pub use policy::{GuardConfig, SessionPolicy, SqlDialectKind};
pub use schema_diff::{
    diff_schemas, format_schema_diff_human, ColumnChange, SchemaDiffReport, SchemaSnapshot,
    TableDiff,
};
pub use telemetry::{append_sqlcommenter, AgentContext};
