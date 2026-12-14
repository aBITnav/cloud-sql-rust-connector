use thiserror::Error;

use crate::explain::ExplainVerdict;

/// Result type for `cloud-sql-guard` operations.
pub type Result<T> = std::result::Result<T, GuardError>;

/// Errors enforced by `cloud-sql-guard` to protect Cloud SQL instances from unsafe or
/// runaway AI agent queries.
#[derive(Debug, Error)]
pub enum GuardError {
    /// Query was empty or whitespace-only.
    #[error("SQL statement is empty")]
    EmptySql,

    /// Multiple semicolon-delimited statements were supplied in a single read-only call.
    #[error("multi-statement SQL is blocked in guarded read-only mode ({count} statements found)")]
    MultiStatementBlocked {
        /// Number of parsed statements.
        count: usize,
    },

    /// SQL failed syntax parsing under the configured dialect.
    #[error("SQL parse error: {0}")]
    SqlParse(String),

    /// Statement is not permitted under the active read-only policy (e.g., DML, DDL, `SET`, or
    /// write-capable CTE).
    #[error("statement blocked by read-only guard ({statement_kind}): {reason}")]
    ReadOnlyViolation {
        /// Classified statement kind.
        statement_kind: String,
        /// Explanation of why the statement was rejected.
        reason: String,
    },

    /// Pre-flight `EXPLAIN (FORMAT JSON)` rejected the query because estimated cost, rows, or
    /// large sequential scan exceeded configured budgets.
    #[error("query blocked by pre-flight EXPLAIN cost gate: {}", verdict.rejection_reason.as_deref().unwrap_or("budget exceeded"))]
    CostBudgetExceeded {
        /// Structured EXPLAIN plan verdict containing cost, scan details, and optimization hints.
        verdict: Box<ExplainVerdict>,
    },

    /// Statement violated declarative table/schema allowlist or denylist policy.
    #[error("query blocked by AI firewall policy ({rule}): {detail}")]
    PolicyViolation {
        /// Stable policy rule identifier (e.g., `TABLE_DENIED`, `TABLE_NOT_ALLOWED`).
        rule: String,
        /// Actionable explanation of the blocked table/schema.
        detail: String,
    },

    /// Statement violated mandatory tenant isolation (`WHERE <tenant_col> = '<tenant_val>'`).
    #[error("query blocked by tenant isolation guard ({column}): {detail}")]
    TenantScopeViolation {
        /// Required tenant column name.
        column: String,
        /// Explanation of why the query failed tenant scoping.
        detail: String,
    },

    /// Agent exceeded its configured per-minute query or row exfiltration quota.
    #[error("agent '{agent}' exceeded {limit_kind} quota ({limit}/min); retry after ~{retry_after_secs}s")]
    QuotaExceeded {
        /// Agent identifier (`AgentContext::agent` or `"default"`).
        agent: String,
        /// Quota dimension (`queries_per_minute` or `rows_per_minute`).
        limit_kind: String,
        /// Configured maximum per 60-second window.
        limit: usize,
        /// Approximate seconds until quota capacity frees up.
        retry_after_secs: u64,
    },

    /// Transactional dry-run (`dry_run_sql`) was invoked while disabled in [`crate::GuardConfig`].
    #[error("transactional dry-run is disabled; enable GuardConfig::allow_dry_run to permit BEGIN...ROLLBACK validation")]
    DryRunDisabled,

    /// Underlying Cloud SQL connector error.
    #[error("Cloud SQL connector error: {0}")]
    Connector(#[from] cloud_sql_connector::Error),

    /// Underlying `cloud-sql-tokio-postgres` error.
    #[error("PostgreSQL connection error: {0}")]
    PgConnect(#[from] cloud_sql_tokio_postgres::Error),

    /// PostgreSQL query execution error.
    #[error("PostgreSQL execution error: {0}")]
    Postgres(#[from] tokio_postgres::Error),

    /// MySQL / SQLx execution error.
    #[cfg(feature = "mysql")]
    #[error("MySQL execution error: {0}")]
    Mysql(String),
}
