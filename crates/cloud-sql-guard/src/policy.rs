use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::firewall::FirewallPolicy;
use crate::telemetry::AgentContext;

/// Target SQL dialect for AST validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SqlDialectKind {
    /// Cloud SQL for PostgreSQL.
    #[default]
    Postgres,
    /// Cloud SQL for MySQL.
    Mysql,
}

/// Engine-level session policy applied when opening connections to Cloud SQL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionPolicy {
    /// When `true`, injects Cloud SQL's irreversible `-c cloudsql_session_read_only=locked`
    /// PostgreSQL startup option (`SQLSTATE 25006` on any write/DDL/volatile side effect).
    pub read_only_locked: bool,
    /// Per-statement execution timeout (`statement_timeout` on PG / `max_execution_time` on MySQL).
    pub statement_timeout: Duration,
    /// Lock wait timeout (`lock_timeout` on PG).
    pub lock_timeout: Duration,
    /// Idle-in-transaction timeout (`idle_in_transaction_session_timeout` on PG).
    pub idle_in_transaction_timeout: Duration,
}

impl SessionPolicy {
    /// Strict, irreversible engine-locked read-only policy recommended for all AI agents and MCP
    /// tools (15s statement timeout, 3s lock timeout, 30s idle-in-transaction timeout).
    pub fn read_only_locked() -> Self {
        Self {
            read_only_locked: true,
            statement_timeout: Duration::from_secs(15),
            lock_timeout: Duration::from_secs(3),
            idle_in_transaction_timeout: Duration::from_secs(30),
        }
    }

    /// Standard non-locked policy (used for transactional `BEGIN ... ROLLBACK` dry-runs).
    pub fn standard() -> Self {
        Self {
            read_only_locked: false,
            statement_timeout: Duration::from_secs(15),
            lock_timeout: Duration::from_secs(2),
            idle_in_transaction_timeout: Duration::from_secs(15),
        }
    }

    /// Override the statement timeout.
    pub fn with_statement_timeout(mut self, timeout: Duration) -> Self {
        self.statement_timeout = timeout;
        self
    }

    /// Override the lock timeout.
    pub fn with_lock_timeout(mut self, timeout: Duration) -> Self {
        self.lock_timeout = timeout;
        self
    }

    /// Render the PostgreSQL `options` startup parameter string.
    pub fn postgres_startup_options(&self) -> String {
        let mut parts = Vec::new();
        if self.read_only_locked {
            parts.push("-c cloudsql_session_read_only=locked".to_string());
        }
        parts.push(format!(
            "-c statement_timeout={}",
            self.statement_timeout.as_millis()
        ));
        parts.push(format!("-c lock_timeout={}", self.lock_timeout.as_millis()));
        parts.push(format!(
            "-c idle_in_transaction_session_timeout={}",
            self.idle_in_transaction_timeout.as_millis()
        ));
        parts.join(" ")
    }

    /// Render the MySQL session initialization SQL statement.
    pub fn mysql_init_sql(&self) -> String {
        let mut stmts = Vec::new();
        if self.read_only_locked {
            stmts.push("SET SESSION transaction_read_only = 1".to_string());
        }
        stmts.push(format!(
            "SET SESSION max_execution_time = {}",
            self.statement_timeout.as_millis()
        ));
        stmts.join("; ")
    }
}

impl Default for SessionPolicy {
    fn default() -> Self {
        Self::read_only_locked()
    }
}

/// Complete guardrail, cost-gate, token-budget, and PII-redaction policy for agent SQL execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardConfig {
    /// Engine-level session policy (`ReadOnlyLocked` by default).
    pub session_policy: SessionPolicy,
    /// SQL dialect for AST validation.
    pub dialect: SqlDialectKind,
    /// Run pre-flight `EXPLAIN (FORMAT JSON)` before executing agent queries.
    pub enable_explain_gate: bool,
    /// Maximum allowed `Total Cost` reported by PostgreSQL `EXPLAIN` (default: `100_000.0`).
    pub max_estimated_cost: f64,
    /// Maximum allowed `Plan Rows` reported by PostgreSQL `EXPLAIN` (default: `500_000`).
    pub max_estimated_rows: u64,
    /// Reject queries containing a `Seq Scan` estimated to scan at least this many rows
    /// (`None` disables the sequential scan block; default: `Some(100_000)`).
    pub block_large_seq_scan_rows: Option<u64>,
    /// Maximum rows returned to the LLM per query (default: `50`).
    pub max_rows: usize,
    /// Maximum UTF-8 characters per individual cell before truncation (default: `256`).
    pub max_cell_chars: usize,
    /// Approximate output token ceiling (`chars / 4`, default: `2000`).
    pub max_output_tokens: usize,
    /// Automatically redact PII columns & patterns (emails, SSNs, JWTs, API tokens) before
    /// returning results to an LLM context window (default: `true`).
    pub redact_pii: bool,
    /// Whether transactional `BEGIN ... ROLLBACK` dry-run validation (`dry_run_sql`) is enabled
    /// (default: `false`, opt-in).
    pub allow_dry_run: bool,
    /// Optional agent identity attached as W3C `sqlcommenter` tags for Cloud SQL Query Insights.
    pub agent_context: Option<AgentContext>,
    /// Declarative AI Database Firewall policy (table allow/deny lists, mandatory tenant scope,
    /// indirect prompt-injection defense, and per-agent rate/row quotas).
    #[serde(default)]
    pub firewall: FirewallPolicy,
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            session_policy: SessionPolicy::read_only_locked(),
            dialect: SqlDialectKind::Postgres,
            enable_explain_gate: true,
            max_estimated_cost: 100_000.0,
            max_estimated_rows: 500_000,
            block_large_seq_scan_rows: Some(100_000),
            max_rows: 50,
            max_cell_chars: 256,
            max_output_tokens: 2_000,
            redact_pii: true,
            allow_dry_run: false,
            agent_context: None,
            firewall: FirewallPolicy::default(),
        }
    }
}
