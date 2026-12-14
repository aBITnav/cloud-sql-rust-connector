//! Live-aware zero-downtime SQL migration lock-hazard linter (`MIG001`–`MIG008`).
//!
//! Parses DDL/DML migration files with `sqlparser`, detects production locking and table-rewrite
//! hazards (`CREATE INDEX` without `CONCURRENTLY`, `ALTER COLUMN TYPE`, `ADD CONSTRAINT` without
//! `NOT VALID`, `SET NOT NULL`, missing `lock_timeout`, destructive drops, unfiltered updates), and
//! optionally escalates findings when targeting large live tables using row counts collected from
//! Google Cloud SQL over mTLS.

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use sqlparser::ast::{
    AlterColumnOperation, AlterTableOperation, ColumnOption, ObjectType, Statement, TableConstraint,
};
use sqlparser::dialect::{MySqlDialect, PostgreSqlDialect};
use sqlparser::parser::Parser;

use crate::error::{GuardError, Result};
use crate::policy::SqlDialectKind;

/// Severity level for a migration lint finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LintSeverity {
    /// Informational best-practice hint.
    Info,
    /// Potential downtime or lock contention risk.
    Warning,
    /// High-risk lock, table rewrite, or destructive change that should block CI/CD.
    Error,
}

/// Single migration safety finding returned by [`lint_migration_sql`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintFinding {
    /// Stable rule ID (`MIG001`–`MIG008`).
    pub rule_id: String,
    /// Machine-readable code (e.g., `CREATE_INDEX_NOT_CONCURRENTLY`).
    pub code: String,
    /// Finding severity (`info`, `warning`, or `error`).
    pub severity: LintSeverity,
    /// 1-based statement index within the migration script (0 for file-level checks).
    pub statement_index: usize,
    /// Target table name when applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub table: Option<String>,
    /// Live estimated row count if known from Cloud SQL metadata.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub estimated_rows: Option<i64>,
    /// Human-readable explanation of the locking or data-loss hazard.
    pub message: String,
    /// Copy-paste safe zero-downtime rewrite guidance.
    pub remediation: String,
}

/// Options controlling [`lint_migration_sql`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationLintOptions {
    /// SQL dialect (`Postgres` or `Mysql`).
    pub dialect: SqlDialectKind,
    /// Row-count threshold above which lock warnings escalate to `Error` when live table row
    /// counts are provided (default: `10_000`).
    pub large_table_threshold_rows: i64,
    /// Treat warnings as failing checks (default: `false`).
    pub fail_on_warning: bool,
    /// Optional map of table name (lowercase `table` or `schema.table`) -> live estimated row count.
    #[serde(default)]
    pub table_row_counts: HashMap<String, i64>,
}

impl Default for MigrationLintOptions {
    fn default() -> Self {
        Self {
            dialect: SqlDialectKind::Postgres,
            large_table_threshold_rows: 10_000,
            fail_on_warning: false,
            table_row_counts: HashMap::new(),
        }
    }
}

impl MigrationLintOptions {
    /// Lookup live estimated rows for a table name (`schema.table` or bare `table`).
    pub fn lookup_rows(&self, table: &str) -> Option<i64> {
        let low = table.to_ascii_lowercase();
        if let Some(&n) = self.table_row_counts.get(&low) {
            return Some(n);
        }
        if let Some((_, bare)) = low.rsplit_once('.') {
            if let Some(&n) = self.table_row_counts.get(bare) {
                return Some(n);
            }
        }
        None
    }
}

/// Complete report returned by [`lint_migration_sql`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationLintReport {
    /// `true` if the migration passed all blocking lint checks.
    pub passed: bool,
    /// Total `Error`-severity findings.
    pub error_count: usize,
    /// Total `Warning`-severity findings.
    pub warning_count: usize,
    /// Total SQL statements analyzed.
    pub statement_count: usize,
    /// Whether live Cloud SQL table row counts were supplied for blast-radius escalation.
    pub live_row_counts_used: bool,
    /// Ordered findings.
    pub findings: Vec<LintFinding>,
}

fn named_not_valid_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?is)\bCONSTRAINT\s+"?([A-Za-z0-9_]+)"?\s+[^;]*?\bNOT\s+VALID\b"#)
            .expect("valid regex")
    })
}

fn strip_not_valid_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\s+NOT\s+VALID\b").expect("valid regex"))
}

/// Lint a single or multi-statement SQL migration script for zero-downtime lock and data-loss
/// hazards.
pub fn lint_migration_sql(sql: &str, opts: &MigrationLintOptions) -> Result<MigrationLintReport> {
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return Err(GuardError::EmptySql);
    }

    // Track PostgreSQL `NOT VALID` constraints before normalizing for `sqlparser 0.55`, which
    // does not yet parse the trailing `NOT VALID` clause on `ALTER TABLE ... ADD CONSTRAINT`.
    let mut not_valid_constraints: HashSet<String> = HashSet::new();
    let has_any_not_valid = strip_not_valid_re().is_match(trimmed);
    for caps in named_not_valid_re().captures_iter(trimmed) {
        if let Some(name) = caps.get(1) {
            not_valid_constraints.insert(name.as_str().to_ascii_lowercase());
        }
    }
    let normalized_sql = if opts.dialect == SqlDialectKind::Postgres && has_any_not_valid {
        strip_not_valid_re().replace_all(trimmed, "").into_owned()
    } else {
        trimmed.to_string()
    };

    let statements = match opts.dialect {
        SqlDialectKind::Postgres => Parser::parse_sql(&PostgreSqlDialect {}, &normalized_sql),
        SqlDialectKind::Mysql => Parser::parse_sql(&MySqlDialect {}, &normalized_sql),
    }
    .map_err(|e| GuardError::SqlParse(e.to_string()))?;

    let mut findings = Vec::new();
    let mut has_lock_timeout = false;
    let mut has_blocking_ddl = false;

    for (idx, stmt) in statements.iter().enumerate() {
        let stmt_num = idx + 1;
        let stmt_sql_upper = stmt.to_string().to_ascii_uppercase();
        if stmt_sql_upper.contains("LOCK_TIMEOUT") || stmt_sql_upper.contains("LOCK_WAIT_TIMEOUT") {
            has_lock_timeout = true;
        }

        match stmt {
            Statement::CreateIndex(ci) => {
                has_blocking_ddl = true;
                if opts.dialect == SqlDialectKind::Postgres && !ci.concurrently {
                    let table = clean_obj_name(&ci.table_name);
                    let est_rows = opts.lookup_rows(&table);
                    let severity = escalate_for_rows(est_rows, opts, LintSeverity::Error);
                    findings.push(LintFinding {
                        rule_id: "MIG001".to_string(),
                        code: "CREATE_INDEX_NOT_CONCURRENTLY".to_string(),
                        severity,
                        statement_index: stmt_num,
                        table: Some(table.clone()),
                        estimated_rows: est_rows,
                        message: format!(
                            "CREATE INDEX on '{table}' without CONCURRENTLY takes a SHARE lock and blocks all writes until the index build completes."
                        ),
                        remediation: format!(
                            "Use `CREATE INDEX CONCURRENTLY ... ON {table} (...)` outside a transaction block."
                        ),
                    });
                }
            }

            Statement::Drop {
                object_type, names, ..
            } => {
                has_blocking_ddl = true;
                let targets: Vec<String> = names.iter().map(clean_obj_name).collect();
                let target_label = targets.join(", ");
                match object_type {
                    ObjectType::Index => {
                        if opts.dialect == SqlDialectKind::Postgres
                            && !stmt_sql_upper.contains("CONCURRENTLY")
                        {
                            findings.push(LintFinding {
                                rule_id: "MIG002".to_string(),
                                code: "DROP_INDEX_NOT_CONCURRENTLY".to_string(),
                                severity: LintSeverity::Warning,
                                statement_index: stmt_num,
                                table: targets.first().cloned(),
                                estimated_rows: None,
                                message: format!(
                                    "DROP INDEX '{target_label}' without CONCURRENTLY acquires ACCESS EXCLUSIVE lock on the table."
                                ),
                                remediation: format!(
                                    "Use `DROP INDEX CONCURRENTLY IF EXISTS {target_label};`."
                                ),
                            });
                        }
                    }
                    ObjectType::Table => {
                        let est_rows = targets.first().and_then(|t| opts.lookup_rows(t));
                        findings.push(LintFinding {
                            rule_id: "MIG006".to_string(),
                            code: "DESTRUCTIVE_DROP_TABLE".to_string(),
                            severity: LintSeverity::Error,
                            statement_index: stmt_num,
                            table: targets.first().cloned(),
                            estimated_rows: est_rows,
                            message: format!(
                                "DROP TABLE '{target_label}' permanently destroys table data and breaks running app replicas."
                            ),
                            remediation: "Stop reading/writing the table in app code first, verify PITR/backups (`--verify-backup`), then drop in a follow-up deploy.".to_string(),
                        });
                    }
                    _ => {}
                }
            }

            Statement::Truncate { table_names, .. } => {
                has_blocking_ddl = true;
                let table = table_names
                    .first()
                    .map(|t| clean_obj_name(&t.name))
                    .unwrap_or_else(|| "unknown".to_string());
                let est_rows = opts.lookup_rows(&table);
                findings.push(LintFinding {
                    rule_id: "MIG006".to_string(),
                    code: "DESTRUCTIVE_TRUNCATE".to_string(),
                    severity: LintSeverity::Error,
                    statement_index: stmt_num,
                    table: Some(table.clone()),
                    estimated_rows: est_rows,
                    message: format!(
                        "TRUNCATE on '{table}' acquires ACCESS EXCLUSIVE lock and wipes all rows irreversibly."
                    ),
                    remediation: "Verify backups/PITR and use batched deletes or explicit maintenance windows instead.".to_string(),
                });
            }

            Statement::AlterTable {
                name, operations, ..
            } => {
                has_blocking_ddl = true;
                let table = clean_obj_name(name);
                let est_rows = opts.lookup_rows(&table);

                for op in operations {
                    match op {
                        AlterTableOperation::AlterColumn {
                            column_name,
                            op: AlterColumnOperation::SetDataType { data_type, .. },
                        } => {
                            findings.push(LintFinding {
                                rule_id: "MIG003".to_string(),
                                code: "ALTER_COLUMN_TYPE_REWRITE".to_string(),
                                severity: LintSeverity::Error,
                                statement_index: stmt_num,
                                table: Some(table.clone()),
                                estimated_rows: est_rows,
                                message: format!(
                                    "Changing '{table}.{column_name}' type to '{data_type}' can trigger a full ACCESS EXCLUSIVE table rewrite."
                                ),
                                remediation: format!(
                                    "Use expand-and-contract: add a new nullable column on '{table}', backfill in batches, swap reads/writes, then drop the old column."
                                ),
                            });
                        }
                        AlterTableOperation::AlterColumn {
                            column_name,
                            op: AlterColumnOperation::SetNotNull,
                        } => {
                            let severity = escalate_for_rows(est_rows, opts, LintSeverity::Warning);
                            findings.push(LintFinding {
                                rule_id: "MIG005".to_string(),
                                code: "SET_NOT_NULL_FULL_SCAN".to_string(),
                                severity,
                                statement_index: stmt_num,
                                table: Some(table.clone()),
                                estimated_rows: est_rows,
                                message: format!(
                                    "SET NOT NULL on '{table}.{column_name}' scans the entire table under ACCESS EXCLUSIVE lock unless backed by a validated CHECK constraint."
                                ),
                                remediation: format!(
                                    "Add `CHECK ({column_name} IS NOT NULL) NOT VALID`, run `VALIDATE CONSTRAINT`, then `SET NOT NULL` (Postgres 12+)."
                                ),
                            });
                        }
                        AlterTableOperation::AddColumn { column_def, .. } => {
                            let is_not_null = column_def
                                .options
                                .iter()
                                .any(|o| matches!(o.option, ColumnOption::NotNull));
                            let has_default = column_def
                                .options
                                .iter()
                                .any(|o| matches!(o.option, ColumnOption::Default(_)));
                            if is_not_null && !has_default {
                                findings.push(LintFinding {
                                    rule_id: "MIG005".to_string(),
                                    code: "ADD_NOT_NULL_WITHOUT_DEFAULT".to_string(),
                                    severity: LintSeverity::Error,
                                    statement_index: stmt_num,
                                    table: Some(table.clone()),
                                    estimated_rows: est_rows,
                                    message: format!(
                                        "Adding NOT NULL column '{table}.{}' without a DEFAULT fails on non-empty tables.",
                                        column_def.name
                                    ),
                                    remediation: format!(
                                        "Add '{0}' as nullable (or with a constant DEFAULT), backfill existing rows in batches, then add a validated NOT NULL constraint.",
                                        column_def.name
                                    ),
                                });
                            }
                        }
                        AlterTableOperation::AddConstraint(constraint) => {
                            let (needs_scan, cname) = match constraint {
                                TableConstraint::Check { name, .. }
                                | TableConstraint::ForeignKey { name, .. } => {
                                    (true, name.as_ref().map(|n| n.value.to_ascii_lowercase()))
                                }
                                _ => (false, None),
                            };
                            let has_not_valid = match cname {
                                Some(ref n) => not_valid_constraints.contains(n),
                                None => has_any_not_valid,
                            };
                            if opts.dialect == SqlDialectKind::Postgres
                                && needs_scan
                                && !has_not_valid
                            {
                                let severity =
                                    escalate_for_rows(est_rows, opts, LintSeverity::Warning);
                                findings.push(LintFinding {
                                    rule_id: "MIG004".to_string(),
                                    code: "ADD_CONSTRAINT_WITHOUT_NOT_VALID".to_string(),
                                    severity,
                                    statement_index: stmt_num,
                                    table: Some(table.clone()),
                                    estimated_rows: est_rows,
                                    message: format!(
                                        "ADD CONSTRAINT on '{table}' without NOT VALID scans all existing rows while holding a heavy table lock."
                                    ),
                                    remediation: format!(
                                        "Add the constraint with `NOT VALID` first, then run `ALTER TABLE {table} VALIDATE CONSTRAINT <name>;` in a separate statement."
                                    ),
                                });
                            }
                        }
                        AlterTableOperation::DropColumn { column_name, .. } => {
                            findings.push(LintFinding {
                                rule_id: "MIG006".to_string(),
                                code: "DESTRUCTIVE_DROP_COLUMN".to_string(),
                                severity: LintSeverity::Warning,
                                statement_index: stmt_num,
                                table: Some(table.clone()),
                                estimated_rows: est_rows,
                                message: format!(
                                    "Dropping column '{table}.{column_name}' breaks older application instances still selecting it during rolling deploys."
                                ),
                                remediation: "Ensure all running app code ignores the column before dropping, and verify backups/PITR.".to_string(),
                            });
                        }
                        _ => {}
                    }
                }
            }

            Statement::Update {
                table, selection, ..
            } if selection.is_none() => {
                let tbl = table.relation.to_string();
                findings.push(LintFinding {
                    rule_id: "MIG008".to_string(),
                    code: "UNFILTERED_MASS_UPDATE".to_string(),
                    severity: LintSeverity::Error,
                    statement_index: stmt_num,
                    table: Some(tbl.clone()),
                    estimated_rows: opts.lookup_rows(&tbl),
                    message: format!(
                        "UPDATE on '{tbl}' has no WHERE clause and will lock and rewrite every row in one transaction."
                    ),
                    remediation: "Backfill in bounded key-range batches (`WHERE id BETWEEN ...`) instead of an unfiltered migration UPDATE.".to_string(),
                });
            }

            Statement::Delete(del) if del.selection.is_none() => {
                findings.push(LintFinding {
                    rule_id: "MIG008".to_string(),
                    code: "UNFILTERED_MASS_DELETE".to_string(),
                    severity: LintSeverity::Error,
                    statement_index: stmt_num,
                    table: None,
                    estimated_rows: None,
                    message: "DELETE without a WHERE clause deletes every row in the table and bloats WAL/locks.".to_string(),
                    remediation: "Add an explicit WHERE filter or batch deletes cleanly.".to_string(),
                });
            }

            _ => {}
        }
    }

    if opts.dialect == SqlDialectKind::Postgres && has_blocking_ddl && !has_lock_timeout {
        findings.push(LintFinding {
            rule_id: "MIG007".to_string(),
            code: "MISSING_LOCK_TIMEOUT".to_string(),
            severity: LintSeverity::Warning,
            statement_index: 0,
            table: None,
            estimated_rows: None,
            message: "DDL migration does not set `lock_timeout`; waiting for an ACCESS EXCLUSIVE lock can queue all subsequent app queries and cause an outage.".to_string(),
            remediation: "Prepend `SET lock_timeout = '3s';` (and `SET statement_timeout = '30s';`) at the top of the migration.".to_string(),
        });
    }

    let error_count = findings
        .iter()
        .filter(|f| f.severity == LintSeverity::Error)
        .count();
    let warning_count = findings
        .iter()
        .filter(|f| f.severity == LintSeverity::Warning)
        .count();
    let passed = error_count == 0 && (!opts.fail_on_warning || warning_count == 0);

    Ok(MigrationLintReport {
        passed,
        error_count,
        warning_count,
        statement_count: statements.len(),
        live_row_counts_used: !opts.table_row_counts.is_empty(),
        findings,
    })
}

fn escalate_for_rows(
    est_rows: Option<i64>,
    opts: &MigrationLintOptions,
    base: LintSeverity,
) -> LintSeverity {
    if let Some(rows) = est_rows {
        if rows >= opts.large_table_threshold_rows {
            return LintSeverity::Error;
        }
    }
    base
}

fn clean_obj_name(name: &sqlparser::ast::ObjectName) -> String {
    name.0
        .iter()
        .map(|p| {
            p.to_string()
                .trim_matches('"')
                .trim_matches('`')
                .to_string()
        })
        .collect::<Vec<_>>()
        .join(".")
}

/// Format a [`MigrationLintReport`] as a concise human-readable CLI report.
pub fn format_lint_report_human(report: &MigrationLintReport) -> String {
    let mut out = String::new();
    let badge = if report.passed { "PASSED" } else { "BLOCKED" };
    out.push_str(&format!(
        "Migration Lock Lint: {badge} ({} statements, {} errors, {} warnings{})\n",
        report.statement_count,
        report.error_count,
        report.warning_count,
        if report.live_row_counts_used {
            ", live table row counts attached"
        } else {
            ""
        }
    ));

    for f in &report.findings {
        let sev = match f.severity {
            LintSeverity::Error => "ERROR",
            LintSeverity::Warning => "WARN ",
            LintSeverity::Info => "INFO ",
        };
        let rows_note = f
            .estimated_rows
            .map(|r| format!(" (~{r} live rows)"))
            .unwrap_or_default();
        out.push_str(&format!(
            "  [{sev}] {} ({}) stmt #{}{}: {}\n    Fix: {}\n",
            f.rule_id, f.code, f.statement_index, rows_note, f.message, f.remediation
        ));
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_blocking_index_type_rewrite_not_valid_and_missing_lock_timeout() {
        let sql = r#"
            CREATE INDEX idx_orders_status ON orders (status);
            ALTER TABLE orders ALTER COLUMN amount TYPE NUMERIC(12, 2);
            ALTER TABLE orders ADD CONSTRAINT chk_positive CHECK (amount > 0);
            ALTER TABLE orders ADD COLUMN region TEXT NOT NULL;
        "#;

        let mut row_counts = HashMap::new();
        row_counts.insert("orders".to_string(), 250_000);
        let opts = MigrationLintOptions {
            table_row_counts: row_counts,
            ..Default::default()
        };

        let report = lint_migration_sql(sql, &opts).unwrap();
        assert!(!report.passed);
        assert!(report.live_row_counts_used);
        let codes: Vec<&str> = report.findings.iter().map(|f| f.code.as_str()).collect();
        assert!(codes.contains(&"CREATE_INDEX_NOT_CONCURRENTLY"));
        assert!(codes.contains(&"ALTER_COLUMN_TYPE_REWRITE"));
        assert!(codes.contains(&"ADD_CONSTRAINT_WITHOUT_NOT_VALID"));
        assert!(codes.contains(&"ADD_NOT_NULL_WITHOUT_DEFAULT"));
        assert!(codes.contains(&"MISSING_LOCK_TIMEOUT"));
        // ADD CONSTRAINT escalated to Error because orders has 250,000 live rows!
        let chk = report
            .findings
            .iter()
            .find(|f| f.code == "ADD_CONSTRAINT_WITHOUT_NOT_VALID")
            .unwrap();
        assert_eq!(chk.severity, LintSeverity::Error);
        assert_eq!(chk.estimated_rows, Some(250_000));
    }

    #[test]
    fn passes_clean_zero_downtime_migration() {
        let sql = r#"
            SET lock_timeout = '3s';
            ALTER TABLE orders ADD COLUMN coupon_code TEXT;
            ALTER TABLE orders ADD CONSTRAINT chk_coupon CHECK (length(coupon_code) < 64) NOT VALID;
            CREATE INDEX CONCURRENTLY idx_orders_coupon ON orders (coupon_code);
        "#;

        let report = lint_migration_sql(sql, &MigrationLintOptions::default()).unwrap();
        assert!(report.passed);
        assert_eq!(report.error_count, 0);
        assert_eq!(report.warning_count, 0);
    }
}
