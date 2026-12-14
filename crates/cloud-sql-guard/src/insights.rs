//! PlanetScale-style Query Insights, Index Advisor, Bloat Detector, and Lock-Contention
//! diagnostics for Google Cloud SQL PostgreSQL.
//!
//! Runs strictly inside a locked read-only session (`-c cloudsql_session_read_only=locked`),
//! safely inspecting `pg_stat_statements`, `pg_stat_user_tables`, `pg_stat_user_indexes`, and
//! `pg_stat_activity` to produce actionable index, vacuum, and query-tuning recommendations for
//! both developers (`cargo cloud-sql insights`) and coding agents (`diagnose_performance` MCP
//! tool).

use serde::{Deserialize, Serialize};

/// Configuration thresholds for [`analyze_insights`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InsightsConfig {
    /// Maximum slow query digests to include (default: `10`).
    pub top_queries: usize,
    /// Minimum sequential scans before flagging a table as a missing-index candidate (default: `50`).
    pub min_seq_scans: i64,
    /// Minimum live tuples before flagging sequential-scan tables or bloat (default: `1_000`).
    pub min_live_rows: i64,
    /// Dead-tuple ratio (`dead / (live + dead)`) threshold for vacuum/bloat alerts (default: `0.20`).
    pub dead_tuple_ratio_threshold: f64,
}

impl Default for InsightsConfig {
    fn default() -> Self {
        Self {
            top_queries: 10,
            min_seq_scans: 50,
            min_live_rows: 1_000,
            dead_tuple_ratio_threshold: 0.20,
        }
    }
}

/// Top slow query digest from `pg_stat_statements`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlowQueryDigest {
    /// Normalized query text (truncated cleanly for LLM/CLI budgets).
    pub query: String,
    /// Total execution count.
    pub calls: i64,
    /// Cumulative execution time in milliseconds.
    pub total_exec_time_ms: f64,
    /// Mean execution time per call in milliseconds.
    pub mean_exec_time_ms: f64,
    /// Total rows returned/affected.
    pub rows: i64,
}

/// Raw table scan/tuple statistics from `pg_stat_user_tables`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TableStatRow {
    /// Schema name.
    pub schema: String,
    /// Table name.
    pub table: String,
    /// Total sequential scans.
    pub seq_scan: i64,
    /// Total index scans.
    pub idx_scan: i64,
    /// Estimated live tuples.
    pub n_live_tup: i64,
    /// Estimated dead tuples awaiting vacuum.
    pub n_dead_tup: i64,
}

/// Raw index usage statistics from `pg_stat_user_indexes`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexStatRow {
    /// Schema name.
    pub schema: String,
    /// Table name.
    pub table: String,
    /// Index name.
    pub index_name: String,
    /// Number of index scans initiated.
    pub idx_scan: i64,
    /// Human-readable index size (e.g., `"128 MB"`).
    pub index_size: String,
    /// `true` if index enforces PRIMARY KEY or UNIQUE constraint (never recommend dropping).
    pub is_unique_or_pk: bool,
}

/// Active connection and lock contention summary from `pg_stat_activity`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ActivitySummary {
    /// Total active backend connections.
    pub total_connections: i64,
    /// Backends currently executing a query (`state = 'active'`).
    pub active_queries: i64,
    /// Backends stuck `idle in transaction` (bloat & lock-holding risk).
    pub idle_in_transaction: i64,
    /// Backends waiting on a lock (`wait_event_type = 'Lock'`).
    pub waiting_on_locks: i64,
}

/// Table flagged for high sequential scan ratio vs. index scans.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MissingIndexCandidate {
    /// Qualified table name (`schema.table`).
    pub table: String,
    /// Sequential scan count.
    pub seq_scan: i64,
    /// Index scan count.
    pub idx_scan: i64,
    /// Live row count.
    pub live_rows: i64,
    /// Percentage of scans that were full sequential scans.
    pub seq_scan_pct: f64,
    /// Actionable tuning recommendation.
    pub suggestion: String,
}

/// Unused non-unique index wasting write IOPS and storage.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnusedIndexFinding {
    /// Qualified table name.
    pub table: String,
    /// Index name.
    pub index_name: String,
    /// Index disk size.
    pub index_size: String,
    /// Safe zero-downtime drop command.
    pub suggested_sql: String,
}

/// Table with elevated dead-tuple ratio (autovacuum lag / bloat risk).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BloatFinding {
    /// Qualified table name.
    pub table: String,
    /// Live tuples.
    pub live_rows: i64,
    /// Dead tuples.
    pub dead_rows: i64,
    /// Fraction of tuples that are dead (`0.0..=1.0`).
    pub dead_ratio: f64,
    /// Actionable autovacuum tuning advice.
    pub suggestion: String,
}

/// Prioritized optimization action item.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InsightRecommendation {
    /// Severity (`high`, `medium`, `info`).
    pub severity: String,
    /// Category (`MISSING_INDEX`, `UNUSED_INDEX`, `TABLE_BLOAT`, `LOCK_CONTENTION`, `SLOW_QUERY`).
    pub category: String,
    /// Target object or query label.
    pub target: String,
    /// Concise explanation.
    pub message: String,
    /// Optional safe SQL command to resolve or investigate.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suggested_sql: Option<String>,
}

/// Complete Query Insights & Index Advisor report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InsightsReport {
    /// Target Cloud SQL instance connection name.
    pub instance: String,
    /// Top slow query digests (empty if `pg_stat_statements` is unavailable).
    #[serde(default)]
    pub slow_queries: Vec<SlowQueryDigest>,
    /// Tables suffering from heavy sequential scans.
    #[serde(default)]
    pub missing_index_candidates: Vec<MissingIndexCandidate>,
    /// Non-unique indexes with zero recorded scans.
    #[serde(default)]
    pub unused_indexes: Vec<UnusedIndexFinding>,
    /// Tables with high dead-tuple bloat ratios.
    #[serde(default)]
    pub bloated_tables: Vec<BloatFinding>,
    /// Live backend connection & lock wait summary.
    pub activity: ActivitySummary,
    /// Prioritized optimization recommendations ready for humans or coding agents.
    #[serde(default)]
    pub recommendations: Vec<InsightRecommendation>,
    /// Non-fatal telemetry collection warnings (e.g., `pg_stat_statements` not enabled).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Analyze collected Cloud SQL telemetry into prioritized index, vacuum, lock, and query
/// recommendations.
pub fn analyze_insights(
    instance: impl Into<String>,
    mut slow_queries: Vec<SlowQueryDigest>,
    table_stats: &[TableStatRow],
    index_stats: &[IndexStatRow],
    activity: ActivitySummary,
    warnings: Vec<String>,
    cfg: &InsightsConfig,
) -> InsightsReport {
    slow_queries.sort_by(|a, b| {
        b.total_exec_time_ms
            .partial_cmp(&a.total_exec_time_ms)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    slow_queries.truncate(cfg.top_queries);

    let mut missing_index_candidates = Vec::new();
    let mut bloated_tables = Vec::new();
    let mut recommendations = Vec::new();

    for t in table_stats {
        let fq = format!("{}.{}", t.schema, t.table);
        let total_scans = t.seq_scan.saturating_add(t.idx_scan);
        if t.n_live_tup >= cfg.min_live_rows
            && t.seq_scan >= cfg.min_seq_scans
            && t.seq_scan > t.idx_scan
            && total_scans > 0
        {
            let seq_pct = (t.seq_scan as f64 / total_scans as f64) * 100.0;
            let suggestion = format!(
                "Inspect WHERE/JOIN columns on '{fq}' via describe_table + explain_query, then add a selective index with `CREATE INDEX CONCURRENTLY`."
            );
            missing_index_candidates.push(MissingIndexCandidate {
                table: fq.clone(),
                seq_scan: t.seq_scan,
                idx_scan: t.idx_scan,
                live_rows: t.n_live_tup,
                seq_scan_pct: (seq_pct * 10.0).round() / 10.0,
                suggestion: suggestion.clone(),
            });
            recommendations.push(InsightRecommendation {
                severity: if t.n_live_tup >= 50_000 {
                    "high".to_string()
                } else {
                    "medium".to_string()
                },
                category: "MISSING_INDEX".to_string(),
                target: fq.clone(),
                message: format!(
                    "Table '{fq}' (~{} live rows) ran {} seq scans vs {} index scans ({:.1}% sequential).",
                    t.n_live_tup, t.seq_scan, t.idx_scan, seq_pct
                ),
                suggested_sql: Some(format!(
                    "-- Check dominant filter columns first, then run:\nCREATE INDEX CONCURRENTLY idx_{}_<filter_col> ON {} (<filter_col>);",
                    t.table, fq
                )),
            });
        }

        let total_tups = t.n_live_tup.saturating_add(t.n_dead_tup);
        if total_tups >= cfg.min_live_rows && t.n_dead_tup > 0 {
            let dead_ratio = t.n_dead_tup as f64 / total_tups as f64;
            if dead_ratio >= cfg.dead_tuple_ratio_threshold {
                let suggestion = format!(
                    "Run `VACUUM (ANALYZE) {fq};` and consider lowering `autovacuum_vacuum_scale_factor` to 0.05."
                );
                bloated_tables.push(BloatFinding {
                    table: fq.clone(),
                    live_rows: t.n_live_tup,
                    dead_rows: t.n_dead_tup,
                    dead_ratio: (dead_ratio * 1000.0).round() / 1000.0,
                    suggestion: suggestion.clone(),
                });
                recommendations.push(InsightRecommendation {
                    severity: "medium".to_string(),
                    category: "TABLE_BLOAT".to_string(),
                    target: fq.clone(),
                    message: format!(
                        "Table '{fq}' has {} dead tuples ({:.1}% bloat) degrading scan latency.",
                        t.n_dead_tup,
                        dead_ratio * 100.0
                    ),
                    suggested_sql: Some(format!("VACUUM (ANALYZE) {fq};")),
                });
            }
        }
    }

    let mut unused_indexes = Vec::new();
    for idx in index_stats {
        if idx.idx_scan == 0 && !idx.is_unique_or_pk {
            let fq = format!("{}.{}", idx.schema, idx.table);
            let drop_sql = format!(
                "DROP INDEX CONCURRENTLY IF EXISTS {}.{};",
                idx.schema, idx.index_name
            );
            unused_indexes.push(UnusedIndexFinding {
                table: fq.clone(),
                index_name: idx.index_name.clone(),
                index_size: idx.index_size.clone(),
                suggested_sql: drop_sql.clone(),
            });
            recommendations.push(InsightRecommendation {
                severity: "medium".to_string(),
                category: "UNUSED_INDEX".to_string(),
                target: format!("{}.{}", idx.schema, idx.index_name),
                message: format!(
                    "Index '{}' on '{fq}' ({}) has 0 scans since stats reset—wasting write IOPS & storage.",
                    idx.index_name, idx.index_size
                ),
                suggested_sql: Some(drop_sql),
            });
        }
    }

    if activity.waiting_on_locks > 0 {
        recommendations.push(InsightRecommendation {
            severity: "high".to_string(),
            category: "LOCK_CONTENTION".to_string(),
            target: "pg_stat_activity".to_string(),
            message: format!(
                "{} active session(s) are currently blocked waiting on locks ({} idle in transaction).",
                activity.waiting_on_locks, activity.idle_in_transaction
            ),
            suggested_sql: Some(
                "SELECT pid, state, wait_event_type, wait_event, query FROM pg_stat_activity WHERE wait_event_type = 'Lock' OR state = 'idle in transaction';".to_string(),
            ),
        });
    } else if activity.idle_in_transaction >= 5 {
        recommendations.push(InsightRecommendation {
            severity: "medium".to_string(),
            category: "LOCK_CONTENTION".to_string(),
            target: "pg_stat_activity".to_string(),
            message: format!(
                "{} sessions are stuck `idle in transaction`, which blocks autovacuum and holds locks.",
                activity.idle_in_transaction
            ),
            suggested_sql: None,
        });
    }

    for q in slow_queries.iter().take(3) {
        if q.mean_exec_time_ms >= 100.0 {
            recommendations.push(InsightRecommendation {
                severity: "high".to_string(),
                category: "SLOW_QUERY".to_string(),
                target: truncate_query(&q.query, 80),
                message: format!(
                    "Query averaged {:.1}ms over {} calls (total {:.1}ms).",
                    q.mean_exec_time_ms, q.calls, q.total_exec_time_ms
                ),
                suggested_sql: None,
            });
        }
    }

    InsightsReport {
        instance: instance.into(),
        slow_queries,
        missing_index_candidates,
        unused_indexes,
        bloated_tables,
        activity,
        recommendations,
        warnings,
    }
}

fn truncate_query(q: &str, max: usize) -> String {
    let single_line = q.split_whitespace().collect::<Vec<_>>().join(" ");
    if single_line.chars().count() <= max {
        single_line
    } else {
        let prefix: String = single_line.chars().take(max.saturating_sub(1)).collect();
        format!("{prefix}…")
    }
}

/// Format an [`InsightsReport`] for human CLI display.
pub fn format_insights_human(report: &InsightsReport) -> String {
    let mut out = format!(
        "Cloud SQL Query Insights & Index Advisor: {}\n",
        report.instance
    );
    out.push_str(&format!(
        "  Connections: {} total | {} active | {} idle-in-tx | {} lock-waiting\n",
        report.activity.total_connections,
        report.activity.active_queries,
        report.activity.idle_in_transaction,
        report.activity.waiting_on_locks
    ));

    if !report.slow_queries.is_empty() {
        out.push_str("\nTop Slow Queries:\n");
        for (i, q) in report.slow_queries.iter().enumerate() {
            out.push_str(&format!(
                "  {}. {:.1}ms avg ({} calls, {:.1}ms total) — {}\n",
                i + 1,
                q.mean_exec_time_ms,
                q.calls,
                q.total_exec_time_ms,
                truncate_query(&q.query, 90)
            ));
        }
    }

    if !report.recommendations.is_empty() {
        out.push_str("\nRecommendations:\n");
        for rec in &report.recommendations {
            out.push_str(&format!(
                "  [{}] {} ({}): {}\n",
                rec.severity.to_ascii_uppercase(),
                rec.category,
                rec.target,
                rec.message
            ));
            if let Some(sql) = &rec.suggested_sql {
                out.push_str(&format!("    SQL: {}\n", sql.replace('\n', " ")));
            }
        }
    } else {
        out.push_str("\nNo performance bottlenecks detected.\n");
    }

    for w in &report.warnings {
        out.push_str(&format!("  Note: {w}\n"));
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analyzes_missing_indexes_unused_indexes_bloat_locks_and_slow_queries() {
        let slow = vec![SlowQueryDigest {
            query: "SELECT * FROM orders WHERE customer_email = $1".to_string(),
            calls: 420,
            total_exec_time_ms: 88_200.0,
            mean_exec_time_ms: 210.0,
            rows: 420,
        }];
        let tables = vec![TableStatRow {
            schema: "public".to_string(),
            table: "orders".to_string(),
            seq_scan: 900,
            idx_scan: 10,
            n_live_tup: 120_000,
            n_dead_tup: 45_000,
        }];
        let indexes = vec![IndexStatRow {
            schema: "public".to_string(),
            table: "orders".to_string(),
            index_name: "idx_orders_legacy_unused".to_string(),
            idx_scan: 0,
            index_size: "64 MB".to_string(),
            is_unique_or_pk: false,
        }];
        let activity = ActivitySummary {
            total_connections: 35,
            active_queries: 8,
            idle_in_transaction: 3,
            waiting_on_locks: 2,
        };

        let report = analyze_insights(
            "proj:us-central1:prod-pg",
            slow,
            &tables,
            &indexes,
            activity,
            vec![],
            &InsightsConfig::default(),
        );

        assert_eq!(report.missing_index_candidates.len(), 1);
        assert_eq!(report.unused_indexes.len(), 1);
        assert_eq!(report.bloated_tables.len(), 1);
        let cats: Vec<&str> = report
            .recommendations
            .iter()
            .map(|r| r.category.as_str())
            .collect();
        assert!(cats.contains(&"MISSING_INDEX"));
        assert!(cats.contains(&"UNUSED_INDEX"));
        assert!(cats.contains(&"TABLE_BLOAT"));
        assert!(cats.contains(&"LOCK_CONTENTION"));
        assert!(cats.contains(&"SLOW_QUERY"));
    }
}
