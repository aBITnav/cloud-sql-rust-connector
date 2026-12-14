//! Zero-proxy schema diff and drift detection across Cloud SQL environments (e.g., staging vs.
//! production) using structured [`crate::TableSchema`] snapshots collected over mTLS 1.3.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::executor::{ColumnInfo, IndexInfo, TableSchema};

/// Schema snapshot for a single Cloud SQL instance/schema.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchemaSnapshot {
    /// Cloud SQL instance connection name or environment label.
    pub instance: String,
    /// Schema name (e.g., `"public"`).
    pub schema: String,
    /// Full table definitions collected over mTLS.
    pub tables: Vec<TableSchema>,
}

/// Difference for a single column whose type, nullability, or default changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColumnChange {
    /// Column name.
    pub column: String,
    /// Source data type.
    pub source_type: String,
    /// Target data type.
    pub target_type: String,
    /// Source nullability.
    pub source_nullable: bool,
    /// Target nullability.
    pub target_nullable: bool,
    /// Source default expression.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_default: Option<String>,
    /// Target default expression.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_default: Option<String>,
}

/// Per-table structural differences between `source` and `target`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableDiff {
    /// Table name.
    pub table: String,
    /// Columns present in `source` but missing in `target`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub added_columns: Vec<String>,
    /// Columns missing in `source` but present in `target`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed_columns: Vec<String>,
    /// Columns whose data type, nullability, or default differs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changed_columns: Vec<ColumnChange>,
    /// Indexes present in `source` but missing in `target`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub added_indexes: Vec<String>,
    /// Indexes missing in `source` but present in `target`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed_indexes: Vec<String>,
}

/// Complete schema drift report comparing `source` against `target`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchemaDiffReport {
    /// Source instance/environment (desired or staging).
    pub source_instance: String,
    /// Target instance/environment (baseline or production).
    pub target_instance: String,
    /// `true` if any table, column, or index differs.
    pub has_drift: bool,
    /// Tables present in `source` but missing in `target`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub added_tables: Vec<String>,
    /// Tables present in `target` but missing in `source`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed_tables: Vec<String>,
    /// Tables present in both with column or index drift.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub modified_tables: Vec<TableDiff>,
    /// Suggested safe DDL hints to reconcile target -> source.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suggested_sql_hints: Vec<String>,
}

/// Compare two [`SchemaSnapshot`]s (`source` vs. `target`) and produce a deterministic
/// [`SchemaDiffReport`].
pub fn diff_schemas(source: &SchemaSnapshot, target: &SchemaSnapshot) -> SchemaDiffReport {
    let src_map: BTreeMap<&str, &TableSchema> = source
        .tables
        .iter()
        .map(|t| (t.table.as_str(), t))
        .collect();
    let tgt_map: BTreeMap<&str, &TableSchema> = target
        .tables
        .iter()
        .map(|t| (t.table.as_str(), t))
        .collect();

    let mut added_tables = Vec::new();
    let mut removed_tables = Vec::new();
    let mut modified_tables = Vec::new();
    let mut hints = Vec::new();

    for (&name, src_tbl) in &src_map {
        match tgt_map.get(name) {
            None => {
                added_tables.push(name.to_string());
                hints.push(format!(
                    "-- Table '{name}' exists in '{}' but not in '{}'",
                    source.instance, target.instance
                ));
            }
            Some(tgt_tbl) => {
                if let Some((diff, tbl_hints)) = diff_single_table(src_tbl, tgt_tbl) {
                    modified_tables.push(diff);
                    hints.extend(tbl_hints);
                }
            }
        }
    }

    for &name in tgt_map.keys() {
        if !src_map.contains_key(name) {
            removed_tables.push(name.to_string());
            hints.push(format!(
                "-- Table '{name}' exists only in '{}' (verify before dropping)",
                target.instance
            ));
        }
    }

    let has_drift =
        !added_tables.is_empty() || !removed_tables.is_empty() || !modified_tables.is_empty();

    SchemaDiffReport {
        source_instance: source.instance.clone(),
        target_instance: target.instance.clone(),
        has_drift,
        added_tables,
        removed_tables,
        modified_tables,
        suggested_sql_hints: hints,
    }
}

fn diff_single_table(src: &TableSchema, tgt: &TableSchema) -> Option<(TableDiff, Vec<String>)> {
    let src_cols: BTreeMap<&str, &ColumnInfo> =
        src.columns.iter().map(|c| (c.name.as_str(), c)).collect();
    let tgt_cols: BTreeMap<&str, &ColumnInfo> =
        tgt.columns.iter().map(|c| (c.name.as_str(), c)).collect();

    let mut added_columns = Vec::new();
    let mut removed_columns = Vec::new();
    let mut changed_columns = Vec::new();
    let mut hints = Vec::new();

    for (&name, sc) in &src_cols {
        match tgt_cols.get(name) {
            None => {
                added_columns.push(name.to_string());
                hints.push(format!(
                    "ALTER TABLE {} ADD COLUMN {} {};",
                    src.table, sc.name, sc.data_type
                ));
            }
            Some(tc) => {
                if sc.data_type != tc.data_type
                    || sc.nullable != tc.nullable
                    || sc.default_expr != tc.default_expr
                {
                    changed_columns.push(ColumnChange {
                        column: name.to_string(),
                        source_type: sc.data_type.clone(),
                        target_type: tc.data_type.clone(),
                        source_nullable: sc.nullable,
                        target_nullable: tc.nullable,
                        source_default: sc.default_expr.clone(),
                        target_default: tc.default_expr.clone(),
                    });
                }
            }
        }
    }

    for &name in tgt_cols.keys() {
        if !src_cols.contains_key(name) {
            removed_columns.push(name.to_string());
        }
    }

    let src_idx: BTreeMap<&str, &IndexInfo> =
        src.indexes.iter().map(|i| (i.name.as_str(), i)).collect();
    let tgt_idx: BTreeMap<&str, &IndexInfo> =
        tgt.indexes.iter().map(|i| (i.name.as_str(), i)).collect();

    let mut added_indexes = Vec::new();
    let mut removed_indexes = Vec::new();

    for (&name, idx) in &src_idx {
        if !tgt_idx.contains_key(name) {
            added_indexes.push(name.to_string());
            if !idx.definition.is_empty() {
                hints.push(format!("{};", idx.definition.trim_end_matches(';')));
            }
        }
    }
    for &name in tgt_idx.keys() {
        if !src_idx.contains_key(name) {
            removed_indexes.push(name.to_string());
        }
    }

    if added_columns.is_empty()
        && removed_columns.is_empty()
        && changed_columns.is_empty()
        && added_indexes.is_empty()
        && removed_indexes.is_empty()
    {
        None
    } else {
        Some((
            TableDiff {
                table: src.table.clone(),
                added_columns,
                removed_columns,
                changed_columns,
                added_indexes,
                removed_indexes,
            },
            hints,
        ))
    }
}

/// Format a [`SchemaDiffReport`] as a concise human-readable summary.
pub fn format_schema_diff_human(report: &SchemaDiffReport) -> String {
    let mut out = format!(
        "Schema Diff ({} -> {}): {}\n",
        report.source_instance,
        report.target_instance,
        if report.has_drift {
            "DRIFT DETECTED"
        } else {
            "IN SYNC"
        }
    );

    if !report.added_tables.is_empty() {
        out.push_str(&format!("  + Tables: {}\n", report.added_tables.join(", ")));
    }
    if !report.removed_tables.is_empty() {
        out.push_str(&format!(
            "  - Tables: {}\n",
            report.removed_tables.join(", ")
        ));
    }
    for t in &report.modified_tables {
        out.push_str(&format!("  ~ Table '{}':\n", t.table));
        for c in &t.added_columns {
            out.push_str(&format!("      + column {c}\n"));
        }
        for c in &t.removed_columns {
            out.push_str(&format!("      - column {c}\n"));
        }
        for ch in &t.changed_columns {
            out.push_str(&format!(
                "      ~ column {}: {} (nullable={}) vs {} (nullable={})\n",
                ch.column, ch.source_type, ch.source_nullable, ch.target_type, ch.target_nullable
            ));
        }
        for i in &t.added_indexes {
            out.push_str(&format!("      + index {i}\n"));
        }
        for i in &t.removed_indexes {
            out.push_str(&format!("      - index {i}\n"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_added_tables_columns_type_changes_and_missing_indexes() {
        let staging = SchemaSnapshot {
            instance: "proj:us-central1:staging".to_string(),
            schema: "public".to_string(),
            tables: vec![
                TableSchema {
                    schema: "public".to_string(),
                    table: "orders".to_string(),
                    columns: vec![
                        ColumnInfo {
                            name: "id".to_string(),
                            data_type: "bigint".to_string(),
                            nullable: false,
                            default_expr: None,
                        },
                        ColumnInfo {
                            name: "coupon_code".to_string(),
                            data_type: "text".to_string(),
                            nullable: true,
                            default_expr: None,
                        },
                    ],
                    indexes: vec![IndexInfo {
                        name: "idx_orders_coupon".to_string(),
                        definition:
                            "CREATE INDEX CONCURRENTLY idx_orders_coupon ON orders (coupon_code)"
                                .to_string(),
                    }],
                },
                TableSchema {
                    schema: "public".to_string(),
                    table: "promotions".to_string(),
                    columns: vec![],
                    indexes: vec![],
                },
            ],
        };

        let prod = SchemaSnapshot {
            instance: "proj:us-central1:prod".to_string(),
            schema: "public".to_string(),
            tables: vec![TableSchema {
                schema: "public".to_string(),
                table: "orders".to_string(),
                columns: vec![ColumnInfo {
                    name: "id".to_string(),
                    data_type: "integer".to_string(),
                    nullable: false,
                    default_expr: None,
                }],
                indexes: vec![],
            }],
        };

        let diff = diff_schemas(&staging, &prod);
        assert!(diff.has_drift);
        assert_eq!(diff.added_tables, vec!["promotions"]);
        assert_eq!(diff.modified_tables.len(), 1);
        assert_eq!(diff.modified_tables[0].added_columns, vec!["coupon_code"]);
        assert_eq!(diff.modified_tables[0].changed_columns[0].column, "id");
        assert_eq!(
            diff.modified_tables[0].added_indexes,
            vec!["idx_orders_coupon"]
        );
    }
}
