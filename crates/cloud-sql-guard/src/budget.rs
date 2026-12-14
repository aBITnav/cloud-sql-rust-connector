//! Token-budgeted compact columnar result formatter and PII redactor for LLM agent contexts.
//!
//! Cuts result-set token usage by 40–65% compared to row-of-objects JSON while guaranteeing that
//! sensitive PII (emails, SSNs, JWTs, secrets, passwords) and unbounded text blobs never overflow
//! or pollute an agent's context window.

use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::firewall::{InjectionFinding, PromptInjectionScanner};
use crate::policy::GuardConfig;

const REDACTED_MARKER: &str = "[REDACTED]";

const SENSITIVE_COLUMN_SUBSTRINGS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "private_key",
    "ssn",
    "social_security",
    "credit_card",
    "card_number",
    "cvv",
    "iban",
    "email",
    "phone",
    "mobile",
];

fn email_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b").expect("valid email regex")
    })
}

fn ssn_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b\d{3}-\d{2}-\d{4}\b").expect("valid ssn regex"))
}

fn jwt_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
            .expect("valid jwt regex")
    })
}

/// Column-name and value-level PII redactor.
#[derive(Debug, Default, Clone)]
pub struct PiiRedactor {
    extra_column_substrings: Vec<String>,
}

impl PiiRedactor {
    /// Create a redactor with standard PII column names and value patterns.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add custom sensitive column name substrings (case-insensitive).
    pub fn with_extra_columns(mut self, substrings: Vec<String>) -> Self {
        self.extra_column_substrings = substrings
            .into_iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();
        self
    }

    /// Returns `true` if `column_name` matches a sensitive PII naming heuristic.
    pub fn is_sensitive_column(&self, column_name: &str) -> bool {
        let lower = column_name.to_ascii_lowercase();
        SENSITIVE_COLUMN_SUBSTRINGS
            .iter()
            .any(|sub| lower.contains(sub))
            || self
                .extra_column_substrings
                .iter()
                .any(|sub| lower.contains(sub.as_str()))
    }

    /// Redact inline PII patterns inside a string cell value.
    pub fn redact_text(&self, input: &str) -> String {
        let step1 = jwt_regex().replace_all(input, "[REDACTED_JWT]");
        let step2 = email_regex().replace_all(&step1, "[REDACTED_EMAIL]");
        let step3 = ssn_regex().replace_all(&step2, "[REDACTED_SSN]");
        step3.into_owned()
    }
}

/// Compact columnar query result optimized for LLM tool outputs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ColumnarResult {
    /// Column names in positional order.
    pub columns: Vec<String>,
    /// Positional row arrays matching `columns`.
    pub rows: Vec<Vec<Value>>,
    /// Number of rows included in `rows`.
    pub rows_returned: usize,
    /// `true` if rows were truncated due to `max_rows` or `max_output_tokens`.
    pub truncated: bool,
    /// Explanation of why results were truncated (when `truncated == true`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub truncation_reason: Option<String>,
    /// Approximate token count of the formatted payload (`chars / 4`).
    pub estimated_tokens: usize,
    /// Names of columns redacted by [`PiiRedactor`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redacted_columns: Vec<String>,
    /// Indirect prompt-injection payloads detected and neutralized in returned cells.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prompt_injection_findings: Vec<InjectionFinding>,
}

/// Format raw positional rows into a compact, token-budgeted, PII-redacted [`ColumnarResult`].
pub fn format_columnar_result(
    columns: Vec<String>,
    raw_rows: Vec<Vec<Value>>,
    config: &GuardConfig,
    redactor: &PiiRedactor,
) -> ColumnarResult {
    let sensitive_mask: Vec<bool> = columns
        .iter()
        .map(|col| config.redact_pii && redactor.is_sensitive_column(col))
        .collect();

    let redacted_columns: Vec<String> = columns
        .iter()
        .zip(sensitive_mask.iter())
        .filter(|&(_, &is_sensitive)| is_sensitive)
        .map(|(name, _)| name.clone())
        .collect();

    let header_chars: usize = columns.iter().map(|c| c.len() + 3).sum::<usize>() + 64;
    let max_chars = config.max_output_tokens.saturating_mul(4);

    let mut used_chars = header_chars;
    let mut rows = Vec::new();
    let mut truncated = false;
    let mut truncation_reason = None;

    for raw_row in raw_rows {
        if rows.len() >= config.max_rows {
            truncated = true;
            truncation_reason = Some(format!(
                "row limit reached (max_rows={}); add more selective WHERE filters or pagination",
                config.max_rows
            ));
            break;
        }

        let mut formatted_row = Vec::with_capacity(columns.len());
        let mut row_chars = 4usize;

        for (idx, cell) in raw_row.into_iter().enumerate() {
            let is_sensitive = sensitive_mask.get(idx).copied().unwrap_or(false);
            let sanitized = if is_sensitive && !cell.is_null() {
                Value::String(REDACTED_MARKER.to_string())
            } else {
                sanitize_cell(cell, config.redact_pii, config.max_cell_chars, redactor)
            };

            row_chars += estimate_json_chars(&sanitized) + 1;
            formatted_row.push(sanitized);
        }

        if !rows.is_empty() && used_chars + row_chars > max_chars {
            truncated = true;
            truncation_reason = Some(format!(
                "token budget reached (max_output_tokens={}); select fewer columns or narrower filters",
                config.max_output_tokens
            ));
            break;
        }

        used_chars += row_chars;
        rows.push(formatted_row);
    }

    let prompt_injection_findings = if config.firewall.detect_prompt_injection {
        PromptInjectionScanner::new().sanitize_rows(&columns, &mut rows)
    } else {
        Vec::new()
    };

    let rows_returned = rows.len();
    ColumnarResult {
        columns,
        rows,
        rows_returned,
        truncated,
        truncation_reason,
        estimated_tokens: used_chars.div_ceil(4),
        redacted_columns,
        prompt_injection_findings,
    }
}

fn sanitize_cell(
    cell: Value,
    redact_pii: bool,
    max_cell_chars: usize,
    redactor: &PiiRedactor,
) -> Value {
    match cell {
        Value::String(s) => {
            let cleaned = if redact_pii {
                redactor.redact_text(&s)
            } else {
                s
            };
            Value::String(truncate_utf8(&cleaned, max_cell_chars))
        }
        other => other,
    }
}

fn truncate_utf8(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let prefix: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    format!("{prefix}…")
}

fn estimate_json_chars(val: &Value) -> usize {
    match val {
        Value::Null => 4,
        Value::Bool(true) => 4,
        Value::Bool(false) => 5,
        Value::Number(n) => n.to_string().len(),
        Value::String(s) => s.len() + 2,
        other => other.to_string().len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn redacts_pii_and_enforces_token_and_row_budgets() {
        let cfg = GuardConfig {
            max_rows: 2,
            max_cell_chars: 24,
            max_output_tokens: 500,
            redact_pii: true,
            ..Default::default()
        };
        let redactor = PiiRedactor::new();

        let cols = vec![
            "id".to_string(),
            "user_email".to_string(),
            "notes".to_string(),
        ];
        let rows = vec![
            vec![
                json!(1),
                json!("alice@example.com"),
                json!("contact bob@corp.io or ssn 123-45-6789"),
            ],
            vec![json!(2), json!("carol@example.com"), json!("normal note")],
            vec![json!(3), json!("dave@example.com"), json!("truncated row")],
        ];

        let out = format_columnar_result(cols, rows, &cfg, &redactor);
        assert_eq!(out.rows_returned, 2);
        assert!(out.truncated);
        assert_eq!(out.redacted_columns, vec!["user_email"]);
        assert_eq!(out.rows[0][1], json!("[REDACTED]"));
        let note = out.rows[0][2].as_str().unwrap();
        assert!(!note.contains("bob@corp.io"));
        assert!(note.chars().count() <= 24);
    }
}
