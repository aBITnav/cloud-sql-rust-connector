//! Stateless Serverless HTTP Data API & Declarative Named Parameterized Endpoints for Google
//! Cloud SQL (Cloudflare Workers, Vercel Edge, Deno, Bun, Drizzle/Prisma Edge).
//!
//! Exposes `POST /v1/query`, `POST /v1/batch`, `GET /v1/endpoints`, and
//! `POST /v1/endpoints/<name>` over HTTP/JSON with the same constant-time Bearer authentication,
//! `cloud-sql-guard` AI firewall, EXPLAIN cost gate, PII redaction, and audit logging as MCP.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Single SQL query payload for `POST /v1/query` or an element of `POST /v1/batch`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataApiQueryRequest {
    /// Read-only SQL query (may contain `$1`, `$2`, ... positional placeholders).
    pub sql: String,
    /// Positional parameter values safely bound into `$1`, `$2`, ... placeholders.
    #[serde(default)]
    pub params: Vec<Value>,
}

/// Batch request payload for `POST /v1/batch`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataApiBatchRequest {
    /// Ordered list of guarded read-only queries to execute in one HTTP roundtrip.
    pub queries: Vec<DataApiQueryRequest>,
}

/// Declarative named parameterized SQL endpoint (`POST /v1/endpoints/<name>`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NamedEndpoint {
    /// Endpoint slug used in `/v1/endpoints/<name>`.
    pub name: String,
    /// Human/agent description returned by `GET /v1/endpoints`.
    #[serde(default)]
    pub description: String,
    /// Read-only SQL template using `:param_name` placeholders.
    pub sql: String,
    /// Ordered list of required parameter names (`:param_name`).
    #[serde(default)]
    pub param_names: Vec<String>,
    /// Optional in-memory response cache TTL in seconds (`0` disables caching).
    #[serde(default)]
    pub cache_ttl_secs: u64,
}

/// Configuration for the Stateless HTTP Data API embedded inside [`crate::McpServer`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DataApiConfig {
    /// Enable `POST /v1/query`, `POST /v1/batch`, and `/v1/endpoints/*` routes.
    #[serde(default)]
    pub enabled: bool,
    /// Declarative named parameterized endpoints.
    #[serde(default)]
    pub endpoints: Vec<NamedEndpoint>,
}

impl DataApiConfig {
    /// Enable the HTTP Data API with default empty named endpoints.
    pub fn enabled() -> Self {
        Self {
            enabled: true,
            endpoints: Vec::new(),
        }
    }

    /// Add a declarative [`NamedEndpoint`].
    pub fn with_endpoint(mut self, endpoint: NamedEndpoint) -> Self {
        self.enabled = true;
        self.endpoints.push(endpoint);
        self
    }

    /// Load a [`DataApiConfig`] JSON file from disk.
    pub fn from_file(path: impl AsRef<Path>) -> std::io::Result<Self> {
        let content = std::fs::read_to_string(path)?;
        let mut cfg: Self = serde_json::from_str(&content)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        cfg.enabled = true;
        Ok(cfg)
    }
}

/// Thread-safe in-memory TTL response cache for declarative named endpoints.
#[derive(Debug, Default, Clone)]
pub struct EndpointCache {
    entries: Arc<Mutex<HashMap<String, (Instant, Value)>>>,
}

impl EndpointCache {
    /// Create a fresh [`EndpointCache`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Fetch a cached response if present and unexpired.
    pub fn get(&self, key: &str) -> Option<Value> {
        let mut map = self.entries.lock().expect("endpoint cache mutex poisoned");
        if let Some((expires_at, val)) = map.get(key) {
            if Instant::now() < *expires_at {
                return Some(val.clone());
            }
            map.remove(key);
        }
        None
    }

    /// Store a response with a `ttl_secs` expiration window.
    pub fn insert(&self, key: String, val: Value, ttl_secs: u64) {
        if ttl_secs == 0 {
            return;
        }
        let expires_at = Instant::now() + Duration::from_secs(ttl_secs);
        self.entries
            .lock()
            .expect("endpoint cache mutex poisoned")
            .insert(key, (expires_at, val));
    }
}

/// Safely format a JSON parameter value as an escaped SQL literal (preventing SQL injection).
pub fn format_sql_literal(val: &Value) -> std::result::Result<String, String> {
    match val {
        Value::Null => Ok("NULL".to_string()),
        Value::Bool(b) => Ok(if *b { "TRUE" } else { "FALSE" }.to_string()),
        Value::Number(n) => Ok(n.to_string()),
        Value::String(s) => {
            if s.contains('\0') {
                return Err("NUL bytes are not allowed in SQL parameters".to_string());
            }
            let escaped = s.replace('\'', "''");
            Ok(format!("'{escaped}'"))
        }
        Value::Array(_) | Value::Object(_) => {
            Err("nested JSON arrays/objects are not supported as scalar SQL parameters".to_string())
        }
    }
}

/// Bind positional `$1`, `$2`, ... parameters into `sql` safely (skipping single-quoted literals).
pub fn bind_positional_params(sql: &str, params: &[Value]) -> std::result::Result<String, String> {
    if params.is_empty() {
        return Ok(sql.to_string());
    }

    let formatted: Vec<String> = params
        .iter()
        .map(format_sql_literal)
        .collect::<std::result::Result<Vec<_>, _>>()?;

    let mut out = String::with_capacity(sql.len() + 32);
    let chars: Vec<char> = sql.chars().collect();
    let mut i = 0;
    let mut in_single_quote = false;

    while i < chars.len() {
        let ch = chars[i];
        if ch == '\'' {
            in_single_quote = !in_single_quote;
            out.push(ch);
            i += 1;
            continue;
        }
        if !in_single_quote && ch == '$' && i + 1 < chars.len() && chars[i + 1].is_ascii_digit() {
            let start = i + 1;
            let mut end = start;
            while end < chars.len() && chars[end].is_ascii_digit() {
                end += 1;
            }
            let num_str: String = chars[start..end].iter().collect();
            let idx: usize = num_str
                .parse()
                .map_err(|_| format!("invalid positional placeholder '${num_str}'"))?;
            if idx == 0 || idx > formatted.len() {
                return Err(format!(
                    "placeholder '${idx}' out of range ({} params provided)",
                    formatted.len()
                ));
            }
            out.push_str(&formatted[idx - 1]);
            i = end;
            continue;
        }
        out.push(ch);
        i += 1;
    }

    Ok(out)
}

/// Bind `:param_name` placeholders for a [`NamedEndpoint`] from a JSON object map.
pub fn bind_named_params(
    endpoint: &NamedEndpoint,
    args: &serde_json::Map<String, Value>,
) -> std::result::Result<String, String> {
    let mut rendered = HashMap::new();
    for name in &endpoint.param_names {
        let Some(val) = args.get(name) else {
            return Err(format!(
                "missing required parameter '{name}' for endpoint '{}'",
                endpoint.name
            ));
        };
        rendered.insert(name.as_str(), format_sql_literal(val)?);
    }

    let mut out = String::with_capacity(endpoint.sql.len() + 32);
    let chars: Vec<char> = endpoint.sql.chars().collect();
    let mut i = 0;
    let mut in_single_quote = false;

    while i < chars.len() {
        let ch = chars[i];
        if ch == '\'' {
            in_single_quote = !in_single_quote;
            out.push(ch);
            i += 1;
            continue;
        }
        // Skip Postgres casts `::type`, match single `:ident`
        if !in_single_quote
            && ch == ':'
            && (i == 0 || chars[i - 1] != ':')
            && i + 1 < chars.len()
            && (chars[i + 1].is_ascii_alphabetic() || chars[i + 1] == '_')
        {
            let start = i + 1;
            let mut end = start;
            while end < chars.len() && (chars[end].is_ascii_alphanumeric() || chars[end] == '_') {
                end += 1;
            }
            let key: String = chars[start..end].iter().collect();
            if let Some(lit) = rendered.get(key.as_str()) {
                out.push_str(lit);
                i = end;
                continue;
            }
        }
        out.push(ch);
        i += 1;
    }

    Ok(out)
}

/// Render endpoint metadata JSON for `GET /v1/endpoints`.
pub fn endpoints_catalog_json(cfg: &DataApiConfig) -> Value {
    let list: Vec<Value> = cfg
        .endpoints
        .iter()
        .map(|ep| {
            json!({
                "name": ep.name,
                "description": ep.description,
                "param_names": ep.param_names,
                "cache_ttl_secs": ep.cache_ttl_secs,
                "path": format!("/v1/endpoints/{}", ep.name),
            })
        })
        .collect();
    json!({ "endpoints": list })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safely_binds_positional_and_named_parameters_preventing_sqli() {
        let sql = "SELECT id, status FROM orders WHERE status = $1 AND amount_cents >= $2";
        let bound = bind_positional_params(sql, &[json!("paid' OR '1'='1"), json!(500)]).unwrap();
        assert_eq!(
            bound,
            "SELECT id, status FROM orders WHERE status = 'paid'' OR ''1''=''1' AND amount_cents >= 500"
        );

        let ep = NamedEndpoint {
            name: "orders_by_status".to_string(),
            description: "List orders by status".to_string(),
            sql: "SELECT id::text, status FROM orders WHERE status = :status AND amount_cents >= :min_amount".to_string(),
            param_names: vec!["status".to_string(), "min_amount".to_string()],
            cache_ttl_secs: 30,
        };
        let mut map = serde_json::Map::new();
        map.insert("status".to_string(), json!("paid"));
        map.insert("min_amount".to_string(), json!(1000));
        let bound_named = bind_named_params(&ep, &map).unwrap();
        assert_eq!(
            bound_named,
            "SELECT id::text, status FROM orders WHERE status = 'paid' AND amount_cents >= 1000"
        );
    }
}
