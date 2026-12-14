//! MCP JSON-RPC 2.0 server dispatcher with `stdio` (`serve_io`) and Streamable HTTP
//! (optional Bearer token auth + `/healthz`) transports.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tracing::{debug, info, warn};

use crate::data_api::{
    bind_named_params, bind_positional_params, endpoints_catalog_json, DataApiBatchRequest,
    DataApiConfig, DataApiQueryRequest, EndpointCache,
};
use crate::protocol::{JsonRpcRequest, JsonRpcResponse, MCP_PROTOCOL_VERSION};
use crate::tools::CloudSqlToolbox;

/// Model Context Protocol server exposing [`CloudSqlToolbox`] over `stdio` or Streamable HTTP.
#[derive(Clone, Debug)]
pub struct McpServer {
    name: String,
    version: String,
    toolbox: Arc<CloudSqlToolbox>,
    http_auth_token: Option<Arc<String>>,
    data_api: Arc<DataApiConfig>,
    endpoint_cache: EndpointCache,
}

impl McpServer {
    /// Create a new [`McpServer`] wrapping a [`CloudSqlToolbox`].
    pub fn new(toolbox: CloudSqlToolbox) -> Self {
        Self {
            name: "cloud-sql-mcp".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            toolbox: Arc::new(toolbox),
            http_auth_token: None,
            data_api: Arc::new(DataApiConfig::default()),
            endpoint_cache: EndpointCache::new(),
        }
    }

    /// Enable the Stateless Serverless HTTP Data API (`POST /v1/query`, `POST /v1/batch`,
    /// `GET /v1/endpoints`, `POST /v1/endpoints/<name>`) alongside `/mcp`.
    pub fn with_data_api(mut self, config: DataApiConfig) -> Self {
        self.data_api = Arc::new(config);
        self
    }

    /// Require `Authorization: Bearer <token>` on `POST /mcp` when serving Streamable HTTP
    /// (`GET /healthz` remains open for Cloud Run startup/liveness probes).
    pub fn with_http_auth_token(mut self, token: impl Into<String>) -> Self {
        let trimmed = token.into();
        if !trimmed.is_empty() {
            self.http_auth_token = Some(Arc::new(trimmed));
        }
        self
    }

    /// Borrow the underlying [`CloudSqlToolbox`].
    pub fn toolbox(&self) -> &CloudSqlToolbox {
        &self.toolbox
    }

    /// Process a single JSON-RPC 2.0 request frame.
    /// Returns `None` for JSON-RPC notifications (frames without an `id`).
    pub async fn handle_request(&self, req: JsonRpcRequest) -> Option<JsonRpcResponse> {
        let id = req.id?;

        if req.jsonrpc != "2.0" {
            return Some(JsonRpcResponse::err(
                id,
                -32600,
                "invalid jsonrpc version; expected '2.0'",
                None,
            ));
        }

        match req.method.as_str() {
            "initialize" => Some(JsonRpcResponse::ok(
                id,
                json!({
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": { "listChanged": false }
                    },
                    "serverInfo": {
                        "name": self.name,
                        "version": self.version
                    },
                    "instructions": "Use list_tables and describe_table for progressive schema discovery before querying. Use explain_query or query_readonly for safe, engine-locked read-only SQL execution against Google Cloud SQL."
                }),
            )),
            "ping" => Some(JsonRpcResponse::ok(id, json!({}))),
            "tools/list" => {
                let tools = self.toolbox.tool_definitions();
                Some(JsonRpcResponse::ok(id, json!({ "tools": tools })))
            }
            "tools/call" => {
                let params = req.params.unwrap_or_else(|| json!({}));
                let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
                    return Some(JsonRpcResponse::err(
                        id,
                        -32602,
                        "tools/call missing required params.name",
                        None,
                    ));
                };
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let call_result = self.toolbox.call_tool(tool_name, &args).await;
                let value = serde_json::to_value(call_result).unwrap_or_else(|e| {
                    json!({
                        "content": [{ "type": "text", "text": format!("serialization error: {e}") }],
                        "isError": true
                    })
                });
                Some(JsonRpcResponse::ok(id, value))
            }
            other => Some(JsonRpcResponse::err(
                id,
                -32601,
                format!("method not found: '{other}'"),
                None,
            )),
        }
    }

    /// Serve line-delimited JSON-RPC 2.0 MCP frames over `stdin` / `stdout`.
    pub async fn serve_stdio(&self) -> std::io::Result<()> {
        info!("cloud-sql-mcp listening on stdio");
        self.serve_io(tokio::io::stdin(), tokio::io::stdout()).await
    }

    /// Serve line-delimited JSON-RPC 2.0 MCP frames over any async reader/writer pair (powers
    /// [`McpServer::serve_stdio`] and deterministic in-memory `tokio::io::duplex` tests).
    pub async fn serve_io<R, W>(&self, reader: R, mut writer: W) -> std::io::Result<()>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut lines = BufReader::new(reader).lines();

        while let Some(line) = lines.next_line().await? {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let response = match serde_json::from_str::<JsonRpcRequest>(trimmed) {
                Ok(req) => self.handle_request(req).await,
                Err(err) => Some(JsonRpcResponse::err(
                    Value::Null,
                    -32700,
                    format!("JSON parse error: {err}"),
                    None,
                )),
            };
            if let Some(resp) = response {
                let serialized = serde_json::to_string(&resp)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                writer.write_all(serialized.as_bytes()).await?;
                writer.write_all(b"\n").await?;
                writer.flush().await?;
            }
        }
        Ok(())
    }

    /// Serve Streamable HTTP MCP requests (`POST /mcp`) and health checks (`GET /healthz`) on
    /// `bind_addr` (ideal for Cloud Run / GKE hosted MCP servers).
    pub async fn serve_http(&self, bind_addr: SocketAddr) -> std::io::Result<()> {
        let listener = TcpListener::bind(bind_addr).await?;
        self.serve_http_listener(listener).await
    }

    /// Serve Streamable HTTP MCP requests on an already-bound [`TcpListener`].
    pub async fn serve_http_listener(&self, listener: TcpListener) -> std::io::Result<()> {
        let addr = listener.local_addr()?;
        info!(
            addr = %addr,
            auth_enabled = self.http_auth_token.is_some(),
            "cloud-sql-mcp Streamable HTTP listening on /mcp"
        );

        loop {
            let (mut stream, peer) = listener.accept().await?;
            let server = self.clone();
            tokio::spawn(async move {
                if let Err(err) = handle_http_conn(&mut stream, &server).await {
                    debug!(peer = %peer, error = %err, "HTTP MCP connection ended");
                }
            });
        }
    }

    fn verify_bearer(&self, auth_header: Option<&str>) -> bool {
        let Some(expected) = &self.http_auth_token else {
            return true;
        };
        let Some(header) = auth_header else {
            return false;
        };
        let Some(provided) = header.strip_prefix("Bearer ") else {
            return false;
        };
        constant_time_eq(provided.as_bytes(), expected.as_bytes())
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn handle_http_conn(
    stream: &mut tokio::net::TcpStream,
    server: &McpServer,
) -> std::io::Result<()> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            return write_http(stream, 431, br#"{"error":"headers too large"}"#).await;
        }
    };

    let head = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = head.lines();
    let req_line = lines.next().unwrap_or_default();
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let path = parts.next().unwrap_or_default();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    let mut body = buf[header_end..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);

    if method == "GET" && path == "/healthz" {
        return write_http(
            stream,
            200,
            serde_json::to_vec(&json!({
                "status": "ok",
                "server": "cloud-sql-mcp",
                "data_api_enabled": server.data_api.enabled,
            }))
            .unwrap_or_default()
            .as_slice(),
        )
        .await;
    }

    // Stateless Serverless HTTP Data API routes (same constant-time Bearer auth)
    if server.data_api.enabled && path.starts_with("/v1/") {
        if !server.verify_bearer(headers.get("authorization").map(String::as_str)) {
            return write_http(
                stream,
                401,
                br#"{"error":"unauthorized: invalid or missing Bearer token"}"#,
            )
            .await;
        }
        return handle_data_api_route(stream, server, method, path, &body).await;
    }

    if method == "POST" && (path == "/mcp" || path == "/") {
        if !server.verify_bearer(headers.get("authorization").map(String::as_str)) {
            return write_http(
                stream,
                401,
                br#"{"error":"unauthorized: invalid or missing Bearer token"}"#,
            )
            .await;
        }

        match serde_json::from_slice::<JsonRpcRequest>(&body) {
            Ok(req) => match server.handle_request(req).await {
                Some(resp) => {
                    let bytes = serde_json::to_vec(&resp).unwrap_or_default();
                    return write_http(stream, 200, &bytes).await;
                }
                None => {
                    return write_http(stream, 202, b"").await;
                }
            },
            Err(err) => {
                warn!(error = %err, "invalid JSON-RPC body on /mcp");
                let err_resp = JsonRpcResponse::err(
                    Value::Null,
                    -32700,
                    format!("JSON parse error: {err}"),
                    None,
                );
                let bytes = serde_json::to_vec(&err_resp).unwrap_or_default();
                return write_http(stream, 400, &bytes).await;
            }
        }
    }

    write_http(
        stream,
        404,
        br#"{"error":"not found; use POST /mcp or GET /healthz"}"#,
    )
    .await
}

async fn handle_data_api_route(
    stream: &mut tokio::net::TcpStream,
    server: &McpServer,
    method: &str,
    path: &str,
    body: &[u8],
) -> std::io::Result<()> {
    if method == "GET" && path == "/v1/endpoints" {
        let payload = endpoints_catalog_json(&server.data_api);
        let bytes = serde_json::to_vec(&payload).unwrap_or_default();
        return write_http(stream, 200, &bytes).await;
    }

    if method == "POST" && path == "/v1/query" {
        let req: DataApiQueryRequest = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(err) => {
                let bytes = serde_json::to_vec(&json!({
                    "error": format!("invalid /v1/query JSON payload: {err}")
                }))
                .unwrap_or_default();
                return write_http(stream, 400, &bytes).await;
            }
        };
        let bound_sql = match bind_positional_params(&req.sql, &req.params) {
            Ok(s) => s,
            Err(err) => {
                let bytes = serde_json::to_vec(&json!({ "error": err })).unwrap_or_default();
                return write_http(stream, 400, &bytes).await;
            }
        };
        return match server.toolbox.execute_readonly_sql(&bound_sql).await {
            Ok(res) => {
                let bytes = serde_json::to_vec(&res).unwrap_or_default();
                write_http(stream, 200, &bytes).await
            }
            Err(err) => {
                let (status, payload) = guard_err_http(err);
                let bytes = serde_json::to_vec(&payload).unwrap_or_default();
                write_http(stream, status, &bytes).await
            }
        };
    }

    if method == "POST" && path == "/v1/batch" {
        let req: DataApiBatchRequest = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(err) => {
                let bytes = serde_json::to_vec(&json!({
                    "error": format!("invalid /v1/batch JSON payload: {err}")
                }))
                .unwrap_or_default();
                return write_http(stream, 400, &bytes).await;
            }
        };

        let mut results = Vec::with_capacity(req.queries.len());
        for q in &req.queries {
            let bound_sql = match bind_positional_params(&q.sql, &q.params) {
                Ok(s) => s,
                Err(err) => {
                    results.push(json!({ "ok": false, "error": err }));
                    continue;
                }
            };
            match server.toolbox.execute_readonly_sql(&bound_sql).await {
                Ok(res) => results.push(json!({ "ok": true, "result": res })),
                Err(err) => {
                    let (_, payload) = guard_err_http(err);
                    results.push(json!({ "ok": false, "error": payload }));
                }
            }
        }
        let bytes = serde_json::to_vec(&json!({ "results": results })).unwrap_or_default();
        return write_http(stream, 200, &bytes).await;
    }

    if method == "POST" {
        if let Some(ep_name) = path.strip_prefix("/v1/endpoints/") {
            let Some(ep) = server.data_api.endpoints.iter().find(|e| e.name == ep_name) else {
                let bytes = serde_json::to_vec(&json!({
                    "error": format!("named endpoint '{ep_name}' not found")
                }))
                .unwrap_or_default();
                return write_http(stream, 404, &bytes).await;
            };

            let args_val: Value = if body.is_empty() {
                json!({})
            } else {
                match serde_json::from_slice(body) {
                    Ok(v) => v,
                    Err(err) => {
                        let bytes = serde_json::to_vec(&json!({
                            "error": format!("invalid JSON body: {err}")
                        }))
                        .unwrap_or_default();
                        return write_http(stream, 400, &bytes).await;
                    }
                }
            };
            let args_map = args_val.as_object().cloned().unwrap_or_default();
            let bound_sql = match bind_named_params(ep, &args_map) {
                Ok(s) => s,
                Err(err) => {
                    let bytes = serde_json::to_vec(&json!({ "error": err })).unwrap_or_default();
                    return write_http(stream, 400, &bytes).await;
                }
            };

            let cache_key = format!("{}::{}", ep.name, bound_sql);
            if ep.cache_ttl_secs > 0 {
                if let Some(cached) = server.endpoint_cache.get(&cache_key) {
                    let bytes = serde_json::to_vec(&json!({
                        "endpoint": ep.name,
                        "cached": true,
                        "result": cached,
                    }))
                    .unwrap_or_default();
                    return write_http(stream, 200, &bytes).await;
                }
            }

            return match server.toolbox.execute_readonly_sql(&bound_sql).await {
                Ok(res) => {
                    let res_val = serde_json::to_value(&res).unwrap_or(Value::Null);
                    server
                        .endpoint_cache
                        .insert(cache_key, res_val.clone(), ep.cache_ttl_secs);
                    let bytes = serde_json::to_vec(&json!({
                        "endpoint": ep.name,
                        "cached": false,
                        "result": res_val,
                    }))
                    .unwrap_or_default();
                    write_http(stream, 200, &bytes).await
                }
                Err(err) => {
                    let (status, payload) = guard_err_http(err);
                    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
                    write_http(stream, status, &bytes).await
                }
            };
        }
    }

    write_http(
        stream,
        404,
        br#"{"error":"unknown Data API route; use POST /v1/query, POST /v1/batch, GET /v1/endpoints, or POST /v1/endpoints/<name>"}"#,
    )
    .await
}

fn guard_err_http(err: cloud_sql_guard::GuardError) -> (u16, Value) {
    use cloud_sql_guard::GuardError;
    match err {
        GuardError::ReadOnlyViolation {
            statement_kind,
            reason,
        } => (
            403,
            json!({
                "error_code": "GUARD_READ_ONLY_VIOLATION",
                "statement_kind": statement_kind,
                "message": reason,
            }),
        ),
        GuardError::PolicyViolation { rule, detail } => (
            403,
            json!({
                "error_code": "GUARD_POLICY_VIOLATION",
                "rule": rule,
                "message": detail,
            }),
        ),
        GuardError::TenantScopeViolation { column, detail } => (
            403,
            json!({
                "error_code": "GUARD_TENANT_SCOPE_VIOLATION",
                "column": column,
                "message": detail,
            }),
        ),
        GuardError::QuotaExceeded {
            agent,
            limit_kind,
            limit,
            retry_after_secs,
        } => (
            429,
            json!({
                "error_code": "GUARD_QUOTA_EXCEEDED",
                "agent": agent,
                "limit_kind": limit_kind,
                "limit": limit,
                "retry_after_secs": retry_after_secs,
            }),
        ),
        GuardError::CostBudgetExceeded { verdict } => (
            403,
            json!({
                "error_code": "GUARD_COST_BUDGET_EXCEEDED",
                "verdict": verdict,
            }),
        ),
        other => (
            400,
            json!({
                "error_code": "GUARD_EXECUTION_ERROR",
                "message": other.to_string(),
            }),
        ),
    }
}

async fn write_http(
    stream: &mut tokio::net::TcpStream,
    status: u16,
    body: &[u8],
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}
