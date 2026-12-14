//! Native zero-sidecar Rust MCP (Model Context Protocol) server and embeddable agent tool
//! registry for Google Cloud SQL.
//!
//! Combines [`cloud_sql_connector`] (mTLS 1.3 + automatic IAM auth) with [`cloud_sql_guard`]
//! (engine-locked `cloudsql_session_read_only=locked`, `sqlparser` AST gate, `EXPLAIN` cost gate,
//! PII redaction, token-budgeted columnar JSON, and W3C `sqlcommenter` Query Insights tags).

pub mod data_api;
pub mod protocol;
pub mod server;
pub mod tools;

pub use data_api::{
    bind_named_params, bind_positional_params, DataApiBatchRequest, DataApiConfig,
    DataApiQueryRequest, EndpointCache, NamedEndpoint,
};
pub use protocol::{
    JsonRpcError, JsonRpcRequest, JsonRpcResponse, McpCallResult, McpContent, McpToolDefinition,
    MCP_PROTOCOL_VERSION,
};
pub use server::McpServer;
pub use tools::CloudSqlToolbox;
