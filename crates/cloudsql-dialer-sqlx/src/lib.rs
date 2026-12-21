//! Seamless `sqlx` integration for Google Cloud SQL (PostgreSQL & MySQL) via
//! [`cloudsql_dialer`].
//!
//! Because `sqlx` does not currently expose a public custom transport stream trait on
//! `PgConnectOptions` / `MySqlConnectOptions`, `cloudsql-dialer-sqlx` embeds an ultra-lightweight,
//! loopback-only in-process ephemeral proxy (`127.0.0.1:0`) owned by the returned pool wrapper.
//! Every connection opened by `sqlx`'s pool is transparently tunneled over strict mTLS 1.3
//! (port 3307) with automatic ephemeral certificate rotation and IAM authentication — requiring
//! **zero external `cloud-sql-proxy` sidecars** and **zero forks of `sqlx`**.
//!
//! Both [`CloudSqlPgPool`] and [`CloudSqlMySqlPool`] implement `Deref<Target = sqlx::Pool<_>>`,
//! so they work directly with `sqlx::query!`, `sqlx::migrate!`, transactions, and prepared
//! statement caches.

#[cfg(feature = "mysql")]
pub mod mysql;
#[cfg(feature = "postgres")]
pub mod postgres;

use thiserror::Error;

#[cfg(feature = "mysql")]
pub use crate::mysql::{CloudSqlMySqlPool, CloudSqlMySqlPoolBuilder};
#[cfg(feature = "postgres")]
pub use crate::postgres::{CloudSqlPgPool, CloudSqlPgPoolBuilder};

/// Errors returned by `cloudsql-dialer-sqlx`.
#[derive(Debug, Error)]
pub enum Error {
    /// Error from `cloudsql-dialer` (authentication, Admin API, or mTLS bridge setup).
    #[error("Cloud SQL connector error: {0}")]
    Connector(#[from] cloudsql_dialer::Error),

    /// Error returned by `sqlx`.
    #[error("SQLx error: {0}")]
    Sqlx(#[from] sqlx::Error),

    /// Internal configuration error (e.g., missing loopback port).
    #[error("invalid SQLx Cloud SQL configuration: {0}")]
    Config(String),
}

/// Result type for `cloudsql-dialer-sqlx`.
pub type Result<T> = std::result::Result<T, Error>;
