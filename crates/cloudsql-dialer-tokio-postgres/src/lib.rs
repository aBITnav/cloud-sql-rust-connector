//! Zero-copy `tokio-postgres` and `deadpool` integration for Google Cloud SQL.
//!
//! Because [`cloudsql_dialer::CloudSqlStream`] already wraps the TCP socket in a strictly
//! verified mTLS 1.3 tunnel to Cloud SQL port 3307 (with optional IAM OAuth2 token embedded in the
//! ephemeral client certificate), this crate passes the stream directly into
//! `tokio_postgres::Config::connect_raw(stream, NoTls)` with **zero local loopback proxy
//! overhead**.
//!
//! # Quick Start
//!
//! ```no_run
//! use cloudsql_dialer::{Dialer, IpType, RefreshStrategy};
//! use cloudsql_dialer_tokio_postgres::connect;
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let dialer = Dialer::builder()
//!     .with_iam_auth(true)
//!     .with_ip_type(IpType::Private)
//!     .with_refresh_strategy(RefreshStrategy::Lazy)
//!     .build()
//!     .await?;
//!
//! let (client, connection) = connect(
//!     &dialer,
//!     "my-project:us-central1:prod-pg",
//!     "app-sa@my-project.iam.gserviceaccount.com",
//!     "orders",
//! )
//! .await?;
//!
//! tokio::spawn(async move {
//!     if let Err(e) = connection.await {
//!         eprintln!("postgres connection error: {e}");
//!     }
//! });
//!
//! let row = client.query_one("SELECT NOW()::text", &[]).await?;
//! println!("Server time: {}", row.get::<_, String>(0));
//! # Ok(())
//! # }
//! ```

#[cfg(feature = "bb8")]
pub mod bb8_pool;
#[cfg(feature = "deadpool")]
pub mod deadpool;

use cloudsql_dialer::{format_postgres_iam_user, CloudSqlStream, DialOptions, Dialer};
use thiserror::Error;
use tokio_postgres::tls::NoTlsStream;
use tokio_postgres::{Client, Config, Connection, NoTls};

#[cfg(feature = "bb8")]
pub use crate::bb8_pool::{CloudSqlBb8Manager, CloudSqlBb8Pool};
#[cfg(feature = "deadpool")]
pub use crate::deadpool::{CloudSqlDeadpoolManager, CloudSqlPgPool};

/// Convenience alias for the `tokio_postgres::Connection` driven over a [`CloudSqlStream`].
pub type CloudSqlConnection = Connection<CloudSqlStream, NoTlsStream>;

/// Errors returned by `cloudsql-dialer-tokio-postgres`.
#[derive(Debug, Error)]
pub enum Error {
    /// Error establishing the Cloud SQL mTLS tunnel or refreshing ephemeral certificates.
    #[error("Cloud SQL connector error: {0}")]
    Connector(#[from] cloudsql_dialer::Error),

    /// Error from the PostgreSQL wire protocol / `tokio-postgres`.
    #[error("PostgreSQL client error: {0}")]
    Postgres(#[from] tokio_postgres::Error),
}

/// Result type for `cloudsql-dialer-tokio-postgres`.
pub type Result<T> = std::result::Result<T, Error>;

/// Connect to a Google Cloud SQL for PostgreSQL instance over mTLS 1.3 using `tokio-postgres`.
///
/// Automatically normalizes IAM service account emails (stripping `.gserviceaccount.com` so
/// `sa@proj.iam.gserviceaccount.com` becomes `sa@proj.iam`). For password-based auth, use
/// [`connect_with_password`] or [`connect_with_config`].
pub async fn connect(
    dialer: &Dialer,
    instance: &str,
    user: &str,
    dbname: &str,
) -> Result<(Client, CloudSqlConnection)> {
    let mut cfg = Config::new();
    cfg.user(format_postgres_iam_user(user));
    cfg.dbname(dbname);
    connect_with_config(dialer, instance, &cfg, &DialOptions::default()).await
}

/// Connect to a Google Cloud SQL for PostgreSQL instance over mTLS 1.3 with Cloud SQL's
/// irreversible engine-level read-only session lock (`cloudsql_session_read_only=locked`) and
/// defensive query/lock timeouts—ideal for AI agents, MCP tools, and read-only analytics.
///
/// Once established, any mutation (`INSERT`, `UPDATE`, `DELETE`, `DDL`, `VACUUM`, `NOTIFY`, or
/// volatile procedural side effects) is permanently rejected by the PostgreSQL engine with
/// `SQLSTATE 25006` and cannot be overridden via `SET TRANSACTION READ WRITE`.
pub async fn connect_readonly_locked(
    dialer: &Dialer,
    instance: &str,
    user: &str,
    dbname: &str,
    statement_timeout_ms: u64,
    lock_timeout_ms: u64,
) -> Result<(Client, CloudSqlConnection)> {
    let mut cfg = Config::new();
    cfg.user(format_postgres_iam_user(user));
    cfg.dbname(dbname);
    cfg.options(format!(
        "-c cloudsql_session_read_only=locked -c statement_timeout={statement_timeout_ms} -c lock_timeout={lock_timeout_ms}"
    ));
    connect_with_config(dialer, instance, &cfg, &DialOptions::default()).await
}

/// Connect to a Google Cloud SQL for PostgreSQL instance with an explicit password.
pub async fn connect_with_password(
    dialer: &Dialer,
    instance: &str,
    user: &str,
    password: &str,
    dbname: &str,
) -> Result<(Client, CloudSqlConnection)> {
    let mut cfg = Config::new();
    cfg.user(user);
    cfg.password(password);
    cfg.dbname(dbname);
    connect_with_config(dialer, instance, &cfg, &DialOptions::default()).await
}

/// Connect to a Google Cloud SQL for PostgreSQL instance with a full `tokio_postgres::Config`
/// and per-dial [`DialOptions`].
///
/// The PostgreSQL wire protocol runs directly over the mTLS 1.3 [`CloudSqlStream`] via
/// `Config::connect_raw(stream, NoTls)` with zero extra socket hops.
pub async fn connect_with_config(
    dialer: &Dialer,
    instance: &str,
    pg_config: &Config,
    dial_options: &DialOptions,
) -> Result<(Client, CloudSqlConnection)> {
    let stream = dialer.connect_with_options(instance, dial_options).await?;
    let (client, connection) = pg_config.connect_raw(stream, NoTls).await?;
    Ok((client, connection))
}

/// Reusable connector handle binding a [`Dialer`], instance connection name, and PostgreSQL
/// configuration together.
#[derive(Clone, Debug)]
pub struct CloudSqlPgConnector {
    dialer: Dialer,
    instance: String,
    pg_config: Config,
    dial_options: DialOptions,
}

impl CloudSqlPgConnector {
    /// Create a new connector handle for a Cloud SQL PostgreSQL instance.
    pub fn new(dialer: Dialer, instance: impl Into<String>, pg_config: Config) -> Self {
        Self {
            dialer,
            instance: instance.into(),
            pg_config,
            dial_options: DialOptions::default(),
        }
    }

    /// Attach per-dial [`DialOptions`] overrides (e.g., IP type or IAM auth).
    pub fn with_dial_options(mut self, options: DialOptions) -> Self {
        self.dial_options = options;
        self
    }

    /// Open a fresh zero-copy `tokio-postgres` connection over Cloud SQL mTLS 1.3.
    pub async fn connect(&self) -> Result<(Client, CloudSqlConnection)> {
        connect_with_config(
            &self.dialer,
            &self.instance,
            &self.pg_config,
            &self.dial_options,
        )
        .await
    }

    /// Access the underlying [`Dialer`].
    pub fn dialer(&self) -> &Dialer {
        &self.dialer
    }

    /// Target Cloud SQL instance connection name.
    pub fn instance(&self) -> &str {
        &self.instance
    }
}
