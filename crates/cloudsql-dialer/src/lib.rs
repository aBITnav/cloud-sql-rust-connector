//! Async Rust dialer for Google Cloud SQL (mTLS + automatic IAM database authentication).
//!
//! `cloudsql-dialer` implements the Cloud SQL connector protocol used by Google's official Go,
//! Python, Java, and Node.js connectors, without a `cloud-sql-proxy` sidecar:
//!
//! - **Ephemeral client certificates:** generates an in-memory RSA keypair and calls the public
//!   Cloud SQL Admin API (`connectSettings`, `generateEphemeralCert`).
//! - **Server verification:** verifies the server chain against the instance's `serverCaCert`
//!   and checks identity for both `GOOGLE_MANAGED_INTERNAL_CA` (`CN = project:instance`) and
//!   CAS-backed instances (DNS SANs).
//! - **IP selection:** Public, Private (VPC), or Private Service Connect, with ordered fallback.
//! - **Automatic IAM database authentication:** embeds a short-lived `sqlservice.login` token in
//!   the ephemeral certificate and formats PostgreSQL / MySQL IAM usernames.
//! - **Refresh strategies:** background refresh for long-lived processes and
//!   [`RefreshStrategy::Lazy`] for Cloud Run / scale-to-zero.
//!
//! Optional features: `dns-resolution`, `alloydb` (experimental), `replica-router`, `admin-ops`.
//!
//! # Quick Start
//!
//! ```no_run
//! use cloudsql_dialer::{Dialer, IpType, RefreshStrategy};
//!
//! # async fn example() -> cloudsql_dialer::Result<()> {
//! let dialer = Dialer::builder()
//!     .with_iam_auth(true)
//!     .with_ip_type(IpType::Private)
//!     .with_refresh_strategy(RefreshStrategy::Lazy)
//!     .build()
//!     .await?;
//!
//! let stream = dialer.connect("my-project:us-central1:prod-pg").await?;
//! println!("Connected to {} via {:?}", stream.instance(), stream.ip_type());
//! # Ok(())
//! # }
//! ```

pub mod admin_api;
#[cfg(feature = "alloydb")]
pub mod alloydb;
pub mod auth;
pub mod cache;
pub mod config;
pub mod crypto;
pub mod diagnostics;
pub mod dialer;
pub mod dns;
pub mod error;
pub mod instance;
pub mod proxy;
#[cfg(feature = "replica-router")]
pub mod router;
pub mod tls;

pub use admin_api::{
    BackupConfiguration, BackupRun, ConnectionPoolConfig, DatabaseFlag, InstanceResource,
    ServerCaMode,
};
#[cfg(feature = "alloydb")]
pub use alloydb::{
    AlloyDbClientCertResponse, AlloyDbConnectionInfo, AlloyDbDialer, AlloyDbDialerBuilder,
    AlloyDbInstanceUri, ALLOYDB_MANAGED_POOL_PORT, ALLOYDB_SERVER_PORT,
    DEFAULT_ALLOYDB_API_BASE_URL,
};
#[cfg(feature = "gcp-adc")]
pub use auth::GcpAdcTokenProvider;
pub use auth::{
    AccessToken, ImpersonatedTokenProvider, StaticTokenProvider, TokenProvider,
    CLOUD_PLATFORM_SCOPE, DEFAULT_IAM_CREDENTIALS_BASE_URL,
};
pub use cache::compute_full_jitter_delay;
pub use config::{
    AuthType, DialOptions, IpType, RefreshStrategy, CLOUD_SQL_SERVER_PORT,
    DEFAULT_ADMIN_API_BASE_URL, DEFAULT_DIAL_TIMEOUT, DEFAULT_KEEPALIVE, DEFAULT_REFRESH_BUFFER,
    SQL_ADMIN_SCOPE, SQL_LOGIN_SCOPE,
};
pub use diagnostics::{
    BackupSafetyReport, CheckStatus, DiagOptions, DiagnosticCheck, DiagnosticsReport,
};
pub use dialer::{CloudSqlStream, Dialer, DialerBuilder};
#[cfg(feature = "dns-resolution")]
pub use dns::SystemDnsTxtResolver;
pub use dns::{resolve_instance_target, DnsTxtResolver, StaticDnsTxtResolver};
pub use error::{Error, ErrorCode, Remediation, Result, StructuredError};
pub use instance::{format_mysql_iam_user, format_postgres_iam_user, InstanceConnectionName};
pub use proxy::LocalProxy;
#[cfg(feature = "replica-router")]
pub use router::ReplicaRouter;
