//! Seamless **SeaORM** integration for Google Cloud SQL (PostgreSQL & MySQL) over mTLS 1.3 +
//! Automatic IAM Database Authentication.
//!
//! Wraps [`cloudsql_dialer_sqlx::CloudSqlPgPool`] / [`cloudsql_dialer_sqlx::CloudSqlMySqlPool`] into a
//! [`sea_orm::DatabaseConnection`] using `SqlxPostgresConnector::from_sqlx_postgres_pool` and
//! `SqlxMySqlConnector::from_sqlx_mysql_pool`, keeping the in-process mTLS loopback bridge alive
//! for the exact lifetime of [`CloudSqlSeaOrmConnection`].

use std::net::SocketAddr;
use std::ops::Deref;
#[cfg(feature = "postgres")]
use std::time::Duration;

use cloudsql_dialer::{Dialer, IpType};
#[cfg(feature = "mysql")]
use cloudsql_dialer_sqlx::CloudSqlMySqlPool;
#[cfg(feature = "postgres")]
use cloudsql_dialer_sqlx::CloudSqlPgPool;
use sea_orm::DatabaseConnection;
#[cfg(feature = "mysql")]
use sea_orm::SqlxMySqlConnector;
#[cfg(feature = "postgres")]
use sea_orm::SqlxPostgresConnector;
use thiserror::Error;

/// Errors returned by `cloudsql-dialer-sea-orm`.
#[derive(Debug, Error)]
pub enum Error {
    /// Error from `cloudsql-dialer-sqlx` or `cloudsql-dialer`.
    #[error("Cloud SQL SQLx bridge error: {0}")]
    SqlxBridge(#[from] cloudsql_dialer_sqlx::Error),

    /// Error returned by SeaORM.
    #[error("SeaORM error: {0}")]
    SeaOrm(#[from] sea_orm::DbErr),
}

/// Result type for `cloudsql-dialer-sea-orm`.
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
enum OwnedPool {
    #[cfg(feature = "postgres")]
    Postgres(CloudSqlPgPool),
    #[cfg(feature = "mysql")]
    Mysql(CloudSqlMySqlPool),
}

/// A [`sea_orm::DatabaseConnection`] backed by an owned in-process Cloud SQL mTLS 1.3 bridge.
///
/// Implements [`Deref<Target = DatabaseConnection>`] so it works directly with SeaORM entities,
/// `ActiveModel`, queries, transactions, and migrations (`sea-orm-migration`).
#[derive(Debug)]
pub struct CloudSqlSeaOrmConnection {
    db: DatabaseConnection,
    pool: OwnedPool,
}

impl CloudSqlSeaOrmConnection {
    /// Start configuring a PostgreSQL SeaORM connection for `instance`.
    #[cfg(feature = "postgres")]
    pub fn postgres(dialer: Dialer, instance: impl Into<String>) -> CloudSqlSeaOrmPgBuilder {
        CloudSqlSeaOrmPgBuilder {
            inner: CloudSqlPgPool::builder(dialer, instance),
        }
    }

    /// Start configuring a MySQL SeaORM connection for `instance`.
    #[cfg(feature = "mysql")]
    pub fn mysql(dialer: Dialer, instance: impl Into<String>) -> CloudSqlSeaOrmMySqlBuilder {
        CloudSqlSeaOrmMySqlBuilder {
            inner: CloudSqlMySqlPool::builder(dialer, instance),
        }
    }

    /// Borrow the underlying [`sea_orm::DatabaseConnection`].
    pub fn db(&self) -> &DatabaseConnection {
        &self.db
    }

    /// Local ephemeral loopback address (`127.0.0.1:<port>`) serving the mTLS bridge.
    pub fn proxy_addr(&self) -> SocketAddr {
        match &self.pool {
            #[cfg(feature = "postgres")]
            OwnedPool::Postgres(p) => p.proxy_addr(),
            #[cfg(feature = "mysql")]
            OwnedPool::Mysql(p) => p.proxy_addr(),
        }
    }

    /// Target Cloud SQL instance connection name.
    pub fn instance(&self) -> &str {
        match &self.pool {
            #[cfg(feature = "postgres")]
            OwnedPool::Postgres(p) => p.instance(),
            #[cfg(feature = "mysql")]
            OwnedPool::Mysql(p) => p.instance(),
        }
    }

    /// Gracefully close the SeaORM connection pool and stop the in-process mTLS bridge.
    pub async fn close(self) -> Result<()> {
        let _ = self.db.close().await;
        match self.pool {
            #[cfg(feature = "postgres")]
            OwnedPool::Postgres(p) => p.close().await,
            #[cfg(feature = "mysql")]
            OwnedPool::Mysql(p) => p.close().await,
        }
        Ok(())
    }
}

impl Deref for CloudSqlSeaOrmConnection {
    type Target = DatabaseConnection;

    fn deref(&self) -> &Self::Target {
        &self.db
    }
}

/// Fluent builder for PostgreSQL [`CloudSqlSeaOrmConnection`].
#[cfg(feature = "postgres")]
pub struct CloudSqlSeaOrmPgBuilder {
    inner: cloudsql_dialer_sqlx::CloudSqlPgPoolBuilder,
}

#[cfg(feature = "postgres")]
impl CloudSqlSeaOrmPgBuilder {
    /// Set PostgreSQL username (auto-strips `.gserviceaccount.com` when IAM auth is enabled).
    pub fn username(mut self, user: impl Into<String>) -> Self {
        self.inner = self.inner.username(user);
        self
    }

    /// Set PostgreSQL password (omit when using IAM auth).
    pub fn password(mut self, password: impl Into<String>) -> Self {
        self.inner = self.inner.password(password);
        self
    }

    /// Set PostgreSQL database name.
    pub fn database(mut self, db: impl Into<String>) -> Self {
        self.inner = self.inner.database(db);
        self
    }

    /// Enable or disable Cloud SQL Automatic IAM Database Authentication.
    pub fn iam_auth(mut self, enabled: bool) -> Self {
        self.inner = self.inner.iam_auth(enabled);
        self
    }

    /// Override IP type (`Public`, `Private`, `Psc`).
    pub fn ip_type(mut self, ip_type: IpType) -> Self {
        self.inner = self.inner.ip_type(ip_type);
        self
    }

    /// Apply Cloud Run serverless defaults (`min_connections(0)`, `max_lifetime(50m)`).
    pub fn cloud_run_defaults(mut self) -> Self {
        self.inner = self.inner.cloud_run_defaults();
        self
    }

    /// Apply Managed Connection Pooling (PgBouncer transaction mode) defaults: disables prepared
    /// statement caching (`statement_cache_capacity(0)`) + Cloud Run lifetime bounds.
    pub fn managed_pool_defaults(mut self) -> Self {
        self.inner = self.inner.managed_pool_defaults();
        self
    }

    /// Lock every PostgreSQL session to `cloudsql_session_read_only=locked`.
    pub fn readonly_locked(mut self, stmt_timeout: Duration, lock_timeout: Duration) -> Self {
        self.inner = self.inner.readonly_locked(stmt_timeout, lock_timeout);
        self
    }

    /// Connect eagerly and return [`CloudSqlSeaOrmConnection`].
    pub async fn connect(self) -> Result<CloudSqlSeaOrmConnection> {
        let pool = self.inner.connect().await?;
        let db = SqlxPostgresConnector::from_sqlx_postgres_pool(pool.pool().clone());
        Ok(CloudSqlSeaOrmConnection {
            db,
            pool: OwnedPool::Postgres(pool),
        })
    }

    /// Connect lazily (ideal for Cloud Run scale-to-zero).
    pub async fn connect_lazy(self) -> Result<CloudSqlSeaOrmConnection> {
        let pool = self.inner.connect_lazy().await?;
        let db = SqlxPostgresConnector::from_sqlx_postgres_pool(pool.pool().clone());
        Ok(CloudSqlSeaOrmConnection {
            db,
            pool: OwnedPool::Postgres(pool),
        })
    }
}

/// Fluent builder for MySQL [`CloudSqlSeaOrmConnection`].
#[cfg(feature = "mysql")]
pub struct CloudSqlSeaOrmMySqlBuilder {
    inner: cloudsql_dialer_sqlx::CloudSqlMySqlPoolBuilder,
}

#[cfg(feature = "mysql")]
impl CloudSqlSeaOrmMySqlBuilder {
    /// Set MySQL username (auto-strips `@domain` when IAM auth is enabled).
    pub fn username(mut self, user: impl Into<String>) -> Self {
        self.inner = self.inner.username(user);
        self
    }

    /// Set MySQL password (omit when using IAM auth).
    pub fn password(mut self, password: impl Into<String>) -> Self {
        self.inner = self.inner.password(password);
        self
    }

    /// Set MySQL database name.
    pub fn database(mut self, db: impl Into<String>) -> Self {
        self.inner = self.inner.database(db);
        self
    }

    /// Enable or disable Cloud SQL Automatic IAM Database Authentication.
    pub fn iam_auth(mut self, enabled: bool) -> Self {
        self.inner = self.inner.iam_auth(enabled);
        self
    }

    /// Override IP type (`Public`, `Private`, `Psc`).
    pub fn ip_type(mut self, ip_type: IpType) -> Self {
        self.inner = self.inner.ip_type(ip_type);
        self
    }

    /// Apply Cloud Run serverless defaults (`min_connections(0)`, `max_lifetime(50m)`).
    pub fn cloud_run_defaults(mut self) -> Self {
        self.inner = self.inner.cloud_run_defaults();
        self
    }

    /// Connect eagerly and return [`CloudSqlSeaOrmConnection`].
    pub async fn connect(self) -> Result<CloudSqlSeaOrmConnection> {
        let pool = self.inner.connect().await?;
        let db = SqlxMySqlConnector::from_sqlx_mysql_pool(pool.pool().clone());
        Ok(CloudSqlSeaOrmConnection {
            db,
            pool: OwnedPool::Mysql(pool),
        })
    }

    /// Connect lazily (ideal for Cloud Run scale-to-zero).
    pub async fn connect_lazy(self) -> Result<CloudSqlSeaOrmConnection> {
        let pool = self.inner.connect_lazy().await?;
        let db = SqlxMySqlConnector::from_sqlx_mysql_pool(pool.pool().clone());
        Ok(CloudSqlSeaOrmConnection {
            db,
            pool: OwnedPool::Mysql(pool),
        })
    }
}
