//! PostgreSQL `sqlx::PgPool` integration for Google Cloud SQL.

use std::net::SocketAddr;
use std::ops::Deref;
use std::time::Duration;

use cloudsql_dialer::{
    format_postgres_iam_user, AuthType, DialOptions, Dialer, IpType, LocalProxy,
};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::PgPool;

use crate::{Error, Result};

/// A `sqlx::PgPool` backed by an owned in-process Cloud SQL mTLS 1.3 loopback bridge.
///
/// Implements [`Deref<Target = PgPool>`] so it can be used seamlessly anywhere `&PgPool` is
/// expected. Dropping `CloudSqlPgPool` shuts down the in-process loopback listener cleanly.
#[derive(Debug)]
pub struct CloudSqlPgPool {
    pool: PgPool,
    proxy: LocalProxy,
    instance: String,
}

impl CloudSqlPgPool {
    /// Start configuring a [`CloudSqlPgPool`] for `instance` (`"project:region:instance"`).
    pub fn builder(dialer: Dialer, instance: impl Into<String>) -> CloudSqlPgPoolBuilder {
        CloudSqlPgPoolBuilder::new(dialer, instance)
    }

    /// Borrow the underlying `sqlx::PgPool`.
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Local ephemeral loopback address (`127.0.0.1:<port>`) used by `sqlx` to reach the mTLS bridge.
    pub fn proxy_addr(&self) -> SocketAddr {
        self.proxy
            .addr()
            .expect("TCP LocalProxy always has a bound SocketAddr")
    }

    /// Cloud SQL instance connection name.
    pub fn instance(&self) -> &str {
        &self.instance
    }

    /// Gracefully close the SQLx connection pool and stop the in-process loopback listener.
    pub async fn close(mut self) {
        self.pool.close().await;
        self.proxy.shutdown();
    }

    /// Wait for `SIGTERM` (Unix / Cloud Run scale-down) or `Ctrl-C`, then gracefully drain the
    /// SQLx connection pool and shut down the in-process loopback bridge.
    pub async fn close_on_sigterm(self) {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            match signal(SignalKind::terminate()) {
                Ok(mut sigterm) => {
                    tokio::select! {
                        _ = sigterm.recv() => {}
                        _ = tokio::signal::ctrl_c() => {}
                    }
                }
                Err(_) => {
                    let _ = tokio::signal::ctrl_c().await;
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        self.close().await;
    }
}

impl Deref for CloudSqlPgPool {
    type Target = PgPool;

    fn deref(&self) -> &Self::Target {
        &self.pool
    }
}

/// Fluent builder for [`CloudSqlPgPool`].
pub struct CloudSqlPgPoolBuilder {
    dialer: Dialer,
    instance: String,
    username: Option<String>,
    password: Option<String>,
    database: Option<String>,
    iam_auth: Option<bool>,
    dial_options: DialOptions,
    pool_options: PgPoolOptions,
    connect_options_hook: Option<Box<dyn FnOnce(PgConnectOptions) -> PgConnectOptions + Send>>,
}

impl CloudSqlPgPoolBuilder {
    /// Create a new builder targeting `instance`.
    pub fn new(dialer: Dialer, instance: impl Into<String>) -> Self {
        Self {
            dialer,
            instance: instance.into(),
            username: None,
            password: None,
            database: None,
            iam_auth: None,
            dial_options: DialOptions::default(),
            pool_options: PgPoolOptions::new(),
            connect_options_hook: None,
        }
    }

    /// Set the PostgreSQL database username (automatically strips `.gserviceaccount.com` when
    /// IAM authentication is enabled).
    pub fn username(mut self, user: impl Into<String>) -> Self {
        self.username = Some(user.into());
        self
    }

    /// Set the PostgreSQL password (only needed when not using IAM database authentication).
    pub fn password(mut self, password: impl Into<String>) -> Self {
        self.password = Some(password.into());
        self
    }

    /// Set the target PostgreSQL database name.
    pub fn database(mut self, database: impl Into<String>) -> Self {
        self.database = Some(database.into());
        self
    }

    /// Enable or disable IAM database authentication for this pool.
    pub fn iam_auth(mut self, enabled: bool) -> Self {
        self.iam_auth = Some(enabled);
        self.dial_options = self.dial_options.with_auth_type(if enabled {
            AuthType::Iam
        } else {
            AuthType::Password
        });
        self
    }

    /// Override the network IP type (`Public`, `Private`, `Psc`) for this pool.
    pub fn ip_type(mut self, ip_type: IpType) -> Self {
        self.dial_options = self.dial_options.with_ip_type(ip_type);
        self
    }

    /// Apply opinionated Cloud Run / serverless pool settings:
    /// - `min_connections(0)` so cold-start startup probes never block on DB connections
    /// - `max_lifetime(50 min)` so pooled connections rotate before the 60-min IAM token expiry
    ///   (prevents intermittent `SQLSTATE 08P01` IAM/Managed Connection Pooling desync)
    /// - `idle_timeout(5 min)` & `acquire_timeout(10s)`
    pub fn cloud_run_defaults(mut self) -> Self {
        self.pool_options = self
            .pool_options
            .min_connections(0)
            .max_connections(5)
            .max_lifetime(Duration::from_secs(50 * 60))
            .idle_timeout(Duration::from_secs(5 * 60))
            .acquire_timeout(Duration::from_secs(10));
        self
    }

    /// Apply safe settings for **Cloud SQL / AlloyDB Managed Connection Pooling (PgBouncer
    /// transaction-pooling mode)**:
    /// - Sets `statement_cache_capacity(0)` on `PgConnectOptions` so `sqlx` never hits
    ///   `prepared statement "__sqlx_1" already exists` protocol errors across pooled backends.
    /// - Enables `test_before_acquire(true)` + Cloud Run connection lifetime bounds (50 min).
    pub fn managed_pool_defaults(mut self) -> Self {
        self = self.cloud_run_defaults();
        self.pool_options = self.pool_options.test_before_acquire(true);
        let prev = self.connect_options_hook.take();
        self.connect_options_hook = Some(Box::new(move |opts| {
            let opts = match prev {
                Some(hook) => hook(opts),
                None => opts,
            };
            opts.statement_cache_capacity(0)
        }));
        self
    }

    /// Lock every PostgreSQL session in this pool to Cloud SQL's irreversible engine-level
    /// read-only mode (`cloudsql_session_read_only=locked`) with defensive statement & lock
    /// timeouts. Ideal for AI agents and MCP servers.
    pub fn readonly_locked(self, statement_timeout: Duration, lock_timeout: Duration) -> Self {
        let stmt_ms = statement_timeout.as_millis().to_string();
        let lock_ms = lock_timeout.as_millis().to_string();
        self.map_connect_options(move |opts| {
            opts.options([
                ("cloudsql_session_read_only", "locked".to_string()),
                ("statement_timeout", stmt_ms),
                ("lock_timeout", lock_ms),
            ])
        })
    }

    /// Customize `sqlx::postgres::PgPoolOptions` (max connections, acquire timeout, etc.).
    pub fn pool_options(mut self, options: PgPoolOptions) -> Self {
        self.pool_options = options;
        self
    }

    /// Customize the generated `PgConnectOptions` (e.g., `application_name`, statement cache size)
    /// before the pool is created.
    pub fn map_connect_options<F>(mut self, f: F) -> Self
    where
        F: FnOnce(PgConnectOptions) -> PgConnectOptions + Send + 'static,
    {
        self.connect_options_hook = Some(Box::new(f));
        self
    }

    async fn prepare(self) -> Result<(LocalProxy, PgConnectOptions, PgPoolOptions, String)> {
        let proxy = self
            .dialer
            .local_proxy_with_options(&self.instance, self.dial_options)
            .await?;

        let port = proxy
            .port()
            .ok_or_else(|| Error::Config("local proxy did not bind a TCP port".to_string()))?;

        // Outer Cloud SQL mTLS 1.3 tunnel on port 3307 already authenticates and encrypts traffic,
        // so inner PostgreSQL SSL negotiation is disabled over the local loopback hop.
        let mut opts = PgConnectOptions::new()
            .host("127.0.0.1")
            .port(port)
            .ssl_mode(PgSslMode::Disable);

        if let Some(user) = self.username {
            let formatted = if self.iam_auth.unwrap_or(false) {
                format_postgres_iam_user(&user)
            } else {
                user
            };
            opts = opts.username(&formatted);
        }

        if let Some(pw) = self.password {
            opts = opts.password(&pw);
        }

        if let Some(db) = self.database {
            opts = opts.database(&db);
        }

        if let Some(hook) = self.connect_options_hook {
            opts = hook(opts);
        }

        Ok((proxy, opts, self.pool_options, self.instance))
    }

    /// Connect eagerly to Cloud SQL PostgreSQL and return a ready [`CloudSqlPgPool`].
    pub async fn connect(self) -> Result<CloudSqlPgPool> {
        let (proxy, opts, pool_opts, instance) = self.prepare().await?;
        let pool = pool_opts.connect_with(opts).await?;
        Ok(CloudSqlPgPool {
            pool,
            proxy,
            instance,
        })
    }

    /// Create a lazy [`CloudSqlPgPool`] that establishes database connections only on first query.
    ///
    /// Ideal for Cloud Run / serverless services paired with `RefreshStrategy::Lazy`.
    pub async fn connect_lazy(self) -> Result<CloudSqlPgPool> {
        let (proxy, opts, pool_opts, instance) = self.prepare().await?;
        let pool = pool_opts.connect_lazy_with(opts);
        Ok(CloudSqlPgPool {
            pool,
            proxy,
            instance,
        })
    }
}
