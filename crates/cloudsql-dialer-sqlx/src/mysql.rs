//! MySQL `sqlx::MySqlPool` integration for Google Cloud SQL.

use std::net::SocketAddr;
use std::ops::Deref;
use std::time::Duration;

use cloudsql_dialer::{format_mysql_iam_user, AuthType, DialOptions, Dialer, IpType, LocalProxy};
use sqlx::mysql::{MySqlConnectOptions, MySqlPoolOptions, MySqlSslMode};
use sqlx::MySqlPool;

use crate::{Error, Result};

/// A `sqlx::MySqlPool` backed by an owned in-process Cloud SQL mTLS 1.3 loopback bridge.
///
/// Implements [`Deref<Target = MySqlPool>`] so it can be used anywhere `&MySqlPool` is expected.
/// Supports both MySQL 8.0/8.4 password auth (`caching_sha2_password`) and Cloud SQL Automatic
/// IAM Database Authentication.
#[derive(Debug)]
pub struct CloudSqlMySqlPool {
    pool: MySqlPool,
    proxy: LocalProxy,
    instance: String,
}

impl CloudSqlMySqlPool {
    /// Start configuring a [`CloudSqlMySqlPool`] for `instance` (`"project:region:instance"`).
    pub fn builder(dialer: Dialer, instance: impl Into<String>) -> CloudSqlMySqlPoolBuilder {
        CloudSqlMySqlPoolBuilder::new(dialer, instance)
    }

    /// Borrow the underlying `sqlx::MySqlPool`.
    pub fn pool(&self) -> &MySqlPool {
        &self.pool
    }

    /// Local ephemeral loopback address (`127.0.0.1:<port>`) used by `sqlx`.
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
    /// SQLx MySQL pool and shut down the in-process loopback bridge.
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

impl Deref for CloudSqlMySqlPool {
    type Target = MySqlPool;

    fn deref(&self) -> &Self::Target {
        &self.pool
    }
}

/// Fluent builder for [`CloudSqlMySqlPool`].
pub struct CloudSqlMySqlPoolBuilder {
    dialer: Dialer,
    instance: String,
    username: Option<String>,
    password: Option<String>,
    database: Option<String>,
    iam_auth: Option<bool>,
    dial_options: DialOptions,
    pool_options: MySqlPoolOptions,
    connect_options_hook:
        Option<Box<dyn FnOnce(MySqlConnectOptions) -> MySqlConnectOptions + Send>>,
}

impl CloudSqlMySqlPoolBuilder {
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
            pool_options: MySqlPoolOptions::new(),
            connect_options_hook: None,
        }
    }

    /// Set the MySQL database username (automatically strips `@domain` when IAM auth is enabled).
    pub fn username(mut self, user: impl Into<String>) -> Self {
        self.username = Some(user.into());
        self
    }

    /// Set the MySQL password (omit when using IAM database authentication).
    pub fn password(mut self, password: impl Into<String>) -> Self {
        self.password = Some(password.into());
        self
    }

    /// Set the target MySQL database/schema name.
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

    /// Apply opinionated Cloud Run / serverless pool settings (`min_connections(0)`,
    /// `max_lifetime(50 min)` below IAM token expiry, `idle_timeout(5 min)`, `acquire_timeout(10s)`).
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

    /// Customize `sqlx::mysql::MySqlPoolOptions`.
    pub fn pool_options(mut self, options: MySqlPoolOptions) -> Self {
        self.pool_options = options;
        self
    }

    /// Customize the generated `MySqlConnectOptions` before the pool is created.
    pub fn map_connect_options<F>(mut self, f: F) -> Self
    where
        F: FnOnce(MySqlConnectOptions) -> MySqlConnectOptions + Send + 'static,
    {
        self.connect_options_hook = Some(Box::new(f));
        self
    }

    async fn prepare(self) -> Result<(LocalProxy, MySqlConnectOptions, MySqlPoolOptions, String)> {
        let proxy = self
            .dialer
            .local_proxy_with_options(&self.instance, self.dial_options)
            .await?;

        let port = proxy
            .port()
            .ok_or_else(|| Error::Config("local proxy did not bind a TCP port".to_string()))?;

        // Outer Cloud SQL mTLS 1.3 tunnel on port 3307 already encrypts all traffic.
        let mut opts = MySqlConnectOptions::new()
            .host("127.0.0.1")
            .port(port)
            .ssl_mode(MySqlSslMode::Disabled);

        if let Some(user) = self.username {
            let formatted = if self.iam_auth.unwrap_or(false) {
                format_mysql_iam_user(&user)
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

    /// Connect eagerly to Cloud SQL MySQL and return a ready [`CloudSqlMySqlPool`].
    pub async fn connect(self) -> Result<CloudSqlMySqlPool> {
        let (proxy, opts, pool_opts, instance) = self.prepare().await?;
        let pool = pool_opts.connect_with(opts).await?;
        Ok(CloudSqlMySqlPool {
            pool,
            proxy,
            instance,
        })
    }

    /// Create a lazy [`CloudSqlMySqlPool`] that connects on first query (ideal for Cloud Run).
    pub async fn connect_lazy(self) -> Result<CloudSqlMySqlPool> {
        let (proxy, opts, pool_opts, instance) = self.prepare().await?;
        let pool = pool_opts.connect_lazy_with(opts);
        Ok(CloudSqlMySqlPool {
            pool,
            proxy,
            instance,
        })
    }
}
