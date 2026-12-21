//! `deadpool` managed connection pool support for `cloudsql-dialer-tokio-postgres`.

use cloudsql_dialer::{format_postgres_iam_user, DialOptions, Dialer};
use deadpool::managed::{Manager, Metrics, Pool, PoolBuilder, RecycleError, RecycleResult};
use tokio_postgres::{Client, Config};
use tracing::warn;

use crate::{connect_with_config, Error};

/// Convenience alias for a `deadpool` connection pool backed by [`CloudSqlDeadpoolManager`].
pub type CloudSqlPgPool = Pool<CloudSqlDeadpoolManager>;

/// A `deadpool::managed::Manager` that creates zero-copy `tokio-postgres` connections directly
/// over Cloud SQL mTLS 1.3 streams.
#[derive(Clone, Debug)]
pub struct CloudSqlDeadpoolManager {
    dialer: Dialer,
    instance: String,
    pg_config: Config,
    dial_options: DialOptions,
}

impl CloudSqlDeadpoolManager {
    /// Create a manager configured for IAM database authentication (automatically normalizing
    /// `.gserviceaccount.com` suffixes for PostgreSQL).
    pub fn new_iam(
        dialer: Dialer,
        instance: impl Into<String>,
        iam_user: &str,
        dbname: &str,
    ) -> Self {
        let mut cfg = Config::new();
        cfg.user(format_postgres_iam_user(iam_user));
        cfg.dbname(dbname);
        Self {
            dialer,
            instance: instance.into(),
            pg_config: cfg,
            dial_options: DialOptions::new().with_iam_auth(true),
        }
    }

    /// Create a manager with an explicit `tokio_postgres::Config` and optional per-dial overrides.
    pub fn with_config(
        dialer: Dialer,
        instance: impl Into<String>,
        pg_config: Config,
        dial_options: DialOptions,
    ) -> Self {
        Self {
            dialer,
            instance: instance.into(),
            pg_config,
            dial_options,
        }
    }

    /// Return a `deadpool::managed::PoolBuilder` configured with the Tokio 1 runtime.
    pub fn pool_builder(self) -> PoolBuilder<Self> {
        Pool::builder(self).runtime(deadpool::Runtime::Tokio1)
    }
}

impl Manager for CloudSqlDeadpoolManager {
    type Type = Client;
    type Error = Error;

    async fn create(&self) -> Result<Client, Error> {
        let (client, connection) = connect_with_config(
            &self.dialer,
            &self.instance,
            &self.pg_config,
            &self.dial_options,
        )
        .await?;

        let instance = self.instance.clone();
        tokio::spawn(async move {
            if let Err(err) = connection.await {
                warn!(
                    instance = %instance,
                    error = %err,
                    "pooled Cloud SQL PostgreSQL connection closed with error"
                );
            }
        });

        Ok(client)
    }

    async fn recycle(&self, client: &mut Client, _metrics: &Metrics) -> RecycleResult<Error> {
        if client.is_closed() {
            return Err(RecycleError::message("PostgreSQL connection is closed"));
        }
        client
            .simple_query("")
            .await
            .map_err(|e| RecycleError::Backend(Error::Postgres(e)))?;
        Ok(())
    }
}
