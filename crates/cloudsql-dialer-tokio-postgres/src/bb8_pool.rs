//! `bb8` managed connection pool support for `cloudsql-dialer-tokio-postgres`.

use bb8::{ManageConnection, Pool};
use cloudsql_dialer::{format_postgres_iam_user, DialOptions, Dialer};
use tokio_postgres::{Client, Config};
use tracing::warn;

use crate::{connect_with_config, Error};

/// Convenience alias for a `bb8` connection pool backed by [`CloudSqlBb8Manager`].
pub type CloudSqlBb8Pool = Pool<CloudSqlBb8Manager>;

/// A `bb8::ManageConnection` implementation that opens zero-copy `tokio-postgres` connections
/// directly over Cloud SQL mTLS 1.3 streams.
#[derive(Clone, Debug)]
pub struct CloudSqlBb8Manager {
    dialer: Dialer,
    instance: String,
    pg_config: Config,
    dial_options: DialOptions,
}

impl CloudSqlBb8Manager {
    /// Create a `bb8` manager configured for automatic IAM database authentication.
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

    /// Create a `bb8` manager with an explicit `tokio_postgres::Config` and [`DialOptions`].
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
}

impl ManageConnection for CloudSqlBb8Manager {
    type Connection = Client;
    type Error = Error;

    async fn connect(&self) -> Result<Self::Connection, Self::Error> {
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
                    "bb8 pooled Cloud SQL PostgreSQL connection closed with error"
                );
            }
        });

        Ok(client)
    }

    async fn is_valid(&self, conn: &mut Self::Connection) -> Result<(), Self::Error> {
        conn.simple_query("").await?;
        Ok(())
    }

    fn has_broken(&self, conn: &mut Self::Connection) -> bool {
        conn.is_closed()
    }
}
