//! Example: Cloud Run / Serverless `sqlx::PgPool` with Lazy Refresh & Automatic IAM Auth.
//!
//! Run with:
//! ```bash
//! INSTANCE_CONNECTION_NAME="my-proj:us-central1:prod-pg" \
//! DB_USER="app-sa@my-proj.iam.gserviceaccount.com" \
//! DB_NAME="postgres" \
//! cargo run -p cloudsql-dialer-sqlx --example cloud_run_pool
//! ```

use std::time::Duration;

use cloudsql_dialer::{Dialer, IpType, RefreshStrategy};
use cloudsql_dialer_sqlx::CloudSqlPgPool;
use sqlx::postgres::PgPoolOptions;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let instance = std::env::var("INSTANCE_CONNECTION_NAME")
        .expect("set INSTANCE_CONNECTION_NAME=project:region:instance");
    let user = std::env::var("DB_USER").expect("set DB_USER (IAM email or service account)");
    let dbname = std::env::var("DB_NAME").unwrap_or_else(|_| "postgres".to_string());

    // RefreshStrategy::Lazy avoids background polling tasks during Cloud Run CPU throttling.
    let dialer = Dialer::builder()
        .with_iam_auth(true)
        .with_ip_type(IpType::Private)
        .with_refresh_strategy(RefreshStrategy::Lazy)
        .build()
        .await?;

    let pool = CloudSqlPgPool::builder(dialer.clone(), &instance)
        .iam_auth(true)
        .username(&user)
        .database(&dbname)
        .pool_options(
            PgPoolOptions::new()
                .max_connections(10)
                .acquire_timeout(Duration::from_secs(10)),
        )
        .connect()
        .await?;

    let (now,): (String,) = sqlx::query_as("SELECT NOW()::text")
        .fetch_one(&*pool)
        .await?;
    println!("SQLx connected via Cloud SQL mTLS 1.3! Server time: {now}");

    pool.close().await;
    dialer.close().await;
    Ok(())
}
