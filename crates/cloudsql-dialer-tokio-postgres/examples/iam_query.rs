//! Example: Zero-copy `tokio-postgres` + Cloud SQL mTLS 1.3 + Automatic IAM Authentication.
//!
//! Run with:
//! ```bash
//! INSTANCE_CONNECTION_NAME="my-proj:us-central1:prod-pg" \
//! DB_USER="app-sa@my-proj.iam.gserviceaccount.com" \
//! DB_NAME="postgres" \
//! cargo run -p cloudsql-dialer-tokio-postgres --example iam_query
//! ```

use cloudsql_dialer::{Dialer, IpType, RefreshStrategy};
use cloudsql_dialer_tokio_postgres::connect;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let instance = std::env::var("INSTANCE_CONNECTION_NAME")
        .expect("set INSTANCE_CONNECTION_NAME=project:region:instance");
    let user = std::env::var("DB_USER").expect("set DB_USER (IAM email or service account)");
    let dbname = std::env::var("DB_NAME").unwrap_or_else(|_| "postgres".to_string());

    let dialer = Dialer::builder()
        .with_iam_auth(true)
        .with_ip_type(IpType::Public)
        .with_refresh_strategy(RefreshStrategy::Lazy)
        .build()
        .await?;

    let (client, connection) = connect(&dialer, &instance, &user, &dbname).await?;

    tokio::spawn(async move {
        if let Err(err) = connection.await {
            eprintln!("PostgreSQL connection error: {err}");
        }
    });

    let row = client.query_one("SELECT NOW()::text", &[]).await?;
    println!(
        "Connected to Cloud SQL! Server time: {}",
        row.get::<_, String>(0)
    );

    dialer.close().await;
    Ok(())
}
