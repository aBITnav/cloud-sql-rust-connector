//! Opt-in live Google Cloud SQL verification test.
//!
//! Run against a real Cloud SQL instance with ADC configured:
//! ```bash
//! CLOUDSQL_LIVE_INSTANCE="my-proj:us-central1:my-inst" \
//! CLOUDSQL_LIVE_IAM=true \
//! cargo test -p cloudsql-dialer --test live_gcp -- --ignored --nocapture
//! ```

use cloudsql_dialer::{DiagOptions, Dialer, IpType, RefreshStrategy};

#[tokio::test]
#[ignore = "requires live GCP credentials and CLOUDSQL_LIVE_INSTANCE"]
async fn live_cloud_sql_diagnostics_and_mtls_handshake() {
    let instance = std::env::var("CLOUDSQL_LIVE_INSTANCE")
        .expect("set CLOUDSQL_LIVE_INSTANCE=project:region:instance");
    let iam = std::env::var("CLOUDSQL_LIVE_IAM")
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);

    let dialer = Dialer::builder()
        .with_iam_auth(iam)
        .with_ip_type(IpType::Public)
        .with_refresh_strategy(RefreshStrategy::Lazy)
        .build()
        .await
        .expect("failed to build ADC dialer");

    let report = dialer
        .diagnose(
            &instance,
            &DiagOptions {
                iam_auth: Some(iam),
                ..Default::default()
            },
        )
        .await;
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    assert!(report.is_healthy(), "live diagnostics failed: {report:?}");

    dialer.close().await;
}
