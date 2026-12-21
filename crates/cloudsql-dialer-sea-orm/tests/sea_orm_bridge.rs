use std::sync::Arc;
use std::time::Duration;

use cloudsql_dialer::{Dialer, IpType, RefreshStrategy, StaticTokenProvider};
use cloudsql_dialer_sea_orm::CloudSqlSeaOrmConnection;
use sea_orm::ConnectionTrait;

#[tokio::test]
async fn sea_orm_lazy_postgres_and_mysql_builders_bind_loopback_bridges() {
    let dialer = Dialer::builder()
        .with_token_provider(Arc::new(StaticTokenProvider::new("mock-token")))
        .with_ip_type(IpType::Public)
        .with_refresh_strategy(RefreshStrategy::Lazy)
        .build()
        .await
        .unwrap();

    let pg = CloudSqlSeaOrmConnection::postgres(dialer.clone(), "my-proj:us-central1:prod-pg")
        .iam_auth(true)
        .username("app-sa@my-proj.iam.gserviceaccount.com")
        .database("orders")
        .cloud_run_defaults()
        .readonly_locked(Duration::from_secs(15), Duration::from_secs(3))
        .connect_lazy()
        .await
        .unwrap();

    assert_eq!(pg.instance(), "my-proj:us-central1:prod-pg");
    assert!(pg.proxy_addr().ip().is_loopback());
    // Deref<Target = sea_orm::DatabaseConnection> compiles & returns Backend
    assert_eq!(
        pg.get_database_backend(),
        sea_orm::DatabaseBackend::Postgres
    );
    pg.close().await.unwrap();

    let mysql = CloudSqlSeaOrmConnection::mysql(dialer.clone(), "my-proj:us-central1:prod-mysql")
        .iam_auth(true)
        .username("app-sa@my-proj.iam.gserviceaccount.com")
        .database("orders")
        .cloud_run_defaults()
        .connect_lazy()
        .await
        .unwrap();

    assert_eq!(mysql.instance(), "my-proj:us-central1:prod-mysql");
    assert!(mysql.proxy_addr().ip().is_loopback());
    assert_eq!(
        mysql.get_database_backend(),
        sea_orm::DatabaseBackend::MySql
    );
    mysql.close().await.unwrap();

    dialer.close().await;
}
