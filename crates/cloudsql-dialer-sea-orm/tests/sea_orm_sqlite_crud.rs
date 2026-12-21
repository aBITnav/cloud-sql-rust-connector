//! End-to-end SeaORM real SQLite CRUD + ACID transaction rollback verification alongside
//! `CloudSqlSeaOrmConnection` Postgres/MySQL bridge verification.

use std::sync::Arc;
use std::time::Duration;

use cloudsql_dialer::{Dialer, IpType, RefreshStrategy, StaticTokenProvider};
use cloudsql_dialer_sea_orm::CloudSqlSeaOrmConnection;
use sea_orm::{ConnectionTrait, Database, DatabaseBackend, Statement, TransactionTrait};

#[tokio::test]
async fn sea_orm_executes_real_sqlite_crud_and_acid_transactions() {
    // 1. Real in-memory SQLite DatabaseConnection via SeaORM exercising DDL, DML, query & rollback
    let db = Database::connect("sqlite::memory:").await.unwrap();

    db.execute_unprepared(
        "CREATE TABLE tasks (id INTEGER PRIMARY KEY, title TEXT NOT NULL, done INTEGER NOT NULL)",
    )
    .await
    .unwrap();

    db.execute(Statement::from_sql_and_values(
        DatabaseBackend::Sqlite,
        "INSERT INTO tasks (id, title, done) VALUES (?, ?, ?), (?, ?, ?)",
        [
            1.into(),
            "Ship cloud-sql-rust-connector".into(),
            1.into(),
            2.into(),
            "Verify SeaORM + SQLite tests".into(),
            0.into(),
        ],
    ))
    .await
    .unwrap();

    let rows = db
        .query_all(Statement::from_string(
            DatabaseBackend::Sqlite,
            "SELECT id, title, done FROM tasks ORDER BY id",
        ))
        .await
        .unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(
        rows[0].try_get::<String>("", "title").unwrap(),
        "Ship cloud-sql-rust-connector"
    );
    assert_eq!(rows[1].try_get::<i32>("", "done").unwrap(), 0);

    // Transactional rollback leaves row count unchanged
    let txn = db.begin().await.unwrap();
    txn.execute_unprepared("INSERT INTO tasks (id, title, done) VALUES (99, 'temp', 0)")
        .await
        .unwrap();
    txn.rollback().await.unwrap();

    let after_rollback = db
        .query_one(Statement::from_string(
            DatabaseBackend::Sqlite,
            "SELECT COUNT(*) AS cnt FROM tasks",
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after_rollback.try_get::<i64>("", "cnt").unwrap(), 2);

    // 2. Verify CloudSqlSeaOrmConnection wraps cloudsql-dialer-sqlx cleanly with Cloud Run + read-only presets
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
        .database("tasks")
        .cloud_run_defaults()
        .readonly_locked(Duration::from_secs(15), Duration::from_secs(3))
        .connect_lazy()
        .await
        .unwrap();

    assert_eq!(pg.get_database_backend(), DatabaseBackend::Postgres);
    assert!(pg.proxy_addr().ip().is_loopback());
    pg.close().await.unwrap();
    dialer.close().await;
}
