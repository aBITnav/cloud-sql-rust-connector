//! Full Phase 3 E2E integration tests for `cargo-cloud-sql`:
//! - `execute_doctor` (healthy PASS vs missing IAM flag FAIL with gcloud remediation)
//! - `execute_list_instances`
//! - `execute_guarded_command` with `--verify-backup` PASS (injects DATABASE_URL, PGSSLMODE=disable,
//!   PGOPTIONS=-c cloudsql_session_read_only=locked into a real child process!)
//! - `execute_guarded_command` with `--verify-backup` FAIL (blocks child process from ever executing!)

use std::io::Cursor;
use std::sync::Arc;
use std::time::Duration;

use cargo_cloud_sql::{
    execute_doctor, execute_guarded_command, execute_list_instances, format_doctor_human,
    EngineKind, RunCommandOptions, RunOutcome,
};
use chrono::{Duration as ChronoDuration, Utc};
use cloud_sql_connector::{
    CheckStatus, Dialer, IpType, RefreshStrategy, ServerCaMode, StaticTokenProvider,
};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SubjectPublicKeyInfo,
};
use rustls::pki_types::CertificateDer;
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

async fn start_cli_mock(iam_flag_on: bool, backup_healthy: bool) -> (String, u16) {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "CLI Mock CA");
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem();

    let leaf_key = KeyPair::generate().unwrap();
    let mut leaf_params = CertificateParams::new(vec![]).unwrap();
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "my-proj:cli-pg");
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

    let cli_ca_key = Arc::new(KeyPair::generate().unwrap());
    let mut cli_ca_params = CertificateParams::new(vec![]).unwrap();
    cli_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    cli_ca_params
        .distinguished_name
        .push(DnType::CommonName, "CLI Client CA");
    cli_ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let cli_ca_cert = Arc::new(cli_ca_params.self_signed(&cli_ca_key).unwrap());

    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(cli_ca_cert.der().to_vec()))
        .unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .unwrap();
    let mut key_cursor = Cursor::new(leaf_key.serialize_pem().into_bytes());
    let server_key = rustls_pemfile::private_key(&mut key_cursor)
        .unwrap()
        .unwrap();

    let tls_cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![CertificateDer::from(leaf_cert.der().to_vec())],
            server_key,
        )
        .unwrap();

    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
    let mtls_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let proxy_port = mtls_listener.local_addr().unwrap().port();

    tokio::spawn(async move {
        while let Ok((tcp, _)) = mtls_listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let _ = acceptor.accept(tcp).await;
            });
        }
    });

    let admin_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = admin_listener.accept().await {
            let ca_pem = ca_pem.clone();
            let cli_ca_cert = Arc::clone(&cli_ca_cert);
            let cli_ca_key = Arc::clone(&cli_ca_key);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 2048];
                let header_end = loop {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..header_end]);
                let first = head.lines().next().unwrap_or_default();
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or_default();
                let path = parts.next().unwrap_or_default();
                let content_len: usize = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                let mut body = buf[header_end..].to_vec();
                while body.len() < content_len {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    body.extend_from_slice(&tmp[..n]);
                }

                let flags = if iam_flag_on {
                    json!([{ "name": "cloudsql.iam_authentication", "value": "on" }])
                } else {
                    json!([])
                };

                let inst_obj = json!({
                    "name": "cli-pg",
                    "project": "my-proj",
                    "region": "us-central1",
                    "connectionName": "my-proj:us-central1:cli-pg",
                    "databaseVersion": "POSTGRES_16",
                    "state": "RUNNABLE",
                    "ipAddresses": [{ "type": "PRIMARY", "ipAddress": "127.0.0.1" }],
                    "settings": {
                        "databaseFlags": flags,
                        "backupConfiguration": {
                            "enabled": backup_healthy,
                            "pointInTimeRecoveryEnabled": backup_healthy
                        }
                    }
                });

                let resp_json = if method == "GET" && path.ends_with("/connectSettings") {
                    json!({
                        "region": "us-central1",
                        "databaseVersion": "POSTGRES_16",
                        "serverCaMode": ServerCaMode::GoogleManagedInternalCa,
                        "ipAddresses": [{ "type": "PRIMARY", "ipAddress": "127.0.0.1" }],
                        "serverCaCert": { "cert": ca_pem }
                    })
                } else if method == "GET" && path.contains("/backupRuns") {
                    let age_hrs = if backup_healthy { 1 } else { 72 };
                    json!({
                        "items": [{
                            "id": "1",
                            "status": "SUCCESSFUL",
                            "endTime": (Utc::now() - ChronoDuration::hours(age_hrs)).to_rfc3339()
                        }]
                    })
                } else if method == "GET" && path.ends_with("/instances/cli-pg") {
                    inst_obj
                } else if method == "GET" && path.ends_with("/instances") {
                    json!({ "items": [inst_obj] })
                } else {
                    let req: Value = serde_json::from_slice(&body).unwrap();
                    let spki = SubjectPublicKeyInfo::from_pem(req["public_key"].as_str().unwrap())
                        .unwrap();
                    let mut cp = CertificateParams::new(vec![]).unwrap();
                    cp.distinguished_name.push(DnType::CommonName, "cli-client");
                    cp.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
                    let signed = cp.signed_by(&spki, &cli_ca_cert, &cli_ca_key).unwrap();
                    json!({
                        "ephemeralCert": {
                            "cert": signed.pem(),
                            "expirationTime": (Utc::now() + ChronoDuration::hours(1)).to_rfc3339()
                        }
                    })
                };

                let bytes = serde_json::to_vec(&resp_json).unwrap();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    bytes.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(&bytes).await;
            });
        }
    });

    (format!("http://{admin_addr}"), proxy_port)
}

#[tokio::test]
async fn cargo_cloud_sql_doctor_ls_and_backup_verified_run_end_to_end() {
    let (admin_url, proxy_port) = start_cli_mock(true, true).await;

    let dialer = Dialer::builder()
        .with_token_provider(Arc::new(StaticTokenProvider::new("mock-tok")))
        .with_admin_api_base_url(&admin_url)
        .with_server_port(proxy_port)
        .with_iam_auth(true)
        .with_refresh_strategy(RefreshStrategy::Lazy)
        .build()
        .await
        .unwrap();

    // 1. doctor passes & human formatter renders cleanly
    let report = execute_doctor(
        &dialer,
        "my-proj:us-central1:cli-pg",
        true,
        IpType::Public,
        true,
    )
    .await;
    assert_eq!(report.overall, CheckStatus::Pass);
    let rendered = format_doctor_human(&report);
    assert!(rendered.contains("[PASS]"));

    // 2. ls discovers instance
    let instances = execute_list_instances(&dialer, "my-proj").await.unwrap();
    assert_eq!(instances.len(), 1);
    assert_eq!(
        instances[0].canonical_connection_name(),
        "my-proj:us-central1:cli-pg"
    );

    // 3. run --verify-backup --readonly-locked executes real child process with injected env!
    let outcome = execute_guarded_command(
        &dialer,
        &RunCommandOptions {
            instance: "my-proj:us-central1:cli-pg".to_string(),
            engine: EngineKind::Postgres,
            user: "ci-sa@my-proj.iam.gserviceaccount.com".to_string(),
            password: None,
            database: "orders".to_string(),
            iam_auth: true,
            ip_type: IpType::Public,
            readonly_locked: true,
            verify_backup: true,
            max_backup_age: Duration::from_secs(24 * 3600),
            lint_path: None,
            lint_fail_on_warning: false,
            cmd: vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "test \"$PGUSER\" = \"ci-sa@my-proj.iam\" && test \"$PGSSLMODE\" = \"disable\" && test \"$PGOPTIONS\" = \"-c cloudsql_session_read_only=locked\" && echo \"$DATABASE_URL\" | grep -q 'sslmode=disable'".to_string(),
            ],
        },
    )
    .await
    .unwrap();

    match outcome {
        RunOutcome::Completed {
            exit_code,
            backup_report,
            ..
        } => {
            assert_eq!(exit_code, 0);
            assert!(backup_report.unwrap().safe);
        }
        other => panic!("expected pass, got: {other:?}"),
    }

    dialer.close().await;
}

#[tokio::test]
async fn cargo_cloud_sql_verify_backup_blocks_unsafe_migration_before_spawning_child() {
    let (admin_url, proxy_port) = start_cli_mock(false, false).await;

    let dialer = Dialer::builder()
        .with_token_provider(Arc::new(StaticTokenProvider::new("mock-tok")))
        .with_admin_api_base_url(&admin_url)
        .with_server_port(proxy_port)
        .with_iam_auth(true)
        .with_refresh_strategy(RefreshStrategy::Lazy)
        .build()
        .await
        .unwrap();

    // Doctor reports IAM flag FAIL with copy-paste gcloud remediation
    let report = execute_doctor(
        &dialer,
        "my-proj:us-central1:cli-pg",
        true,
        IpType::Public,
        true,
    )
    .await;
    assert_eq!(report.overall, CheckStatus::Fail);
    assert!(format_doctor_human(&report).contains("gcloud sql instances patch"));

    // Child command uses `false` (would exit 1 if ever spawned); must be blocked BEFORE spawning!
    let outcome = execute_guarded_command(
        &dialer,
        &RunCommandOptions {
            instance: "my-proj:us-central1:cli-pg".to_string(),
            engine: EngineKind::Postgres,
            user: "ci@my-proj.iam".to_string(),
            password: None,
            database: "orders".to_string(),
            iam_auth: true,
            ip_type: IpType::Public,
            readonly_locked: false,
            verify_backup: true,
            max_backup_age: Duration::from_secs(24 * 3600),
            lint_path: None,
            lint_fail_on_warning: false,
            cmd: vec!["/usr/bin/false".to_string()],
        },
    )
    .await
    .unwrap();

    match outcome {
        RunOutcome::BlockedByBackupGuard(report) => {
            assert!(!report.safe);
            assert!(!report.issues.is_empty());
        }
        other => {
            panic!("unsafe migration MUST be blocked before spawning child process, got: {other:?}")
        }
    }

    // Also test --lint blocking a lock-hazard DDL migration before spawning child!
    let tmp_dir = std::env::temp_dir().join(format!("csql_lint_test_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let bad_mig = tmp_dir.join("001_unsafe.sql");
    std::fs::write(
        &bad_mig,
        "CREATE INDEX idx_orders_status ON orders (status);\nALTER TABLE orders ALTER COLUMN amount TYPE NUMERIC(12,2);",
    )
    .unwrap();

    let lint_outcome = execute_guarded_command(
        &dialer,
        &RunCommandOptions {
            instance: "my-proj:us-central1:cli-pg".to_string(),
            engine: EngineKind::Postgres,
            user: "ci@my-proj.iam".to_string(),
            password: None,
            database: "orders".to_string(),
            iam_auth: true,
            ip_type: IpType::Public,
            readonly_locked: false,
            verify_backup: false,
            max_backup_age: Duration::from_secs(24 * 3600),
            lint_path: Some(bad_mig),
            lint_fail_on_warning: false,
            cmd: vec!["/usr/bin/false".to_string()],
        },
    )
    .await
    .unwrap();

    let _ = std::fs::remove_dir_all(&tmp_dir);

    match lint_outcome {
        RunOutcome::BlockedByMigrationLint(report) => {
            assert!(!report.passed);
            assert!(report.error_count >= 2);
        }
        other => panic!("expected BlockedByMigrationLint, got: {other:?}"),
    }

    dialer.close().await;
}
