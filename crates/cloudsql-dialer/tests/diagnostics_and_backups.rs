use std::io::Cursor;
use std::sync::Arc;
use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use cloudsql_dialer::{
    CheckStatus, DiagOptions, Dialer, Error, ErrorCode, IpType, RefreshStrategy, ServerCaMode,
    StaticTokenProvider,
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

struct MockAdminScenario {
    iam_flag_on: bool,
    backups_enabled: bool,
    pitr_enabled: bool,
    backup_age_hours: i64,
}

async fn start_mock_diag_cloud_sql(scenario: MockAdminScenario) -> (String, u16) {
    let server_ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Diag Server CA");
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let server_ca_cert = ca_params.self_signed(&server_ca_key).unwrap();
    let server_ca_pem = server_ca_cert.pem();

    let leaf_key = KeyPair::generate().unwrap();
    let mut leaf_params = CertificateParams::new(vec![]).unwrap();
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "my-proj:prod-pg");
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &server_ca_cert, &server_ca_key)
        .unwrap();

    let client_ca_key = Arc::new(KeyPair::generate().unwrap());
    let mut client_ca_params = CertificateParams::new(vec![]).unwrap();
    client_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    client_ca_params
        .distinguished_name
        .push(DnType::CommonName, "Diag Client CA");
    client_ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let client_ca_cert = Arc::new(client_ca_params.self_signed(&client_ca_key).unwrap());

    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(client_ca_cert.der().to_vec()))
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
    let scenario = Arc::new(scenario);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = admin_listener.accept().await {
            let server_ca_pem = server_ca_pem.clone();
            let client_ca_cert = Arc::clone(&client_ca_cert);
            let client_ca_key = Arc::clone(&client_ca_key);
            let scenario = Arc::clone(&scenario);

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

                let flags = if scenario.iam_flag_on {
                    json!([{ "name": "cloudsql.iam_authentication", "value": "on" }])
                } else {
                    json!([])
                };

                let instance_obj = json!({
                    "name": "prod-pg",
                    "project": "my-proj",
                    "region": "us-central1",
                    "connectionName": "my-proj:us-central1:prod-pg",
                    "databaseVersion": "POSTGRES_16",
                    "state": "RUNNABLE",
                    "ipAddresses": [{ "type": "PRIMARY", "ipAddress": "127.0.0.1" }],
                    "replicaNames": ["prod-pg-ro-1"],
                    "settings": {
                        "tier": "db-custom-2-7680",
                        "databaseFlags": flags,
                        "backupConfiguration": {
                            "enabled": scenario.backups_enabled,
                            "pointInTimeRecoveryEnabled": scenario.pitr_enabled
                        }
                    }
                });

                let resp_json = if method == "GET" && path.ends_with("/connectSettings") {
                    json!({
                        "region": "us-central1",
                        "databaseVersion": "POSTGRES_16",
                        "serverCaMode": ServerCaMode::GoogleManagedInternalCa,
                        "ipAddresses": [{ "type": "PRIMARY", "ipAddress": "127.0.0.1" }],
                        "serverCaCert": { "cert": server_ca_pem }
                    })
                } else if method == "GET" && path.contains("/backupRuns") {
                    let ts = Utc::now() - ChronoDuration::hours(scenario.backup_age_hours);
                    json!({
                        "items": [{
                            "id": "101",
                            "status": "SUCCESSFUL",
                            "endTime": ts.to_rfc3339()
                        }]
                    })
                } else if method == "GET" && path.ends_with("/instances/prod-pg") {
                    instance_obj
                } else if method == "GET" && path.ends_with("/instances") {
                    json!({ "items": [instance_obj] })
                } else {
                    let req: Value = serde_json::from_slice(&body).unwrap();
                    let spki = SubjectPublicKeyInfo::from_pem(req["public_key"].as_str().unwrap())
                        .unwrap();
                    let mut cp = CertificateParams::new(vec![]).unwrap();
                    cp.distinguished_name
                        .push(DnType::CommonName, "diag-client");
                    cp.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
                    let signed = cp
                        .signed_by(&spki, &client_ca_cert, &client_ca_key)
                        .unwrap();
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
async fn diagnose_passes_when_iam_flag_backups_and_mtls_are_healthy() {
    let (admin_url, proxy_port) = start_mock_diag_cloud_sql(MockAdminScenario {
        iam_flag_on: true,
        backups_enabled: true,
        pitr_enabled: true,
        backup_age_hours: 2,
    })
    .await;

    let dialer = Dialer::builder()
        .with_token_provider(Arc::new(StaticTokenProvider::new("mock-token")))
        .with_admin_api_base_url(&admin_url)
        .with_server_port(proxy_port)
        .with_iam_auth(true)
        .with_ip_type(IpType::Public)
        .with_refresh_strategy(RefreshStrategy::Lazy)
        .build()
        .await
        .unwrap();

    let report = dialer
        .diagnose("my-proj:us-central1:prod-pg", &DiagOptions::default())
        .await;
    assert_eq!(report.overall, CheckStatus::Pass);
    assert!(report.is_healthy());
    assert_eq!(report.database_version.as_deref(), Some("POSTGRES_16"));

    // Verify instance discovery
    let instances = dialer.list_instances("my-proj").await.unwrap();
    assert_eq!(instances.len(), 1);
    assert_eq!(
        instances[0].canonical_connection_name(),
        "my-proj:us-central1:prod-pg"
    );

    // Verify backup safety guard passes within 24h RPO
    let safety = dialer
        .verify_backup_safety(
            "my-proj:us-central1:prod-pg",
            Duration::from_secs(24 * 3600),
        )
        .await
        .unwrap();
    assert!(safety.safe);
    assert!(safety.pitr_enabled);
    assert!(safety.issues.is_empty());
}

#[tokio::test]
async fn diagnose_catches_missing_iam_flag_and_stale_backups() {
    let (admin_url, proxy_port) = start_mock_diag_cloud_sql(MockAdminScenario {
        iam_flag_on: false,
        backups_enabled: true,
        pitr_enabled: false,
        backup_age_hours: 48,
    })
    .await;

    let dialer = Dialer::builder()
        .with_token_provider(Arc::new(StaticTokenProvider::new("mock-token")))
        .with_admin_api_base_url(&admin_url)
        .with_server_port(proxy_port)
        .with_iam_auth(true)
        .with_ip_type(IpType::Public)
        .with_refresh_strategy(RefreshStrategy::Lazy)
        .build()
        .await
        .unwrap();

    let report = dialer
        .diagnose("my-proj:us-central1:prod-pg", &DiagOptions::default())
        .await;
    assert_eq!(report.overall, CheckStatus::Fail);

    let iam_check = report
        .checks
        .iter()
        .find(|c| c.id == "iam_db_flag")
        .unwrap();
    assert_eq!(iam_check.status, CheckStatus::Fail);
    assert!(iam_check
        .remediation
        .as_ref()
        .unwrap()
        .command
        .as_deref()
        .unwrap()
        .contains("cloudsql.iam_authentication=on"));

    let safety = dialer
        .verify_backup_safety(
            "my-proj:us-central1:prod-pg",
            Duration::from_secs(24 * 3600),
        )
        .await
        .unwrap();
    assert!(!safety.safe);
    assert!(safety.issues.iter().any(|i| i.contains("PITR")));
    assert!(safety
        .issues
        .iter()
        .any(|i| i.contains("exceeds max allowed")));
}

#[test]
fn structured_error_contains_machine_readable_code_and_remediation() {
    let err = Error::InvalidInstanceName("bad-name".to_string());
    let structured = err.to_structured();
    assert_eq!(structured.code, ErrorCode::CsqlInvalidInstanceName);
    assert!(!structured.retryable);
    assert!(structured.remediation.is_some());
}
