use std::collections::HashMap;
use std::io::Cursor;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{Duration as ChronoDuration, Utc};
use cloudsql_dialer::{
    AccessToken, Dialer, Error, IpType, RefreshStrategy, ServerCaMode, TokenProvider,
    SQL_ADMIN_SCOPE, SQL_LOGIN_SCOPE,
};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType, SubjectPublicKeyInfo,
};
use rustls::pki_types::CertificateDer;
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

/// Mock token provider tracking which OAuth2 scopes were requested.
#[derive(Debug, Default)]
struct RecordingTokenProvider {
    requested_scopes: Mutex<Vec<Vec<String>>>,
}

#[async_trait]
impl TokenProvider for RecordingTokenProvider {
    async fn token(&self, scopes: &[&str]) -> cloudsql_dialer::Result<AccessToken> {
        let scope_vec: Vec<String> = scopes.iter().map(|s| (*s).to_string()).collect();
        self.requested_scopes
            .lock()
            .unwrap()
            .push(scope_vec.clone());

        let token_val = if scope_vec.iter().any(|s| s == SQL_LOGIN_SCOPE) {
            "mock-iam-login-token"
        } else if scope_vec.iter().any(|s| s == SQL_ADMIN_SCOPE) {
            "mock-admin-api-token"
        } else {
            "mock-other-token"
        };

        Ok(AccessToken {
            value: token_val.to_string(),
            expires_at: Some(Utc::now() + ChronoDuration::hours(1)),
        })
    }
}

struct MockCloudSqlConfig {
    region: String,
    server_cn: String,
    server_san_dns: Vec<String>,
    server_ca_mode: ServerCaMode,
    response_dns_name: Option<String>,
    psc_enabled: bool,
    sign_server_with_rogue_ca: bool,
    ephemeral_cert_ttl_secs: i64,
}

impl Default for MockCloudSqlConfig {
    fn default() -> Self {
        Self {
            region: "us-central1".to_string(),
            server_cn: "my-proj:prod-pg".to_string(),
            server_san_dns: vec![],
            server_ca_mode: ServerCaMode::GoogleManagedInternalCa,
            response_dns_name: None,
            psc_enabled: false,
            sign_server_with_rogue_ca: false,
            ephemeral_cert_ttl_secs: 3600,
        }
    }
}

struct MockCloudSql {
    admin_base_url: String,
    proxy_port: u16,
    connect_settings_calls: Arc<AtomicUsize>,
    ephemeral_cert_calls: Arc<AtomicUsize>,
    last_access_token: Arc<Mutex<Option<String>>>,
}

async fn start_mock_cloud_sql(cfg: MockCloudSqlConfig) -> MockCloudSql {
    // 1. Generate Server CA (the CA returned in connectSettings.serverCaCert)
    let server_ca_key = KeyPair::generate().unwrap();
    let mut server_ca_params = CertificateParams::new(vec![]).unwrap();
    server_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    server_ca_params
        .distinguished_name
        .push(DnType::CommonName, "Cloud SQL Mock Server CA");
    server_ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let server_ca_cert = server_ca_params.self_signed(&server_ca_key).unwrap();
    let server_ca_pem = server_ca_cert.pem();

    // Optional rogue CA for untrusted-CA negative tests
    let rogue_ca_key = KeyPair::generate().unwrap();
    let mut rogue_ca_params = CertificateParams::new(vec![]).unwrap();
    rogue_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    rogue_ca_params
        .distinguished_name
        .push(DnType::CommonName, "Rogue Untrusted CA");
    rogue_ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let rogue_ca_cert = rogue_ca_params.self_signed(&rogue_ca_key).unwrap();

    // 2. Generate Server leaf certificate for mock port-3307 mTLS endpoint
    let server_leaf_key = KeyPair::generate().unwrap();
    let mut server_leaf_params = CertificateParams::new(vec![]).unwrap();
    server_leaf_params
        .distinguished_name
        .push(DnType::CommonName, &cfg.server_cn);
    server_leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    for dns in &cfg.server_san_dns {
        server_leaf_params
            .subject_alt_names
            .push(SanType::DnsName(dns.clone().try_into().unwrap()));
    }
    let server_leaf_cert = if cfg.sign_server_with_rogue_ca {
        server_leaf_params
            .signed_by(&server_leaf_key, &rogue_ca_cert, &rogue_ca_key)
            .unwrap()
    } else {
        server_leaf_params
            .signed_by(&server_leaf_key, &server_ca_cert, &server_ca_key)
            .unwrap()
    };

    // 3. Generate Client Ephemeral CA (signs client's RSA public key in generateEphemeralCert)
    let client_ca_key = Arc::new(KeyPair::generate().unwrap());
    let mut client_ca_params = CertificateParams::new(vec![]).unwrap();
    client_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    client_ca_params
        .distinguished_name
        .push(DnType::CommonName, "Cloud SQL Mock Ephemeral Client CA");
    client_ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let client_ca_cert = Arc::new(client_ca_params.self_signed(&client_ca_key).unwrap());

    // 4. Start mock port-3307 mTLS Echo Server requiring valid client ephemeral certs
    let mut client_roots = RootCertStore::empty();
    client_roots
        .add(CertificateDer::from(client_ca_cert.der().to_vec()))
        .unwrap();

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let client_verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), Arc::clone(&provider))
            .build()
            .unwrap();

    let server_cert_chain = vec![CertificateDer::from(server_leaf_cert.der().to_vec())];
    let mut key_cursor = Cursor::new(server_leaf_key.serialize_pem().into_bytes());
    let server_private_key = rustls_pemfile::private_key(&mut key_cursor)
        .unwrap()
        .unwrap();

    let tls_server_cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .unwrap()
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(server_cert_chain, server_private_key)
        .unwrap();

    let acceptor = TlsAcceptor::from(Arc::new(tls_server_cfg));
    let mtls_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let proxy_port = mtls_listener.local_addr().unwrap().port();

    tokio::spawn(async move {
        while let Ok((tcp, _)) = mtls_listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let mut buf = [0u8; 4096];
                    loop {
                        match tls.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if tls.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                }
            });
        }
    });

    // 5. Start mock Cloud SQL Admin HTTP/1.1 API server
    let admin_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();
    let connect_settings_calls = Arc::new(AtomicUsize::new(0));
    let ephemeral_cert_calls = Arc::new(AtomicUsize::new(0));
    let last_access_token = Arc::new(Mutex::new(None));

    let cs_calls = Arc::clone(&connect_settings_calls);
    let ec_calls = Arc::clone(&ephemeral_cert_calls);
    let last_tok = Arc::clone(&last_access_token);
    let region = cfg.region;
    let ca_mode = cfg.server_ca_mode;
    let response_dns_name = cfg.response_dns_name;
    let psc_enabled = cfg.psc_enabled;
    let ttl_secs = cfg.ephemeral_cert_ttl_secs;

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = admin_listener.accept().await {
            let server_ca_pem = server_ca_pem.clone();
            let client_ca_cert = Arc::clone(&client_ca_cert);
            let client_ca_key = Arc::clone(&client_ca_key);
            let cs_calls = Arc::clone(&cs_calls);
            let ec_calls = Arc::clone(&ec_calls);
            let last_tok = Arc::clone(&last_tok);
            let region = region.clone();
            let response_dns_name = response_dns_name.clone();

            tokio::spawn(async move {
                let Some((method, path, headers, body)) = read_http_request(&mut stream).await
                else {
                    return;
                };

                // Enforce Bearer authorization header
                let auth = headers.get("authorization").cloned().unwrap_or_default();
                if !auth.starts_with("Bearer ") {
                    let _ = write_http_json(
                        &mut stream,
                        401,
                        &json!({ "error": { "message": "missing bearer token" } }),
                    )
                    .await;
                    return;
                }

                if method == "GET" && path.ends_with("/connectSettings") {
                    cs_calls.fetch_add(1, Ordering::SeqCst);
                    let mut payload = json!({
                        "kind": "sql#connectSettings",
                        "region": region,
                        "databaseVersion": "POSTGRES_16",
                        "serverCaMode": ca_mode,
                        "pscEnabled": psc_enabled,
                        "ipAddresses": [
                            { "type": "PRIMARY", "ipAddress": "127.0.0.1" },
                            { "type": "PRIVATE", "ipAddress": "127.0.0.1" }
                        ],
                        "serverCaCert": {
                            "cert": server_ca_pem,
                            "commonName": "Cloud SQL Mock Server CA"
                        }
                    });
                    if let Some(dns) = response_dns_name {
                        payload["dnsName"] = Value::String(dns);
                    }
                    let _ = write_http_json(&mut stream, 200, &payload).await;
                } else if method == "POST" && path.ends_with(":generateEphemeralCert") {
                    ec_calls.fetch_add(1, Ordering::SeqCst);
                    let req_json: Value = serde_json::from_slice(&body).unwrap();
                    let pub_key_pem = req_json["public_key"].as_str().unwrap();
                    let access_token = req_json
                        .get("access_token")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    *last_tok.lock().unwrap() = access_token;

                    // Sign the REAL 2048-bit RSA public key sent by the connector!
                    let spki = SubjectPublicKeyInfo::from_pem(pub_key_pem).unwrap();
                    let mut cert_params = CertificateParams::new(vec![]).unwrap();
                    cert_params
                        .distinguished_name
                        .push(DnType::CommonName, "ephemeral-client");
                    cert_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
                    let signed_ephemeral = cert_params
                        .signed_by(&spki, &client_ca_cert, &client_ca_key)
                        .unwrap();

                    let expiry = Utc::now() + ChronoDuration::seconds(ttl_secs);
                    let resp = json!({
                        "ephemeralCert": {
                            "cert": signed_ephemeral.pem(),
                            "expirationTime": expiry.to_rfc3339()
                        }
                    });
                    let _ = write_http_json(&mut stream, 200, &resp).await;
                } else {
                    let _ = write_http_json(
                        &mut stream,
                        404,
                        &json!({ "error": { "message": format!("unknown route {method} {path}") } }),
                    )
                    .await;
                }
            });
        }
    });

    MockCloudSql {
        admin_base_url: format!("http://{admin_addr}"),
        proxy_port,
        connect_settings_calls,
        ephemeral_cert_calls,
        last_access_token,
    }
}

async fn read_http_request(
    stream: &mut tokio::net::TcpStream,
) -> Option<(String, String, HashMap<String, String>, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };

    let header_str = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = header_str.lines();
    let request_line = lines.next()?;
    let mut req_parts = request_line.split_whitespace();
    let method = req_parts.next()?.to_string();
    let path = req_parts.next()?.to_string();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_length: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_length);

    Some((method, path, headers, body))
}

async fn write_http_json(
    stream: &mut tokio::net::TcpStream,
    status: u16,
    body: &Value,
) -> std::io::Result<()> {
    let payload = serde_json::to_vec(body).unwrap();
    let reason = match status {
        200 => "OK",
        401 => "Unauthorized",
        404 => "Not Found",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&payload).await?;
    stream.flush().await
}

#[tokio::test]
async fn mtls_internal_ca_end_to_end_and_caching() {
    let mock = start_mock_cloud_sql(MockCloudSqlConfig::default()).await;
    let tokens = Arc::new(RecordingTokenProvider::default());

    let dialer = Dialer::builder()
        .with_token_provider(tokens)
        .with_admin_api_base_url(&mock.admin_base_url)
        .with_server_port(mock.proxy_port)
        .with_ip_type(IpType::Public)
        .with_refresh_strategy(RefreshStrategy::Lazy)
        .build()
        .await
        .unwrap();

    // First dial fetches connectSettings + generateEphemeralCert and performs full mTLS handshake
    let mut stream = dialer.connect("my-proj:us-central1:prod-pg").await.unwrap();
    stream.write_all(b"hello cloud sql mtls").await.unwrap();
    stream.flush().await.unwrap();

    let mut reply = [0u8; 20];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"hello cloud sql mtls");
    assert_eq!(mock.connect_settings_calls.load(Ordering::SeqCst), 1);
    assert_eq!(mock.ephemeral_cert_calls.load(Ordering::SeqCst), 1);
    assert!(mock.last_access_token.lock().unwrap().is_none());

    // Second dial reuses cached metadata and ephemeral cert (zero extra Admin API calls!)
    let mut stream2 = dialer.connect("my-proj:us-central1:prod-pg").await.unwrap();
    stream2.write_all(b"cached").await.unwrap();
    let mut reply2 = [0u8; 6];
    stream2.read_exact(&mut reply2).await.unwrap();
    assert_eq!(&reply2, b"cached");
    assert_eq!(mock.connect_settings_calls.load(Ordering::SeqCst), 1);
    assert_eq!(mock.ephemeral_cert_calls.load(Ordering::SeqCst), 1);

    dialer.close().await;
}

#[tokio::test]
async fn mtls_cas_ca_with_trailing_dot_san() {
    let mock = start_mock_cloud_sql(MockCloudSqlConfig {
        server_cn: "unused-cas-cn".to_string(),
        // Simulate Cloud SQL CAS cert with trailing dot in SAN
        server_san_dns: vec!["prod-pg.us-central1.sql.goog.".to_string()],
        server_ca_mode: ServerCaMode::GoogleManagedCasCa,
        response_dns_name: Some("prod-pg.us-central1.sql.goog".to_string()),
        ..Default::default()
    })
    .await;

    let dialer = Dialer::builder()
        .with_token_provider(Arc::new(RecordingTokenProvider::default()))
        .with_admin_api_base_url(&mock.admin_base_url)
        .with_server_port(mock.proxy_port)
        .with_ip_type(IpType::Private)
        .with_refresh_strategy(RefreshStrategy::Lazy)
        .build()
        .await
        .unwrap();

    let mut stream = dialer.connect("my-proj:us-central1:prod-pg").await.unwrap();
    stream.write_all(b"cas-ok").await.unwrap();
    let mut reply = [0u8; 6];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"cas-ok");
    assert_eq!(stream.ip_type(), IpType::Private);
}

#[tokio::test]
async fn mtls_iam_auth_embeds_sqlservice_login_token() {
    let mock = start_mock_cloud_sql(MockCloudSqlConfig::default()).await;
    let tokens = Arc::new(RecordingTokenProvider::default());

    let dialer = Dialer::builder()
        .with_token_provider(Arc::clone(&tokens) as Arc<dyn TokenProvider>)
        .with_admin_api_base_url(&mock.admin_base_url)
        .with_server_port(mock.proxy_port)
        .with_iam_auth(true)
        .with_refresh_strategy(RefreshStrategy::Lazy)
        .build()
        .await
        .unwrap();

    let mut stream = dialer.connect("my-proj:us-central1:prod-pg").await.unwrap();
    stream.write_all(b"iam-ok").await.unwrap();
    let mut reply = [0u8; 6];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"iam-ok");

    assert_eq!(
        mock.last_access_token.lock().unwrap().as_deref(),
        Some("mock-iam-login-token")
    );

    let scopes = tokens.requested_scopes.lock().unwrap();
    assert!(scopes
        .iter()
        .any(|s| s.contains(&SQL_ADMIN_SCOPE.to_string())));
    assert!(scopes
        .iter()
        .any(|s| s.contains(&SQL_LOGIN_SCOPE.to_string())));
}

#[tokio::test]
async fn mtls_rejects_wrong_instance_cn_mitm() {
    let mock = start_mock_cloud_sql(MockCloudSqlConfig {
        server_cn: "my-proj:evil-other-instance".to_string(),
        ..Default::default()
    })
    .await;

    let dialer = Dialer::builder()
        .with_token_provider(Arc::new(RecordingTokenProvider::default()))
        .with_admin_api_base_url(&mock.admin_base_url)
        .with_server_port(mock.proxy_port)
        .with_refresh_strategy(RefreshStrategy::Lazy)
        .build()
        .await
        .unwrap();

    let err = dialer
        .connect("my-proj:us-central1:prod-pg")
        .await
        .expect_err("MITM certificate with wrong CN must be rejected");
    assert!(
        matches!(err, Error::TlsHandshake(_)),
        "expected TlsHandshake error, got: {err:?}"
    );
}

#[tokio::test]
async fn mtls_rejects_untrusted_server_ca() {
    let mock = start_mock_cloud_sql(MockCloudSqlConfig {
        sign_server_with_rogue_ca: true,
        ..Default::default()
    })
    .await;

    let dialer = Dialer::builder()
        .with_token_provider(Arc::new(RecordingTokenProvider::default()))
        .with_admin_api_base_url(&mock.admin_base_url)
        .with_server_port(mock.proxy_port)
        .with_refresh_strategy(RefreshStrategy::Lazy)
        .build()
        .await
        .unwrap();

    let err = dialer
        .connect("my-proj:us-central1:prod-pg")
        .await
        .expect_err("certificate signed by untrusted CA must be rejected");
    assert!(
        matches!(err, Error::TlsHandshake(_)),
        "expected TlsHandshake error, got: {err:?}"
    );
}

#[tokio::test]
async fn rejects_region_mismatch() {
    let mock = start_mock_cloud_sql(MockCloudSqlConfig {
        region: "europe-west1".to_string(),
        ..Default::default()
    })
    .await;

    let dialer = Dialer::builder()
        .with_token_provider(Arc::new(RecordingTokenProvider::default()))
        .with_admin_api_base_url(&mock.admin_base_url)
        .with_server_port(mock.proxy_port)
        .with_refresh_strategy(RefreshStrategy::Lazy)
        .build()
        .await
        .unwrap();

    let err = dialer
        .connect("my-proj:us-central1:prod-pg")
        .await
        .expect_err("region mismatch must be rejected");
    assert!(matches!(err, Error::RegionMismatch { .. }));
}

#[tokio::test]
async fn lazy_refresh_rotates_near_expiry_certificate() {
    let mock = start_mock_cloud_sql(MockCloudSqlConfig {
        ephemeral_cert_ttl_secs: 2,
        ..Default::default()
    })
    .await;

    let dialer = Dialer::builder()
        .with_token_provider(Arc::new(RecordingTokenProvider::default()))
        .with_admin_api_base_url(&mock.admin_base_url)
        .with_server_port(mock.proxy_port)
        .with_refresh_strategy(RefreshStrategy::Lazy)
        // Larger than 2s TTL so every dial considers the cert within refresh buffer
        .with_refresh_buffer(Duration::from_secs(30))
        .build()
        .await
        .unwrap();

    let _s1 = dialer.connect("my-proj:us-central1:prod-pg").await.unwrap();
    let _s2 = dialer.connect("my-proj:us-central1:prod-pg").await.unwrap();

    assert_eq!(mock.ephemeral_cert_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn local_proxy_tunnels_plain_tcp_over_mtls() {
    let mock = start_mock_cloud_sql(MockCloudSqlConfig::default()).await;

    let dialer = Dialer::builder()
        .with_token_provider(Arc::new(RecordingTokenProvider::default()))
        .with_admin_api_base_url(&mock.admin_base_url)
        .with_server_port(mock.proxy_port)
        .with_refresh_strategy(RefreshStrategy::Background)
        .build()
        .await
        .unwrap();

    let mut proxy = dialer
        .local_proxy("my-proj:us-central1:prod-pg")
        .await
        .unwrap();
    let addr = proxy.addr().unwrap();
    assert!(addr.ip().is_loopback());

    let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    tcp.write_all(b"via-local-proxy").await.unwrap();
    let mut reply = [0u8; 15];
    tcp.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"via-local-proxy");

    proxy.shutdown();
    dialer.close().await;
}

#[tokio::test]
async fn domain_scoped_project_end_to_end() {
    let mock = start_mock_cloud_sql(MockCloudSqlConfig {
        server_cn: "example.com:my-proj:prod-pg".to_string(),
        ..Default::default()
    })
    .await;

    let dialer = Dialer::builder()
        .with_token_provider(Arc::new(RecordingTokenProvider::default()))
        .with_admin_api_base_url(&mock.admin_base_url)
        .with_server_port(mock.proxy_port)
        .with_refresh_strategy(RefreshStrategy::Lazy)
        .build()
        .await
        .unwrap();

    let mut stream = dialer
        .connect("example.com:my-proj:us-central1:prod-pg")
        .await
        .unwrap();
    stream.write_all(b"domain-ok").await.unwrap();
    let mut reply = [0u8; 9];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"domain-ok");
}
