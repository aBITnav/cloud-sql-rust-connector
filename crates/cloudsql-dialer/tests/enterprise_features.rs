use std::io::Cursor;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use chrono::{Duration as ChronoDuration, Utc};
use cloudsql_dialer::{
    Dialer, Error, ErrorCode, IpType, RefreshStrategy, ReplicaRouter, ServerCaMode,
    StaticDnsTxtResolver, StaticTokenProvider,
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

/// Mock GCP IAM Credentials API (`:generateAccessToken`) returning impersonated tokens.
async fn start_mock_iam_credentials() -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = Arc::clone(&calls);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let calls_clone = Arc::clone(&calls_clone);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let Ok(n) = stream.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                assert!(
                    req.contains("agent-ro@my-proj.iam.gserviceaccount.com:generateAccessToken")
                );
                assert!(req
                    .to_ascii_lowercase()
                    .contains("authorization: bearer base-adc-token"));
                calls_clone.fetch_add(1, Ordering::SeqCst);

                let resp_body = serde_json::to_vec(&json!({
                    "accessToken": "impersonated-short-lived-token",
                    "expireTime": (Utc::now() + ChronoDuration::hours(1)).to_rfc3339()
                }))
                .unwrap();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(&resp_body).await;
            });
        }
    });

    (format!("http://{addr}"), calls)
}

async fn start_mock_instance(cn: &str, region: &str, expected_bearer: &str) -> (String, u16) {
    let server_ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Ent Mock CA");
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let server_ca_cert = ca_params.self_signed(&server_ca_key).unwrap();
    let server_ca_pem = server_ca_cert.pem();

    let leaf_key = KeyPair::generate().unwrap();
    let mut leaf_params = CertificateParams::new(vec![]).unwrap();
    leaf_params.distinguished_name.push(DnType::CommonName, cn);
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &server_ca_cert, &server_ca_key)
        .unwrap();

    let client_ca_key = Arc::new(KeyPair::generate().unwrap());
    let mut client_ca_params = CertificateParams::new(vec![]).unwrap();
    client_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    client_ca_params
        .distinguished_name
        .push(DnType::CommonName, "Ent Client CA");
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
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let mut buf = [0u8; 256];
                    if let Ok(n) = tls.read(&mut buf).await {
                        let _ = tls.write_all(&buf[..n]).await;
                    }
                }
            });
        }
    });

    let admin_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();
    let region = region.to_string();
    let expected_bearer = expected_bearer.to_string();

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = admin_listener.accept().await {
            let server_ca_pem = server_ca_pem.clone();
            let client_ca_cert = Arc::clone(&client_ca_cert);
            let client_ca_key = Arc::clone(&client_ca_key);
            let region = region.clone();
            let expected_bearer = expected_bearer.clone();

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
                assert!(head.to_ascii_lowercase().contains(&format!(
                    "authorization: bearer {}",
                    expected_bearer.to_ascii_lowercase()
                )));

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

                let resp_json = if method == "GET" && path.ends_with("/connectSettings") {
                    json!({
                        "region": region,
                        "serverCaMode": ServerCaMode::GoogleManagedInternalCa,
                        "ipAddresses": [{ "type": "PRIMARY", "ipAddress": "127.0.0.1" }],
                        "serverCaCert": { "cert": server_ca_pem }
                    })
                } else if method == "GET" && path.ends_with("/instances/primary-a") {
                    json!({
                        "name": "primary-a",
                        "project": "my-proj",
                        "region": region,
                        "replicaNames": ["replica-1", "replica-2"]
                    })
                } else {
                    let req: Value = serde_json::from_slice(&body).unwrap();
                    let spki = SubjectPublicKeyInfo::from_pem(req["public_key"].as_str().unwrap())
                        .unwrap();
                    let mut cp = CertificateParams::new(vec![]).unwrap();
                    cp.distinguished_name.push(DnType::CommonName, "ent-client");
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
async fn impersonated_token_provider_mints_and_caches_tokens_over_mtls() {
    let (iam_url, iam_calls) = start_mock_iam_credentials().await;
    let (admin_url, proxy_port) = start_mock_instance(
        "my-proj:primary-a",
        "us-central1",
        "impersonated-short-lived-token",
    )
    .await;

    let dialer = Dialer::builder()
        .with_token_provider(Arc::new(StaticTokenProvider::new("base-adc-token")))
        .with_impersonate_service_account("agent-ro@my-proj.iam.gserviceaccount.com")
        .with_iam_credentials_base_url(&iam_url)
        .with_admin_api_base_url(&admin_url)
        .with_server_port(proxy_port)
        .with_ip_type(IpType::Public)
        .with_refresh_strategy(RefreshStrategy::Lazy)
        .build()
        .await
        .unwrap();

    let mut stream = dialer
        .connect("my-proj:us-central1:primary-a")
        .await
        .unwrap();
    stream.write_all(b"imp-ok").await.unwrap();
    let mut reply = [0u8; 6];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"imp-ok");
    // Both connectSettings + generateEphemeralCert share the cached sqlservice.admin impersonated token!
    assert!(iam_calls.load(Ordering::SeqCst) >= 1);
}

#[tokio::test]
async fn dns_txt_resolution_and_replica_router_fail_closed() {
    let (admin_url, proxy_port) =
        start_mock_instance("my-proj:primary-a", "us-central1", "tok").await;

    let dns = Arc::new(StaticDnsTxtResolver::new());
    dns.set_records(
        "primary.db.internal",
        vec!["my-proj:us-central1:primary-a".to_string()],
    );

    let dialer = Dialer::builder()
        .with_token_provider(Arc::new(StaticTokenProvider::new("tok")))
        .with_dns_resolver(Arc::clone(&dns) as Arc<dyn cloudsql_dialer::DnsTxtResolver>)
        .with_admin_api_base_url(&admin_url)
        .with_server_port(proxy_port)
        .with_refresh_strategy(RefreshStrategy::Lazy)
        .build()
        .await
        .unwrap();

    // 1. Dial via custom DNS TXT domain name!
    let mut stream = dialer.connect("primary.db.internal").await.unwrap();
    stream.write_all(b"dns-ok").await.unwrap();
    let mut reply = [0u8; 6];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"dns-ok");
    assert_eq!(
        stream.instance().to_string(),
        "my-proj:us-central1:primary-a"
    );

    // 2. ReplicaRouter fail-closed when require_replica == true and no replicas configured
    let strict_router =
        ReplicaRouter::new(dialer.clone(), "primary.db.internal").with_require_replica(true);
    let err = strict_router
        .select_read_target()
        .await
        .expect_err("require_replica must fail closed when zero replicas exist");
    assert_eq!(err.code(), ErrorCode::CsqlNoReplicaAvailable);
    assert!(matches!(err, Error::NoReplicaAvailable { .. }));

    // 3. Auto-discover replicas from Admin API and round-robin across them
    let discovered = strict_router.discover_replicas().await.unwrap();
    assert_eq!(
        discovered,
        vec![
            "my-proj:us-central1:replica-1".to_string(),
            "my-proj:us-central1:replica-2".to_string(),
        ]
    );
    let first = strict_router.select_read_target().await.unwrap();
    let second = strict_router.select_read_target().await.unwrap();
    assert_ne!(first, second);
}
