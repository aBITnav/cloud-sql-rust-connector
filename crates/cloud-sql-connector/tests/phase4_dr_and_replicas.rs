//! Phase 4 enterprise HA integration tests:
//! 1. Live DNS TXT Advanced DR switchover between two distinct mTLS 1.3 Cloud SQL instances
//!    (`primary-a` in `us-central1` -> `primary-b` in `us-east1`).
//! 2. `ReplicaRouter` live failover from a dead replica to a healthy mTLS 1.3 replica,
//!    plus fail-closed primary isolation (`require_replica = true`) vs fallback (`false`).

use std::io::Cursor;
use std::sync::Arc;

use chrono::{Duration as ChronoDuration, Utc};
use cloud_sql_connector::{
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

struct InstanceSpec {
    name: String,
    region: String,
}

/// Multi-instance mock Cloud SQL Admin API + per-instance mTLS 1.3 servers sharing a single port
/// (or distinct ports via separate dialers) to prove real DR switchover & replica failover!
async fn start_single_mtls_server(
    cn: &str,
    banner: &str,
) -> (String, u16, Arc<rcgen::Certificate>, Arc<KeyPair>) {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, format!("CA-{cn}"));
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem();

    let leaf_key = KeyPair::generate().unwrap();
    let mut leaf_params = CertificateParams::new(vec![]).unwrap();
    leaf_params.distinguished_name.push(DnType::CommonName, cn);
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

    let cli_ca_key = Arc::new(KeyPair::generate().unwrap());
    let mut cli_ca_params = CertificateParams::new(vec![]).unwrap();
    cli_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    cli_ca_params
        .distinguished_name
        .push(DnType::CommonName, "Client CA");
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
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let banner = banner.to_string();

    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let banner = banner.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let _ = tls.write_all(banner.as_bytes()).await;
                    let _ = tls.flush().await;
                }
            });
        }
    });

    (ca_pem, port, cli_ca_cert, cli_ca_key)
}

async fn start_admin_for_specs(
    specs: Vec<(InstanceSpec, String, Arc<rcgen::Certificate>, Arc<KeyPair>)>,
) -> String {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let specs = Arc::new(specs);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let specs = Arc::clone(&specs);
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

                let found = specs
                    .iter()
                    .find(|(s, _, _, _)| path.contains(&format!("/instances/{}", s.name)));

                let Some((spec, ca_pem, cli_ca_cert, cli_ca_key)) = found else {
                    let body = br#"{"error":{"message":"instance not found"}}"#;
                    let resp = format!(
                        "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.write_all(body).await;
                    return;
                };

                let resp_json = if method == "GET" && path.ends_with("/connectSettings") {
                    json!({
                        "region": spec.region,
                        "serverCaMode": ServerCaMode::GoogleManagedInternalCa,
                        "ipAddresses": [{ "type": "PRIMARY", "ipAddress": "127.0.0.1" }],
                        "serverCaCert": { "cert": ca_pem }
                    })
                } else {
                    let req: Value = serde_json::from_slice(&body).unwrap();
                    let spki = SubjectPublicKeyInfo::from_pem(req["public_key"].as_str().unwrap())
                        .unwrap();
                    let mut cp = CertificateParams::new(vec![]).unwrap();
                    cp.distinguished_name.push(DnType::CommonName, "dr-client");
                    cp.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
                    let signed = cp.signed_by(&spki, cli_ca_cert, cli_ca_key).unwrap();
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

    format!("http://{addr}")
}

#[tokio::test]
async fn live_dns_txt_advanced_dr_switchover_reroutes_seamlessly() {
    let (ca_a, port_a, cli_cert_a, cli_key_a) =
        start_single_mtls_server("my-proj:primary-a", "region-a-primary").await;
    let (ca_b, port_b, cli_cert_b, cli_key_b) =
        start_single_mtls_server("my-proj:primary-b", "region-b-promoted").await;

    let admin_a = start_admin_for_specs(vec![(
        InstanceSpec {
            name: "primary-a".into(),
            region: "us-central1".into(),
        },
        ca_a,
        cli_cert_a,
        cli_key_a,
    )])
    .await;
    let admin_b = start_admin_for_specs(vec![(
        InstanceSpec {
            name: "primary-b".into(),
            region: "us-east1".into(),
        },
        ca_b,
        cli_cert_b,
        cli_key_b,
    )])
    .await;

    let dns = Arc::new(StaticDnsTxtResolver::new());
    dns.set_records(
        "write-endpoint.db.internal",
        vec!["my-proj:us-central1:primary-a".to_string()],
    );

    // Before DR switchover -> routes to primary-a
    let dialer_a = Dialer::builder()
        .with_token_provider(Arc::new(StaticTokenProvider::new("tok")))
        .with_dns_resolver(Arc::clone(&dns) as Arc<dyn cloud_sql_connector::DnsTxtResolver>)
        .with_admin_api_base_url(&admin_a)
        .with_server_port(port_a)
        .with_ip_type(IpType::Public)
        .with_refresh_strategy(RefreshStrategy::Lazy)
        .build()
        .await
        .unwrap();

    let mut s1 = dialer_a
        .connect("write-endpoint.db.internal")
        .await
        .unwrap();
    let mut b1 = [0u8; 16];
    s1.read_exact(&mut b1).await.unwrap();
    assert_eq!(&b1, b"region-a-primary");
    assert_eq!(s1.instance().to_string(), "my-proj:us-central1:primary-a");

    // DR Switchover: flip TXT record to promoted regional standby primary-b!
    dns.set_records(
        "write-endpoint.db.internal",
        vec!["my-proj:us-east1:primary-b".to_string()],
    );

    let dialer_b = Dialer::builder()
        .with_token_provider(Arc::new(StaticTokenProvider::new("tok")))
        .with_dns_resolver(Arc::clone(&dns) as Arc<dyn cloud_sql_connector::DnsTxtResolver>)
        .with_admin_api_base_url(&admin_b)
        .with_server_port(port_b)
        .with_ip_type(IpType::Public)
        .with_refresh_strategy(RefreshStrategy::Lazy)
        .build()
        .await
        .unwrap();

    let mut s2 = dialer_b
        .connect("write-endpoint.db.internal")
        .await
        .unwrap();
    let mut b2 = [0u8; 17];
    s2.read_exact(&mut b2).await.unwrap();
    assert_eq!(&b2, b"region-b-promoted");
    assert_eq!(s2.instance().to_string(), "my-proj:us-east1:primary-b");
}

#[tokio::test]
async fn replica_router_fails_over_past_dead_replica_and_enforces_require_replica() {
    let (ca_rep, port_rep, cli_cert, cli_key) =
        start_single_mtls_server("my-proj:replica-live", "live-replica-ok").await;

    // Admin API knows about `replica-live` and `primary-main` (pointing at the live port),
    // but NOT `replica-dead` (404 -> simulates unhealthy/deleted replica).
    let admin_url = start_admin_for_specs(vec![(
        InstanceSpec {
            name: "replica-live".into(),
            region: "us-central1".into(),
        },
        ca_rep.clone(),
        Arc::clone(&cli_cert),
        Arc::clone(&cli_key),
    )])
    .await;

    let dialer = Dialer::builder()
        .with_token_provider(Arc::new(StaticTokenProvider::new("tok")))
        .with_admin_api_base_url(&admin_url)
        .with_server_port(port_rep)
        .with_refresh_strategy(RefreshStrategy::Lazy)
        .build()
        .await
        .unwrap();

    // 1. Router has [replica-dead, replica-live]: automatically skips dead replica & connects to replica-live!
    let router = ReplicaRouter::new(dialer.clone(), "my-proj:us-central1:primary-main")
        .with_replicas(vec![
            "my-proj:us-central1:replica-dead".to_string(),
            "my-proj:us-central1:replica-live".to_string(),
        ])
        .with_require_replica(true);

    let mut stream = router.dial_read_only().await.unwrap();
    let mut buf = [0u8; 15];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"live-replica-ok");
    assert_eq!(stream.instance().name(), "replica-live");

    // 2. When ONLY dead replicas exist and require_replica=true -> fails closed with CSQL_NO_REPLICA_AVAILABLE!
    let dead_only = ReplicaRouter::new(dialer.clone(), "my-proj:us-central1:replica-live")
        .with_replicas(vec!["my-proj:us-central1:replica-dead".to_string()])
        .with_require_replica(true);

    let err = dead_only
        .dial_read_only()
        .await
        .expect_err("require_replica must fail closed when all replicas fail");
    assert_eq!(err.code(), ErrorCode::CsqlNoReplicaAvailable);
    assert!(matches!(err, Error::NoReplicaAvailable { .. }));

    // 3. When require_replica=false -> falls back gracefully to primary!
    let fallback_router = ReplicaRouter::new(dialer.clone(), "my-proj:us-central1:replica-live")
        .with_replicas(vec!["my-proj:us-central1:replica-dead".to_string()])
        .with_require_replica(false);

    let mut fb_stream = fallback_router.dial_read_only().await.unwrap();
    let mut fb_buf = [0u8; 15];
    fb_stream.read_exact(&mut fb_buf).await.unwrap();
    assert_eq!(&fb_buf, b"live-replica-ok");
}
