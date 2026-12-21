//! End-to-end mTLS 1.3 integration test for the native Google Cloud AlloyDB provider
//! (`AlloyDbDialer` + AlloyDB Admin API v1 `connectionInfo` & `:generateClientCertificate`).

use std::io::Cursor;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use cloudsql_dialer::{
    AlloyDbDialer, IpType, StaticTokenProvider, ALLOYDB_MANAGED_POOL_PORT, ALLOYDB_SERVER_PORT,
};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType, SubjectPublicKeyInfo,
};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

#[tokio::test]
async fn alloydb_dialer_completes_mtls_handshake_and_supports_managed_pool_port() {
    // Cluster CA signs both the AlloyDB server leaf cert and ephemeral client certs
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "AlloyDB Cluster CA");
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem();

    let server_key = KeyPair::generate().unwrap();
    let mut srv_params = CertificateParams::new(vec![]).unwrap();
    srv_params
        .subject_alt_names
        .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let server_cert = srv_params
        .signed_by(&server_key, &ca_cert, &ca_key)
        .unwrap();

    let mut client_roots = RootCertStore::empty();
    client_roots.add(ca_cert.der().clone()).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let client_verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), provider.clone())
            .build()
            .unwrap();
    let tls_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(
            vec![server_cert.der().clone()],
            rustls_pemfile::private_key(&mut Cursor::new(server_key.serialize_pem().as_bytes()))
                .unwrap()
                .unwrap(),
        )
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((tcp, _)) = proxy_listener.accept().await {
            if let Ok(mut tls) = acceptor.accept(tcp).await {
                let mut buf = [0u8; 4];
                if tls.read_exact(&mut buf).await.is_ok() {
                    let _ = tls.write_all(b"PONG").await;
                    let _ = tls.flush().await;
                }
            }
        }
    });

    let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_port = api_listener.local_addr().unwrap().port();
    let ca_cert_arc = Arc::new(ca_cert);
    let ca_key_arc = Arc::new(ca_key);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = api_listener.accept().await {
            let ca_pem = ca_pem.clone();
            let ca_cert = ca_cert_arc.clone();
            let ca_key = ca_key_arc.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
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
                let path = head
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or_default();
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
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    body.extend_from_slice(&tmp[..n]);
                }
                body.truncate(content_len);

                let resp = if path.ends_with("/connectionInfo") {
                    json!({
                        "ipAddress": "127.0.0.1",
                        "publicIpAddress": "127.0.0.1"
                    })
                } else if path.contains(":generateClientCertificate") {
                    let req: Value = serde_json::from_slice(&body).unwrap_or_default();
                    let spki =
                        SubjectPublicKeyInfo::from_pem(req["publicKey"].as_str().unwrap()).unwrap();
                    let mut p = CertificateParams::new(vec![]).unwrap();
                    p.distinguished_name
                        .push(DnType::CommonName, "alloydb-user");
                    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
                    let now = SystemTime::now();
                    p.not_before = (now - Duration::from_secs(120)).into();
                    p.not_after = (now + Duration::from_secs(3600)).into();
                    let cert = p.signed_by(&spki, &ca_cert, &ca_key).unwrap();
                    json!({
                        "pemCertificateChain": [cert.pem()],
                        "caCert": ca_pem
                    })
                } else {
                    json!({})
                };
                let bytes = serde_json::to_vec(&resp).unwrap();
                let http = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    bytes.len()
                );
                let _ = stream.write_all(http.as_bytes()).await;
                let _ = stream.write_all(&bytes).await;
                let _ = stream.flush().await;
            });
        }
    });

    // Verify port presets (5433 direct vs 6432 Managed Connection Pooling)
    let direct = AlloyDbDialer::builder()
        .with_token_provider(Arc::new(StaticTokenProvider::new("tok")))
        .build()
        .await
        .unwrap();
    assert_eq!(direct.server_port(), ALLOYDB_SERVER_PORT);

    let pooled = AlloyDbDialer::builder()
        .with_token_provider(Arc::new(StaticTokenProvider::new("tok")))
        .with_managed_connection_pool(true)
        .build()
        .await
        .unwrap();
    assert_eq!(pooled.server_port(), ALLOYDB_MANAGED_POOL_PORT);

    // Real mTLS 1.3 handshake + encrypted payload roundtrip against mock AlloyDB server!
    let dialer = AlloyDbDialer::builder()
        .with_token_provider(Arc::new(StaticTokenProvider::new("tok")))
        .with_api_base_url(format!("http://127.0.0.1:{api_port}"))
        .with_ip_type(IpType::Private)
        .with_server_port(proxy_port)
        .build()
        .await
        .unwrap();

    let mut tls = dialer
        .connect("projects/my-proj/locations/us-central1/clusters/prod-cluster/instances/primary")
        .await
        .unwrap();
    tls.write_all(b"PING").await.unwrap();
    tls.flush().await.unwrap();
    let mut reply = [0u8; 4];
    tls.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"PONG");
}
