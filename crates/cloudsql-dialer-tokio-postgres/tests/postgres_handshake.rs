use std::collections::HashMap;
use std::io::Cursor;
use std::sync::{Arc, Mutex};

use chrono::{Duration as ChronoDuration, Utc};
use cloudsql_dialer::{Dialer, IpType, RefreshStrategy, ServerCaMode, StaticTokenProvider};
use cloudsql_dialer_tokio_postgres::{connect, CloudSqlBb8Manager, CloudSqlDeadpoolManager};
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

/// Minimal PostgreSQL v3 wire-protocol mock running inside a real Cloud SQL mTLS 1.3 tunnel.
/// Records the StartupMessage parameters (user, database) and answers SimpleQuery with a single
/// text column containing `"cloud-sql-rust-ok"`.
async fn start_mock_pg_cloud_sql() -> (String, u16, Arc<Mutex<HashMap<String, String>>>) {
    let server_ca_key = KeyPair::generate().unwrap();
    let mut server_ca_params = CertificateParams::new(vec![]).unwrap();
    server_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    server_ca_params
        .distinguished_name
        .push(DnType::CommonName, "Mock PG Server CA");
    server_ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let server_ca_cert = server_ca_params.self_signed(&server_ca_key).unwrap();
    let server_ca_pem = server_ca_cert.pem();

    let server_leaf_key = KeyPair::generate().unwrap();
    let mut leaf_params = CertificateParams::new(vec![]).unwrap();
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "my-proj:prod-pg");
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let server_leaf_cert = leaf_params
        .signed_by(&server_leaf_key, &server_ca_cert, &server_ca_key)
        .unwrap();

    let client_ca_key = Arc::new(KeyPair::generate().unwrap());
    let mut client_ca_params = CertificateParams::new(vec![]).unwrap();
    client_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    client_ca_params
        .distinguished_name
        .push(DnType::CommonName, "Mock PG Client CA");
    client_ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let client_ca_cert = Arc::new(client_ca_params.self_signed(&client_ca_key).unwrap());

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

    let mut key_cursor = Cursor::new(server_leaf_key.serialize_pem().into_bytes());
    let server_private_key = rustls_pemfile::private_key(&mut key_cursor)
        .unwrap()
        .unwrap();

    let tls_cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(
            vec![CertificateDer::from(server_leaf_cert.der().to_vec())],
            server_private_key,
        )
        .unwrap();

    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
    let pg_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let pg_port = pg_listener.local_addr().unwrap().port();
    let captured_params = Arc::new(Mutex::new(HashMap::new()));
    let params_clone = Arc::clone(&captured_params);

    tokio::spawn(async move {
        while let Ok((tcp, _)) = pg_listener.accept().await {
            let acceptor = acceptor.clone();
            let params_clone = Arc::clone(&params_clone);
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };

                // Read PostgreSQL v3 StartupMessage: [len: u32][protocol 196608: u32][k\0v\0...\0]
                let mut len_buf = [0u8; 4];
                if tls.read_exact(&mut len_buf).await.is_err() {
                    return;
                }
                let total_len = u32::from_be_bytes(len_buf) as usize;
                let mut startup_body = vec![0u8; total_len - 4];
                if tls.read_exact(&mut startup_body).await.is_err() {
                    return;
                }

                // Parse key/value pairs after the 4-byte protocol version
                let kv_parts: Vec<&[u8]> = startup_body[4..]
                    .split(|&b| b == 0)
                    .filter(|s| !s.is_empty())
                    .collect();
                {
                    let mut map = params_clone.lock().unwrap();
                    for chunk in kv_parts.chunks_exact(2) {
                        map.insert(
                            String::from_utf8_lossy(chunk[0]).to_string(),
                            String::from_utf8_lossy(chunk[1]).to_string(),
                        );
                    }
                }

                // Send AuthenticationOk ('R', len=8, status=0) + ReadyForQuery ('Z', len=5, 'I')
                let mut handshake_resp = Vec::new();
                handshake_resp.push(b'R');
                handshake_resp.extend_from_slice(&8u32.to_be_bytes());
                handshake_resp.extend_from_slice(&0u32.to_be_bytes());
                handshake_resp.push(b'Z');
                handshake_resp.extend_from_slice(&5u32.to_be_bytes());
                handshake_resp.push(b'I');
                if tls.write_all(&handshake_resp).await.is_err() {
                    return;
                }
                let _ = tls.flush().await;

                // Handle simple queries ('Q') and Terminate ('X')
                loop {
                    let mut tag = [0u8; 1];
                    if tls.read_exact(&mut tag).await.is_err() {
                        break;
                    }
                    let mut mlen_buf = [0u8; 4];
                    if tls.read_exact(&mut mlen_buf).await.is_err() {
                        break;
                    }
                    let mlen = u32::from_be_bytes(mlen_buf) as usize;
                    let mut payload = vec![0u8; mlen.saturating_sub(4)];
                    if !payload.is_empty() && tls.read_exact(&mut payload).await.is_err() {
                        break;
                    }

                    match tag[0] {
                        b'Q' => {
                            let query = String::from_utf8_lossy(&payload)
                                .trim_end_matches('\0')
                                .trim()
                                .to_string();
                            let mut out = Vec::new();
                            if query.is_empty() {
                                // EmptyQueryResponse ('I', len=4)
                                out.push(b'I');
                                out.extend_from_slice(&4u32.to_be_bytes());
                            } else {
                                // RowDescription ('T') for 1 text column named "status"
                                let mut row_desc = Vec::new();
                                row_desc.extend_from_slice(&1i16.to_be_bytes()); // 1 field
                                row_desc.extend_from_slice(b"status\0");
                                row_desc.extend_from_slice(&0u32.to_be_bytes()); // table oid
                                row_desc.extend_from_slice(&0i16.to_be_bytes()); // col attr
                                row_desc.extend_from_slice(&25u32.to_be_bytes()); // TEXT oid=25
                                row_desc.extend_from_slice(&(-1i16).to_be_bytes()); // typlen
                                row_desc.extend_from_slice(&(-1i32).to_be_bytes()); // typmod
                                row_desc.extend_from_slice(&0i16.to_be_bytes()); // text format
                                out.push(b'T');
                                out.extend_from_slice(&((row_desc.len() + 4) as u32).to_be_bytes());
                                out.extend_from_slice(&row_desc);

                                // DataRow ('D') with value "cloud-sql-rust-ok"
                                let val = b"cloud-sql-rust-ok";
                                let mut data_row = Vec::new();
                                data_row.extend_from_slice(&1i16.to_be_bytes());
                                data_row.extend_from_slice(&(val.len() as i32).to_be_bytes());
                                data_row.extend_from_slice(val);
                                out.push(b'D');
                                out.extend_from_slice(&((data_row.len() + 4) as u32).to_be_bytes());
                                out.extend_from_slice(&data_row);

                                // CommandComplete ('C')
                                let cc = b"SELECT 1\0";
                                out.push(b'C');
                                out.extend_from_slice(&((cc.len() + 4) as u32).to_be_bytes());
                                out.extend_from_slice(cc);
                            }

                            // ReadyForQuery ('Z')
                            out.push(b'Z');
                            out.extend_from_slice(&5u32.to_be_bytes());
                            out.push(b'I');

                            if tls.write_all(&out).await.is_err() {
                                break;
                            }
                            let _ = tls.flush().await;
                        }
                        b'X' => break,
                        _ => break,
                    }
                }
            });
        }
    });

    // Mock Admin API
    let admin_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = admin_listener.accept().await {
            let server_ca_pem = server_ca_pem.clone();
            let client_ca_cert = Arc::clone(&client_ca_cert);
            let client_ca_key = Arc::clone(&client_ca_key);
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

                let resp_json = if method == "GET" && path.ends_with("/connectSettings") {
                    json!({
                        "region": "us-central1",
                        "databaseVersion": "POSTGRES_16",
                        "serverCaMode": ServerCaMode::GoogleManagedInternalCa,
                        "ipAddresses": [{ "type": "PRIMARY", "ipAddress": "127.0.0.1" }],
                        "serverCaCert": { "cert": server_ca_pem }
                    })
                } else {
                    let req: Value = serde_json::from_slice(&body).unwrap();
                    let spki = SubjectPublicKeyInfo::from_pem(req["public_key"].as_str().unwrap())
                        .unwrap();
                    let mut cp = CertificateParams::new(vec![]).unwrap();
                    cp.distinguished_name
                        .push(DnType::CommonName, "ephemeral-pg-client");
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

    (format!("http://{admin_addr}"), pg_port, captured_params)
}

#[tokio::test]
async fn zero_copy_tokio_postgres_and_deadpool_over_mtls() {
    let (admin_url, pg_port, captured) = start_mock_pg_cloud_sql().await;

    let dialer = Dialer::builder()
        .with_token_provider(Arc::new(StaticTokenProvider::new("mock-token")))
        .with_admin_api_base_url(&admin_url)
        .with_server_port(pg_port)
        .with_ip_type(IpType::Public)
        .with_iam_auth(true)
        .with_refresh_strategy(RefreshStrategy::Lazy)
        .build()
        .await
        .unwrap();

    // 1. Direct zero-copy connect()
    let (client, connection) = connect(
        &dialer,
        "my-proj:us-central1:prod-pg",
        "app-sa@my-proj.iam.gserviceaccount.com",
        "orders",
    )
    .await
    .unwrap();

    tokio::spawn(async move {
        let _ = connection.await;
    });

    let messages = client
        .simple_query("SELECT 'cloud-sql-rust-ok'")
        .await
        .unwrap();
    let row_val = messages.iter().find_map(|m| match m {
        tokio_postgres::SimpleQueryMessage::Row(r) => r.get(0).map(str::to_string),
        _ => None,
    });
    assert_eq!(row_val.as_deref(), Some("cloud-sql-rust-ok"));

    // Verify IAM username normalization (.gserviceaccount.com stripped!)
    {
        let params = captured.lock().unwrap();
        assert_eq!(
            params.get("user").map(String::as_str),
            Some("app-sa@my-proj.iam")
        );
        assert_eq!(params.get("database").map(String::as_str), Some("orders"));
    }

    // 2. Deadpool managed pool integration (creation + query + recycle)
    let manager = CloudSqlDeadpoolManager::new_iam(
        dialer.clone(),
        "my-proj:us-central1:prod-pg",
        "app-sa@my-proj.iam.gserviceaccount.com",
        "orders",
    );
    let pool = manager.pool_builder().max_size(4).build().unwrap();

    {
        let conn = pool.get().await.unwrap();
        let msgs = conn.simple_query("SELECT 1").await.unwrap();
        assert!(!msgs.is_empty());
    }
    // Check out again to exercise deadpool recycle()
    let conn2 = pool.get().await.unwrap();
    assert!(!conn2.is_closed());
    drop(conn2);

    // 3. bb8 managed pool integration (connect + is_valid + query)
    let bb8_mgr = CloudSqlBb8Manager::new_iam(
        dialer.clone(),
        "my-proj:us-central1:prod-pg",
        "app-sa@my-proj.iam.gserviceaccount.com",
        "orders",
    );
    let bb8_pool = bb8::Pool::builder()
        .max_size(4)
        .build(bb8_mgr)
        .await
        .unwrap();
    {
        let conn = bb8_pool.get().await.unwrap();
        let msgs = conn.simple_query("SELECT 1").await.unwrap();
        assert!(!msgs.is_empty());
    }

    dialer.close().await;
}
