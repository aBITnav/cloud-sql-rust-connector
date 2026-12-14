use std::io::Cursor;
use std::sync::Arc;

use chrono::{Duration as ChronoDuration, Utc};
use cloud_sql_connector::{Dialer, IpType, RefreshStrategy, ServerCaMode, StaticTokenProvider};
use cloud_sql_guard::{AgentContext, GuardConfig, SafePgExecutor};
use cloud_sql_mcp::{CloudSqlToolbox, JsonRpcRequest, McpServer, MCP_PROTOCOL_VERSION};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SubjectPublicKeyInfo,
};
use rustls::pki_types::CertificateDer;
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

async fn start_mock_mcp_backend() -> (String, u16) {
    let server_ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "MCP Mock CA");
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
        .push(DnType::CommonName, "MCP Client CA");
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
    let pg_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let pg_port = pg_listener.local_addr().unwrap().port();

    tokio::spawn(async move {
        while let Ok((tcp, _)) = pg_listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut len_buf = [0u8; 4];
                if tls.read_exact(&mut len_buf).await.is_err() {
                    return;
                }
                let total_len = u32::from_be_bytes(len_buf) as usize;
                let mut body = vec![0u8; total_len - 4];
                if tls.read_exact(&mut body).await.is_err() {
                    return;
                }
                let init = [b'R', 0, 0, 0, 8, 0, 0, 0, 0, b'Z', 0, 0, 0, 5, b'I'];
                if tls.write_all(&init).await.is_err() {
                    return;
                }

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
                    if tag[0] != b'Q' {
                        break;
                    }
                    let q = String::from_utf8_lossy(&payload)
                        .trim_end_matches('\0')
                        .to_string();
                    let mut out = Vec::new();
                    if q.starts_with("EXPLAIN (FORMAT JSON)") {
                        push_row(
                            &mut out,
                            &["QUERY PLAN"],
                            &[
                                r#"[{"Plan":{"Node Type":"Index Scan","Index Name":"orders_pkey","Relation Name":"orders","Total Cost":4.2,"Plan Rows":1}}]"#,
                            ],
                            "EXPLAIN",
                        );
                    } else {
                        push_row(
                            &mut out,
                            &["order_id", "customer_email"],
                            &["ord-9001", "secret@example.com"],
                            "SELECT 1",
                        );
                    }
                    out.extend_from_slice(&[b'Z', 0, 0, 0, 5, b'I']);
                    if tls.write_all(&out).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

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
                } else if method == "GET" && path.ends_with("/instances") {
                    json!({
                        "items": [{
                            "name": "prod-pg",
                            "project": "my-proj",
                            "region": "us-central1",
                            "connectionName": "my-proj:us-central1:prod-pg",
                            "databaseVersion": "POSTGRES_16",
                            "state": "RUNNABLE",
                            "ipAddresses": [{ "type": "PRIMARY", "ipAddress": "127.0.0.1" }]
                        }]
                    })
                } else {
                    let req: Value = serde_json::from_slice(&body).unwrap();
                    let spki = SubjectPublicKeyInfo::from_pem(req["public_key"].as_str().unwrap())
                        .unwrap();
                    let mut cp = CertificateParams::new(vec![]).unwrap();
                    cp.distinguished_name.push(DnType::CommonName, "mcp-client");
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

    (format!("http://{admin_addr}"), pg_port)
}

fn push_row(out: &mut Vec<u8>, cols: &[&str], vals: &[&str], tag: &str) {
    let mut rd = Vec::new();
    rd.extend_from_slice(&(cols.len() as i16).to_be_bytes());
    for col in cols {
        rd.extend_from_slice(col.as_bytes());
        rd.push(0);
        rd.extend_from_slice(&0u32.to_be_bytes());
        rd.extend_from_slice(&0i16.to_be_bytes());
        rd.extend_from_slice(&25u32.to_be_bytes());
        rd.extend_from_slice(&(-1i16).to_be_bytes());
        rd.extend_from_slice(&(-1i32).to_be_bytes());
        rd.extend_from_slice(&0i16.to_be_bytes());
    }
    out.push(b'T');
    out.extend_from_slice(&((rd.len() + 4) as u32).to_be_bytes());
    out.extend_from_slice(&rd);

    let mut dr = Vec::new();
    dr.extend_from_slice(&(vals.len() as i16).to_be_bytes());
    for val in vals {
        dr.extend_from_slice(&(val.len() as i32).to_be_bytes());
        dr.extend_from_slice(val.as_bytes());
    }
    out.push(b'D');
    out.extend_from_slice(&((dr.len() + 4) as u32).to_be_bytes());
    out.extend_from_slice(&dr);

    out.push(b'C');
    out.extend_from_slice(&((tag.len() + 1 + 4) as u32).to_be_bytes());
    out.extend_from_slice(tag.as_bytes());
    out.push(0);
}

#[tokio::test]
async fn mcp_protocol_and_streamable_http_end_to_end() {
    let (admin_url, pg_port) = start_mock_mcp_backend().await;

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

    let cfg = GuardConfig {
        allow_dry_run: true,
        agent_context: Some(AgentContext::new("claude-code")),
        ..Default::default()
    };

    let exec = SafePgExecutor::new(
        dialer.clone(),
        "my-proj:us-central1:prod-pg",
        "agent@my-proj.iam.gserviceaccount.com",
        "orders",
    )
    .with_guard_config(cfg);

    let server = McpServer::new(CloudSqlToolbox::with_executor(exec));

    // 1. MCP initialize handshake
    let init_resp = server
        .handle_request(JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "initialize".to_string(),
            params: Some(json!({})),
        })
        .await
        .unwrap();
    let init_res = init_resp.result.unwrap();
    assert_eq!(init_res["protocolVersion"], MCP_PROTOCOL_VERSION);
    assert_eq!(init_res["serverInfo"]["name"], "cloud-sql-mcp");

    // 2. tools/list advertises all 9 tools (including lint_migration and diagnose_performance)
    let list_resp = server
        .handle_request(JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(2)),
            method: "tools/list".to_string(),
            params: None,
        })
        .await
        .unwrap();
    let tools = list_resp.result.unwrap()["tools"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(tools.len(), 9);
    assert!(tools.iter().any(|t| t["name"] == "lint_migration"));
    assert!(tools.iter().any(|t| t["name"] == "diagnose_performance"));

    // 3. tools/call -> query_readonly succeeds with PII redaction
    let query_resp = server
        .handle_request(JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(3)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "query_readonly",
                "arguments": { "sql": "SELECT order_id, customer_email FROM orders WHERE id = 1" }
            })),
        })
        .await
        .unwrap();
    let call_res = query_resp.result.unwrap();
    assert!(call_res.get("isError").is_none());
    let text = call_res["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("ord-9001"));
    assert!(text.contains("[REDACTED]"));
    assert!(!text.contains("secret@example.com"));

    // 4. tools/call -> destructive SQL blocked cleanly with isError: true
    let blocked_resp = server
        .handle_request(JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(4)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "query_readonly",
                "arguments": { "sql": "DROP TABLE orders" }
            })),
        })
        .await
        .unwrap();
    let blocked_res = blocked_resp.result.unwrap();
    assert_eq!(blocked_res["isError"], json!(true));
    assert!(blocked_res["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("GUARD_READ_ONLY_VIOLATION"));

    // 5. Streamable HTTP transport (GET /healthz + POST /mcp)
    let http_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let srv_clone = server.clone();
    tokio::spawn(async move {
        let _ = srv_clone.serve_http_listener(http_listener).await;
    });

    let mut tcp = TcpStream::connect(http_addr).await.unwrap();
    let body = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "tools/call",
        "params": {
            "name": "list_instances",
            "arguments": { "project": "my-proj" }
        }
    }))
    .unwrap();
    let req_raw = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    tcp.write_all(req_raw.as_bytes()).await.unwrap();
    let mut raw_resp = String::new();
    tcp.read_to_string(&mut raw_resp).await.unwrap();
    assert!(raw_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(raw_resp.contains("my-proj:us-central1:prod-pg"));

    dialer.close().await;
}
