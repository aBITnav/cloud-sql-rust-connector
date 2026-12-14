//! Full multi-turn autonomous AI agent workflow test over MCP 2025-03-26 JSON-RPC backed by a
//! real in-memory SQLite database tunneled through Cloud SQL mTLS 1.3.

use std::io::Cursor;
use std::sync::Arc;

use chrono::{Duration as ChronoDuration, Utc};
use cloud_sql_connector::{Dialer, IpType, RefreshStrategy, ServerCaMode, StaticTokenProvider};
use cloud_sql_guard::{AgentContext, GuardConfig, SafePgExecutor};
use cloud_sql_mcp::{CloudSqlToolbox, JsonRpcRequest, McpServer};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SubjectPublicKeyInfo,
};
use rustls::pki_types::CertificateDer;
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use serde_json::{json, Value};
use sqlx::{Column, Executor, Row, SqlitePool};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

async fn setup_mcp_sqlite() -> SqlitePool {
    let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
    sqlx::query(
        "CREATE TABLE invoices (
            id INTEGER PRIMARY KEY,
            customer_email TEXT NOT NULL,
            region TEXT NOT NULL,
            amount_cents INTEGER NOT NULL
        )",
    )
    .execute(&pool)
    .await
    .unwrap();

    for (id, email, region, amt) in [
        (1, "alice@acme.io", "us", 12_000),
        (2, "bob@acme.io", "us", 8_000),
        (3, "carol@eu.io", "eu", 25_000),
    ] {
        sqlx::query(
            "INSERT INTO invoices (id, customer_email, region, amount_cents) VALUES (?, ?, ?, ?)",
        )
        .bind(id)
        .bind(email)
        .bind(region)
        .bind(amt)
        .execute(&pool)
        .await
        .unwrap();
    }
    pool
}

async fn start_sqlite_mcp_cloud_sql(pool: SqlitePool) -> (String, u16) {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "MCP SQLite CA");
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem();

    let leaf_key = KeyPair::generate().unwrap();
    let mut leaf_params = CertificateParams::new(vec![]).unwrap();
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "my-proj:mcp-sqlite");
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

    let cli_ca_key = Arc::new(KeyPair::generate().unwrap());
    let mut cli_ca_params = CertificateParams::new(vec![]).unwrap();
    cli_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    cli_ca_params
        .distinguished_name
        .push(DnType::CommonName, "MCP SQLite Client CA");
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
    let pg_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let pg_port = pg_listener.local_addr().unwrap().port();

    tokio::spawn(async move {
        while let Ok((tcp, _)) = pg_listener.accept().await {
            let acceptor = acceptor.clone();
            let pool = pool.clone();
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

                let Ok(mut conn) = pool.acquire().await else {
                    return;
                };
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
                    let raw = String::from_utf8_lossy(&payload)
                        .trim_end_matches('\0')
                        .trim()
                        .to_string();
                    let q = match raw.rfind(" /*") {
                        Some(pos) => raw[..pos].trim().to_string(),
                        None => raw,
                    };
                    let upper = q.to_ascii_uppercase();
                    let mut out = Vec::new();
                    if upper.starts_with("BEGIN") {
                        let _ = conn.execute("BEGIN").await;
                        push_cc(&mut out, "BEGIN");
                    } else if upper.starts_with("ROLLBACK") {
                        let _ = conn.execute("ROLLBACK").await;
                        push_cc(&mut out, "ROLLBACK");
                    } else if q.contains("FROM pg_class c") {
                        let cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM invoices")
                            .fetch_one(&mut *conn)
                            .await
                            .unwrap_or(0);
                        push_rows(
                            &mut out,
                            &["schema_name", "table_name", "est_rows", "total_size"],
                            &[vec![
                                "public".into(),
                                "invoices".into(),
                                cnt.to_string(),
                                "8 kB".into(),
                            ]],
                            "SELECT 1",
                        );
                    } else if q.contains("FROM information_schema.columns") {
                        let cols = sqlx::query("PRAGMA table_info(\"invoices\")")
                            .fetch_all(&mut *conn)
                            .await
                            .unwrap();
                        let rows: Vec<Vec<String>> = cols
                            .into_iter()
                            .map(|r| {
                                vec![
                                    r.get::<String, _>("name"),
                                    r.get::<String, _>("type"),
                                    "NO".into(),
                                    String::new(),
                                ]
                            })
                            .collect();
                        push_rows(
                            &mut out,
                            &["column_name", "data_type", "is_nullable", "column_default"],
                            &rows,
                            "SELECT",
                        );
                    } else if q.contains("FROM pg_indexes") {
                        push_cc(&mut out, "SELECT 0");
                    } else if q.starts_with("EXPLAIN (FORMAT JSON) ") {
                        let plan = json!([{
                            "Plan": {
                                "Node Type": "Index Scan",
                                "Relation Name": "invoices",
                                "Total Cost": 6.0,
                                "Plan Rows": 3
                            }
                        }])
                        .to_string();
                        push_rows(&mut out, &["QUERY PLAN"], &[vec![plan]], "EXPLAIN");
                    } else if upper.starts_with("SELECT") {
                        let rows = sqlx::query(&q).fetch_all(&mut *conn).await.unwrap();
                        let col_names: Vec<String> = rows[0]
                            .columns()
                            .iter()
                            .map(|c| c.name().to_string())
                            .collect();
                        let col_refs: Vec<&str> = col_names.iter().map(String::as_str).collect();
                        let vals: Vec<Vec<String>> = rows
                            .iter()
                            .map(|r| {
                                (0..col_names.len())
                                    .map(|i| {
                                        r.try_get::<String, _>(i)
                                            .or_else(|_| {
                                                r.try_get::<i64, _>(i).map(|v| v.to_string())
                                            })
                                            .unwrap_or_default()
                                    })
                                    .collect()
                            })
                            .collect();
                        push_rows(
                            &mut out,
                            &col_refs,
                            &vals,
                            &format!("SELECT {}", vals.len()),
                        );
                    } else {
                        let done = sqlx::query(&q).execute(&mut *conn).await.unwrap();
                        push_cc(&mut out, &format!("OK {}", done.rows_affected()));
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

                let resp_json = if method == "GET" && path.ends_with("/connectSettings") {
                    json!({
                        "region": "us-central1",
                        "serverCaMode": ServerCaMode::GoogleManagedInternalCa,
                        "ipAddresses": [{ "type": "PRIMARY", "ipAddress": "127.0.0.1" }],
                        "serverCaCert": { "cert": ca_pem }
                    })
                } else {
                    let req: Value = serde_json::from_slice(&body).unwrap();
                    let spki = SubjectPublicKeyInfo::from_pem(req["public_key"].as_str().unwrap())
                        .unwrap();
                    let mut cp = CertificateParams::new(vec![]).unwrap();
                    cp.distinguished_name
                        .push(DnType::CommonName, "mcp-sqlite-client");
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

    (format!("http://{admin_addr}"), pg_port)
}

fn push_rows(out: &mut Vec<u8>, cols: &[&str], rows: &[Vec<String>], tag: &str) {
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

    for row in rows {
        let mut dr = Vec::new();
        dr.extend_from_slice(&(row.len() as i16).to_be_bytes());
        for val in row {
            dr.extend_from_slice(&(val.len() as i32).to_be_bytes());
            dr.extend_from_slice(val.as_bytes());
        }
        out.push(b'D');
        out.extend_from_slice(&((dr.len() + 4) as u32).to_be_bytes());
        out.extend_from_slice(&dr);
    }
    push_cc(out, tag);
}

fn push_cc(out: &mut Vec<u8>, tag: &str) {
    out.push(b'C');
    out.extend_from_slice(&((tag.len() + 1 + 4) as u32).to_be_bytes());
    out.extend_from_slice(tag.as_bytes());
    out.push(0);
}

#[tokio::test]
async fn multi_turn_mcp_agent_discovers_queries_and_dry_runs_against_real_sqlite() {
    let sqlite = setup_mcp_sqlite().await;
    let (admin_url, pg_port) = start_sqlite_mcp_cloud_sql(sqlite.clone()).await;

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

    let exec = SafePgExecutor::new(
        dialer.clone(),
        "my-proj:us-central1:mcp-sqlite",
        "agent@my-proj.iam.gserviceaccount.com",
        "billing",
    )
    .with_guard_config(GuardConfig {
        allow_dry_run: true,
        agent_context: Some(AgentContext::new("billing-analyst")),
        ..Default::default()
    });

    let server = McpServer::new(CloudSqlToolbox::with_executor(exec));

    // Turn 1: list_tables -> discovers real `invoices` table (3 rows)
    let r1 = call_tool(&server, 1, "list_tables", json!({})).await;
    assert_eq!(r1["tables"][0]["table"], json!("invoices"));
    assert_eq!(r1["tables"][0]["estimated_rows"], json!(3));

    // Turn 2: describe_table("invoices") -> inspects real columns
    let r2 = call_tool(&server, 2, "describe_table", json!({ "table": "invoices" })).await;
    assert_eq!(r2["columns"].as_array().unwrap().len(), 4);

    // Turn 3: query_readonly executes REAL SQL aggregation & verifies exact sums
    let r3 = call_tool(
        &server,
        3,
        "query_readonly",
        json!({ "sql": "SELECT region, SUM(amount_cents) AS total_cents FROM invoices GROUP BY region ORDER BY region" }),
    )
    .await;
    assert_eq!(
        r3["data"]["rows"],
        json!([["eu", "25000"], ["us", "20000"]])
    );

    // Turn 4: query_readonly redacts real stored customer_email column
    let r4 = call_tool(
        &server,
        4,
        "query_readonly",
        json!({ "sql": "SELECT id, customer_email FROM invoices ORDER BY id" }),
    )
    .await;
    assert_eq!(r4["data"]["rows"][0][1], json!("[REDACTED]"));
    assert_eq!(r4["data"]["redacted_columns"], json!(["customer_email"]));

    // Turn 5: dry_run_migration executes real INSERT inside SQLite BEGIN...ROLLBACK -> 0 committed rows
    let r5 = call_tool(
        &server,
        5,
        "dry_run_migration",
        json!({ "sql": "INSERT INTO invoices (id, customer_email, region, amount_cents) VALUES (99, 'x@y.io', 'apac', 500)" }),
    )
    .await;
    assert_eq!(r5["valid"], json!(true));
    assert_eq!(r5["rolled_back"], json!(true));

    let count_after: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM invoices")
        .fetch_one(&sqlite)
        .await
        .unwrap();
    assert_eq!(
        count_after, 3,
        "SQLite row count must remain 3 after rolled-back dry-run"
    );

    dialer.close().await;
}

async fn call_tool(server: &McpServer, id: i64, name: &str, args: Value) -> Value {
    let resp = server
        .handle_request(JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(id)),
            method: "tools/call".to_string(),
            params: Some(json!({ "name": name, "arguments": args })),
        })
        .await
        .unwrap();
    let res = resp.result.unwrap();
    assert!(
        res.get("isError").is_none(),
        "unexpected MCP tool error for {name}: {res}"
    );
    let text = res["content"][0]["text"].as_str().unwrap();
    serde_json::from_str(text).unwrap()
}
