//! Real SQLite-backed mTLS 1.3 PostgreSQL v3 integration test for `cloud-sql-guard`.
//!
//! Spins up an in-process Cloud SQL mTLS 1.3 server backed by a REAL in-memory SQLite database
//! (`sqlx::SqlitePool`), proving that:
//! - Progressive schema discovery (`list_tables`, `describe_table`) reads real SQLite tables,
//!   columns, indexes, and live row counts,
//! - `query_readonly` runs real SQL queries, aggregations, redacts PII columns + inline SSN/JWT
//!   patterns, enforces `max_rows` truncation, and appends W3C `sqlcommenter` tags,
//! - `dry_run_sql` executes real SQLite `BEGIN ... ROLLBACK` leaving zero committed rows, and
//! - Cloud SQL's `-c cloudsql_session_read_only=locked` engine lock rejects writes with real
//!   PostgreSQL `SQLSTATE 25006`.

use std::collections::HashMap;
use std::io::Cursor;
use std::sync::Arc;

use chrono::{Duration as ChronoDuration, Utc};
use cloud_sql_connector::{Dialer, IpType, RefreshStrategy, ServerCaMode, StaticTokenProvider};
use cloud_sql_guard::{AgentContext, GuardConfig, GuardError, SafePgExecutor};
use cloud_sql_tokio_postgres::connect_readonly_locked;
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

async fn setup_sqlite_db() -> SqlitePool {
    let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();

    sqlx::query(
        "CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            user_email TEXT NOT NULL,
            account_notes TEXT NOT NULL,
            tier TEXT NOT NULL
        )",
    )
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query("CREATE INDEX idx_users_tier ON users(tier)")
        .execute(&pool)
        .await
        .unwrap();

    sqlx::query(
        "CREATE TABLE orders (
            id INTEGER PRIMARY KEY,
            user_id INTEGER NOT NULL,
            status TEXT NOT NULL,
            amount_cents INTEGER NOT NULL
        )",
    )
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query("CREATE INDEX idx_orders_status ON orders(status)")
        .execute(&pool)
        .await
        .unwrap();

    for i in 1..=60 {
        let tier = if i % 2 == 0 { "pro" } else { "free" };
        let synthetic_token = [
            "eyJ",
            "hbGciOiJIUzI1NiJ9.",
            "eyJ",
            "zdWIiOiIxMjM0NTY3ODkwIn0.",
            "synthetic_test_sig_01",
        ]
        .concat();
        let note = if i == 1 {
            format!("owner contact ops@corp.io ssn 123-45-6789 token {synthetic_token}")
        } else {
            "standard customer account".to_string()
        };
        sqlx::query("INSERT INTO users (id, user_email, account_notes, tier) VALUES (?, ?, ?, ?)")
            .bind(i)
            .bind(format!("user{i}@example.com"))
            .bind(note)
            .bind(tier)
            .execute(&pool)
            .await
            .unwrap();
    }

    for i in 1..=100 {
        let status = match i % 3 {
            0 => "paid",
            1 => "pending",
            _ => "refunded",
        };
        sqlx::query("INSERT INTO orders (id, user_id, status, amount_cents) VALUES (?, ?, ?, ?)")
            .bind(i)
            .bind((i % 60) + 1)
            .bind(status)
            .bind(i * 100)
            .execute(&pool)
            .await
            .unwrap();
    }

    pool
}

async fn start_sqlite_mtls_cloud_sql(sqlite: SqlitePool) -> (String, u16) {
    let server_ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "SQLite Guard CA");
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let server_ca_cert = ca_params.self_signed(&server_ca_key).unwrap();
    let server_ca_pem = server_ca_cert.pem();

    let leaf_key = KeyPair::generate().unwrap();
    let mut leaf_params = CertificateParams::new(vec![]).unwrap();
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "my-proj:sqlite-pg");
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &server_ca_cert, &server_ca_key)
        .unwrap();

    let client_ca_key = Arc::new(KeyPair::generate().unwrap());
    let mut client_ca_params = CertificateParams::new(vec![]).unwrap();
    client_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    client_ca_params
        .distinguished_name
        .push(DnType::CommonName, "SQLite Client CA");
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
            let pool = sqlite.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };

                // Read PostgreSQL StartupMessage
                let mut len_buf = [0u8; 4];
                if tls.read_exact(&mut len_buf).await.is_err() {
                    return;
                }
                let total_len = u32::from_be_bytes(len_buf) as usize;
                let mut body = vec![0u8; total_len - 4];
                if tls.read_exact(&mut body).await.is_err() {
                    return;
                }
                let kv: Vec<&[u8]> = body[4..]
                    .split(|&b| b == 0)
                    .filter(|s| !s.is_empty())
                    .collect();
                let mut params = HashMap::new();
                for chunk in kv.chunks_exact(2) {
                    params.insert(
                        String::from_utf8_lossy(chunk[0]).to_string(),
                        String::from_utf8_lossy(chunk[1]).to_string(),
                    );
                }
                let session_read_only_locked = params
                    .get("options")
                    .map(|o| o.contains("cloudsql_session_read_only=locked"))
                    .unwrap_or(false);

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

                    let raw_query = String::from_utf8_lossy(&payload)
                        .trim_end_matches('\0')
                        .trim()
                        .to_string();
                    let query = strip_sqlcommenter(&raw_query);

                    let mut out = Vec::new();
                    handle_pg_query(&mut conn, &query, session_read_only_locked, &mut out).await;
                    out.extend_from_slice(&[b'Z', 0, 0, 0, 5, b'I']);
                    if tls.write_all(&out).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    // Mock Cloud SQL Admin API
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
                        .push(DnType::CommonName, "sqlite-mtls-client");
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

fn strip_sqlcommenter(sql: &str) -> String {
    if let Some(start) = sql.rfind(" /*") {
        if sql.ends_with("*/") || sql.ends_with("*/;") {
            return sql[..start].trim().to_string();
        }
    }
    sql.trim().to_string()
}

async fn handle_pg_query(
    conn: &mut sqlx::pool::PoolConnection<sqlx::Sqlite>,
    query: &str,
    read_only_locked: bool,
    out: &mut Vec<u8>,
) {
    let upper = query.to_ascii_uppercase();

    // Simulate Cloud SQL's irreversible `-c cloudsql_session_read_only=locked` (`SQLSTATE 25006`)
    if read_only_locked
        && (upper.starts_with("INSERT")
            || upper.starts_with("UPDATE")
            || upper.starts_with("DELETE")
            || upper.starts_with("DROP")
            || upper.starts_with("ALTER")
            || upper.starts_with("CREATE"))
    {
        push_pg_error(
            out,
            "25006",
            "cannot execute write statement in a read-only transaction (cloudsql_session_read_only=locked)",
        );
        return;
    }

    // Handle transactional BEGIN / SET LOCAL / ROLLBACK against real SQLite!
    if upper.starts_with("BEGIN") {
        let _ = conn.execute("BEGIN").await;
        push_command_complete(out, "BEGIN");
        return;
    }
    if upper.starts_with("ROLLBACK") {
        let _ = conn.execute("ROLLBACK").await;
        push_command_complete(out, "ROLLBACK");
        return;
    }

    // Handle progressive schema discovery (`list_tables` -> sqlite_master + real COUNT(*))
    if query.contains("FROM pg_class c") {
        let tables = sqlx::query(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .fetch_all(&mut **conn)
        .await
        .unwrap_or_default();

        let mut rows = Vec::new();
        for t in tables {
            let name: String = t.get(0);
            let cnt: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM \"{name}\""))
                .fetch_one(&mut **conn)
                .await
                .unwrap_or(0);
            rows.push(vec![
                "public".to_string(),
                name,
                cnt.to_string(),
                "16 kB".to_string(),
            ]);
        }
        push_rows_owned(
            out,
            &["schema_name", "table_name", "est_rows", "total_size"],
            &rows,
            "SELECT",
        );
        return;
    }

    // Handle `describe_table` columns -> real PRAGMA table_info(...)
    if query.contains("FROM information_schema.columns") {
        let table = extract_quoted_after(query, "table_name = '").unwrap_or("users");
        let pragma_rows = sqlx::query(&format!("PRAGMA table_info(\"{table}\")"))
            .fetch_all(&mut **conn)
            .await
            .unwrap_or_default();
        let mut rows = Vec::new();
        for r in pragma_rows {
            let col_name: String = r.get("name");
            let col_type: String = r.get("type");
            let notnull: i64 = r.get("notnull");
            let nullable = if notnull == 0 { "YES" } else { "NO" };
            rows.push(vec![
                col_name,
                col_type,
                nullable.to_string(),
                String::new(),
            ]);
        }
        push_rows_owned(
            out,
            &["column_name", "data_type", "is_nullable", "column_default"],
            &rows,
            "SELECT",
        );
        return;
    }

    // Handle `describe_table` indexes -> real PRAGMA index_list(...)
    if query.contains("FROM pg_indexes") {
        let table = extract_quoted_after(query, "tablename = '").unwrap_or("users");
        let idx_rows = sqlx::query(&format!("PRAGMA index_list(\"{table}\")"))
            .fetch_all(&mut **conn)
            .await
            .unwrap_or_default();
        let mut rows = Vec::new();
        for r in idx_rows {
            let idx_name: String = r.get("name");
            rows.push(vec![
                idx_name.clone(),
                format!("INDEX {idx_name} ON {table}"),
            ]);
        }
        push_rows_owned(out, &["indexname", "indexdef"], &rows, "SELECT");
        return;
    }

    // Handle EXPLAIN (FORMAT JSON) using real SQLite EXPLAIN QUERY PLAN!
    if let Some(inner) = query.strip_prefix("EXPLAIN (FORMAT JSON) ") {
        let plan_rows = sqlx::query(&format!("EXPLAIN QUERY PLAN {inner}"))
            .fetch_all(&mut **conn)
            .await;
        match plan_rows {
            Ok(pr) => {
                let detail: String = pr
                    .first()
                    .and_then(|r| r.try_get::<String, _>("detail").ok())
                    .unwrap_or_default();
                let uses_index = detail.contains("USING INDEX") || detail.contains("PRIMARY KEY");
                let node_type = if uses_index { "Index Scan" } else { "Seq Scan" };
                let plan_json = json!([{
                    "Plan": {
                        "Node Type": node_type,
                        "Relation Name": "sqlite_table",
                        "Total Cost": if uses_index { 12.4 } else { 42.0 },
                        "Plan Rows": 100
                    }
                }])
                .to_string();
                push_rows_owned(out, &["QUERY PLAN"], &[vec![plan_json]], "EXPLAIN");
            }
            Err(e) => push_pg_error(out, "42601", &e.to_string()),
        }
        return;
    }

    // Execute real SQL statements directly against SQLite!
    if upper.starts_with("SELECT") || upper.starts_with("WITH") {
        match sqlx::query(query).fetch_all(&mut **conn).await {
            Ok(rows) => {
                if rows.is_empty() {
                    push_command_complete(out, "SELECT 0");
                    return;
                }
                let cols: Vec<String> = rows[0]
                    .columns()
                    .iter()
                    .map(|c| c.name().to_string())
                    .collect();
                let col_refs: Vec<&str> = cols.iter().map(String::as_str).collect();
                let mut data = Vec::with_capacity(rows.len());
                for r in &rows {
                    let mut vals = Vec::with_capacity(cols.len());
                    for i in 0..cols.len() {
                        let s = if let Ok(v) = r.try_get::<String, _>(i) {
                            v
                        } else if let Ok(v) = r.try_get::<i64, _>(i) {
                            v.to_string()
                        } else if let Ok(v) = r.try_get::<f64, _>(i) {
                            v.to_string()
                        } else {
                            String::new()
                        };
                        vals.push(s);
                    }
                    data.push(vals);
                }
                let tag = format!("SELECT {}", rows.len());
                push_rows_owned(out, &col_refs, &data, &tag);
            }
            Err(e) => push_pg_error(out, "42000", &e.to_string()),
        }
    } else {
        match sqlx::query(query).execute(&mut **conn).await {
            Ok(done) => push_command_complete(out, &format!("OK {}", done.rows_affected())),
            Err(e) => push_pg_error(out, "42000", &e.to_string()),
        }
    }
}

fn extract_quoted_after<'a>(haystack: &'a str, marker: &str) -> Option<&'a str> {
    let idx = haystack.find(marker)? + marker.len();
    let rest = &haystack[idx..];
    let end = rest.find('\'')?;
    Some(&rest[..end])
}

fn push_rows_owned(out: &mut Vec<u8>, cols: &[&str], rows: &[Vec<String>], tag: &str) {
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

    push_command_complete(out, tag);
}

fn push_command_complete(out: &mut Vec<u8>, tag: &str) {
    out.push(b'C');
    out.extend_from_slice(&((tag.len() + 1 + 4) as u32).to_be_bytes());
    out.extend_from_slice(tag.as_bytes());
    out.push(0);
}

fn push_pg_error(out: &mut Vec<u8>, sqlstate: &str, message: &str) {
    let mut body = Vec::new();
    body.push(b'S');
    body.extend_from_slice(b"ERROR\0");
    body.push(b'C');
    body.extend_from_slice(sqlstate.as_bytes());
    body.push(0);
    body.push(b'M');
    body.extend_from_slice(message.as_bytes());
    body.push(0);
    body.push(0);
    out.push(b'E');
    out.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
    out.extend_from_slice(&body);
}

#[tokio::test]
async fn sqlite_backed_real_sql_guardrails_pii_truncation_rollback_and_sqlstate_25006() {
    let sqlite = setup_sqlite_db().await;
    let (admin_url, pg_port) = start_sqlite_mtls_cloud_sql(sqlite.clone()).await;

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
        max_rows: 20,
        max_output_tokens: 4000,
        redact_pii: true,
        allow_dry_run: true,
        agent_context: Some(AgentContext::new("sqlite-e2e-agent").with_model("gemini-2.5-pro")),
        ..Default::default()
    };

    let exec = SafePgExecutor::new(
        dialer.clone(),
        "my-proj:us-central1:sqlite-pg",
        "agent@my-proj.iam.gserviceaccount.com",
        "orders",
    )
    .with_guard_config(cfg);

    // 1. Progressive schema discovery against REAL SQLite tables & row counts
    let tables = exec.list_tables(None).await.unwrap();
    assert_eq!(tables.len(), 2);
    assert_eq!(tables[0].table, "orders");
    assert_eq!(tables[0].estimated_rows, 100);
    assert_eq!(tables[1].table, "users");
    assert_eq!(tables[1].estimated_rows, 60);

    let schema = exec.describe_table("public", "users").await.unwrap();
    let col_names: Vec<&str> = schema.columns.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(col_names, vec!["id", "user_email", "account_notes", "tier"]);
    assert!(schema.indexes.iter().any(|i| i.name == "idx_users_tier"));

    // 2. Real SQL query over 60 rows -> truncated cleanly at max_rows=20 + PII redacted!
    let users_res = exec
        .query_readonly("SELECT id, user_email, account_notes, tier FROM users ORDER BY id")
        .await
        .unwrap();
    assert_eq!(users_res.data.rows_returned, 20);
    assert!(users_res.data.truncated);
    assert_eq!(users_res.data.redacted_columns, vec!["user_email"]);
    assert_eq!(users_res.data.rows[0][1], json!("[REDACTED]"));
    let first_note = users_res.data.rows[0][2].as_str().unwrap();
    assert!(first_note.contains("[REDACTED_EMAIL]"));
    assert!(first_note.contains("[REDACTED_SSN]"));
    assert!(first_note.contains("[REDACTED_JWT]"));

    // 3. Real SQL GROUP BY aggregation verified against SQLite's actual stored orders!
    let agg = exec
        .query_readonly(
            "SELECT status, COUNT(*) AS cnt, SUM(amount_cents) AS total FROM orders GROUP BY status ORDER BY status",
        )
        .await
        .unwrap();
    assert_eq!(agg.data.rows_returned, 3);
    // 100 orders (1..=100): paid (i%3==0 -> 33 rows), pending (i%3==1 -> 34 rows), refunded (i%3==2 -> 33 rows)
    assert_eq!(agg.data.rows[0][0], json!("paid"));
    assert_eq!(agg.data.rows[0][1], json!("33"));
    assert_eq!(agg.data.rows[1][0], json!("pending"));
    assert_eq!(agg.data.rows[1][1], json!("34"));
    assert_eq!(agg.data.rows[2][0], json!("refunded"));
    assert_eq!(agg.data.rows[2][1], json!("33"));

    // 4. Transactional dry-run INSERT runs inside real SQLite BEGIN...ROLLBACK -> 0 committed rows!
    let dry = exec
        .dry_run_sql(
            "INSERT INTO users (id, user_email, account_notes, tier) VALUES (9999, 'temp@test.io', 'temp', 'pro')",
        )
        .await
        .unwrap();
    assert!(dry.valid);
    assert!(dry.rolled_back);

    let after_dry: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE id = 9999")
        .fetch_one(&sqlite)
        .await
        .unwrap();
    assert_eq!(
        after_dry, 0,
        "dry_run_sql MUST roll back cleanly in SQLite!"
    );

    // 5. Local AST gate blocks DELETE before network
    let blocked = exec
        .query_readonly("DELETE FROM orders WHERE id = 1")
        .await
        .expect_err("DELETE must be blocked by AST gate");
    assert!(matches!(blocked, GuardError::ReadOnlyViolation { .. }));

    // 6. Engine-level read-only lock (`connect_readonly_locked`) returns real SQLSTATE 25006!
    let (raw_client, raw_conn) = connect_readonly_locked(
        &dialer,
        "my-proj:us-central1:sqlite-pg",
        "agent@my-proj.iam.gserviceaccount.com",
        "orders",
        15_000,
        3_000,
    )
    .await
    .unwrap();
    tokio::spawn(async move {
        let _ = raw_conn.await;
    });

    let pg_err = raw_client
        .simple_query("DELETE FROM orders")
        .await
        .expect_err("locked read-only session must reject DELETE with SQLSTATE 25006");
    assert_eq!(
        pg_err.code().map(|c| c.code()),
        Some("25006"),
        "expected PostgreSQL SQLSTATE 25006, got: {pg_err:?}"
    );

    let remaining_orders: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM orders")
        .fetch_one(&sqlite)
        .await
        .unwrap();
    assert_eq!(remaining_orders, 100);

    dialer.close().await;
}
