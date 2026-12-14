# cloud-sql-rust-connector

**The Native, Zero-Sidecar Async Rust Connector, AI Agent Guardrail Engine, MCP Server & Cargo CLI for Google Cloud SQL (mTLS 1.3 + Automatic IAM Auth).**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Version: v0.3.0](https://img.shields.io/badge/Version-v0.3.0-10b981.svg)](CHANGELOG.md)
[![CI](https://github.com/aBITnav/cloud-sql-rust-connector/actions/workflows/ci.yml/badge.svg)](https://github.com/aBITnav/cloud-sql-rust-connector/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Rust-Async%20%2F%20Tokio%20%2B%20rustls-000000?logo=rust&logoColor=white)](https://www.rust-lang.org/)

---

## Watch the 90-Second Explainer Video

<p align="center">
  <a href="docs/assets/explainer.mp4" title="Watch the full 90-second narrated HD explainer video (MP4)">
    <img src="docs/assets/preview.gif" alt="cloud-sql-rust-connector animated explainer preview" width="880" />
  </a>
</p>

<p align="center">
  <strong>▶ <a href="docs/assets/explainer.mp4">Watch / Download Full Narrated HD Explainer Video (<code>docs/assets/explainer.mp4</code>)</a></strong> &nbsp;•&nbsp;
  <a href="#why-is-this-required">Why It's Required</a> &nbsp;•&nbsp;
  <a href="#what-problems-does-it-solve">What It Solves</a> &nbsp;•&nbsp;
  <a href="#quick-start">Quick Start</a> &nbsp;•&nbsp;
  <a href="docs/mcp-configs/README.md">MCP & Cloud Run Setup</a>
</p>

---

## Why Is This Required?

Google Cloud maintains official in-process **Cloud SQL Language Connectors** for **Go, Python, Java, and Node.js**—allowing services in those languages to connect to Cloud SQL over encrypted mTLS 1.3 with automatic IAM authentication and zero static IP allowlisting or external proxy sidecars.

**Rust has no official Cloud SQL connector**, despite being one of the fastest-growing languages for Cloud Run, GKE microservices, platform CLIs, and AI/MCP tooling (sub-10ms cold starts, tiny memory footprint, memory safety, and zero OpenSSL dependency).

At the same time, **the way databases are consumed has fundamentally changed**:
- **Web applications** are no longer the only clients talking to Cloud SQL—**AI coding agents** (Antigravity, Claude Code, Cursor, Zed, Gemini CLI) and **autonomous runtime agents** are now first-class database consumers inspecting schemas, running analytics, checking query plans, and testing migrations.
- Traditional connectors were built for deterministic web servers. They leave massive security, token-budget, performance, and developer-experience gaps when driven by **probabilistic LLMs** or **sandboxed Rust CI/CD pipelines**.

`cloud-sql-rust-connector` bridges **both** gaps in one modular, pure-Rust workspace.

---

## What Problems Does It Solve?

Every capability in this workspace directly targets a recurring real-world pain point reported across Stack Overflow, `r/rust`, `r/googlecloud`, Hacker News, and Cloud SQL GitHub issues:

| Real-World Problem | Without `cloud-sql-rust-connector` | With `cloud-sql-rust-connector` |
| :--- | :--- | :--- |
| **1. Proxy Sidecar Tax on Cloud Run & GKE** | Must package, configure, health-check, and pay memory/latency overhead for a separate `cloud-sql-proxy` sidecar container just to use IAM auth. | **Zero sidecars.** In-process `tokio` + `rustls` mTLS 1.3 dialer with in-memory RSA-2048 keys (zero disk I/O, zero OpenSSL). |
| **2. The `sqlx::query!` Compile-Time Trap** | `cargo check` / `cargo sqlx prepare` breaks in CI and coding-agent sandboxes; forgetting `?sslmode=disable` over proxies causes silent TCP hangs. | **`cargo cloud-sql prepare`** spins up an ephemeral mTLS+IAM tunnel, auto-sets `?sslmode=disable`, updates `.sqlx/`, and tears down cleanly. |
| **3. Cloud Run Cold Starts & `SQLSTATE 08P01`** | Eager `min_connections` fail startup probes; background cert loops stall under throttled CPU; 60-min IAM tokens desync with long-lived pools; `SIGTERM` kills active queries. | **`Dialer::cloud_run_builder()` + `.cloud_run_defaults()` + `.close_on_sigterm()`** combine `RefreshStrategy::Lazy`, `min_connections(0)`, and `max_lifetime(50m)`. |
| **4. Prompt-Only "Read-Only" Fails for AI Agents** | Telling an LLM *"only run SELECT"* fails under prompt injection or drift; even `default_transaction_read_only` can be overridden or bypassed via volatile functions. | **5-Layer Guardrail Stack (`cloud-sql-guard`):** Local `sqlparser` AST gate + Cloud SQL's irreversible `-c cloudsql_session_read_only=locked` (`SQLSTATE 25006`) + `EXPLAIN` cost gate + PII redaction + fail-closed `--require-replica`. |
| **5. Schema "Token Anxiety" & `SELECT *` Context Blowups** | Dumping 200-table DDL or raw 10,000-row JSON overflows LLM context windows, triggers full-table `Seq Scan`s on primary, and leaks emails/SSNs/JWTs to LLMs. | **Progressive MCP Tools (`cloud-sql-mcp`):** `list_tables` → `describe_table` → `explain_query` → `query_readonly` with compact columnar JSON (40–65% fewer tokens) and automatic PII redaction. |
| **6. Destructive Migrations & Dirty Agent Sandboxes** | Agents testing DDL/DML mutate shared dev DBs; CI runs production migrations even when automated backups or PITR were accidentally disabled. | **`dry_run_migration`** (`BEGIN…ROLLBACK`) validates DDL with zero side effects; **`cargo cloud-sql run --verify-backup`** fails fast (exit `2`) if backups/PITR are stale or off. |
| **7. Opaque Cloud SQL Errors Trap Humans & Agents** | Generic `TlsHandshake` / `403` / IAM username (`.gserviceaccount.com`) errors waste hours and send coding agents into infinite retry loops. | **`cargo cloud-sql doctor --json` & `CSQL_*` Error Codes** return structured pass/warn/fail diagnostics with copy-paste `gcloud` remediation commands. |
| **8. Invisible AI Traffic in Query Insights** | DBAs cannot tell whether a slow query came from checkout traffic or an autonomous agent. | **Automatic W3C `sqlcommenter`** appends `/*agent='...',model='...',tool='...',traceparent='...'*/` directly into Cloud SQL Query Insights. |
| **9. Static JSON Keys & DR Failover Friction** | Developers download long-lived SA JSON keys locally and hardcode `project:region:instance` strings that break on DR switchovers. | **Keyless SA Impersonation (`ImpersonatedTokenProvider`)** + **DNS TXT Advanced DR Failover (`DnsTxtResolver`)** (`primary.db.internal`). |

---

## How It Compares (2026 Landscape)

| Capability | Official `cloud-sql-go-connector` | `cloud-sql-proxy` v2 | `googleapis/genai-toolbox` (MCP) | **`cloud-sql-rust-connector`** |
| :--- | :---: | :---: | :---: | :---: |
| Native in-process async Rust mTLS 1.3 + IAM | ❌ (Go only) | ❌ (Sidecar) | ❌ (Go server) | ✅ **Pure Rust (`tokio` + `rustls`)** |
| Zero-copy `tokio-postgres` / `deadpool` / `bb8` | ❌ | ❌ (Loopback) | ❌ | ✅ **`Config::connect_raw`** |
| `sqlx` + `SeaORM` + `cargo cloud-sql prepare` | ❌ | ⚠️ Manual setup | ❌ | ✅ **1-command CLI + adapters** |
| Keyless SA impersonation & DNS TXT DR failover | ✅ | ✅ | ⚠️ Via proxy/ADC | ✅ **Built-in** |
| Irreversible `cloudsql_session_read_only=locked` | ⚠️ Manual DSN | ⚠️ Manual DSN | ✅ | ✅ **Typed `SessionPolicy`** |
| Pre-flight `EXPLAIN` cost gate + PII + Token budget | ❌ | ❌ | ❌ | ✅ **`cloud-sql-guard`** |
| Fail-closed Read-Replica agent isolation | ❌ | ❌ | ❌ | ✅ **`ReplicaRouter --require-replica`** |
| Native MCP (`stdio` + HTTP Bearer) distroless image | ❌ | ❌ | ⚠️ Go binary | ✅ **~15 MB Rust distroless image** |
| Machine-readable `CSQL_*` self-healing diagnostics | ❌ | ❌ | ❌ | ✅ **`doctor --json`** |
| Pre-migration Backup + PITR verification guard | ❌ | ❌ | ❌ | ✅ **`--verify-backup`** |

---

## Workspace Crates (7 Crates)

| Crate | Purpose | Transport / Surface |
| :--- | :--- | :--- |
| **[`cloud-sql-connector`](crates/cloud-sql-connector)** | Core async dialer (`CloudSqlStream`), ADC & **Service Account Impersonation**, **DNS TXT Advanced DR failover**, **`ReplicaRouter`** (`--require-replica`), strict `rustls` mTLS 1.3 verifier (Internal CA CN + CAS trailing-dot SAN), **Background** & **Lazy** refresh, Cloud Run preset, `CSQL_*` diagnostics, and backup/PITR verification. | Direct mTLS 1.3 (port 3307) |
| **[`cloud-sql-tokio-postgres`](crates/cloud-sql-tokio-postgres)** | Drop-in `connect()`, `connect_readonly_locked()`, `connect_with_config()`, `deadpool` (`CloudSqlDeadpoolManager`), and `bb8` (`CloudSqlBb8Manager`) managed pools. | **Zero-copy** (`Config::connect_raw`) |
| **[`cloud-sql-sqlx`](crates/cloud-sql-sqlx)** | `CloudSqlPgPool` & `CloudSqlMySqlPool` (`Deref<Target = sqlx::Pool<_>>`) with `.cloud_run_defaults()`, `.readonly_locked()`, and `.close_on_sigterm()`. | Owned in-process `127.0.0.1:0` bridge |
| **[`cloud-sql-sea-orm`](crates/cloud-sql-sea-orm)** | `CloudSqlSeaOrmConnection` (`Deref<Target = sea_orm::DatabaseConnection>`) for PostgreSQL & MySQL with Cloud Run & read-only presets. | Wraps `cloud-sql-sqlx` |
| **[`cloud-sql-guard`](crates/cloud-sql-guard)** | **AI Database Firewall & Safety Engine** for **PostgreSQL & MySQL**: irreversible `-c cloudsql_session_read_only=locked`, `sqlparser` AST gate, declarative table/schema allow/deny lists, mandatory AST tenant scoping, indirect prompt-injection sanitizer, per-agent QPM/row quotas, JSONL audit trail, `EXPLAIN` cost gate, PII redaction, token budgeter, W3C `sqlcommenter`, zero-downtime migration lock linter (`MIG001`–`MIG008`), schema diff, Query Insights & Index Advisor, and `BEGIN…ROLLBACK` dry-runs. | `SafePgExecutor` & `SafeMySqlExecutor` |
| **[`cloud-sql-mcp`](crates/cloud-sql-mcp)** | Native zero-sidecar Rust **MCP (2025-03-26)** server (9 tools including `lint_migration` & `diagnose_performance`) **+ Stateless Serverless HTTP Data API** (`POST /v1/query`, `POST /v1/batch`, TTL-cached declarative `POST /v1/endpoints/<name>`) over `stdio` or HTTP with constant-time Bearer auth, `--policy-file`, `--audit-log`, `--discover-replicas`, `--require-replica`, and SA impersonation. | `cloud-sql-mcp` binary + ~15 MB distroless `Dockerfile` |
| **[`cargo-cloud-sql`](crates/cargo-cloud-sql)** | Zero-proxy Cargo CLI: `prepare`, `run --lint --verify-backup`, `lint` (live-aware lock-hazard DDL linter), `diff` (zero-proxy schema drift), `insights` (slow queries & index advisor), `pull-sample` (PII-scrubbed local SQLite/JSON snapshots), `doctor --json`, `ls --json`, and local `proxy`. | `cargo cloud-sql <cmd>` CLI |

---

## Architecture

```mermaid
flowchart TB
    WebApp["Rust Apps (tokio-postgres / deadpool / sqlx / SeaORM)"]
    CodingAgent["Coding Agents (Antigravity / Claude Code / Cursor / Zed)"]
    RuntimeAgent["Autonomous Agents (Cloud Run / Streamable HTTP / Rust Agents)"]

    CargoCLI["cargo-cloud-sql (prepare / run --verify-backup / doctor --json)"]
    McpSrv["cloud-sql-mcp (MCP 2025-03-26: stdio + HTTP Bearer Auth)"]
    Guard["cloud-sql-guard (Engine Lock + AST + EXPLAIN Gate + PII/Token Budget + SQLCommenter)"]
    Router["DNS TXT DR Failover + ReplicaRouter (--require-replica)"]
    Core["cloud-sql-connector (mTLS 1.3 + IAM + SA Impersonation + Lazy/Background Refresh)"]
    Primary["Cloud SQL Primary (Port 3307)"]
    Replica["Cloud SQL Read Replicas (Agent Isolation)"]

    WebApp --> Router
    CodingAgent --> CargoCLI
    CodingAgent --> McpSrv
    RuntimeAgent --> McpSrv
    CargoCLI --> Core
    McpSrv --> Guard
    Guard --> Router
    Router --> Core
    Core --> Primary
    Core --> Replica
```

---

## Quick Start

### 1. Zero-Copy `tokio-postgres` + IAM + Service Account Impersonation + DNS DR Alias

```rust
use cloud_sql_connector::{Dialer, IpType, RefreshStrategy};
use cloud_sql_tokio_postgres::connect;

let dialer = Dialer::builder()
    .with_iam_auth(true)
    .with_impersonate_service_account("app-sa@my-project.iam.gserviceaccount.com")
    .with_ip_type(IpType::Private)
    .with_refresh_strategy(RefreshStrategy::Lazy)
    .build()
    .await?;

// Accepts canonical "project:region:instance" OR a private DNS TXT alias ("primary.db.internal")
let (client, connection) = connect(
    &dialer,
    "primary.db.internal",
    "app-sa@my-project.iam.gserviceaccount.com",
    "orders",
)
.await?;
```

### 2. Cloud Run `sqlx` & `SeaORM` Pools with Serverless Preset

```rust
use cloud_sql_connector::Dialer;
use cloud_sql_sea_orm::CloudSqlSeaOrmConnection;

let dialer = Dialer::cloud_run_builder().build().await?;
let db = CloudSqlSeaOrmConnection::postgres(dialer.clone(), "my-project:us-central1:prod-pg")
    .iam_auth(true)
    .username("app-sa@my-project.iam.gserviceaccount.com")
    .database("orders")
    .cloud_run_defaults() // min_connections(0), max_lifetime(50m) below 60m IAM expiry
    .connect_lazy()
    .await?;
```

### 3. Native Rust MCP Server (Local `stdio` or Cloud Run Distroless HTTP)

```bash
# Local stdio MCP server pinned strictly to read replicas with keyless SA impersonation:
cloud-sql-mcp \
  --instance my-project:us-central1:prod-pg \
  --discover-replicas \
  --require-replica \
  --user agent-reader@my-project.iam.gserviceaccount.com \
  --impersonate-service-account agent-reader@my-project.iam.gserviceaccount.com \
  --db orders \
  --iam

# Cloud Run distroless container (~15 MB, non-root, constant-time Bearer auth on /mcp):
docker build -t cloud-sql-mcp .
```

See [docs/mcp-configs/README.md](docs/mcp-configs/README.md) for copy-paste Antigravity, Claude Code, Cursor, Zed, and Cloud Run deployment configs, and [llms.txt](llms.txt) / [SKILL.md](SKILL.md) for AI agent instructions.

### 4. Zero-Proxy Rust Dev & CI CLI (`cargo-cloud-sql`)

```bash
# Refresh sqlx offline query cache (.sqlx/) over mTLS 1.3 + IAM — zero cloud-sql-proxy needed:
cargo cloud-sql prepare -i my-proj:us-central1:dev-pg --iam --user dev@my-proj.iam --db orders

# Run migrations with mandatory pre-flight Backup + PITR verification (exits 2 if unsafe):
cargo cloud-sql run -i my-proj:us-central1:prod-pg --iam --user ci@my-proj.iam --db orders \
  --verify-backup --max-backup-age 24h -- sqlx migrate run

# Structured machine-readable diagnostics for humans, CI, and AI coding agents:
cargo cloud-sql doctor -i my-proj:us-central1:prod-pg --iam --json

# Live-aware zero-downtime migration lock linter & zero-proxy schema diff:
cargo cloud-sql lint migrations/ -i my-proj:us-central1:prod-pg --iam
cargo cloud-sql diff --source my-proj:us-central1:staging-pg --target my-proj:us-central1:prod-pg --iam

# PlanetScale-style Query Insights & Index Advisor (locked read-only):
cargo cloud-sql insights -i my-proj:us-central1:prod-pg --iam

# Pull a PII-scrubbed local SQLite sample DB for offline dev & agent testing:
cargo cloud-sql pull-sample -i my-proj:us-central1:prod-pg --iam --rows 200 --out ./dev_sample.sqlite
```

---

## Testing & Verification

Every crate is tested offline against an in-process cryptographic mock Cloud SQL Admin API (signing real 2048-bit RSA SPKI client keys), a real mutual-TLS 1.3 `tokio-rustls` server, and a **real in-memory SQLite-backed PostgreSQL v3 wire-protocol server** (plus SeaORM SQLite CRUD/ACID tests, live DNS TXT DR switchover & `ReplicaRouter` failover tests, `bb8` + `deadpool` pool tests, and `cargo-cloud-sql` CLI E2E tests)—zero external GCP credentials or Docker required:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo test --workspace

# Optional live GCP verification test:
CLOUDSQL_LIVE_INSTANCE="my-proj:us-central1:my-inst" CLOUDSQL_LIVE_IAM=true \
  cargo test -p cloud-sql-connector --test live_gcp -- --ignored --nocapture
```

---

## Documentation & Governance

- [docs/assets/explainer.mp4](docs/assets/explainer.mp4) — 90-second narrated HD explainer video
- [CHANGELOG.md](CHANGELOG.md) — Release history (`v0.1.0` → `v0.3.0`)
- [SECURITY.md](SECURITY.md) — Security model & private vulnerability reporting
- [CONTRIBUTING.md](CONTRIBUTING.md) — Local workflow & clean-room policy
- [docs/mcp-configs/README.md](docs/mcp-configs/README.md) — IDE & Cloud Run MCP deployment guides
- [docs/release-workflow.yml](docs/release-workflow.yml) — Tag-triggered cross-compile & `crates.io` publish template
- [llms.txt](llms.txt) & [SKILL.md](SKILL.md) — AI coding agent quick reference

## Clean-Room & Disclaimer

This is an independent open-source project built strictly against publicly documented Google Cloud SQL Admin APIs and IAM Credentials APIs. It is not an officially supported Google Cloud product.

## License

MIT — see [LICENSE](LICENSE).
