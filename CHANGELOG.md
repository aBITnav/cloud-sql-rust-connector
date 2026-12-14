# Changelog

All notable changes to `cloud-sql-rust-connector` are documented in this file.

## [Unreleased] — Phase 3 & 4, AI Database Firewall, Migration Linter, Query Insights, HTTP Data API & SQLite E2E Suite

### Added
- **AI Database Firewall (`cloud-sql-guard::firewall` + `cloud-sql-mcp`)**:
  - Declarative `FirewallPolicy` (`--policy-file`) with table/schema allowlists & denylists (CTE-aware AST inspection).
  - Mandatory AST tenant isolation (`--tenant-column`, `--tenant-value`) enforcing conjunctive `WHERE <col> = '<val>'` and blocking top-level `OR` bypasses (`GUARD_TENANT_SCOPE_VIOLATION`).
  - `PromptInjectionScanner` detecting & neutralizing indirect prompt-injection payloads hidden in returned DB cells (`INSTRUCTION_OVERRIDE`, `ROLE_SPOOFING`, `EXFIL_DIRECTIVE`).
  - Per-agent 60-second sliding-window rate & row-exfiltration quotas (`AgentQuotaTracker`, `--max-qpm`, `--max-rows-per-min`, HTTP `429` / `GUARD_QUOTA_EXCEEDED`).
  - Structured audit logging (`AuditEvent`, `InMemoryAuditSink`, `JsonlFileAuditSink`, `--audit-log`).
- **Zero-Downtime Migration Lock Linter & Zero-Proxy Schema Diff (`cloud-sql-guard::migration_lint`, `schema_diff` + `cargo-cloud-sql`)**:
  - Live-aware DDL linter (`MIG001`–`MIG008`: `CREATE/DROP INDEX` without `CONCURRENTLY`, `ALTER COLUMN TYPE` rewrite, `ADD CONSTRAINT` without `NOT VALID`, `SET NOT NULL`, destructive drops, missing `lock_timeout`, unfiltered mass updates) escalated with live table row counts.
  - CLI commands `cargo cloud-sql lint`, `cargo cloud-sql diff --source ... --target ...`, `cargo cloud-sql run --lint ... --verify-backup` (exit code `3` on blocking lint errors), and MCP `lint_migration` tool.
- **PlanetScale-Style Query Insights & Index Advisor (`cloud-sql-guard::insights` + `cargo-cloud-sql` + `cloud-sql-mcp`)**:
  - Read-only locked inspection of `pg_stat_statements`, `pg_stat_user_tables`, `pg_stat_user_indexes`, and `pg_stat_activity` flagging top slow queries, missing-index seq-scan tables, unused indexes (`DROP INDEX CONCURRENTLY`), dead-tuple bloat, and lock contention via `cargo cloud-sql insights` and MCP `diagnose_performance`.
- **Stateless Serverless HTTP Data API & PII-Safe Sample Puller (`cloud-sql-mcp::data_api` + `cargo-cloud-sql::sample`)**:
  - `POST /v1/query` (`$1`/`$2` safe parameterization), `POST /v1/batch`, `GET /v1/endpoints`, and TTL-cached declarative `POST /v1/endpoints/<name>` (`--enable-data-api`, `--endpoints-file`) protected by constant-time Bearer auth and `cloud-sql-guard`.
  - `cargo cloud-sql pull-sample --out ./dev.sqlite --json-out ./sample.json` exporting PII-redacted, prompt-injection-scrubbed local SQLite/JSON dev databases over mTLS 1.3.
- **`cloud-sql-tokio-postgres`**:
  - Added `bb8` managed connection pool adapter (`CloudSqlBb8Manager` / `CloudSqlBb8Pool`, enabled by default via the `bb8` feature) alongside `deadpool` and zero-copy `Config::connect_raw`.
- **End-to-End SQLite-Backed & DR/Failover Test Suite**:
  - `cloud-sql-mcp/tests/enterprise_suite_e2e.rs`, `cloud-sql-guard/tests/sqlite_backed_mtls.rs`, `cloud-sql-mcp/tests/sqlite_mcp_agent_flow.rs`, `cargo-cloud-sql/tests/pull_sample_sqlite.rs`, `cargo-cloud-sql/tests/cli_integration.rs`, `cloud-sql-sea-orm/tests/sea_orm_sqlite_crud.rs`, and `cloud-sql-connector/tests/phase4_dr_and_replicas.rs`.

## [0.3.0] — Enterprise Parity, SeaORM, MySQL MCP & Launch Packaging

### Added
- **`cloud-sql-connector`**:
  - `ImpersonatedTokenProvider` for keyless GCP Service Account Impersonation via IAM Credentials API (`DialerBuilder::with_impersonate_service_account`).
  - `ReplicaRouter` for round-robin read-replica routing, automatic Admin API replica discovery, and fail-closed `--require-replica` primary isolation (`CSQL_NO_REPLICA_AVAILABLE`).
  - `DnsTxtResolver` (`SystemDnsTxtResolver` via `hickory-resolver` + `StaticDnsTxtResolver`) for custom domain names & Advanced DR DNS TXT switchovers (`CSQL_DNS_RESOLUTION_FAILED`).
  - Opt-in live GCP verification test (`tests/live_gcp.rs`).
- **`cloud-sql-guard`**:
  - `SafeMySqlExecutor` and `evaluate_mysql_explain_json` bringing full AST gating, session read-only locking, EXPLAIN cost gates, PII redaction, token budgeting, and safe DML-only dry-runs to Cloud SQL for MySQL 8.0/8.4.
  - `SafePgExecutor::with_replica_router` for isolating agent reads onto replicas.
- **`cloud-sql-mcp`**:
  - `--engine postgres|mysql`, `--replicas`, `--discover-replicas`, `--require-replica`, `--impersonate-service-account`, and constant-time `--http-auth-token` (`MCP_AUTH_TOKEN`) Bearer authentication on `POST /mcp`.
  - `McpServer::serve_io` for deterministic `stdio` framing tests.
- **`cloud-sql-sea-orm`** *(new crate)*:
  - `CloudSqlSeaOrmConnection` (`Deref<Target = sea_orm::DatabaseConnection>`) for PostgreSQL & MySQL with `.iam_auth(true)`, `.cloud_run_defaults()`, and `.readonly_locked(...)`.
- **`cargo-cloud-sql`**:
  - `--impersonate-service-account` flag and binary CLI smoke tests.
- **Deployment & OSS Launch**:
  - Multi-stage distroless `Dockerfile` for Cloud Run `cloud-sql-mcp`, IDE MCP configs (`docs/mcp-configs/`), `llms.txt`, `SKILL.md`, `SECURITY.md`, `CONTRIBUTING.md`, `docs/release-workflow.yml`, and per-crate READMEs.

## [0.2.0] — Agentic Safety, Native MCP Server & Cargo CLI

### Added
- `cloud-sql-guard`: `-c cloudsql_session_read_only=locked`, `sqlparser` AST gate, `EXPLAIN (FORMAT JSON)` cost gate, PII redactor + columnar token budgeter, W3C `sqlcommenter` attribution, `SafePgExecutor`, and transactional `BEGIN…ROLLBACK` dry-runs.
- `cloud-sql-mcp`: Native Rust MCP `2025-03-26` server (`stdio` + Streamable HTTP) and embeddable `CloudSqlToolbox`.
- `cargo-cloud-sql`: Zero-proxy `prepare`, `run --verify-backup`, `doctor --json`, `ls`, and `proxy`.
- Machine-readable `CSQL_*` error codes, `dialer.diagnose()`, `dialer.verify_backup_safety()`, and Cloud Run presets (`cloud_run_builder`, `cloud_run_defaults`, `close_on_sigterm`).

## [0.1.0] — Initial Workspace Implementation

### Added
- `cloud-sql-connector`: Pure async Rust mTLS 1.3 + Automatic IAM dialer with `rustls` CN/CAS-SAN verification and Background/Lazy refresh engines.
- `cloud-sql-tokio-postgres`: Zero-copy `Config::connect_raw` integration and `deadpool` managed pool.
- `cloud-sql-sqlx`: `CloudSqlPgPool` & `CloudSqlMySqlPool` via owned in-process loopback bridge.
