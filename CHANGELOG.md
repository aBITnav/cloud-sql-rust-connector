# Changelog

All notable changes to `cloud-sql-rust-connector` are documented in this file.

## [Unreleased] — 0.4.0: slim core

### Breaking
- **Scope reduced to the connector.** The workspace now contains only `cloudsql-dialer` and its `tokio-postgres`, `sqlx`, and SeaORM adapters.
- **Crates renamed** (the old `cloud-sql-connector` name is taken on crates.io): `cloud-sql-connector` → `cloudsql-dialer`, `cloud-sql-tokio-postgres` → `cloudsql-dialer-tokio-postgres`, `cloud-sql-sqlx` → `cloudsql-dialer-sqlx`, `cloud-sql-sea-orm` → `cloudsql-dialer-sea-orm`.
- **Moved to [cloud-sql-agent-toolkit](https://github.com/aBITnav/cloud-sql-agent-toolkit) (experimental):** `cloud-sql-guard`, `cloud-sql-mcp`, `cloud-sql-adk`, `cargo-cloud-sql`, `python/cloud_sql_adk`, Secret Manager client, PITR branching, Dockerfile, MCP docs, and agent skill files. Everything listed in the pre-split history sections below now lives there, except the connector items.
- **Opt-in features:** `alloydb`, `replica-router`, and `admin-ops` (clone / label / delete instance) are now off by default; `dns-resolution` is no longer a default feature.

### Notes
- Not yet validated against a live Cloud SQL instance; see the README warning.

## [Pre-split history] — Durable HITL Approvals & Signed Webhooks, OIDC/JWT RBAC Separation of Duties, Embedded HITL Console, Pooled Sessions & AlloyDB Wiring, Python ADK OIDC & Local Mode, and Query Plan Diff

### Added
- **Durable HITL Approvals & HMAC-SHA256 Signed Webhooks (`cloud-sql-guard::approval`, `cloud-sql-mcp`)**:
  - Added atomic write-through file persistence (`ApprovalQueue::open_file`, `--approvals-file`) surviving Cloud Run scale-to-zero restarts plus `postgres_approvals_ddl()` for multi-replica Cloud SQL / AlloyDB PostgreSQL deployments.
  - Added HMAC-SHA256 signed webhook delivery (`ApprovalWebhookConfig`, `compute_webhook_signature_hex`, `dispatch_approval_webhook`, `--approval-webhook-url`, `--approval-webhook-secret`) pushing Slack/Google Chat/PagerDuty review cards on `propose_write`.
- **Cryptographic OIDC/JWT Verification, Per-Request Dynamic Tenant Scoping & Separation of Duties (`cloud-sql-mcp::oidc`)**:
  - Added `OidcJwtVerifier` (`RS256` JWKS + `HS256`, `iss`/`aud`/`exp` validation, `--oidc-jwks-file`, `--oidc-jwks-url`, `--oidc-hs256-secret`, `--oidc-audience`, `--oidc-tenant-column`, `--approver-emails`, `--approver-roles`).
  - Automatically binds `WHERE <tenant_col> = '<jwt.tenant_id>'` dynamically per HTTP request and enforces Separation of Duties (`403 SEPARATION_OF_DUTIES_VIOLATION`) so AI agent tokens can propose writes but only verified human approvers can approve/reject/execute.
- **Embedded Zero-Dependency HITL Approval & Firewall Audit Console (`cloud-sql-mcp::ui`)**:
  - Added self-contained `GET /ui` console (`--enable-ui`) and authenticated `GET /v1/audit` live AI Firewall audit stream endpoint inside the ~15 MB distroless binary.
- **`bb8` Pooled Engine-Locked Read-Only Sessions & First-Class AlloyDB Wiring (`cloud-sql-guard`, `cloud-sql-mcp`, `cloud-sql-adk`)**:
  - Added `SafePgExecutor::with_readonly_pool(max_size)` (`--readonly-pool-size`, `.readonly_pool_size(...)`) reusing warm `cloudsql_session_read_only=locked` sessions across bursty agent calls.
  - Wired `AlloyDbDialer` (`SafePgExecutor::with_alloydb_dialer`, `--alloydb-instance`, `--alloydb-managed-pool`, `CloudSqlAdkToolsetBuilder::alloydb_dialer`) so the full AI Firewall, Semantic Layer, HITL Queue, and ADK Toolsets protect Google Cloud AlloyDB instances.
- **Python ADK Auto-OIDC & Zero-Server In-Process Mode (`python/cloud_sql_adk`)**:
  - Added zero-dependency `google_oidc_token_provider(audience)` (cached GCP Metadata Server OIDC ID tokens for Cloud Run / Vertex AI Agent Engine) and `InProcessSqliteToolset` (zero-server, zero-CLI in-process SQLite ADK `BaseToolset` with PII masking & SHA-256 HITL approvals).
- **Quantitative Query Plan Diff (`cloud-sql-guard::explain`, `cloud-sql-mcp`, `cargo-cloud-sql`)**:
  - Added `compare_explain_verdicts`, `PlanDiffReport`, `SafePgExecutor::compare_plans`, MCP/ADK `compare_plans` tool, and `cargo cloud-sql explain-diff --before ... --after ... --fail-on-regression`.
- **Dockerfile Hygiene:** Added `crates/cloud-sql-adk/Cargo.toml` to the manifest pre-copy layer in `Dockerfile`.

## [0.6.0] — GCP & Agentic Platform Suite (HITL Approvals, Semantic Layer, Agent Memory, WIF/IAM/Drift/BQ Ops, Sandboxes, Cloud Logging & Secret Manager)

### Added
- **Human-in-the-Loop (HITL) Write Approval Queue (`cloud-sql-guard::approval`, `cloud-sql-mcp`)**:
  - Cryptographically SHA-256 hash-bound write staging (`ApprovalQueue`, `WriteProposal`, `sql_sha256_hex`) with idempotency keys, pre-flight Migration Lock Linting, Backup/PITR safety verification, and `BEGIN…ROLLBACK` dry-run previews.
  - Added MCP tools `propose_write` & `list_proposals` (`--enable-approvals`), Bearer-authenticated HTTP review routes (`GET /v1/approvals`, `GET /v1/approvals/<id>`, `POST /v1/approvals/<id>/{approve,reject,execute}`), and `SafePgExecutor::execute_approved_sql` (with `SET LOCAL lock_timeout = '3s'` and guaranteed at-most-once execution).
- **Declarative Business Semantic Layer & Deterministic Mediated NL2SQL (`cloud-sql-guard::semantic`, `cloud-sql-mcp`)**:
  - Added `SemanticLayer`, `SemanticEntity`, `SemanticJoin`, `SemanticDimension`, `SemanticMetric`, and `compile_metric_query` enforcing mandatory metric filters, governed join paths, and typed dimension filters without LLM join hallucinations.
  - Added MCP tool `query_metric`, MCP Resource `cloudsql://semantic/catalog`, `--semantic-layer <path>`, and ready-to-copy `docs/mcp-configs/semantic-layer.example.json`.
- **Persistent Agent Memory & Workflow Checkpointer (`cloud-sql-guard::agent_memory`, `cloud-sql-mcp`)**:
  - Added `SqliteAgentMemoryStore` (idempotent `save_checkpoint` / `load_latest_checkpoint` / `resume_from_step` + tenant-scoped long-term memory with automatic PII redaction & prompt-injection scrubbing before persistence + Reciprocal Rank Fusion hybrid keyword & cosine vector recall) alongside production `postgres_agent_memory_ddl(dim)` for Cloud SQL / AlloyDB `pgvector`.
  - Added MCP tools `remember_fact` & `recall_memories` (`--memory-db <path>`).
- **GCP Platform & DevOps Operations Suite (`cargo-cloud-sql::gcp_ops`)**:
  - `cargo cloud-sql wif-init`: generates keyless GitHub Actions Workload Identity Federation bootstrap scripts & CI workflows with hijack-proof numeric `assertion.repository_id` CEL guards.
  - `cargo cloud-sql iam-audit`: audits the end-to-end GCP IAM -> Cloud SQL flag -> PostgreSQL `pg_roles` privilege chain (`IAM001`–`IAM003`: flags superuser, `BYPASSRLS`, and unlimited `CONNECTION LIMIT -1` on agent/IAM roles).
  - `cargo cloud-sql tf-drift`: detects live Cloud SQL Admin API flag, backup/PITR, Managed Connection Pooling, and tier drift against a declarative JSON spec (`--spec`, `--fail-on-drift`).
  - `cargo cloud-sql bq-query`: generates BigQuery Federated `EXTERNAL_QUERY` SQL for analyzing Cloud SQL operational tables or `agent_checkpoints`.
- **Native Importable Google ADK SDKs (Zero-CLI Rust Crate `cloud-sql-adk` & Python `cloud_sql_adk` Package)**:
  - Added **`crates/cloud-sql-adk`** (8th workspace crate): importable in-process `CloudSqlAdkToolset` & `CloudSqlAdkToolsetBuilder` implementing `adk-core`-compatible `AdkTool`, `AdkToolset`, `ReadonlyContext`, and `ToolContext` traits with dynamic session filtering (`allow_write_proposals`, `allowed_tools`, `read_only_only`), tool prefixing, context-enforced tenant/agent/user memory scoping, Gemini `functionDeclarations` & OpenAI schema exporters, in-process HITL approval helpers, and `CloudSqlAdkMemoryService` (idempotent workflow checkpointing + time-travel + RRF hybrid recall).
  - Added **`python/cloud_sql_adk`** (zero-dependency Python package): importable `google.adk.tools.base_toolset.BaseToolset` subclass (`CloudSqlToolset`) plus `CloudSqlApprovalClient` and `CloudSqlMemoryService` so Python `google-adk` agents can pass `tools=[CloudSqlToolset(...)]` directly with zero CLI commands.
- **Per-Agent Scratch Sandboxes, GCP Cloud Logging Structured JSON & Secret Manager URI Resolution**:
  - `cargo cloud-sql sandbox create | ls | prune`: isolated TTL-expiring local SQLite scratch databases per agent session, optionally pre-seeded with PII-scrubbed rows from Cloud SQL over mTLS 1.3.
  - `GcpCloudLoggingAuditSink` & `format_gcp_cloud_logging_entry` (`cloud-sql-mcp --log-format gcp-json --gcp-project <id>`): emits native GCP Cloud Logging JSON (`severity`, `logging.googleapis.com/labels`, `logging.googleapis.com/trace`, `cloud_sql_audit`).
  - `SecretManagerClient` (`cloud-sql-connector::secrets`): resolves `sm://projects/{project}/secrets/{secret}[/versions/{version}]` URIs natively using ADC/WIF/impersonation credentials (wired into `cloud-sql-mcp --http-auth-token` and `--password`).

## [0.5.0] — Full MCP Spec (Resources/Prompts/OAuth 2.1), pgvector, Offline Emulator, R/W Splitting, PITR Branching, AlloyDB & Prometheus Metrics

### Added
- **Full MCP Spec Completeness & `pgvector` AI Guardrails (`cloud-sql-mcp`, `cloud-sql-guard`)**:
  - Added MCP **Resources** (`resources/list`, `resources/templates/list`, `resources/read`: `cloudsql://schema`, `cloudsql://table/{schema}/{table}`, `cloudsql://insights/summary`, `cloudsql://doctor/report`).
  - Added MCP **Prompts** (`prompts/list`, `prompts/get`: `optimize_slow_queries`, `lint_migration`, `audit_pii_exposure`, `generate_sqlx_query`).
  - Added RFC 9728 **OAuth 2.1 Protected Resource Metadata** (`GET /.well-known/oauth-protected-resource`, `--oauth-resource-url`, `--oauth-issuers`).
  - Added `vector_search` MCP tool (10 MCP tools total), automatic **`pgvector` embedding token compaction** (`<vector(N)>` in `ColumnarResult`), and **Vector Index Advisor** (`attach_vector_index_advice` recommending `CREATE INDEX CONCURRENTLY ... USING hnsw`).
- **Standalone Offline Cloud SQL Emulator (`cargo-cloud-sql::emulator` + `cargo cloud-sql emulator`)**:
  - In-process cryptographic Cloud SQL Admin API v1beta4 + real mTLS 1.3 SQLite PostgreSQL v3 emulator (`CloudSqlEmulator::start`) for zero-credential, zero-Docker offline dev and CI integration testing.
- **Managed Connection Pooling, Full-Jitter Backoff & Transparent Read/Write Splitting**:
  - Added `.managed_pool_defaults()` (`statement_cache_capacity(0)` for PgBouncer transaction-mode safety) to `CloudSqlPgPool` and `CloudSqlSeaOrmConnection`, plus `managed_connection_pooling` detection in `dialer.diagnose()`.
  - Upgraded `InstanceCache` background refresh to AWS-style **Full-Jitter** exponential backoff (`compute_full_jitter_delay`) to prevent thundering-herd storms.
  - Added `ReadWriteRouter` (`cloud-sql-guard::rw_router`) with AST-based read/write splitting, **Read-Your-Own-Writes** session stickiness, and a **Replica-Lag Circuit Breaker**.
- **Neon-Style Ephemeral PITR Database Branching (`cloud-sql-connector::branch` + `cargo cloud-sql branch`)**:
  - Added `create_branch`, `list_branches`, `delete_branch`, and `prune_expired_branches` wrapping public Cloud SQL Admin API `instances.clone`/`patch`/`delete` with TTL labels (`csql-branch`, `csql-expires-at`) and CLI subcommands `branch create | ls | delete | prune`.
- **Google Cloud AlloyDB Provider & Prometheus `/metrics` (`cloud-sql-connector::alloydb`, `cloud-sql-mcp::metrics`)**:
  - Added native `AlloyDbDialer` (`AlloyDbInstanceUri`, `GET /v1/{instance}/connectionInfo`, `POST /v1/{cluster}:generateClientCertificate`) supporting direct port `5433` and Managed Connection Pooling port `6432`.
  - Added `GET /metrics` Prometheus text exposition (`0.0.4`) tracking MCP requests, tool calls, resource reads, prompt gets, Data API requests, endpoint cache hits/misses, auth 401s, firewall denials, prompt injections neutralized, and cumulative latency.

## [0.4.0] — Phase 3 & 4, AI Database Firewall, Migration Linter, Query Insights, HTTP Data API & SQLite E2E Suite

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

### Hardened & Fixed
- **AST Firewall Projection & Subquery Defense:** Closed scalar-subquery table-policy bypasses inside `SELECT` projection lists, `COALESCE`/`CASE`/function arguments, `HAVING` clauses, and `SafePgExecutor::explain_query`.
- **MySQL AI Firewall Parity:** Wired `AgentQuotaTracker`, `AuditSink` (`--audit-log`), and table allow/deny checks on `list_tables`/`describe_table` into `SafeMySqlExecutor`.
- **Cloud Run HTTP Server Hardening (`cloud-sql-mcp`):** Added a 2 MiB max request body cap (`413 Payload Too Large`), 30s per-connection read timeout (`408 Request Timeout`), query-string path stripping (`/healthz?probe=1`, `/mcp?session=...`), automatic Cloud Run `PORT` binding, and graceful `SIGTERM` draining (`serve_http_with_shutdown`).
- **Live-Aware `cargo cloud-sql run --lint` & `MIG008` Table Attribution:** `run --lint` now enriches DDL findings with live Cloud SQL table row counts when targeting PostgreSQL, and `UNFILTERED_MASS_DELETE` now reports the target table name and live row estimate.
- **Docs, Configs & Dockerfile:** Updated `Dockerfile` (`rust:1-slim` + `PORT`), `llms.txt`, `SKILL.md`, per-crate READMEs, and added `docs/mcp-configs/firewall-policy.example.json` and `endpoints.example.json`.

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
