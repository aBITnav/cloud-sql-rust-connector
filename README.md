# cloud-sql-rust-connector

Async Rust dialer for **Google Cloud SQL**: ephemeral mTLS client certificates, automatic IAM database authentication, Public / Private / PSC IP selection, and server identity verification — plus thin adapters for `tokio-postgres`, `sqlx`, and SeaORM. No `cloud-sql-proxy` sidecar.

> [!WARNING]
> **Pre-release, not yet validated against a live Cloud SQL instance.** All tests run against in-process mock Admin API / mTLS servers. Do not use in production until the [live test](#testing) has been run against real Public IP, Private IP, and IAM-enabled instances. Crates are not yet published to crates.io.

## Crates

| Crate | What it does |
| :--- | :--- |
| [`cloudsql-dialer`](crates/cloudsql-dialer) | The dialer: ephemeral certs, IAM auth, IP selection, server verification, refresh, loopback proxy, `diagnose()` checks. |
| [`cloudsql-dialer-tokio-postgres`](crates/cloudsql-dialer-tokio-postgres) | `connect()` via `Config::connect_raw` (no loopback hop), plus optional `deadpool` / `bb8` pools. |
| [`cloudsql-dialer-sqlx`](crates/cloudsql-dialer-sqlx) | `sqlx` PostgreSQL / MySQL pools through an in-process loopback bridge, with Cloud Run presets. |
| [`cloudsql-dialer-sea-orm`](crates/cloudsql-dialer-sea-orm) | SeaORM `DatabaseConnection` on top of the `sqlx` adapter. |

### `cloudsql-dialer` features

| Feature | Default | Purpose |
| :--- | :---: | :--- |
| `gcp-adc` | ✅ | Application Default Credentials (metadata server, `gcloud`, workload identity). |
| `dns-resolution` | | Resolve custom domain names via Cloud SQL DNS TXT records (system resolver). |
| `replica-router` | | `ReplicaRouter` read-replica selection helper. |
| `alloydb` | | Experimental AlloyDB dialer (ports 5433 / 6432). |
| `admin-ops` | | Mutating Admin API helpers (clone / label / delete instance). |

## How it compares

Rust already has Cloud SQL connectors; pick the one that fits:

| | [`cloud-sql-connector`](https://crates.io/crates/cloud-sql-connector) (mbj) | [`cloudsqlconn`](https://crates.io/crates/cloudsqlconn) (tailor-platform) | **this repo** |
| :--- | :--- | :--- | :--- |
| Maturity | Published, widely downloaded | Published | **Unpublished, unvalidated** |
| Admin API client | Official `google-cloud-*` crates | — | Hand-written (`reqwest`) |
| IP types | Public | Public, Private | Public, Private, PSC |
| Server identity check | CA chain | — | CA chain + CN / DNS SAN (CAS) |
| IAM DB auth | Token as password | Yes | Token embedded in ephemeral cert |
| Driver adapters | — | `tokio-postgres` + `deadpool` | `tokio-postgres` (+`deadpool`/`bb8`), `sqlx`, SeaORM |

If you only need Public IP connectivity and want the most battle-tested option today, use `cloud-sql-connector`.

## Quick start

```rust
use cloudsql_dialer::{Dialer, IpType, RefreshStrategy};
use cloudsql_dialer_tokio_postgres::connect;

let dialer = Dialer::builder()
    .with_iam_auth(true)
    .with_ip_type(IpType::Private)
    .with_refresh_strategy(RefreshStrategy::Lazy) // recommended on Cloud Run
    .build()
    .await?;

let (client, connection) = connect(
    &dialer,
    "my-project:us-central1:prod-pg",
    "app-sa@my-project.iam.gserviceaccount.com", // IAM user, auto-formatted
    "orders",
)
.await?;
tokio::spawn(connection);
```

`sqlx` on Cloud Run:

```rust
use cloudsql_dialer::Dialer;
use cloudsql_dialer_sqlx::CloudSqlPgPool;

let dialer = Dialer::cloud_run_builder().build().await?;
let pool = CloudSqlPgPool::builder(dialer, "my-project:us-central1:prod-pg")
    .iam_auth(true)
    .username("app-sa@my-project.iam.gserviceaccount.com")
    .database("orders")
    .cloud_run_defaults() // min_connections(0), max_lifetime below the 60m IAM token expiry
    .connect_lazy()
    .await?;
```

Diagnose connectivity, IAM flags and certificates before debugging blindly:

```rust
let report = dialer.diagnose("my-project:us-central1:prod-pg", &Default::default()).await;
println!("{}", serde_json::to_string_pretty(&report)?);
```

## Testing

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
```

Live verification (required before any production claim):

```bash
CLOUDSQL_LIVE_INSTANCE="my-proj:us-central1:my-inst" CLOUDSQL_LIVE_IAM=true \
  cargo test -p cloudsql-dialer --test live_gcp -- --ignored --nocapture
```

## Related projects

The AI-agent tooling that used to live here (SQL guardrails, MCP server, ADK toolsets, `cargo cloud-sql` CLI) moved to the experimental [cloud-sql-agent-toolkit](https://github.com/aBITnav/cloud-sql-agent-toolkit) repo. For a supported MCP server, see Google's [MCP Toolbox for Databases](https://github.com/googleapis/genai-toolbox).

## Disclaimer

Independent project built against the public Cloud SQL Admin and IAM Credentials APIs. Not an official Google product.

## License

MIT
