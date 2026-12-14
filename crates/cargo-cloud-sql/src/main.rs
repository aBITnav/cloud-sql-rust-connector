use std::path::PathBuf;
use std::process::ExitCode;

use cargo_cloud_sql::{
    build_child_env, execute_doctor, execute_guarded_command, execute_insights, execute_lint_path,
    execute_list_instances, execute_schema_diff, format_doctor_human, parse_human_duration,
    pull_sanitized_sample, ConnectionEnvSpec, EngineKind, PullSampleOptions, RunCommandOptions,
    RunOutcome,
};
use clap::{Args, Parser, Subcommand, ValueEnum};
use cloud_sql_connector::{DialOptions, Dialer, IpType, RefreshStrategy};
use cloud_sql_guard::{
    format_insights_human, format_lint_report_human, format_schema_diff_human, InsightsConfig,
    SafePgExecutor, SqlDialectKind,
};
use serde_json::json;
use tokio::process::Command;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum IpArg {
    Public,
    Private,
    Psc,
}

impl From<IpArg> for IpType {
    fn from(value: IpArg) -> Self {
        match value {
            IpArg::Public => IpType::Public,
            IpArg::Private => IpType::Private,
            IpArg::Psc => IpType::Psc,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum EngineArg {
    Postgres,
    Mysql,
}

impl From<EngineArg> for EngineKind {
    fn from(value: EngineArg) -> Self {
        match value {
            EngineArg::Postgres => EngineKind::Postgres,
            EngineArg::Mysql => EngineKind::Mysql,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "cargo-cloud-sql",
    version,
    about = "Zero-proxy Cargo subcommand for Google Cloud SQL: sqlx prepare, backup-verified migrations, structured doctor diagnostics, and ephemeral mTLS+IAM tunnels"
)]
struct Cli {
    /// Impersonate a target GCP service account without static JSON key files.
    #[arg(long, global = true, env = "CLOUDSQL_IMPERSONATE_SA")]
    impersonate_service_account: Option<String>,

    /// Override the Cloud SQL Admin API base URL (advanced / testing).
    #[arg(long, global = true, hide = true, env = "CLOUDSQL_ADMIN_API_URL")]
    admin_api_url: Option<String>,

    /// Override the Cloud SQL server-side proxy port (default 3307; testing).
    #[arg(long, global = true, hide = true, env = "CLOUDSQL_SERVER_PORT")]
    server_port: Option<u16>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run `cargo sqlx prepare` against Cloud SQL over an ephemeral mTLS 1.3 + IAM loopback tunnel.
    Prepare(PrepareArgs),

    /// Execute any command (cargo test, sqlx migrate run, diesel, sea-orm-cli, psql) with an
    /// auto-injected Cloud SQL DATABASE_URL and optional pre-migration backup/PITR verification.
    Run(RunArgs),

    /// Run structured connectivity, IAM flag, backup/PITR, and mTLS 1.3 diagnostics (supports --json).
    Doctor(DoctorArgs),

    /// List Google Cloud SQL instances in a GCP project.
    Ls(LsArgs),

    /// Start a lightweight in-process local mTLS+IAM loopback proxy printing the ready DATABASE_URL.
    Proxy(ProxyArgs),

    /// Lint SQL migration file(s) for zero-downtime production lock hazards (optionally enriched
    /// with live Cloud SQL table row counts over mTLS).
    Lint(LintArgs),

    /// Zero-proxy schema diff & drift detection between two Cloud SQL instances (e.g., staging vs. prod).
    Diff(DiffArgs),

    /// PlanetScale-style Query Insights, Index Advisor, table bloat, and lock-contention diagnostics.
    Insights(InsightsArgs),

    /// Pull a bounded, PII-redacted local SQLite/JSON sample snapshot from Cloud SQL over mTLS.
    PullSample(PullSampleArgs),
}

#[derive(Debug, Args)]
struct ConnectionCommon {
    /// Cloud SQL instance connection name (project:region:instance).
    #[arg(short, long, env = "CLOUDSQL_INSTANCE")]
    instance: String,

    /// Database username (IAM email or service account; auto-normalized when --iam is set).
    #[arg(short, long, env = "CLOUDSQL_USER", default_value = "postgres")]
    user: String,

    /// Optional database password (omit when using --iam).
    #[arg(long, env = "CLOUDSQL_PASSWORD")]
    password: Option<String>,

    /// Database / schema name.
    #[arg(short, long, env = "CLOUDSQL_DB", default_value = "postgres")]
    db: String,

    /// Database engine (postgres or mysql).
    #[arg(long, value_enum, default_value_t = EngineArg::Postgres)]
    engine: EngineArg,

    /// Enable automatic Cloud SQL IAM database authentication.
    #[arg(long, env = "CLOUDSQL_IAM", default_value_t = false)]
    iam: bool,

    /// Network IP type (public, private, psc).
    #[arg(long, value_enum, env = "CLOUDSQL_IP_TYPE", default_value_t = IpArg::Public)]
    ip: IpArg,
}

#[derive(Debug, Args)]
struct PrepareArgs {
    #[command(flatten)]
    conn: ConnectionCommon,

    /// Pass `--workspace` to `cargo sqlx prepare`.
    #[arg(long, default_value_t = false)]
    workspace: bool,

    /// Extra arguments forwarded verbatim to `cargo sqlx prepare`.
    #[arg(last = true)]
    extra_args: Vec<String>,
}

#[derive(Debug, Args)]
struct RunArgs {
    #[command(flatten)]
    conn: ConnectionCommon,

    /// Lock the PostgreSQL session read-only (`PGOPTIONS=-c cloudsql_session_read_only=locked`).
    #[arg(long, default_value_t = false)]
    readonly_locked: bool,

    /// Verify automated backups, PITR, and a fresh successful backup exist BEFORE running the command.
    /// Exits with code 2 if unsafe.
    #[arg(long, default_value_t = false)]
    verify_backup: bool,

    /// Maximum acceptable backup age when --verify-backup is set (e.g., 24h, 6h, 30m).
    #[arg(long, default_value = "24h")]
    max_backup_age: String,

    /// Emit machine-readable JSON on backup verification failure.
    #[arg(long, default_value_t = false)]
    json: bool,

    /// Lint a migration SQL file or directory for zero-downtime lock hazards BEFORE spawning the
    /// command (exits with code 3 if blocking hazards are found).
    #[arg(long)]
    lint: Option<PathBuf>,

    /// Treat migration lint warnings as blocking errors when --lint is set.
    #[arg(long, default_value_t = false)]
    lint_fail_on_warning: bool,

    /// Command and arguments to run inside the ephemeral tunnel (after `--`).
    #[arg(required = true, last = true)]
    cmd: Vec<String>,
}

#[derive(Debug, Args)]
struct DoctorArgs {
    /// Cloud SQL instance connection name (project:region:instance).
    #[arg(short, long, env = "CLOUDSQL_INSTANCE")]
    instance: String,

    /// Validate IAM database authentication & database flags.
    #[arg(long, env = "CLOUDSQL_IAM", default_value_t = false)]
    iam: bool,

    /// Network IP type to test (public, private, psc).
    #[arg(long, value_enum, env = "CLOUDSQL_IP_TYPE", default_value_t = IpArg::Public)]
    ip: IpArg,

    /// Skip backup/PITR readiness check.
    #[arg(long, default_value_t = false)]
    skip_backup: bool,

    /// Emit structured JSON output (ideal for AI coding agents and CI pipelines).
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Args)]
struct LsArgs {
    /// GCP project ID.
    #[arg(short, long, env = "GOOGLE_CLOUD_PROJECT")]
    project: String,

    /// Emit structured JSON output.
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Args)]
struct ProxyArgs {
    #[command(flatten)]
    conn: ConnectionCommon,

    /// Local TCP port to bind on 127.0.0.1 (0 picks a collision-free ephemeral port).
    #[arg(short, long, default_value_t = 0)]
    port: u16,

    /// Lock the printed PostgreSQL URL to cloudsql_session_read_only=locked.
    #[arg(long, default_value_t = false)]
    readonly_locked: bool,
}

#[derive(Debug, Args)]
struct LintArgs {
    /// Path to a .sql migration file or directory containing .sql files.
    path: PathBuf,

    /// Optional Cloud SQL instance connection name to fetch live table row counts over mTLS.
    #[arg(short, long, env = "CLOUDSQL_INSTANCE")]
    instance: Option<String>,

    /// Database user (used only when --instance is provided).
    #[arg(short, long, env = "CLOUDSQL_USER", default_value = "postgres")]
    user: String,

    /// Database password (omit when using --iam).
    #[arg(long, env = "CLOUDSQL_PASSWORD")]
    password: Option<String>,

    /// Database name (used only when --instance is provided).
    #[arg(short, long, env = "CLOUDSQL_DB", default_value = "postgres")]
    db: String,

    /// Target SQL dialect (postgres or mysql).
    #[arg(long, value_enum, default_value_t = EngineArg::Postgres)]
    engine: EngineArg,

    /// Enable IAM database authentication when connecting to --instance.
    #[arg(long, env = "CLOUDSQL_IAM", default_value_t = true)]
    iam: bool,

    /// Network IP type when connecting to --instance.
    #[arg(long, value_enum, env = "CLOUDSQL_IP_TYPE", default_value_t = IpArg::Public)]
    ip: IpArg,

    /// Fail with non-zero exit code on warnings as well as errors.
    #[arg(long, default_value_t = false)]
    fail_on_warning: bool,

    /// Emit structured JSON output.
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Args)]
struct DiffArgs {
    /// Source Cloud SQL instance connection name (e.g., staging).
    #[arg(long)]
    source: String,

    /// Target Cloud SQL instance connection name (e.g., prod).
    #[arg(long)]
    target: String,

    /// Database username.
    #[arg(short, long, env = "CLOUDSQL_USER", default_value = "postgres")]
    user: String,

    /// Optional password (omit when using --iam).
    #[arg(long, env = "CLOUDSQL_PASSWORD")]
    password: Option<String>,

    /// Database name.
    #[arg(short, long, env = "CLOUDSQL_DB", default_value = "postgres")]
    db: String,

    /// Schema to compare (default: public).
    #[arg(long, default_value = "public")]
    schema: String,

    /// Enable IAM database authentication.
    #[arg(long, env = "CLOUDSQL_IAM", default_value_t = true)]
    iam: bool,

    /// Network IP type.
    #[arg(long, value_enum, env = "CLOUDSQL_IP_TYPE", default_value_t = IpArg::Public)]
    ip: IpArg,

    /// Exit with code 1 when schema drift is detected.
    #[arg(long, default_value_t = false)]
    fail_on_drift: bool,

    /// Emit structured JSON output.
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Args)]
struct InsightsArgs {
    #[command(flatten)]
    conn: ConnectionCommon,

    /// Maximum slow query digests to include.
    #[arg(long, default_value_t = 10)]
    top: usize,

    /// Minimum sequential scans before flagging a missing-index candidate.
    #[arg(long, default_value_t = 50)]
    min_seq_scans: i64,

    /// Minimum live rows before flagging table scans or bloat.
    #[arg(long, default_value_t = 1000)]
    min_live_rows: i64,

    /// Emit structured JSON output.
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Args)]
struct PullSampleArgs {
    #[command(flatten)]
    conn: ConnectionCommon,

    /// Schema to sample from (default: public).
    #[arg(long, default_value = "public")]
    schema: String,

    /// Comma-separated table names to sample (omit to sample all non-system tables).
    #[arg(long, value_delimiter = ',')]
    tables: Vec<String>,

    /// Maximum sanitized rows exported per table.
    #[arg(long, default_value_t = 100)]
    rows: usize,

    /// Destination local SQLite database file (e.g., ./dev_sample.sqlite).
    #[arg(long)]
    out: Option<PathBuf>,

    /// Optional destination JSON bundle file (e.g., ./dev_sample.json).
    #[arg(long)]
    json_out: Option<PathBuf>,

    /// Emit structured JSON summary to stdout.
    #[arg(long, default_value_t = false)]
    json: bool,
}

async fn build_dialer(
    cli: &Cli,
    iam: bool,
    ip: IpType,
    strategy: RefreshStrategy,
) -> cloud_sql_connector::Result<Dialer> {
    let mut builder = Dialer::builder()
        .with_iam_auth(iam)
        .with_ip_type(ip)
        .with_refresh_strategy(strategy)
        .with_user_agent_suffix("cargo-cloud-sql");

    if let Some(sa) = &cli.impersonate_service_account {
        builder = builder.with_impersonate_service_account(sa);
    }
    if let Some(url) = &cli.admin_api_url {
        builder = builder.with_admin_api_base_url(url);
    }
    if let Some(port) = cli.server_port {
        builder = builder.with_server_port(port);
    }

    builder.build().await
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .init();

    // Support both `cargo cloud-sql <subcommand>` (Cargo passes "cloud-sql" as argv[1])
    // and direct `cargo-cloud-sql <subcommand>`.
    let mut raw_args: Vec<String> = std::env::args().collect();
    if raw_args.get(1).map(String::as_str) == Some("cloud-sql") {
        raw_args.remove(1);
    }

    let cli = Cli::parse_from(raw_args);

    match run_cli(&cli).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run_cli(cli: &Cli) -> Result<ExitCode, Box<dyn std::error::Error>> {
    match &cli.command {
        Commands::Prepare(args) => {
            let dialer = build_dialer(
                cli,
                args.conn.iam,
                args.conn.ip.into(),
                RefreshStrategy::Lazy,
            )
            .await?;
            let proxy = dialer
                .local_proxy_with_options(
                    &args.conn.instance,
                    DialOptions::new()
                        .with_iam_auth(args.conn.iam)
                        .with_ip_type(args.conn.ip.into()),
                )
                .await?;
            let port = proxy.port().expect("TCP proxy always has a port");

            let env = build_child_env(&ConnectionEnvSpec {
                engine: args.conn.engine.into(),
                port,
                user: args.conn.user.clone(),
                password: args.conn.password.clone(),
                database: args.conn.db.clone(),
                iam_auth: args.conn.iam,
                readonly_locked: false,
            });

            let mut cmd = Command::new("cargo");
            cmd.arg("sqlx").arg("prepare");
            if args.workspace {
                cmd.arg("--workspace");
            }
            cmd.args(&args.extra_args);
            cmd.envs(env);

            let status = cmd.status().await?;
            drop(proxy);
            dialer.close().await;
            Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
        }

        Commands::Run(args) => {
            let dialer = build_dialer(
                cli,
                args.conn.iam,
                args.conn.ip.into(),
                RefreshStrategy::Lazy,
            )
            .await?;

            let max_age = parse_human_duration(&args.max_backup_age)?;
            let outcome = execute_guarded_command(
                &dialer,
                &RunCommandOptions {
                    instance: args.conn.instance.clone(),
                    engine: args.conn.engine.into(),
                    user: args.conn.user.clone(),
                    password: args.conn.password.clone(),
                    database: args.conn.db.clone(),
                    iam_auth: args.conn.iam,
                    ip_type: args.conn.ip.into(),
                    readonly_locked: args.readonly_locked,
                    verify_backup: args.verify_backup,
                    max_backup_age: max_age,
                    lint_path: args.lint.clone(),
                    lint_fail_on_warning: args.lint_fail_on_warning,
                    cmd: args.cmd.clone(),
                },
            )
            .await?;
            dialer.close().await;

            match outcome {
                RunOutcome::BlockedByBackupGuard(report) => {
                    if args.json {
                        println!("{}", serde_json::to_string_pretty(&report)?);
                    } else {
                        eprintln!(
                            "BACKUP SAFETY GUARD BLOCKED EXECUTION for '{}':",
                            report.instance
                        );
                        for issue in &report.issues {
                            eprintln!("  - {issue}");
                        }
                    }
                    Ok(ExitCode::from(2))
                }
                RunOutcome::BlockedByMigrationLint(report) => {
                    if args.json {
                        println!("{}", serde_json::to_string_pretty(&report)?);
                    } else {
                        eprint!("{}", format_lint_report_human(&report));
                    }
                    Ok(ExitCode::from(3))
                }
                RunOutcome::Completed { exit_code, .. } => Ok(ExitCode::from(exit_code)),
            }
        }

        Commands::Doctor(args) => {
            let dialer = build_dialer(cli, args.iam, args.ip.into(), RefreshStrategy::Lazy).await?;
            let report = execute_doctor(
                &dialer,
                &args.instance,
                args.iam,
                args.ip.into(),
                !args.skip_backup,
            )
            .await;

            if args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", format_doctor_human(&report));
            }

            dialer.close().await;
            if report.is_healthy() {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::FAILURE)
            }
        }

        Commands::Ls(args) => {
            let dialer = build_dialer(cli, false, IpType::Public, RefreshStrategy::Lazy).await?;
            let instances = execute_list_instances(&dialer, &args.project).await?;
            if args.json {
                println!("{}", serde_json::to_string_pretty(&instances)?);
            } else if instances.is_empty() {
                println!(
                    "No Cloud SQL instances found in project '{}'.",
                    args.project
                );
            } else {
                println!(
                    "{:<42} {:<14} {:<10} {:<14} BACKUP/PITR",
                    "CONNECTION NAME", "VERSION", "STATE", "IPS"
                );
                for inst in &instances {
                    let ips: Vec<&str> = inst
                        .ip_addresses
                        .iter()
                        .map(|i| i.ip_type.as_str())
                        .collect();
                    let backup = inst
                        .settings
                        .as_ref()
                        .and_then(|s| s.backup_configuration.as_ref());
                    let b_str = match backup {
                        Some(b)
                            if b.enabled
                                && (b.point_in_time_recovery_enabled || b.binary_log_enabled) =>
                        {
                            "backup+PITR"
                        }
                        Some(b) if b.enabled => "backup-only",
                        _ => "disabled",
                    };
                    println!(
                        "{:<42} {:<14} {:<10} {:<14} {}",
                        inst.canonical_connection_name(),
                        inst.database_version.as_deref().unwrap_or("-"),
                        inst.state.as_deref().unwrap_or("-"),
                        ips.join(","),
                        b_str
                    );
                }
            }
            dialer.close().await;
            Ok(ExitCode::SUCCESS)
        }

        Commands::Proxy(args) => {
            let dialer = build_dialer(
                cli,
                args.conn.iam,
                args.conn.ip.into(),
                RefreshStrategy::Background,
            )
            .await?;

            // Pre-warm metadata and ephemeral certs so first client connection is instant.
            dialer.warmup(&args.conn.instance).await?;

            let proxy = dialer
                .local_proxy_on_port(
                    &args.conn.instance,
                    DialOptions::new()
                        .with_iam_auth(args.conn.iam)
                        .with_ip_type(args.conn.ip.into()),
                    args.port,
                )
                .await?;
            let port = proxy.port().expect("TCP proxy always has a port");

            let env = build_child_env(&ConnectionEnvSpec {
                engine: args.conn.engine.into(),
                port,
                user: args.conn.user.clone(),
                password: args.conn.password.clone(),
                database: args.conn.db.clone(),
                iam_auth: args.conn.iam,
                readonly_locked: args.readonly_locked,
            });

            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "instance": args.conn.instance,
                    "listen": format!("127.0.0.1:{port}"),
                    "database_url": env.get("DATABASE_URL"),
                    "iam_auth": args.conn.iam,
                    "readonly_locked": args.readonly_locked,
                }))?
            );

            tokio::signal::ctrl_c().await?;
            drop(proxy);
            dialer.close().await;
            Ok(ExitCode::SUCCESS)
        }

        Commands::Lint(args) => {
            let dialect = match args.engine {
                EngineArg::Postgres => SqlDialectKind::Postgres,
                EngineArg::Mysql => SqlDialectKind::Mysql,
            };
            let report = if let Some(instance) = &args.instance {
                let dialer =
                    build_dialer(cli, args.iam, args.ip.into(), RefreshStrategy::Lazy).await?;
                let mut exec = SafePgExecutor::new(dialer.clone(), instance, &args.user, &args.db);
                if let Some(pw) = &args.password {
                    exec = exec.with_password(pw);
                }
                let r = execute_lint_path(&args.path, dialect, args.fail_on_warning, Some(&exec))
                    .await?;
                dialer.close().await;
                r
            } else {
                execute_lint_path(&args.path, dialect, args.fail_on_warning, None).await?
            };

            if args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", format_lint_report_human(&report));
            }
            if report.passed {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(3))
            }
        }

        Commands::Diff(args) => {
            let dialer = build_dialer(cli, args.iam, args.ip.into(), RefreshStrategy::Lazy).await?;
            let mut src = SafePgExecutor::new(dialer.clone(), &args.source, &args.user, &args.db);
            let mut tgt = SafePgExecutor::new(dialer.clone(), &args.target, &args.user, &args.db);
            if let Some(pw) = &args.password {
                src = src.with_password(pw);
                tgt = tgt.with_password(pw);
            }
            let report = execute_schema_diff(&src, &tgt, Some(&args.schema)).await?;
            dialer.close().await;

            if args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", format_schema_diff_human(&report));
            }
            if args.fail_on_drift && report.has_drift {
                Ok(ExitCode::FAILURE)
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }

        Commands::Insights(args) => {
            let dialer = build_dialer(
                cli,
                args.conn.iam,
                args.conn.ip.into(),
                RefreshStrategy::Lazy,
            )
            .await?;
            let mut exec = SafePgExecutor::new(
                dialer.clone(),
                &args.conn.instance,
                &args.conn.user,
                &args.conn.db,
            );
            if let Some(pw) = &args.conn.password {
                exec = exec.with_password(pw);
            }
            let cfg = InsightsConfig {
                top_queries: args.top,
                min_seq_scans: args.min_seq_scans,
                min_live_rows: args.min_live_rows,
                ..Default::default()
            };
            let report = execute_insights(&exec, &cfg).await?;
            dialer.close().await;

            if args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", format_insights_human(&report));
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::PullSample(args) => {
            let dialer = build_dialer(
                cli,
                args.conn.iam,
                args.conn.ip.into(),
                RefreshStrategy::Lazy,
            )
            .await?;
            let mut exec = SafePgExecutor::new(
                dialer.clone(),
                &args.conn.instance,
                &args.conn.user,
                &args.conn.db,
            );
            if let Some(pw) = &args.conn.password {
                exec = exec.with_password(pw);
            }
            let report = pull_sanitized_sample(
                &exec,
                &PullSampleOptions {
                    schema: Some(args.schema.clone()),
                    tables: args.tables.clone(),
                    max_rows_per_table: args.rows,
                    output_sqlite_path: args.out.clone(),
                    output_json_path: args.json_out.clone(),
                },
            )
            .await?;
            dialer.close().await;

            if args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Pulled {} sanitized rows across {} table(s) from '{}'",
                    report.total_rows_copied,
                    report.tables_copied.len(),
                    report.instance
                );
                if !report.redacted_columns.is_empty() {
                    println!(
                        "  Redacted PII columns: {}",
                        report.redacted_columns.join(", ")
                    );
                }
                if report.prompt_injections_neutralized > 0 {
                    println!(
                        "  Prompt injections neutralized: {}",
                        report.prompt_injections_neutralized
                    );
                }
                if let Some(p) = &report.sqlite_path {
                    println!("  SQLite output: {p}");
                }
                if let Some(p) = &report.json_path {
                    println!("  JSON output: {p}");
                }
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}
