//! Structured, machine-readable Cloud SQL connectivity diagnostics and pre-migration backup
//! safety verification for both human developers and autonomous AI agents.

use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::admin_api::ServerCaMode;
use crate::config::{AuthType, DialOptions, IpType};
use crate::dialer::Dialer;
use crate::error::{Error, Remediation, Result};
use crate::instance::InstanceConnectionName;

/// Outcome status of an individual diagnostic check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum CheckStatus {
    /// Check succeeded cleanly.
    Pass,
    /// Check succeeded with caveats or non-fatal recommendations.
    Warn,
    /// Check failed and blocks reliable connectivity or safety requirements.
    Fail,
    /// Check was skipped (e.g., not applicable to the current configuration).
    Skip,
}

/// A single structured check entry within a [`DiagnosticsReport`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticCheck {
    /// Stable check identifier (e.g., `instance_name`, `connect_settings`, `iam_db_flag`, `mtls_handshake`).
    pub id: String,
    /// Human-readable check title.
    pub title: String,
    /// Outcome status (`PASS`, `WARN`, `FAIL`, `SKIP`).
    pub status: CheckStatus,
    /// Detailed finding or error message.
    pub detail: String,
    /// Optional actionable remediation guidance.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<Remediation>,
}

/// Full structured diagnostics report returned by [`Dialer::diagnose`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticsReport {
    /// Target instance connection name.
    pub instance: String,
    /// UTC timestamp when diagnostics were executed.
    pub checked_at: DateTime<Utc>,
    /// Worst-case overall status across all checks (`FAIL` > `WARN` > `PASS`).
    pub overall: CheckStatus,
    /// Detected database version (e.g., `POSTGRES_16`, `MYSQL_8_4`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub database_version: Option<String>,
    /// Detected Server CA mode (`GOOGLE_MANAGED_INTERNAL_CA`, `GOOGLE_MANAGED_CAS_CA`, etc.).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_ca_mode: Option<ServerCaMode>,
    /// Ordered list of diagnostic checks performed.
    pub checks: Vec<DiagnosticCheck>,
}

impl DiagnosticsReport {
    /// Returns `true` when no check failed (`overall != CheckStatus::Fail`).
    pub fn is_healthy(&self) -> bool {
        self.overall != CheckStatus::Fail
    }
}

/// Pre-migration Data Protection verification report returned by [`Dialer::verify_backup_safety`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupSafetyReport {
    /// Target instance connection name.
    pub instance: String,
    /// Whether automated daily backups are enabled.
    pub backups_enabled: bool,
    /// Whether Point-in-Time Recovery (PITR) is enabled.
    pub pitr_enabled: bool,
    /// Timestamp of the newest `SUCCESSFUL` backup run, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_successful_backup: Option<DateTime<Utc>>,
    /// Age of the latest successful backup in seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup_age_secs: Option<i64>,
    /// Configured maximum allowed backup age (RPO window) in seconds.
    pub max_allowed_age_secs: u64,
    /// `true` iff backups + PITR are enabled and a successful backup exists within `max_allowed_age_secs`.
    pub safe: bool,
    /// List of failing safety conditions (empty when `safe == true`).
    pub issues: Vec<String>,
}

/// Options controlling [`Dialer::diagnose`].
#[derive(Debug, Clone)]
pub struct DiagOptions {
    /// Override IAM authentication check (`None` inherits the `Dialer` default).
    pub iam_auth: Option<bool>,
    /// Override IP preference check (`None` inherits the `Dialer` default).
    pub ip_types: Option<Vec<IpType>>,
    /// Whether to also check automated backups & PITR readiness.
    pub check_backup: bool,
    /// Maximum acceptable backup age when `check_backup` is enabled (default: 24 hours).
    pub max_backup_age: Duration,
}

impl Default for DiagOptions {
    fn default() -> Self {
        Self {
            iam_auth: None,
            ip_types: None,
            check_backup: true,
            max_backup_age: Duration::from_secs(24 * 60 * 60),
        }
    }
}

/// Execute the full Cloud SQL diagnostic checklist against `instance`.
pub async fn run_diagnostics(
    dialer: &Dialer,
    raw_instance: &str,
    opts: &DiagOptions,
) -> DiagnosticsReport {
    let mut checks = Vec::new();
    let mut database_version = None;
    let mut server_ca_mode = None;

    // 1. Parse connection name (or resolve DNS TXT alias)
    let parsed = match dialer.resolve_target(raw_instance).await {
        Ok(inst) => {
            checks.push(DiagnosticCheck {
                id: "instance_name".to_string(),
                title: "Instance connection name format".to_string(),
                status: CheckStatus::Pass,
                detail: format!(
                    "Valid connection name (project='{}', region='{}', instance='{}')",
                    inst.project(),
                    inst.region(),
                    inst.name()
                ),
                remediation: None,
            });
            inst
        }
        Err(err) => {
            checks.push(DiagnosticCheck {
                id: "instance_name".to_string(),
                title: "Instance connection name format".to_string(),
                status: CheckStatus::Fail,
                detail: err.to_string(),
                remediation: err.remediation(),
            });
            return finalize_report(raw_instance, database_version, server_ca_mode, checks);
        }
    };

    // 2. Fetch connectSettings (validates ADC token + roles/cloudsql.client + region)
    let admin_api = dialer.admin_api();
    match admin_api.get_connect_settings(&parsed).await {
        Ok(settings) => {
            database_version = settings.database_version.clone();
            server_ca_mode = Some(settings.server_ca_mode);

            if !settings.region.is_empty() && settings.region != parsed.region() {
                let mismatch = Error::RegionMismatch {
                    instance: parsed.to_string(),
                    expected: parsed.region().to_string(),
                    actual: settings.region.clone(),
                };
                checks.push(DiagnosticCheck {
                    id: "connect_settings".to_string(),
                    title: "Cloud SQL Admin API connectSettings".to_string(),
                    status: CheckStatus::Fail,
                    detail: mismatch.to_string(),
                    remediation: mismatch.remediation(),
                });
            } else {
                let ips: Vec<String> = settings
                    .ip_addresses
                    .iter()
                    .map(|ip| format!("{}={}", ip.ip_type, ip.ip_address))
                    .collect();
                checks.push(DiagnosticCheck {
                    id: "connect_settings".to_string(),
                    title: "Cloud SQL Admin API connectSettings".to_string(),
                    status: CheckStatus::Pass,
                    detail: format!(
                        "Fetched metadata (version={}, ca_mode={:?}, psc={}, ips=[{}])",
                        settings.database_version.as_deref().unwrap_or("unknown"),
                        settings.server_ca_mode,
                        settings.psc_enabled,
                        ips.join(", ")
                    ),
                    remediation: None,
                });
            }
        }
        Err(err) => {
            checks.push(DiagnosticCheck {
                id: "connect_settings".to_string(),
                title: "Cloud SQL Admin API connectSettings".to_string(),
                status: CheckStatus::Fail,
                detail: format!("[{}] {}", err.code(), err),
                remediation: err.remediation(),
            });
            return finalize_report(raw_instance, database_version, server_ca_mode, checks);
        }
    }

    // 3. Inspect instance settings (IAM DB flag, state, backup/PITR readiness)
    let iam_enabled = opts
        .iam_auth
        .unwrap_or_else(|| dialer.default_auth_type() == AuthType::Iam);

    match admin_api.get_instance(&parsed).await {
        Ok(resource) => {
            if database_version.is_none() {
                database_version = resource.database_version.clone();
            }

            // Instance state check
            let state = resource.state.as_deref().unwrap_or("UNKNOWN");
            let state_status = if state == "RUNNABLE" {
                CheckStatus::Pass
            } else {
                CheckStatus::Warn
            };
            checks.push(DiagnosticCheck {
                id: "instance_state".to_string(),
                title: "Instance lifecycle state".to_string(),
                status: state_status,
                detail: format!(
                    "Instance state is '{state}' (replicas: {})",
                    resource.replica_names.len()
                ),
                remediation: None,
            });

            // Managed Connection Pooling (PgBouncer transaction-mode) check
            let managed_pooling = resource
                .settings
                .as_ref()
                .and_then(|s| s.connection_pool_config.as_ref())
                .map(|c| c.connection_pooling_enabled)
                .unwrap_or(false);
            if managed_pooling {
                checks.push(DiagnosticCheck {
                    id: "managed_connection_pooling".to_string(),
                    title: "Managed Connection Pooling (PgBouncer)".to_string(),
                    status: CheckStatus::Warn,
                    detail: "Managed Connection Pooling is ENABLED on this instance; Rust sqlx/SeaORM pools must disable server-side prepared statements in transaction-pooling mode.".to_string(),
                    remediation: Some(Remediation {
                        summary: "Use `.managed_pool_defaults()` on CloudSqlPgPool / CloudSqlSeaOrmConnection (sets `statement_cache_capacity(0)`) and avoid session-scoped temp tables or advisory locks.".to_string(),
                        command: None,
                        docs_url: Some(
                            "https://cloud.google.com/sql/docs/postgres/managed-connection-pooling"
                                .to_string(),
                        ),
                    }),
                });
            } else {
                checks.push(DiagnosticCheck {
                    id: "managed_connection_pooling".to_string(),
                    title: "Managed Connection Pooling (PgBouncer)".to_string(),
                    status: CheckStatus::Pass,
                    detail: "Direct database connections active (prepared statements supported)."
                        .to_string(),
                    remediation: None,
                });
            }

            // IAM authentication database flag check
            if iam_enabled {
                let flag_name = if database_version
                    .as_deref()
                    .unwrap_or_default()
                    .starts_with("MYSQL")
                {
                    "cloudsql_iam_authentication"
                } else {
                    "cloudsql.iam_authentication"
                };

                if resource.is_flag_enabled(flag_name) {
                    checks.push(DiagnosticCheck {
                        id: "iam_db_flag".to_string(),
                        title: format!("Database flag '{flag_name}'"),
                        status: CheckStatus::Pass,
                        detail: format!("Flag '{flag_name}' is enabled on instance"),
                        remediation: None,
                    });
                } else {
                    checks.push(DiagnosticCheck {
                        id: "iam_db_flag".to_string(),
                        title: format!("Database flag '{flag_name}'"),
                        status: CheckStatus::Fail,
                        detail: format!(
                            "IAM auth is requested, but database flag '{flag_name}' is not set to 'on'"
                        ),
                        remediation: Some(Remediation {
                            summary: format!(
                                "Enable '{flag_name}=on' on the Cloud SQL instance to allow IAM database login."
                            ),
                            command: Some(format!(
                                "gcloud sql instances patch {} --project={} --database-flags={}=on",
                                parsed.name(),
                                parsed.project(),
                                flag_name
                            )),
                            docs_url: Some(
                                "https://cloud.google.com/sql/docs/postgres/iam-authentication"
                                    .to_string(),
                            ),
                        }),
                    });
                }
            } else {
                checks.push(DiagnosticCheck {
                    id: "iam_db_flag".to_string(),
                    title: "IAM database authentication flag".to_string(),
                    status: CheckStatus::Skip,
                    detail: "Skipped (dialer configured for Password authentication)".to_string(),
                    remediation: None,
                });
            }

            // Backup & PITR readiness check
            if opts.check_backup {
                match check_backup_safety(dialer, &parsed, opts.max_backup_age).await {
                    Ok(report) if report.safe => {
                        checks.push(DiagnosticCheck {
                            id: "backup_pitr".to_string(),
                            title: "Backup & PITR readiness".to_string(),
                            status: CheckStatus::Pass,
                            detail: format!(
                                "Automated backups + PITR enabled; latest successful backup: {}",
                                report
                                    .latest_successful_backup
                                    .map(|t| t.to_rfc3339())
                                    .unwrap_or_else(|| "unknown".to_string())
                            ),
                            remediation: None,
                        });
                    }
                    Ok(report) => {
                        checks.push(DiagnosticCheck {
                            id: "backup_pitr".to_string(),
                            title: "Backup & PITR readiness".to_string(),
                            status: CheckStatus::Warn,
                            detail: report.issues.join("; "),
                            remediation: Some(Remediation {
                                summary: "Enable automated backups + PITR and verify a recent successful backup before production migrations.".to_string(),
                                command: Some(format!(
                                    "gcloud sql instances patch {} --project={} --backup-start-time=03:00 --enable-point-in-time-recovery",
                                    parsed.name(),
                                    parsed.project()
                                )),
                                docs_url: None,
                            }),
                        });
                    }
                    Err(err) => {
                        checks.push(DiagnosticCheck {
                            id: "backup_pitr".to_string(),
                            title: "Backup & PITR readiness".to_string(),
                            status: CheckStatus::Warn,
                            detail: format!("Could not inspect backup runs: {err}"),
                            remediation: err.remediation(),
                        });
                    }
                }
            }
        }
        Err(err) => {
            checks.push(DiagnosticCheck {
                id: "instance_settings".to_string(),
                title: "Instance settings & flags inspection".to_string(),
                status: CheckStatus::Warn,
                detail: format!(
                    "Could not inspect instances.get (non-fatal if caller only holds cloudsql.client): {err}"
                ),
                remediation: err.remediation(),
            });
        }
    }

    // 4. End-to-end ephemeral cert minting + TCP port 3307 + mTLS 1.3 handshake
    let mut dial_opts = DialOptions::new().with_iam_auth(iam_enabled);
    if let Some(ips) = &opts.ip_types {
        dial_opts = dial_opts.with_ip_types(ips.clone());
    }

    match dialer.connect_with_options(raw_instance, &dial_opts).await {
        Ok(stream) => {
            checks.push(DiagnosticCheck {
                id: "mtls_handshake".to_string(),
                title: "Ephemeral cert + mTLS 1.3 handshake (port 3307)".to_string(),
                status: CheckStatus::Pass,
                detail: format!(
                    "mTLS 1.3 tunnel established via {} ({})",
                    stream.ip_type(),
                    stream
                        .peer_addr()
                        .map(|a| a.to_string())
                        .unwrap_or_else(|| "unknown".to_string())
                ),
                remediation: None,
            });
        }
        Err(err) => {
            checks.push(DiagnosticCheck {
                id: "mtls_handshake".to_string(),
                title: "Ephemeral cert + mTLS 1.3 handshake (port 3307)".to_string(),
                status: CheckStatus::Fail,
                detail: format!("[{}] {}", err.code(), err),
                remediation: err.remediation(),
            });
        }
    }

    finalize_report(raw_instance, database_version, server_ca_mode, checks)
}

/// Verify that automated backups, PITR, and a fresh `SUCCESSFUL` backup within `max_age` exist.
pub async fn check_backup_safety(
    dialer: &Dialer,
    instance: &InstanceConnectionName,
    max_age: Duration,
) -> Result<BackupSafetyReport> {
    let admin = dialer.admin_api();
    let (inst_res, runs_res) = tokio::join!(
        admin.get_instance(instance),
        admin.list_backup_runs(instance, 10)
    );

    let inst = inst_res?;
    let runs = runs_res?;

    let backup_cfg = inst
        .settings
        .as_ref()
        .and_then(|s| s.backup_configuration.as_ref());

    let backups_enabled = backup_cfg.map(|b| b.enabled).unwrap_or(false);
    let pitr_enabled = backup_cfg
        .map(|b| b.point_in_time_recovery_enabled || b.binary_log_enabled)
        .unwrap_or(false);

    let latest_successful = runs
        .iter()
        .filter(|r| r.status.eq_ignore_ascii_case("SUCCESSFUL"))
        .filter_map(|r| r.end_time.or(r.start_time).or(r.window_start_time))
        .max();

    let now = Utc::now();
    let backup_age_secs = latest_successful.map(|ts| (now - ts).num_seconds().max(0));
    let max_allowed_age_secs = max_age.as_secs();

    let mut issues = Vec::new();
    if !backups_enabled {
        issues.push("Automated backups are disabled".to_string());
    }
    if !pitr_enabled {
        issues.push("Point-in-Time Recovery (PITR) is disabled".to_string());
    }
    match backup_age_secs {
        None => issues.push("No SUCCESSFUL backup run found".to_string()),
        Some(age) if (age as u64) > max_allowed_age_secs => {
            issues.push(format!(
                "Latest successful backup is {}s old (exceeds max allowed {}s)",
                age, max_allowed_age_secs
            ));
        }
        Some(_) => {}
    }

    Ok(BackupSafetyReport {
        instance: instance.to_string(),
        backups_enabled,
        pitr_enabled,
        latest_successful_backup: latest_successful,
        backup_age_secs,
        max_allowed_age_secs,
        safe: issues.is_empty(),
        issues,
    })
}

fn finalize_report(
    instance: &str,
    database_version: Option<String>,
    server_ca_mode: Option<ServerCaMode>,
    checks: Vec<DiagnosticCheck>,
) -> DiagnosticsReport {
    let overall = if checks.iter().any(|c| c.status == CheckStatus::Fail) {
        CheckStatus::Fail
    } else if checks.iter().any(|c| c.status == CheckStatus::Warn) {
        CheckStatus::Warn
    } else {
        CheckStatus::Pass
    };

    DiagnosticsReport {
        instance: instance.to_string(),
        checked_at: Utc::now(),
        overall,
        database_version,
        server_ca_mode,
        checks,
    }
}
