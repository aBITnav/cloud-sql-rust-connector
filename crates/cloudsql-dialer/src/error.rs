use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Result type returned by `cloudsql-dialer` operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Stable, machine-readable error codes designed for both human operators and autonomous
/// coding/runtime agents to diagnose and self-heal Cloud SQL connectivity failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    /// Instance connection name did not match `project:region:instance`.
    CsqlInvalidInstanceName,
    /// Failed to discover or refresh Google Cloud ADC / OAuth2 tokens.
    CsqlAuthError,
    /// Caller lacks required IAM permissions (`roles/cloudsql.client` or `roles/cloudsql.instanceUser`).
    CsqlIamPermissionDenied,
    /// `cloudsql.iam_authentication` database flag is not enabled on the instance.
    CsqlIamDbFlagDisabled,
    /// Cloud SQL Admin API returned an unexpected HTTP error.
    CsqlAdminApiError,
    /// Transport-level HTTP failure calling the Cloud SQL Admin API.
    CsqlHttpError,
    /// None of the requested IP types (`PUBLIC`, `PRIVATE`, `PSC`) exist on the instance.
    CsqlNoMatchingIp,
    /// Instance region reported by `connectSettings` did not match the requested region.
    CsqlRegionMismatch,
    /// In-memory RSA-2048 keypair generation failed.
    CsqlKeyGeneration,
    /// Failed to parse PEM/DER X.509 certificate material.
    CsqlCertificateParse,
    /// Failed to build the `rustls` mTLS client configuration.
    CsqlTlsConfig,
    /// Mutual TLS 1.3 handshake with Cloud SQL port 3307 failed.
    CsqlTlsHandshake,
    /// Underlying TCP/network I/O error.
    CsqlIoError,
    /// Timed out dialing the Cloud SQL instance endpoint.
    CsqlDialTimeout,
    /// Metadata or ephemeral certificate refresh failed.
    CsqlRefreshFailed,
    /// Dialer has already been closed.
    CsqlDialerClosed,
    /// Pre-migration backup/PITR safety verification failed.
    CsqlBackupNotReady,
    /// Custom domain DNS TXT lookup failed to resolve a Cloud SQL instance connection name.
    CsqlDnsResolutionFailed,
    /// No healthy read replica was available while `require_replica` fail-closed mode was active.
    CsqlNoReplicaAvailable,
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = serde_json::to_value(self)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_else(|| format!("{self:?}"));
        write!(f, "{s}")
    }
}

/// Structured remediation guidance returned with diagnostics and errors so developers and AI
/// coding agents can fix root causes in a single turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Remediation {
    /// Concise human- and agent-readable explanation of how to resolve the issue.
    pub summary: String,
    /// Optional copy-pasteable `gcloud`, `sql`, or shell command to remediate the error.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// Optional documentation reference URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub docs_url: Option<String>,
}

/// Machine-readable JSON payload representing an [`enum@Error`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StructuredError {
    /// Stable error code (`CSQL_*`).
    pub code: ErrorCode,
    /// Human-readable error message.
    pub message: String,
    /// Whether retrying the operation may succeed without configuration changes.
    pub retryable: bool,
    /// Actionable remediation guidance when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<Remediation>,
}

/// Errors returned by the Cloud SQL Rust Connector.
#[derive(Debug, Error)]
pub enum Error {
    /// The provided Cloud SQL instance connection name is invalid.
    /// Expected format: `project:region:instance` (or `domain:project:region:instance`).
    #[error(
        "invalid Cloud SQL instance connection name '{0}': expected 'project:region:instance'"
    )]
    InvalidInstanceName(String),

    /// Failed to acquire Google Cloud OAuth2 credentials or access tokens.
    #[error("authentication error: {0}")]
    Authentication(String),

    /// The Cloud SQL Admin API returned an HTTP error response.
    #[error("Cloud SQL Admin API error (HTTP {status}): {message}")]
    AdminApi {
        /// HTTP status code returned by the Cloud SQL Admin API.
        status: u16,
        /// Extracted error message from the response payload or reason phrase.
        message: String,
        /// Optional raw response body for debugging.
        body: Option<String>,
    },

    /// Transport-level HTTP error while calling the Cloud SQL Admin API.
    #[error("HTTP request to Cloud SQL Admin API failed: {0}")]
    Http(#[from] reqwest::Error),

    /// None of the requested IP types are configured on the Cloud SQL instance.
    #[error("instance '{instance}' has no address matching requested IP preference {requested:?} (available: {available:?})")]
    NoMatchingIp {
        /// Instance connection name.
        instance: String,
        /// Requested IP preference list.
        requested: Vec<String>,
        /// IP types actually present on the instance.
        available: Vec<String>,
    },

    /// The instance region returned by the Admin API did not match the requested region.
    #[error(
        "instance '{instance}' region mismatch: expected '{expected}', server reported '{actual}'"
    )]
    RegionMismatch {
        /// Instance connection name.
        instance: String,
        /// Region parsed from the connection name.
        expected: String,
        /// Region reported by `connectSettings`.
        actual: String,
    },

    /// Failed to generate or encode the in-memory ephemeral RSA keypair.
    #[error("ephemeral RSA key generation failed: {0}")]
    KeyGeneration(String),

    /// Failed to parse a PEM or DER X.509 certificate returned by Cloud SQL.
    #[error("certificate parse error: {0}")]
    CertificateParse(String),

    /// Failed to construct the `rustls` mTLS client configuration.
    #[error("TLS configuration error: {0}")]
    TlsConfig(String),

    /// Failed during the mTLS handshake with the Cloud SQL server-side proxy (port 3307).
    #[error("mTLS handshake with Cloud SQL instance failed: {0}")]
    TlsHandshake(std::io::Error),

    /// Underlying TCP or I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Timed out establishing a TCP + mTLS connection to the Cloud SQL instance.
    #[error("timed out after {timeout:?} dialing Cloud SQL instance '{instance}'")]
    DialTimeout {
        /// Instance connection name.
        instance: String,
        /// Configured dial timeout.
        timeout: Duration,
    },

    /// Refreshing ephemeral certificates or connection metadata failed.
    #[error("failed to refresh metadata/certificates for '{instance}': {message}")]
    RefreshFailed {
        /// Instance connection name.
        instance: String,
        /// Root cause description.
        message: String,
    },

    /// The dialer has been explicitly closed and can no longer open new connections.
    #[error("Cloud SQL dialer is closed")]
    Closed,

    /// Pre-migration backup or Point-in-Time Recovery (PITR) verification failed.
    #[error("backup safety check failed for '{instance}': {reason}")]
    BackupNotReady {
        /// Instance connection name.
        instance: String,
        /// Why the backup readiness check failed.
        reason: String,
    },

    /// Custom domain DNS TXT resolution failed to return a valid `project:region:instance` record.
    #[error("failed to resolve Cloud SQL DNS TXT record for '{domain}': {reason}")]
    DnsResolution {
        /// Custom domain name queried.
        domain: String,
        /// Resolution failure details.
        reason: String,
    },

    /// No healthy read replica could be dialed while `require_replica` fail-closed mode was enabled.
    #[error(
        "no healthy read replica available for primary '{primary}' (attempted: {attempted:?})"
    )]
    NoReplicaAvailable {
        /// Primary instance connection name.
        primary: String,
        /// Replicas attempted (empty if none configured/discovered).
        attempted: Vec<String>,
    },
}

impl Error {
    /// Return the stable machine-readable [`ErrorCode`] for this error.
    pub fn code(&self) -> ErrorCode {
        match self {
            Error::InvalidInstanceName(_) => ErrorCode::CsqlInvalidInstanceName,
            Error::Authentication(_) => ErrorCode::CsqlAuthError,
            Error::AdminApi { status, .. } if *status == 403 => ErrorCode::CsqlIamPermissionDenied,
            Error::AdminApi { .. } => ErrorCode::CsqlAdminApiError,
            Error::Http(_) => ErrorCode::CsqlHttpError,
            Error::NoMatchingIp { .. } => ErrorCode::CsqlNoMatchingIp,
            Error::RegionMismatch { .. } => ErrorCode::CsqlRegionMismatch,
            Error::KeyGeneration(_) => ErrorCode::CsqlKeyGeneration,
            Error::CertificateParse(_) => ErrorCode::CsqlCertificateParse,
            Error::TlsConfig(_) => ErrorCode::CsqlTlsConfig,
            Error::TlsHandshake(_) => ErrorCode::CsqlTlsHandshake,
            Error::Io(_) => ErrorCode::CsqlIoError,
            Error::DialTimeout { .. } => ErrorCode::CsqlDialTimeout,
            Error::RefreshFailed { .. } => ErrorCode::CsqlRefreshFailed,
            Error::Closed => ErrorCode::CsqlDialerClosed,
            Error::BackupNotReady { .. } => ErrorCode::CsqlBackupNotReady,
            Error::DnsResolution { .. } => ErrorCode::CsqlDnsResolutionFailed,
            Error::NoReplicaAvailable { .. } => ErrorCode::CsqlNoReplicaAvailable,
        }
    }

    /// Returns `true` when this error is likely transient and safe to retry with backoff.
    pub fn retryable(&self) -> bool {
        match self {
            Error::AdminApi { status, .. } => *status == 429 || *status >= 500,
            Error::Http(_)
            | Error::Io(_)
            | Error::DialTimeout { .. }
            | Error::TlsHandshake(_)
            | Error::DnsResolution { .. } => true,
            _ => false,
        }
    }

    /// Provide actionable remediation guidance for operators and AI coding agents.
    pub fn remediation(&self) -> Option<Remediation> {
        match self {
            Error::InvalidInstanceName(_) => Some(Remediation {
                summary: "Use the canonical Cloud SQL connection name format 'project:region:instance' (or 'domain:project:region:instance').".to_string(),
                command: Some("gcloud sql instances list --format='value(connectionName)'".to_string()),
                docs_url: None,
            }),
            Error::Authentication(_) => Some(Remediation {
                summary: "Authenticate Application Default Credentials locally or attach a GCP service account in Cloud Run/GKE.".to_string(),
                command: Some("gcloud auth application-default login".to_string()),
                docs_url: Some("https://cloud.google.com/docs/authentication/application-default-credentials".to_string()),
            }),
            Error::AdminApi { status: 403, .. } => Some(Remediation {
                summary: "Grant roles/cloudsql.client (and roles/cloudsql.instanceUser for IAM DB authentication) to your active GCP principal, and verify sqladmin.googleapis.com is enabled.".to_string(),
                command: Some("gcloud services enable sqladmin.googleapis.com".to_string()),
                docs_url: Some("https://cloud.google.com/sql/docs/postgres/iam-roles".to_string()),
            }),
            Error::NoMatchingIp { available, .. } => Some(Remediation {
                summary: format!(
                    "Switch Dialer IP preference to one of the instance's available IP types: {available:?}."
                ),
                command: None,
                docs_url: None,
            }),
            Error::RegionMismatch { expected, actual, .. } => Some(Remediation {
                summary: format!(
                    "Update the instance connection name region from '{expected}' to '{actual}'."
                ),
                command: None,
                docs_url: None,
            }),
            Error::DialTimeout { .. } => Some(Remediation {
                summary: "TCP port 3307 could not be reached. If using Private IP, verify VPC peering / Direct VPC Egress / Serverless VPC Access; if using Public IP, check egress firewalls.".to_string(),
                command: None,
                docs_url: Some("https://cloud.google.com/sql/docs/postgres/private-ip".to_string()),
            }),
            Error::TlsHandshake(_) => Some(Remediation {
                summary: "mTLS 1.3 handshake failed. Check that your clock is synced, IAM roles are active, and if using a proxy/driver ensure inner DB sslmode=disable.".to_string(),
                command: None,
                docs_url: None,
            }),
            Error::BackupNotReady { instance, .. } => Some(Remediation {
                summary: format!(
                    "Enable automated backups and Point-in-Time Recovery (PITR) or take an on-demand backup on '{instance}' before running migrations."
                ),
                command: Some("gcloud sql backups create --instance=<INSTANCE> --project=<PROJECT>".to_string()),
                docs_url: Some("https://cloud.google.com/sql/docs/postgres/backup-recovery/backups".to_string()),
            }),
            Error::DnsResolution { domain, .. } => Some(Remediation {
                summary: format!(
                    "Verify a private DNS TXT record exists for '{domain}' containing a valid 'project:region:instance' Cloud SQL connection name."
                ),
                command: Some(format!("dig +short TXT {domain}")),
                docs_url: Some("https://cloud.google.com/sql/docs/postgres/connect-instance-auth-proxy#dns".to_string()),
            }),
            Error::NoReplicaAvailable { primary, .. } => Some(Remediation {
                summary: format!(
                    "Create or pass at least one healthy read replica for '{primary}', or disable require_replica to permit fallback."
                ),
                command: Some("gcloud sql instances create <REPLICA> --master-instance-name=<PRIMARY>".to_string()),
                docs_url: Some("https://cloud.google.com/sql/docs/postgres/replication/create-replica".to_string()),
            }),
            _ => None,
        }
    }

    /// Convert this error into a JSON-serializable [`StructuredError`] payload for CLI `--json`
    /// output and MCP tool responses.
    pub fn to_structured(&self) -> StructuredError {
        StructuredError {
            code: self.code(),
            message: self.to_string(),
            retryable: self.retryable(),
            remediation: self.remediation(),
        }
    }
}
