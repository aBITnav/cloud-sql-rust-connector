use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use tracing::debug;

use crate::auth::TokenProvider;
use crate::config::{SQL_ADMIN_SCOPE, SQL_LOGIN_SCOPE};
use crate::error::{Error, Result};
use crate::instance::InstanceConnectionName;

/// Server Certificate Authority mode configured on a Cloud SQL instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ServerCaMode {
    /// Legacy Google-managed per-instance internal CA (`CN = project:instance`).
    GoogleManagedInternalCa,
    /// Google-managed regional Certificate Authority Service (`SAN = dnsName`).
    GoogleManagedCasCa,
    /// Customer-managed Certificate Authority Service (`SAN = dnsName`).
    CustomerManagedCasCa,
    /// Unspecified or unknown future CA mode (falls back to safe CN/SAN verification).
    #[default]
    #[serde(other)]
    CaModeUnspecified,
}

impl ServerCaMode {
    /// Returns `true` when the instance uses a CAS-backed certificate authority
    /// whose identity is carried in Subject Alternative Name (`DNSName`) entries.
    pub fn is_cas(self) -> bool {
        matches!(
            self,
            ServerCaMode::GoogleManagedCasCa | ServerCaMode::CustomerManagedCasCa
        )
    }
}

/// An IP address mapping returned by `connectSettings` or `instances.get`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IpMapping {
    /// IPv4 or IPv6 address string.
    pub ip_address: String,
    /// Mapping type (`PRIMARY`, `PRIVATE`, `OUTGOING`, etc.).
    #[serde(rename = "type")]
    pub ip_type: String,
}

/// A DNS name mapping returned by `connectSettings` (used by PSC and CAS instances).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsNameMapping {
    /// DNS hostname (may optionally include a trailing dot in some Cloud SQL responses).
    #[serde(alias = "dnsName")]
    pub name: String,
    /// Connection type (e.g., `PRIVATE_SERVICE_CONNECT`, `PRIVATE_SERVICES_ACCESS`, `PUBLIC`).
    #[serde(default)]
    pub connection_type: Option<String>,
    /// DNS scope (e.g., `INSTANCE`).
    #[serde(default)]
    pub dns_scope: Option<String>,
}

/// X.509 certificate metadata returned by Cloud SQL Admin API (`sql#sslCert`).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SslCert {
    /// PEM-encoded X.509 certificate.
    pub cert: String,
    /// Optional Common Name field.
    #[serde(default)]
    pub common_name: Option<String>,
    /// Optional certificate creation timestamp (RFC 3339).
    #[serde(default)]
    pub create_time: Option<DateTime<Utc>>,
    /// Certificate expiration timestamp (RFC 3339).
    #[serde(default)]
    pub expiration_time: Option<DateTime<Utc>>,
    /// Certificate serial number.
    #[serde(default)]
    pub cert_serial_number: Option<String>,
    /// SHA-1 fingerprint.
    #[serde(default)]
    pub sha1_fingerprint: Option<String>,
}

/// Response returned by `GET /sql/v1beta4/projects/{project}/instances/{instance}/connectSettings`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectSettingsResponse {
    /// Resource kind (`sql#connectSettings`).
    #[serde(default)]
    pub kind: Option<String>,
    /// Instance region (e.g., `us-central1`).
    #[serde(default)]
    pub region: String,
    /// Database engine and version (e.g., `POSTGRES_16`, `MYSQL_8_4`).
    #[serde(default)]
    pub database_version: Option<String>,
    /// Instance IP addresses (Public `PRIMARY`, Private `PRIVATE`, etc.).
    #[serde(default)]
    pub ip_addresses: Vec<IpMapping>,
    /// Server CA certificate used to verify the Cloud SQL server-side proxy.
    pub server_ca_cert: SslCert,
    /// Server CA mode (`GOOGLE_MANAGED_INTERNAL_CA`, `GOOGLE_MANAGED_CAS_CA`, etc.).
    #[serde(default)]
    pub server_ca_mode: ServerCaMode,
    /// Primary DNS name (present for PSC or CAS-enabled instances).
    #[serde(default)]
    pub dns_name: Option<String>,
    /// Additional structured DNS name mappings.
    #[serde(default)]
    pub dns_names: Vec<DnsNameMapping>,
    /// Whether Private Service Connect is enabled on the instance.
    #[serde(default)]
    pub psc_enabled: bool,
    /// Custom Subject Alternative Names configured on the instance certificate.
    #[serde(default)]
    pub custom_subject_alternative_names: Vec<String>,
}

/// A database flag configured on a Cloud SQL instance.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DatabaseFlag {
    /// Flag name (e.g., `cloudsql.iam_authentication`).
    pub name: String,
    /// Flag value (e.g., `on`).
    #[serde(default)]
    pub value: String,
}

/// Backup and Point-in-Time Recovery (PITR) settings for a Cloud SQL instance.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupConfiguration {
    /// Whether automated daily backups are enabled.
    #[serde(default)]
    pub enabled: bool,
    /// Whether Point-in-Time Recovery (PostgreSQL WAL / MySQL binlog PITR) is enabled.
    #[serde(default)]
    pub point_in_time_recovery_enabled: bool,
    /// Whether MySQL binary logging is enabled.
    #[serde(default)]
    pub binary_log_enabled: bool,
    /// Retained days of transaction logs for PITR.
    #[serde(default)]
    pub transaction_log_retention_days: Option<i32>,
}

/// Managed Connection Pooling configuration reported by Cloud SQL Enterprise Plus.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionPoolConfig {
    /// `true` when Cloud SQL Managed Connection Pooling (PgBouncer-style) is active.
    #[serde(default)]
    pub connection_pooling_enabled: bool,
}

/// Instance configuration settings returned by `instances.get` / `instances.list`.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstanceSettings {
    /// Machine tier (e.g., `db-custom-2-7680`, `db-perf-optimized-N-4`).
    #[serde(default)]
    pub tier: Option<String>,
    /// Configured database flags.
    #[serde(default)]
    pub database_flags: Vec<DatabaseFlag>,
    /// Backup and PITR configuration.
    #[serde(default)]
    pub backup_configuration: Option<BackupConfiguration>,
    /// Managed Connection Pooling configuration (Enterprise Plus).
    #[serde(default)]
    pub connection_pool_config: Option<ConnectionPoolConfig>,
    /// Custom GCP resource labels attached to the instance.
    #[serde(default)]
    pub user_labels: HashMap<String, String>,
}

/// Cloud SQL instance metadata returned by `instances.get` and `instances.list`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstanceResource {
    /// Instance name.
    pub name: String,
    /// Project ID.
    #[serde(default)]
    pub project: String,
    /// Region (e.g., `us-central1`).
    #[serde(default)]
    pub region: String,
    /// Canonical connection name (`project:region:instance`).
    #[serde(default)]
    pub connection_name: Option<String>,
    /// Database engine and version (e.g., `POSTGRES_16`, `MYSQL_8_4`).
    #[serde(default)]
    pub database_version: Option<String>,
    /// Lifecycle state (e.g., `RUNNABLE`, `PENDING_CREATE`, `MAINTENANCE`).
    #[serde(default)]
    pub state: Option<String>,
    /// Instance IP mappings.
    #[serde(default)]
    pub ip_addresses: Vec<IpMapping>,
    /// Read replica instance names attached to this primary.
    #[serde(default)]
    pub replica_names: Vec<String>,
    /// Instance settings including flags and backup configuration.
    #[serde(default)]
    pub settings: Option<InstanceSettings>,
}

impl InstanceResource {
    /// Check whether a specific database flag is enabled (`on` / `true` / `1`).
    pub fn is_flag_enabled(&self, flag_name: &str) -> bool {
        self.settings
            .as_ref()
            .map(|s| {
                s.database_flags.iter().any(|f| {
                    f.name.eq_ignore_ascii_case(flag_name)
                        && matches!(
                            f.value.trim().to_ascii_lowercase().as_str(),
                            "on" | "true" | "1"
                        )
                })
            })
            .unwrap_or(false)
    }

    /// Return the canonical connection name (`project:region:instance`).
    pub fn canonical_connection_name(&self) -> String {
        self.connection_name
            .clone()
            .unwrap_or_else(|| format!("{}:{}:{}", self.project, self.region, self.name))
    }
}

#[derive(Debug, Deserialize)]
struct InstancesListResponse {
    #[serde(default)]
    items: Vec<InstanceResource>,
}

/// A Cloud SQL backup run returned by `backupRuns.list`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupRun {
    /// Backup run ID.
    #[serde(default)]
    pub id: Option<String>,
    /// Backup status (`SUCCESSFUL`, `RUNNING`, `FAILED`, etc.).
    #[serde(default)]
    pub status: String,
    /// Backup kind (`SNAPSHOT`, `PHYSICAL`).
    #[serde(default)]
    pub backup_kind: Option<String>,
    /// Start timestamp (RFC 3339).
    #[serde(default)]
    pub start_time: Option<DateTime<Utc>>,
    /// Completion timestamp (RFC 3339).
    #[serde(default)]
    pub end_time: Option<DateTime<Utc>>,
    /// Scheduled window start timestamp.
    #[serde(default)]
    pub window_start_time: Option<DateTime<Utc>>,
}

#[derive(Debug, Deserialize)]
struct BackupRunsListResponse {
    #[serde(default)]
    items: Vec<BackupRun>,
}

/// Request body for `POST /sql/v1beta4/projects/{project}/instances/{instance}:generateEphemeralCert`.
#[derive(Debug, Clone, Serialize)]
pub struct GenerateEphemeralCertRequest {
    /// PEM-encoded SPKI RSA public key.
    pub public_key: String,
    /// Optional `sqlservice.login` OAuth2 access token for IAM database authentication.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    /// Optional requested certificate validity duration (e.g., `"3600s"`).
    #[serde(rename = "validDuration", skip_serializing_if = "Option::is_none")]
    pub valid_duration: Option<String>,
}

/// Response returned by `generateEphemeralCert`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GenerateEphemeralCertResponse {
    /// Signed short-lived X.509 client certificate.
    pub ephemeral_cert: SslCert,
}

#[derive(Debug, Deserialize)]
struct GoogleErrorEnvelope {
    error: Option<GoogleErrorDetail>,
}

#[derive(Debug, Deserialize)]
struct GoogleErrorDetail {
    message: Option<String>,
}

/// HTTP client for the public Google Cloud SQL Admin API.
#[derive(Clone, Debug)]
pub struct AdminApiClient {
    http: Client,
    base_url: String,
    token_provider: Arc<dyn TokenProvider>,
    user_agent: String,
}

impl AdminApiClient {
    /// Construct a new Cloud SQL Admin API client.
    pub fn new(
        base_url: impl Into<String>,
        token_provider: Arc<dyn TokenProvider>,
        user_agent_suffix: Option<&str>,
    ) -> Result<Self> {
        let mut user_agent = format!("cloud-sql-rust-connector/{}", env!("CARGO_PKG_VERSION"));
        if let Some(suffix) = user_agent_suffix {
            let trimmed = suffix.trim();
            if !trimmed.is_empty() {
                user_agent.push(' ');
                user_agent.push_str(trimmed);
            }
        }

        let http = Client::builder()
            .timeout(Duration::from_secs(30))
            .user_agent(&user_agent)
            .build()?;

        Ok(Self {
            http,
            base_url: base_url.into().trim_end_matches('/').to_string(),
            token_provider,
            user_agent,
        })
    }

    /// Return the configured `User-Agent` header value.
    pub fn user_agent(&self) -> &str {
        &self.user_agent
    }

    /// Clone the underlying [`TokenProvider`] (e.g., to share ADC / impersonated credentials with
    /// other Google Cloud API clients).
    pub fn token_provider(&self) -> Arc<dyn TokenProvider> {
        Arc::clone(&self.token_provider)
    }

    /// Fetch `connectSettings` (Server CA cert, IP mappings, DNS names, CA mode, region)
    /// for a Cloud SQL instance.
    pub async fn get_connect_settings(
        &self,
        instance: &InstanceConnectionName,
    ) -> Result<ConnectSettingsResponse> {
        let admin_token = self.token_provider.token(&[SQL_ADMIN_SCOPE]).await?;
        let url = format!(
            "{}/sql/v1beta4/projects/{}/instances/{}/connectSettings",
            self.base_url,
            instance.project(),
            instance.name()
        );

        debug!(instance = %instance, url = %url, "fetching Cloud SQL connectSettings");

        let resp = self
            .http
            .get(&url)
            .bearer_auth(&admin_token.value)
            .send()
            .await?;

        Self::decode_response(resp).await
    }

    /// Fetch full read-only instance metadata (`instances.get`), including database flags
    /// (`cloudsql.iam_authentication`), backup/PITR configuration, state, and read replicas.
    pub async fn get_instance(
        &self,
        instance: &InstanceConnectionName,
    ) -> Result<InstanceResource> {
        let admin_token = self.token_provider.token(&[SQL_ADMIN_SCOPE]).await?;
        let url = format!(
            "{}/sql/v1beta4/projects/{}/instances/{}",
            self.base_url,
            instance.project(),
            instance.name()
        );

        debug!(instance = %instance, url = %url, "fetching Cloud SQL instance metadata");

        let resp = self
            .http
            .get(&url)
            .bearer_auth(&admin_token.value)
            .send()
            .await?;

        Self::decode_response(resp).await
    }

    /// List all Cloud SQL instances in a GCP project (`instances.list`).
    pub async fn list_instances(&self, project: &str) -> Result<Vec<InstanceResource>> {
        let admin_token = self.token_provider.token(&[SQL_ADMIN_SCOPE]).await?;
        let url = format!(
            "{}/sql/v1beta4/projects/{}/instances",
            self.base_url, project
        );

        debug!(project = %project, url = %url, "listing Cloud SQL instances");

        let resp = self
            .http
            .get(&url)
            .bearer_auth(&admin_token.value)
            .send()
            .await?;

        let parsed: InstancesListResponse = Self::decode_response(resp).await?;
        Ok(parsed.items)
    }

    /// List recent backup runs for an instance (`backupRuns.list`).
    pub async fn list_backup_runs(
        &self,
        instance: &InstanceConnectionName,
        max_results: u32,
    ) -> Result<Vec<BackupRun>> {
        let admin_token = self.token_provider.token(&[SQL_ADMIN_SCOPE]).await?;
        let url = format!(
            "{}/sql/v1beta4/projects/{}/instances/{}/backupRuns?maxResults={}",
            self.base_url,
            instance.project(),
            instance.name(),
            max_results
        );

        debug!(instance = %instance, url = %url, "listing Cloud SQL backup runs");

        let resp = self
            .http
            .get(&url)
            .bearer_auth(&admin_token.value)
            .send()
            .await?;

        let parsed: BackupRunsListResponse = Self::decode_response(resp).await?;
        Ok(parsed.items)
    }

    /// Request a short-lived ephemeral X.509 client certificate signed by Cloud SQL.
    pub async fn generate_ephemeral_cert(
        &self,
        instance: &InstanceConnectionName,
        public_key_pem: &str,
        iam_auth: bool,
    ) -> Result<(GenerateEphemeralCertResponse, Option<DateTime<Utc>>)> {
        let admin_token = self.token_provider.token(&[SQL_ADMIN_SCOPE]).await?;

        let (login_token_value, login_token_expiry) = if iam_auth {
            let login_tok = self.token_provider.token(&[SQL_LOGIN_SCOPE]).await?;
            (Some(login_tok.value), login_tok.expires_at)
        } else {
            (None, None)
        };

        let url = format!(
            "{}/sql/v1beta4/projects/{}/instances/{}:generateEphemeralCert",
            self.base_url,
            instance.project(),
            instance.name()
        );

        debug!(
            instance = %instance,
            iam_auth = iam_auth,
            url = %url,
            "requesting Cloud SQL ephemeral certificate"
        );

        let body = GenerateEphemeralCertRequest {
            public_key: public_key_pem.to_string(),
            access_token: login_token_value,
            valid_duration: None,
        };

        let resp = self
            .http
            .post(&url)
            .bearer_auth(&admin_token.value)
            .json(&body)
            .send()
            .await?;

        let parsed: GenerateEphemeralCertResponse = Self::decode_response(resp).await?;
        Ok((parsed, login_token_expiry))
    }

    /// Initiate a Cloud SQL PITR clone (`POST /sql/v1beta4/projects/{project}/instances/{source}/clone`).
    ///
    /// Mutating Admin API call; requires the `admin-ops` feature.
    #[cfg(feature = "admin-ops")]
    pub async fn clone_instance(
        &self,
        project: &str,
        source_instance: &str,
        destination_instance: &str,
        point_in_time: Option<&str>,
    ) -> Result<serde_json::Value> {
        let token = self.token_provider.token(&[SQL_ADMIN_SCOPE]).await?;
        let url = format!(
            "{}/sql/v1beta4/projects/{project}/instances/{source_instance}/clone",
            self.base_url
        );

        let mut clone_ctx = serde_json::json!({
            "kind": "sql#cloneContext",
            "destinationInstanceName": destination_instance,
        });
        if let Some(pit) = point_in_time {
            clone_ctx["pointInTime"] = serde_json::Value::String(pit.to_string());
        }

        let resp = self
            .http
            .post(&url)
            .bearer_auth(&token.value)
            .json(&serde_json::json!({ "cloneContext": clone_ctx }))
            .send()
            .await?;

        Self::decode_response(resp).await
    }

    /// Patch `settings.userLabels` on a Cloud SQL instance (`PATCH /sql/v1beta4/projects/{project}/instances/{name}`).
    ///
    /// Mutating Admin API call; requires the `admin-ops` feature.
    #[cfg(feature = "admin-ops")]
    pub async fn patch_instance_labels(
        &self,
        project: &str,
        instance_name: &str,
        labels: &HashMap<String, String>,
    ) -> Result<serde_json::Value> {
        let token = self.token_provider.token(&[SQL_ADMIN_SCOPE]).await?;
        let url = format!(
            "{}/sql/v1beta4/projects/{project}/instances/{instance_name}",
            self.base_url
        );

        let resp = self
            .http
            .patch(&url)
            .bearer_auth(&token.value)
            .json(&serde_json::json!({
                "settings": {
                    "userLabels": labels
                }
            }))
            .send()
            .await?;

        Self::decode_response(resp).await
    }

    /// Delete a Cloud SQL instance (`DELETE /sql/v1beta4/projects/{project}/instances/{name}`).
    ///
    /// Mutating Admin API call; requires the `admin-ops` feature.
    #[cfg(feature = "admin-ops")]
    pub async fn delete_instance(
        &self,
        project: &str,
        instance_name: &str,
    ) -> Result<serde_json::Value> {
        let token = self.token_provider.token(&[SQL_ADMIN_SCOPE]).await?;
        let url = format!(
            "{}/sql/v1beta4/projects/{project}/instances/{instance_name}",
            self.base_url
        );

        let resp = self
            .http
            .delete(&url)
            .bearer_auth(&token.value)
            .send()
            .await?;

        Self::decode_response(resp).await
    }

    async fn decode_response<T: serde::de::DeserializeOwned>(resp: reqwest::Response) -> Result<T> {
        let status = resp.status();
        if status.is_success() {
            return Ok(resp.json::<T>().await?);
        }

        let code = status.as_u16();
        let reason = status
            .canonical_reason()
            .unwrap_or("Unknown error")
            .to_string();
        let raw_body = resp.text().await.ok();

        let extracted_msg = raw_body
            .as_deref()
            .and_then(|text| serde_json::from_str::<GoogleErrorEnvelope>(text).ok())
            .and_then(|env| env.error)
            .and_then(|err| err.message)
            .unwrap_or(reason);

        Err(Error::AdminApi {
            status: code,
            message: extracted_msg,
            body: raw_body,
        })
    }
}
