//! Native **Google Cloud AlloyDB for PostgreSQL** mTLS 1.3 + IAM connector built on the same
//! ephemeral RSA keypair, `TokenProvider` (ADC or Service Account Impersonation), and `rustls`
//! foundation as Cloud SQL.
//!
//! Uses only publicly documented AlloyDB Admin API v1 endpoints:
//! - `GET /v1/{instance_uri}/connectionInfo`
//! - `POST /v1/projects/{project}/locations/{region}/clusters/{cluster}:generateClientCertificate`
//!
//! Supports direct AlloyDB mTLS proxy (port `5433`) AND **AlloyDB Managed Connection Pooling**
//! (port `6432`) via [`AlloyDbDialerBuilder::with_managed_connection_pool`].

use std::fmt;
use std::io::Cursor;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::auth::{ImpersonatedTokenProvider, TokenProvider};
use crate::config::{IpType, DEFAULT_DIAL_TIMEOUT};
use crate::crypto::ClientKeyPair;
use crate::error::{Error, Result};

/// Default public AlloyDB Admin API base URL.
pub const DEFAULT_ALLOYDB_API_BASE_URL: &str = "https://alloydb.googleapis.com";
/// Default AlloyDB Auth Proxy direct mTLS port (`5433`).
pub const ALLOYDB_SERVER_PORT: u16 = 5433;
/// AlloyDB Managed Connection Pooling port (`6432`).
pub const ALLOYDB_MANAGED_POOL_PORT: u16 = 6432;
/// OAuth2 scope for AlloyDB Admin API calls.
const ALLOYDB_CLOUD_PLATFORM_SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";

/// Parsed AlloyDB instance URI:
/// `projects/{project}/locations/{region}/clusters/{cluster}/instances/{instance}`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AlloyDbInstanceUri {
    project: String,
    region: String,
    cluster: String,
    instance: String,
}

impl AlloyDbInstanceUri {
    /// Parse a canonical AlloyDB instance URI.
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim().trim_start_matches('/');
        let parts: Vec<&str> = trimmed.split('/').collect();
        if parts.len() != 8
            || parts[0] != "projects"
            || parts[2] != "locations"
            || parts[4] != "clusters"
            || parts[6] != "instances"
            || parts[1].is_empty()
            || parts[3].is_empty()
            || parts[5].is_empty()
            || parts[7].is_empty()
        {
            return Err(Error::InvalidInstanceName(format!(
                "invalid AlloyDB URI '{raw}'; expected 'projects/{{project}}/locations/{{region}}/clusters/{{cluster}}/instances/{{instance}}'"
            )));
        }

        Ok(Self {
            project: parts[1].to_string(),
            region: parts[3].to_string(),
            cluster: parts[5].to_string(),
            instance: parts[7].to_string(),
        })
    }

    /// GCP project ID.
    pub fn project(&self) -> &str {
        &self.project
    }

    /// GCP region (e.g., `us-central1`).
    pub fn region(&self) -> &str {
        &self.region
    }

    /// AlloyDB cluster name.
    pub fn cluster(&self) -> &str {
        &self.cluster
    }

    /// AlloyDB instance name (primary or read pool).
    pub fn instance(&self) -> &str {
        &self.instance
    }

    /// Parent cluster resource path (`projects/{project}/locations/{region}/clusters/{cluster}`).
    pub fn cluster_path(&self) -> String {
        format!(
            "projects/{}/locations/{}/clusters/{}",
            self.project, self.region, self.cluster
        )
    }

    /// Full instance resource path.
    pub fn instance_path(&self) -> String {
        format!("{}/instances/{}", self.cluster_path(), self.instance)
    }
}

impl fmt::Display for AlloyDbInstanceUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.instance_path())
    }
}

/// Response from `GET /v1/{instance}/connectionInfo`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AlloyDbConnectionInfo {
    /// Private VPC IP address of the AlloyDB instance.
    #[serde(default)]
    pub ip_address: Option<String>,
    /// Public IP address (if Public IP is enabled on the AlloyDB instance).
    #[serde(default)]
    pub public_ip_address: Option<String>,
    /// Private Service Connect DNS name (if PSC is enabled).
    #[serde(default)]
    pub psc_dns_name: Option<String>,
    /// Unique AlloyDB instance UID verified during TLS handshake.
    #[serde(default)]
    pub instance_uid: Option<String>,
}

/// Response from `POST /v1/{cluster}:generateClientCertificate`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AlloyDbClientCertResponse {
    /// PEM-encoded client certificate chain signed by the AlloyDB cluster CA.
    #[serde(default)]
    pub pem_certificate_chain: Vec<String>,
    /// PEM-encoded AlloyDB cluster CA certificate used to verify the server.
    pub ca_cert: String,
}

/// Builder for [`AlloyDbDialer`].
pub struct AlloyDbDialerBuilder {
    token_provider: Option<Arc<dyn TokenProvider>>,
    impersonate_sa: Option<String>,
    api_base_url: String,
    ip_type: IpType,
    server_port: u16,
    dial_timeout: Duration,
}

impl Default for AlloyDbDialerBuilder {
    fn default() -> Self {
        Self {
            token_provider: None,
            impersonate_sa: None,
            api_base_url: DEFAULT_ALLOYDB_API_BASE_URL.to_string(),
            ip_type: IpType::Private,
            server_port: ALLOYDB_SERVER_PORT,
            dial_timeout: DEFAULT_DIAL_TIMEOUT,
        }
    }
}

impl AlloyDbDialerBuilder {
    /// Supply a custom OAuth2 [`TokenProvider`] (ideal for offline tests or WIF).
    pub fn with_token_provider(mut self, provider: Arc<dyn TokenProvider>) -> Self {
        self.token_provider = Some(provider);
        self
    }

    /// Impersonate a target GCP service account without static JSON keys.
    pub fn with_impersonate_service_account(mut self, sa_email: impl Into<String>) -> Self {
        self.impersonate_sa = Some(sa_email.into());
        self
    }

    /// Override the AlloyDB Admin API base URL (testing / Private Google Access).
    pub fn with_api_base_url(mut self, url: impl Into<String>) -> Self {
        self.api_base_url = url.into().trim_end_matches('/').to_string();
        self
    }

    /// Select IP preference (`IpType::Private`, `IpType::Public`, or `IpType::Psc`).
    pub fn with_ip_type(mut self, ip_type: IpType) -> Self {
        self.ip_type = ip_type;
        self
    }

    /// Toggle AlloyDB Managed Connection Pooling (port `6432` vs direct port `5433`).
    pub fn with_managed_connection_pool(mut self, enabled: bool) -> Self {
        self.server_port = if enabled {
            ALLOYDB_MANAGED_POOL_PORT
        } else {
            ALLOYDB_SERVER_PORT
        };
        self
    }

    /// Override the target mTLS server port (testing).
    pub fn with_server_port(mut self, port: u16) -> Self {
        self.server_port = port;
        self
    }

    /// Build the [`AlloyDbDialer`].
    pub async fn build(self) -> Result<AlloyDbDialer> {
        let base_provider: Arc<dyn TokenProvider> = match self.token_provider {
            Some(p) => p,
            None => {
                #[cfg(feature = "gcp-adc")]
                {
                    Arc::new(crate::auth::GcpAdcTokenProvider::from_adc().await?)
                }
                #[cfg(not(feature = "gcp-adc"))]
                {
                    return Err(Error::Authentication(
                        "no TokenProvider supplied and `gcp-adc` feature is disabled".to_string(),
                    ));
                }
            }
        };

        let token_provider: Arc<dyn TokenProvider> = match self.impersonate_sa {
            Some(sa) => Arc::new(ImpersonatedTokenProvider::new(base_provider, sa)?),
            None => base_provider,
        };

        let key_pair = Arc::new(ClientKeyPair::generate().await?);
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()?;

        Ok(AlloyDbDialer {
            http,
            token_provider,
            key_pair,
            api_base_url: self.api_base_url,
            ip_type: self.ip_type,
            server_port: self.server_port,
            dial_timeout: self.dial_timeout,
        })
    }
}

/// Asynchronous mTLS 1.3 dialer for **Google Cloud AlloyDB for PostgreSQL**.
#[derive(Clone)]
pub struct AlloyDbDialer {
    http: reqwest::Client,
    token_provider: Arc<dyn TokenProvider>,
    key_pair: Arc<ClientKeyPair>,
    api_base_url: String,
    ip_type: IpType,
    server_port: u16,
    dial_timeout: Duration,
}

impl fmt::Debug for AlloyDbDialer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlloyDbDialer")
            .field("api_base_url", &self.api_base_url)
            .field("ip_type", &self.ip_type)
            .field("server_port", &self.server_port)
            .finish()
    }
}

impl AlloyDbDialer {
    /// Start configuring an [`AlloyDbDialer`].
    pub fn builder() -> AlloyDbDialerBuilder {
        AlloyDbDialerBuilder::default()
    }

    /// Target AlloyDB mTLS port (`5433` direct or `6432` Managed Connection Pooling).
    pub fn server_port(&self) -> u16 {
        self.server_port
    }

    /// Fetch AlloyDB `connectionInfo` metadata via public AlloyDB Admin API v1.
    pub async fn get_connection_info(
        &self,
        uri: &AlloyDbInstanceUri,
    ) -> Result<AlloyDbConnectionInfo> {
        let tok = self
            .token_provider
            .token(&[ALLOYDB_CLOUD_PLATFORM_SCOPE])
            .await?;
        let url = format!(
            "{}/v1/{}/connectionInfo",
            self.api_base_url,
            uri.instance_path()
        );
        let resp = self.http.get(&url).bearer_auth(&tok.value).send().await?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.ok();
            return Err(Error::AdminApi {
                status,
                message: "AlloyDB connectionInfo request failed".to_string(),
                body,
            });
        }
        Ok(resp.json::<AlloyDbConnectionInfo>().await?)
    }

    /// Request a short-lived AlloyDB client certificate signed by the cluster CA.
    pub async fn generate_client_certificate(
        &self,
        uri: &AlloyDbInstanceUri,
    ) -> Result<AlloyDbClientCertResponse> {
        let tok = self
            .token_provider
            .token(&[ALLOYDB_CLOUD_PLATFORM_SCOPE])
            .await?;
        let url = format!(
            "{}/v1/{}:generateClientCertificate",
            self.api_base_url,
            uri.cluster_path()
        );
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&tok.value)
            .json(&serde_json::json!({
                "publicKey": self.key_pair.public_key_pem(),
                "certDuration": "3600s",
                "useMetadataExchange": false
            }))
            .send()
            .await?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.ok();
            return Err(Error::AdminApi {
                status,
                message: "AlloyDB generateClientCertificate request failed".to_string(),
                body,
            });
        }
        Ok(resp.json::<AlloyDbClientCertResponse>().await?)
    }

    /// Establish a mutual-TLS 1.3 connection to an AlloyDB instance (`5433` or `6432`).
    pub async fn connect(&self, instance_uri: &str) -> Result<TlsStream<TcpStream>> {
        let uri = AlloyDbInstanceUri::parse(instance_uri)?;
        let (info_res, cert_res) = tokio::join!(
            self.get_connection_info(&uri),
            self.generate_client_certificate(&uri)
        );
        let info = info_res?;
        let cert_resp = cert_res?;

        let host = match self.ip_type {
            IpType::Private => info
                .ip_address
                .as_deref()
                .or(info.public_ip_address.as_deref()),
            IpType::Public => info
                .public_ip_address
                .as_deref()
                .or(info.ip_address.as_deref()),
            IpType::Psc => info.psc_dns_name.as_deref().or(info.ip_address.as_deref()),
        }
        .ok_or_else(|| Error::NoMatchingIp {
            instance: uri.to_string(),
            requested: vec![self.ip_type.to_string()],
            available: vec![],
        })?
        .to_string();

        let tls_cfg = build_alloydb_tls_config(
            &cert_resp.ca_cert,
            &cert_resp.pem_certificate_chain,
            &self.key_pair,
        )?;

        let tcp = timeout(
            self.dial_timeout,
            TcpStream::connect((host.as_str(), self.server_port)),
        )
        .await
        .map_err(|_| Error::DialTimeout {
            instance: uri.to_string(),
            timeout: self.dial_timeout,
        })??;

        let server_name_str = info
            .psc_dns_name
            .as_deref()
            .or(info.instance_uid.as_deref())
            .unwrap_or(host.as_str());
        let server_name = ServerName::try_from(server_name_str.to_string()).or_else(|_| {
            host.parse::<std::net::IpAddr>()
                .map(ServerName::from)
                .map_err(|_| Error::TlsConfig("invalid AlloyDB server name".to_string()))
        })?;

        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let stream = timeout(self.dial_timeout, connector.connect(server_name, tcp))
            .await
            .map_err(|_| Error::DialTimeout {
                instance: uri.to_string(),
                timeout: self.dial_timeout,
            })?
            .map_err(Error::TlsHandshake)?;

        Ok(stream)
    }

    /// Return the peer socket address format helper for logging.
    pub fn target_socket_hint(host: &str, port: u16) -> Option<SocketAddr> {
        format!("{host}:{port}").parse().ok()
    }
}

fn build_alloydb_tls_config(
    ca_pem: &str,
    client_chain_pems: &[String],
    key_pair: &ClientKeyPair,
) -> Result<ClientConfig> {
    let mut roots = RootCertStore::empty();
    let ca_certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut Cursor::new(ca_pem.as_bytes()))
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| Error::TlsConfig(format!("invalid AlloyDB CA PEM: {e}")))?;
    for c in ca_certs {
        roots
            .add(c)
            .map_err(|e| Error::TlsConfig(format!("failed to add AlloyDB CA: {e}")))?;
    }

    let mut client_certs: Vec<CertificateDer<'static>> = Vec::new();
    for pem in client_chain_pems {
        let parsed: Vec<CertificateDer<'static>> =
            rustls_pemfile::certs(&mut Cursor::new(pem.as_bytes()))
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|e| Error::TlsConfig(format!("invalid AlloyDB client cert PEM: {e}")))?;
        client_certs.extend(parsed);
    }

    let priv_key = key_pair.private_key_der();

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::TlsConfig(e.to_string()))?
        .with_root_certificates(roots)
        .with_client_auth_cert(client_certs, priv_key)
        .map_err(|e| Error::TlsConfig(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_canonical_alloydb_uri_and_rejects_malformed() {
        let uri = AlloyDbInstanceUri::parse(
            "projects/my-proj/locations/us-central1/clusters/prod-cluster/instances/primary",
        )
        .unwrap();
        assert_eq!(uri.project(), "my-proj");
        assert_eq!(uri.region(), "us-central1");
        assert_eq!(uri.cluster(), "prod-cluster");
        assert_eq!(uri.instance(), "primary");
        assert_eq!(
            uri.cluster_path(),
            "projects/my-proj/locations/us-central1/clusters/prod-cluster"
        );

        assert!(AlloyDbInstanceUri::parse("my-proj:us-central1:inst").is_err());
    }
}
