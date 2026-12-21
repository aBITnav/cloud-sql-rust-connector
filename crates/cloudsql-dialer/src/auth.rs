use std::collections::HashMap;
use std::fmt;
#[cfg(feature = "gcp-adc")]
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::error::{Error, Result};

/// Default Google Cloud IAM Credentials API base URL for Service Account Impersonation.
pub const DEFAULT_IAM_CREDENTIALS_BASE_URL: &str = "https://iamcredentials.googleapis.com";

/// OAuth2 scope required by the source credentials when calling IAM Credentials
/// `generateAccessToken` for service account impersonation.
pub const CLOUD_PLATFORM_SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";

/// OAuth2 access token with optional expiration timestamp.
#[derive(Clone)]
pub struct AccessToken {
    /// Raw bearer token string.
    pub value: String,
    /// Expiration timestamp if known by the provider.
    pub expires_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for AccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessToken")
            .field("value", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Asynchronous provider of Google Cloud OAuth2 access tokens.
///
/// Implement this trait to supply custom credentials, Workload Identity Federation tokens,
/// impersonated service accounts, or deterministic mock tokens in tests.
#[async_trait]
pub trait TokenProvider: Send + Sync + fmt::Debug {
    /// Fetch an OAuth2 access token valid for the requested Google API scopes.
    async fn token(&self, scopes: &[&str]) -> Result<AccessToken>;
}

/// A static token provider useful for tests or externally managed OAuth2 tokens.
#[derive(Clone)]
pub struct StaticTokenProvider {
    token: AccessToken,
}

impl StaticTokenProvider {
    /// Create a static token provider returning `token` without an expiration timestamp.
    pub fn new(token: impl Into<String>) -> Self {
        Self {
            token: AccessToken {
                value: token.into(),
                expires_at: None,
            },
        }
    }

    /// Create a static token provider returning `token` with an explicit expiration timestamp.
    pub fn with_expiry(token: impl Into<String>, expires_at: DateTime<Utc>) -> Self {
        Self {
            token: AccessToken {
                value: token.into(),
                expires_at: Some(expires_at),
            },
        }
    }
}

impl fmt::Debug for StaticTokenProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticTokenProvider")
            .field("expires_at", &self.token.expires_at)
            .finish()
    }
}

#[async_trait]
impl TokenProvider for StaticTokenProvider {
    async fn token(&self, _scopes: &[&str]) -> Result<AccessToken> {
        Ok(self.token.clone())
    }
}

/// Google Cloud Service Account Impersonation token provider backed by the public IAM Credentials
/// API (`projects/-/serviceAccounts/{email}:generateAccessToken`).
///
/// Allows local developers and AI agents to authenticate with personal ADC or a base service
/// account and mint short-lived tokens for a least-privilege database service account—eliminating
/// static JSON key files on disk.
pub struct ImpersonatedTokenProvider {
    source: Arc<dyn TokenProvider>,
    target_service_account: String,
    delegates: Vec<String>,
    lifetime_secs: u64,
    base_url: String,
    http: Client,
    cache: RwLock<HashMap<Vec<String>, AccessToken>>,
}

impl fmt::Debug for ImpersonatedTokenProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImpersonatedTokenProvider")
            .field("target_service_account", &self.target_service_account)
            .field("delegates", &self.delegates)
            .field("lifetime_secs", &self.lifetime_secs)
            .finish()
    }
}

#[derive(Serialize)]
struct GenerateAccessTokenRequest<'a> {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    delegates: &'a Vec<String>,
    scope: &'a [String],
    lifetime: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GenerateAccessTokenResponse {
    access_token: String,
    expire_time: Option<DateTime<Utc>>,
}

impl ImpersonatedTokenProvider {
    /// Wrap a `source` [`TokenProvider`] to impersonate `target_service_account`
    /// (e.g., `agent-readonly@my-proj.iam.gserviceaccount.com`).
    pub fn new(
        source: Arc<dyn TokenProvider>,
        target_service_account: impl Into<String>,
    ) -> Result<Self> {
        let http = Client::builder()
            .timeout(Duration::from_secs(20))
            .user_agent(format!(
                "cloud-sql-rust-connector/{}",
                env!("CARGO_PKG_VERSION")
            ))
            .build()?;

        Ok(Self {
            source,
            target_service_account: target_service_account.into(),
            delegates: Vec::new(),
            lifetime_secs: 3600,
            base_url: DEFAULT_IAM_CREDENTIALS_BASE_URL.to_string(),
            http,
            cache: RwLock::new(HashMap::new()),
        })
    }

    /// Optional delegation chain of intermediate service accounts
    /// (`projects/-/serviceAccounts/{email}`).
    pub fn with_delegates(mut self, delegates: Vec<String>) -> Self {
        self.delegates = delegates;
        self
    }

    /// Override token lifetime in seconds (max 3600s unless org policy permits longer).
    pub fn with_lifetime_secs(mut self, secs: u64) -> Self {
        self.lifetime_secs = secs;
        self
    }

    /// Override the IAM Credentials API base URL (Private Google Access or mock testing).
    pub fn with_base_url(mut self, url: impl Into<String>) -> Self {
        self.base_url = url.into().trim_end_matches('/').to_string();
        self
    }
}

#[async_trait]
impl TokenProvider for ImpersonatedTokenProvider {
    async fn token(&self, scopes: &[&str]) -> Result<AccessToken> {
        let mut scope_key: Vec<String> = scopes.iter().map(|s| (*s).to_string()).collect();
        scope_key.sort();

        // Check in-memory cache (with 2-minute safety margin before expiration).
        {
            let guard = self.cache.read().await;
            if let Some(cached) = guard.get(&scope_key) {
                let still_valid = cached
                    .expires_at
                    .map(|exp| Utc::now() + chrono::Duration::seconds(120) < exp)
                    .unwrap_or(true);
                if still_valid {
                    return Ok(cached.clone());
                }
            }
        }

        let source_token = self.source.token(&[CLOUD_PLATFORM_SCOPE]).await?;
        let url = format!(
            "{}/v1/projects/-/serviceAccounts/{}:generateAccessToken",
            self.base_url, self.target_service_account
        );

        let body = GenerateAccessTokenRequest {
            delegates: &self.delegates,
            scope: &scope_key,
            lifetime: format!("{}s", self.lifetime_secs),
        };

        let resp = self
            .http
            .post(&url)
            .bearer_auth(&source_token.value)
            .json(&body)
            .send()
            .await?;

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let text = resp.text().await.unwrap_or_default();
            return Err(Error::Authentication(format!(
                "service account impersonation for '{}' failed (HTTP {status}): {text}",
                self.target_service_account
            )));
        }

        let parsed: GenerateAccessTokenResponse = resp.json().await?;
        let minted = AccessToken {
            value: parsed.access_token,
            expires_at: parsed.expire_time,
        };

        self.cache.write().await.insert(scope_key, minted.clone());
        Ok(minted)
    }
}

/// Google Cloud Application Default Credentials (ADC) token provider powered by `gcp_auth`.
///
/// Automatically discovers credentials from:
/// 1. `GOOGLE_APPLICATION_CREDENTIALS` environment variable (service account or authorized user JSON),
/// 2. `gcloud auth application-default login` local credentials file,
/// 3. GCE / Cloud Run / GKE Metadata Server (including GKE Workload Identity).
#[cfg(feature = "gcp-adc")]
pub struct GcpAdcTokenProvider {
    inner: Arc<dyn gcp_auth::TokenProvider>,
}

#[cfg(feature = "gcp-adc")]
impl fmt::Debug for GcpAdcTokenProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GcpAdcTokenProvider").finish()
    }
}

#[cfg(feature = "gcp-adc")]
impl GcpAdcTokenProvider {
    /// Initialize using Google Cloud Application Default Credentials (ADC).
    pub async fn from_adc() -> Result<Self> {
        let provider = gcp_auth::provider()
            .await
            .map_err(|e| Error::Authentication(format!("failed to load GCP ADC: {e}")))?;
        Ok(Self { inner: provider })
    }

    /// Initialize from a specific service account JSON key file path.
    pub async fn from_service_account_file(path: impl AsRef<Path>) -> Result<Self> {
        let provider = gcp_auth::CustomServiceAccount::from_file(path.as_ref()).map_err(|e| {
            Error::Authentication(format!(
                "failed to load service account file '{}': {e}",
                path.as_ref().display()
            ))
        })?;
        Ok(Self {
            inner: Arc::new(provider),
        })
    }

    /// Initialize from raw service account JSON content.
    pub fn from_service_account_json(json: &str) -> Result<Self> {
        let provider = gcp_auth::CustomServiceAccount::from_json(json).map_err(|e| {
            Error::Authentication(format!("failed to parse service account JSON: {e}"))
        })?;
        Ok(Self {
            inner: Arc::new(provider),
        })
    }
}

#[cfg(feature = "gcp-adc")]
#[async_trait]
impl TokenProvider for GcpAdcTokenProvider {
    async fn token(&self, scopes: &[&str]) -> Result<AccessToken> {
        let tok =
            self.inner.token(scopes).await.map_err(|e| {
                Error::Authentication(format!("failed to fetch GCP OAuth2 token: {e}"))
            })?;

        Ok(AccessToken {
            value: tok.as_str().to_string(),
            expires_at: Some(tok.expires_at()),
        })
    }
}
