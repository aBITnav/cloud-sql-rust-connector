use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use rand::Rng;
use rustls::ClientConfig;
use tokio::sync::{watch, Mutex, RwLock};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::admin_api::{AdminApiClient, ConnectSettingsResponse, ServerCaMode};
use crate::config::{AuthType, IpType, RefreshStrategy};
use crate::crypto::ClientKeyPair;
use crate::error::{Error, Result};
use crate::instance::InstanceConnectionName;
use crate::tls::{build_mtls_client_config, extract_cert_expiry, normalize_dns_name};

/// Cached connection metadata, resolved endpoints, and pre-built `rustls` mTLS configuration
/// for a single Cloud SQL instance and authentication mode.
#[derive(Clone, Debug)]
pub struct InstanceMetadata {
    /// Parsed instance connection name.
    pub instance: InstanceConnectionName,
    /// Resolved IP or DNS endpoints indexed by [`IpType`].
    pub endpoints: HashMap<IpType, String>,
    /// All verified DNS names for CAS/PSC TLS identity verification.
    pub dns_names: Vec<String>,
    /// Server CA mode reported by Cloud SQL.
    pub server_ca_mode: ServerCaMode,
    /// Database engine version string (e.g., `POSTGRES_16`, `MYSQL_8_4`).
    pub database_version: Option<String>,
    /// Pre-configured mTLS `rustls::ClientConfig` with ephemeral client cert & Server CA verifier.
    pub tls_config: Arc<ClientConfig>,
    /// Earliest expiration across the ephemeral certificate and (if IAM auth) OAuth2 login token.
    pub expires_at: DateTime<Utc>,
    /// Timestamp when this entry was fetched.
    pub refreshed_at: DateTime<Utc>,
}

impl InstanceMetadata {
    /// Returns `true` if the cached metadata/certificate is expired or within `buffer` of expiring.
    pub fn needs_refresh(&self, buffer: Duration) -> bool {
        let chrono_buf =
            chrono::Duration::from_std(buffer).unwrap_or_else(|_| chrono::Duration::seconds(240));
        Utc::now() + chrono_buf >= self.expires_at
    }

    /// Returns `true` if the cached certificate/token has strictly passed `expires_at`.
    pub fn is_expired(&self) -> bool {
        Utc::now() >= self.expires_at
    }

    /// Resolve the target host string given an ordered IP preference list.
    pub fn resolve_endpoint(&self, preferred: &[IpType]) -> Result<(IpType, String)> {
        for ip_type in preferred {
            if let Some(addr) = self.endpoints.get(ip_type) {
                return Ok((*ip_type, addr.clone()));
            }
        }

        Err(Error::NoMatchingIp {
            instance: self.instance.to_string(),
            requested: preferred.iter().map(|t| t.to_string()).collect(),
            available: self.endpoints.keys().map(|t| t.to_string()).collect(),
        })
    }

    /// Compute the ideal proactive refresh interval: half the remaining lifetime, bounded so
    /// we refresh at least `refresh_buffer` before expiration (and never tighter than 5 seconds).
    pub fn next_refresh_delay(&self, refresh_buffer: Duration) -> Duration {
        let now = Utc::now();
        let remaining = (self.expires_at - now).to_std().unwrap_or(Duration::ZERO);
        if remaining <= refresh_buffer {
            return Duration::from_secs(5);
        }
        let half = remaining / 2;
        let before_buffer = remaining.saturating_sub(refresh_buffer);
        half.min(before_buffer).max(Duration::from_secs(5))
    }
}

/// Cache key combining instance identity and authentication mode (`Password` vs `Iam`),
/// allowing one `Dialer` to simultaneously serve IAM and password connections to the same instance.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub instance: InstanceConnectionName,
    pub auth_type: AuthType,
}

struct InstanceEntry {
    key: CacheKey,
    admin_api: AdminApiClient,
    key_pair: Arc<ClientKeyPair>,
    refresh_buffer: Duration,
    current: RwLock<Option<Arc<InstanceMetadata>>>,
    /// Singleflight lock ensuring concurrent callers share a single Admin API refresh round-trip.
    refresh_lock: Mutex<()>,
    bg_task: Mutex<Option<JoinHandle<()>>>,
}

/// Compute an AWS-style Full-Jitter exponential backoff duration (`random(0..=min(cap, base * 2^attempt))`)
/// to prevent thundering-herd reconnect storms during Cloud SQL maintenance or vertical scaling.
pub fn compute_full_jitter_delay(attempt: u32, base_ms: u64, cap_ms: u64) -> Duration {
    let shift = attempt.min(16);
    let ceiling = base_ms.saturating_mul(1u64 << shift).min(cap_ms).max(1);
    let ms = rand::thread_rng().gen_range(0..=ceiling);
    Duration::from_millis(ms.max(50))
}

impl InstanceEntry {
    fn new(
        key: CacheKey,
        admin_api: AdminApiClient,
        key_pair: Arc<ClientKeyPair>,
        refresh_buffer: Duration,
    ) -> Arc<Self> {
        Arc::new(Self {
            key,
            admin_api,
            key_pair,
            refresh_buffer,
            current: RwLock::new(None),
            refresh_lock: Mutex::new(()),
            bg_task: Mutex::new(None),
        })
    }

    /// Fetch valid metadata, refreshing on-demand if missing or near expiry.
    async fn get_or_refresh(&self) -> Result<Arc<InstanceMetadata>> {
        // Fast path: read lock check.
        {
            let guard = self.current.read().await;
            if let Some(meta) = guard.as_ref() {
                if !meta.needs_refresh(self.refresh_buffer) {
                    return Ok(Arc::clone(meta));
                }
            }
        }

        // Slow path: singleflight refresh under mutex.
        let _guard = self.refresh_lock.lock().await;

        // Re-check after acquiring lock in case another caller just refreshed.
        {
            let guard = self.current.read().await;
            if let Some(meta) = guard.as_ref() {
                if !meta.needs_refresh(self.refresh_buffer) {
                    return Ok(Arc::clone(meta));
                }
            }
        }

        match self.fetch_fresh().await {
            Ok(fresh) => {
                let arc = Arc::new(fresh);
                *self.current.write().await = Some(Arc::clone(&arc));
                Ok(arc)
            }
            Err(err) => {
                // If we still hold a non-expired certificate, gracefully serve it while logging.
                let guard = self.current.read().await;
                if let Some(existing) = guard.as_ref() {
                    if !existing.is_expired() {
                        warn!(
                            instance = %self.key.instance,
                            error = %err,
                            "refresh failed; continuing with still-valid cached ephemeral certificate"
                        );
                        return Ok(Arc::clone(existing));
                    }
                }
                Err(err)
            }
        }
    }

    /// Force an immediate singleflight refresh (e.g., after a TLS error or instance failover).
    async fn force_refresh(&self) -> Result<Arc<InstanceMetadata>> {
        let _guard = self.refresh_lock.lock().await;
        let fresh = Arc::new(self.fetch_fresh().await?);
        *self.current.write().await = Some(Arc::clone(&fresh));
        Ok(fresh)
    }

    async fn fetch_fresh(&self) -> Result<InstanceMetadata> {
        let instance = &self.key.instance;
        let iam_auth = matches!(self.key.auth_type, AuthType::Iam);

        // Run connectSettings and generateEphemeralCert concurrently to cut cold-start latency in half!
        let (settings_res, cert_res) = tokio::join!(
            self.admin_api.get_connect_settings(instance),
            self.admin_api.generate_ephemeral_cert(
                instance,
                self.key_pair.public_key_pem(),
                iam_auth
            )
        );

        let settings = settings_res?;
        let (cert_resp, iam_token_expiry) = cert_res?;

        // Validate region consistency if reported by the server.
        if !settings.region.is_empty() && settings.region != instance.region() {
            return Err(Error::RegionMismatch {
                instance: instance.to_string(),
                expected: instance.region().to_string(),
                actual: settings.region,
            });
        }

        let (endpoints, dns_names) = extract_endpoints_and_dns(&settings);

        let cert_expiry = match cert_resp.ephemeral_cert.expiration_time {
            Some(ts) => ts,
            None => extract_cert_expiry(&cert_resp.ephemeral_cert.cert)?,
        };

        // Effective expiration is the earlier of the ephemeral cert expiration and IAM token expiration.
        let expires_at = match iam_token_expiry {
            Some(tok_exp) if tok_exp < cert_expiry => tok_exp,
            _ => cert_expiry,
        };

        let tls_config = build_mtls_client_config(
            instance,
            &settings.server_ca_cert.cert,
            settings.server_ca_mode,
            dns_names.clone(),
            &cert_resp.ephemeral_cert.cert,
            &self.key_pair,
        )?;

        info!(
            instance = %instance,
            iam_auth = iam_auth,
            ca_mode = ?settings.server_ca_mode,
            expires_at = %expires_at,
            "refreshed Cloud SQL connection metadata and ephemeral certificate"
        );

        Ok(InstanceMetadata {
            instance: instance.clone(),
            endpoints,
            dns_names,
            server_ca_mode: settings.server_ca_mode,
            database_version: settings.database_version,
            tls_config,
            expires_at,
            refreshed_at: Utc::now(),
        })
    }

    async fn ensure_background_loop(self: &Arc<Self>, mut shutdown_rx: watch::Receiver<bool>) {
        let mut task_guard = self.bg_task.lock().await;
        if task_guard.is_some() {
            return;
        }

        let entry = Arc::clone(self);
        let handle = tokio::spawn(async move {
            let mut failure_attempt: u32 = 0;
            const BASE_BACKOFF_MS: u64 = 1_000;
            const MAX_BACKOFF_MS: u64 = 60_000;

            loop {
                let sleep_duration = {
                    let guard = entry.current.read().await;
                    match guard.as_ref() {
                        Some(meta) => meta.next_refresh_delay(entry.refresh_buffer),
                        None => compute_full_jitter_delay(
                            failure_attempt,
                            BASE_BACKOFF_MS,
                            MAX_BACKOFF_MS,
                        ),
                    }
                };

                debug!(
                    instance = %entry.key.instance,
                    sleep = ?sleep_duration,
                    "scheduling next background certificate refresh"
                );

                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            debug!(instance = %entry.key.instance, "stopping background refresh task");
                            break;
                        }
                    }
                    _ = tokio::time::sleep(sleep_duration) => {}
                }

                if *shutdown_rx.borrow() {
                    break;
                }

                match entry.force_refresh().await {
                    Ok(_) => {
                        failure_attempt = 0;
                    }
                    Err(err) => {
                        let wait = compute_full_jitter_delay(
                            failure_attempt,
                            BASE_BACKOFF_MS,
                            MAX_BACKOFF_MS,
                        );
                        warn!(
                            instance = %entry.key.instance,
                            attempt = failure_attempt,
                            error = %err,
                            retry_in = ?wait,
                            "background refresh failed; applying full-jitter backoff"
                        );
                        failure_attempt = failure_attempt.saturating_add(1);

                        tokio::select! {
                            _ = shutdown_rx.changed() => {
                                if *shutdown_rx.borrow() {
                                    break;
                                }
                            }
                            _ = tokio::time::sleep(wait) => {}
                        }
                    }
                }
            }
        });

        *task_guard = Some(handle);
    }

    async fn abort_background_task(&self) {
        if let Some(handle) = self.bg_task.lock().await.take() {
            handle.abort();
        }
    }
}

/// Extract resolved endpoints (Public, Private, PSC) and verified DNS names from `connectSettings`.
fn extract_endpoints_and_dns(
    settings: &ConnectSettingsResponse,
) -> (HashMap<IpType, String>, Vec<String>) {
    let mut endpoints = HashMap::new();
    let mut dns_names = Vec::new();

    for ip in &settings.ip_addresses {
        match ip.ip_type.as_str() {
            "PRIMARY" => {
                endpoints.insert(IpType::Public, ip.ip_address.clone());
            }
            "PRIVATE" => {
                endpoints.insert(IpType::Private, ip.ip_address.clone());
            }
            _ => {}
        }
    }

    if let Some(primary_dns) = settings.dns_name.as_deref() {
        let normalized = normalize_dns_name(primary_dns);
        if !normalized.is_empty() {
            dns_names.push(normalized.clone());
            if settings.psc_enabled {
                endpoints.entry(IpType::Psc).or_insert(normalized);
            }
        }
    }

    for mapping in &settings.dns_names {
        let normalized = normalize_dns_name(&mapping.name);
        if normalized.is_empty() {
            continue;
        }
        if !dns_names.contains(&normalized) {
            dns_names.push(normalized.clone());
        }
        if matches!(
            mapping.connection_type.as_deref(),
            Some("PRIVATE_SERVICE_CONNECT")
        ) {
            endpoints.insert(IpType::Psc, normalized);
        }
    }

    for san in &settings.custom_subject_alternative_names {
        let normalized = normalize_dns_name(san);
        if !normalized.is_empty() && !dns_names.contains(&normalized) {
            dns_names.push(normalized);
        }
    }

    (endpoints, dns_names)
}

/// Multi-instance metadata & ephemeral certificate cache managing either **Background** or **Lazy**
/// refresh lifecycles.
pub struct InstanceCache {
    admin_api: AdminApiClient,
    key_pair: Arc<ClientKeyPair>,
    strategy: RefreshStrategy,
    refresh_buffer: Duration,
    entries: RwLock<HashMap<CacheKey, Arc<InstanceEntry>>>,
    shutdown_tx: watch::Sender<bool>,
}

impl InstanceCache {
    pub fn new(
        admin_api: AdminApiClient,
        key_pair: Arc<ClientKeyPair>,
        strategy: RefreshStrategy,
        refresh_buffer: Duration,
    ) -> Self {
        let (shutdown_tx, _) = watch::channel(false);
        Self {
            admin_api,
            key_pair,
            strategy,
            refresh_buffer,
            entries: RwLock::new(HashMap::new()),
            shutdown_tx,
        }
    }

    async fn get_or_create_entry(&self, key: CacheKey) -> Arc<InstanceEntry> {
        {
            let map = self.entries.read().await;
            if let Some(entry) = map.get(&key) {
                return Arc::clone(entry);
            }
        }

        let mut map = self.entries.write().await;
        let entry = map.entry(key.clone()).or_insert_with(|| {
            InstanceEntry::new(
                key,
                self.admin_api.clone(),
                Arc::clone(&self.key_pair),
                self.refresh_buffer,
            )
        });
        Arc::clone(entry)
    }

    /// Obtain valid metadata/TLS config for `(instance, auth_type)`, triggering an on-demand
    /// refresh if needed and starting the background refresher when configured for
    /// [`RefreshStrategy::Background`].
    pub async fn get(
        &self,
        instance: &InstanceConnectionName,
        auth_type: AuthType,
    ) -> Result<Arc<InstanceMetadata>> {
        if *self.shutdown_tx.borrow() {
            return Err(Error::Closed);
        }

        let key = CacheKey {
            instance: instance.clone(),
            auth_type,
        };
        let entry = self.get_or_create_entry(key).await;
        let meta = entry.get_or_refresh().await?;

        if self.strategy == RefreshStrategy::Background {
            entry
                .ensure_background_loop(self.shutdown_tx.subscribe())
                .await;
        }

        Ok(meta)
    }

    /// Force an immediate refresh for `(instance, auth_type)` (used after a stale-cert handshake error).
    pub async fn force_refresh(
        &self,
        instance: &InstanceConnectionName,
        auth_type: AuthType,
    ) -> Result<Arc<InstanceMetadata>> {
        if *self.shutdown_tx.borrow() {
            return Err(Error::Closed);
        }

        let key = CacheKey {
            instance: instance.clone(),
            auth_type,
        };
        let entry = self.get_or_create_entry(key).await;
        entry.force_refresh().await
    }

    /// Stop all background refresh tasks and mark the cache closed.
    pub async fn close(&self) {
        let _ = self.shutdown_tx.send(true);
        let entries: Vec<Arc<InstanceEntry>> = {
            let map = self.entries.read().await;
            map.values().cloned().collect()
        };
        for entry in entries {
            entry.abort_background_task().await;
        }
    }
}

impl Drop for InstanceCache {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}
