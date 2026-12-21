use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use rustls::pki_types::ServerName;
use socket2::{SockRef, TcpKeepalive};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use tracing::{debug, warn};

use crate::admin_api::{AdminApiClient, InstanceResource};
#[cfg(feature = "gcp-adc")]
use crate::auth::GcpAdcTokenProvider;
use crate::auth::{ImpersonatedTokenProvider, TokenProvider};
use crate::cache::{InstanceCache, InstanceMetadata};
use crate::config::{
    AuthType, DialOptions, IpType, RefreshStrategy, CLOUD_SQL_SERVER_PORT,
    DEFAULT_ADMIN_API_BASE_URL, DEFAULT_DIAL_TIMEOUT, DEFAULT_KEEPALIVE, DEFAULT_REFRESH_BUFFER,
};
use crate::crypto::ClientKeyPair;
use crate::diagnostics::{
    check_backup_safety, run_diagnostics, BackupSafetyReport, DiagOptions, DiagnosticsReport,
};
#[cfg(feature = "dns-resolution")]
use crate::dns::SystemDnsTxtResolver;
use crate::dns::{resolve_instance_target, DnsTxtResolver};
use crate::error::{Error, Result};
use crate::instance::InstanceConnectionName;
use crate::proxy::LocalProxy;

/// An authenticated, mTLS 1.3 encrypted stream connected to a Google Cloud SQL instance's
/// server-side proxy (port 3307).
///
/// Implements [`tokio::io::AsyncRead`], [`tokio::io::AsyncWrite`], and [`Unpin`], so it can be
/// passed directly into database drivers such as `tokio_postgres::Config::connect_raw`.
pub struct CloudSqlStream {
    inner: TlsStream<TcpStream>,
    instance: InstanceConnectionName,
    ip_type: IpType,
    peer_addr: Option<SocketAddr>,
}

impl fmt::Debug for CloudSqlStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloudSqlStream")
            .field("instance", &self.instance)
            .field("ip_type", &self.ip_type)
            .field("peer_addr", &self.peer_addr)
            .finish()
    }
}

impl CloudSqlStream {
    /// Cloud SQL instance connection name this stream is connected to.
    pub fn instance(&self) -> &InstanceConnectionName {
        &self.instance
    }

    /// IP type (`Public`, `Private`, or `Psc`) selected for this connection.
    pub fn ip_type(&self) -> IpType {
        self.ip_type
    }

    /// Remote socket address of the Cloud SQL server-side proxy.
    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer_addr
    }

    /// Access the underlying `tokio_rustls::client::TlsStream<TcpStream>`.
    pub fn into_inner(self) -> TlsStream<TcpStream> {
        self.inner
    }
}

impl AsyncRead for CloudSqlStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for CloudSqlStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct DialerInner {
    admin_api: AdminApiClient,
    cache: InstanceCache,
    dns_resolver: Option<Arc<dyn DnsTxtResolver>>,
    default_ip_types: Vec<IpType>,
    default_auth_type: AuthType,
    default_dial_timeout: Duration,
    keepalive: Option<Duration>,
    server_port: u16,
    closed: AtomicBool,
}

/// Asynchronous Google Cloud SQL dialer managing ephemeral RSA keys, Admin API certificate
/// refreshes, IAM login tokens, and strict `rustls` mTLS 1.3 connections.
///
/// `Dialer` is cheaply cloneable (`Arc`-backed) and designed to be shared across an entire
/// application process so all connections share the same in-memory RSA keypair and cached
/// ephemeral certificates.
#[derive(Clone)]
pub struct Dialer {
    inner: Arc<DialerInner>,
}

impl fmt::Debug for Dialer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dialer")
            .field("default_ip_types", &self.inner.default_ip_types)
            .field("default_auth_type", &self.inner.default_auth_type)
            .field("server_port", &self.inner.server_port)
            .field("closed", &self.inner.closed.load(Ordering::Relaxed))
            .finish()
    }
}

impl Dialer {
    /// Create a [`Dialer`] with default settings:
    /// - Google Cloud Application Default Credentials (ADC)
    /// - `IpType::Public`
    /// - `AuthType::Password`
    /// - `RefreshStrategy::Background`
    /// - TCP keepalive 30s, dial timeout 30s
    #[cfg(feature = "gcp-adc")]
    pub async fn new() -> Result<Self> {
        Self::builder().build().await
    }

    /// Start configuring a custom [`Dialer`] with [`DialerBuilder`].
    pub fn builder() -> DialerBuilder {
        DialerBuilder::default()
    }

    /// Start configuring a [`DialerBuilder`] pre-tuned for Google Cloud Run / serverless:
    /// - [`RefreshStrategy::Lazy`] (avoids throttled CPU background loops during scale-to-zero)
    /// - [`IpType::Private`] with [`IpType::Public`] fallback
    /// - [`AuthType::Iam`] automatic IAM database authentication
    /// - 15-second dial timeout
    pub fn cloud_run_builder() -> DialerBuilder {
        DialerBuilder::default().cloud_run_preset()
    }

    /// Access the underlying [`AdminApiClient`] for read-only metadata, instance discovery,
    /// and backup inspection.
    pub fn admin_api(&self) -> &AdminApiClient {
        &self.inner.admin_api
    }

    /// Clone the underlying [`TokenProvider`] used by this dialer (to share ADC / impersonated
    /// credentials with other Google Cloud API clients).
    pub fn token_provider(&self) -> Arc<dyn TokenProvider> {
        self.inner.admin_api.token_provider()
    }

    /// Return the default [`AuthType`] configured on this dialer.
    pub fn default_auth_type(&self) -> AuthType {
        self.inner.default_auth_type
    }

    /// List all Cloud SQL instances in a Google Cloud project.
    pub async fn list_instances(&self, project: &str) -> Result<Vec<InstanceResource>> {
        self.inner.admin_api.list_instances(project).await
    }

    /// Run a structured connectivity, IAM flag, backup/PITR, and mTLS 1.3 diagnostic suite
    /// against `instance`, returning machine-readable remediation guidance.
    pub async fn diagnose(&self, instance: &str, options: &DiagOptions) -> DiagnosticsReport {
        run_diagnostics(self, instance, options).await
    }

    /// Verify that automated backups, PITR, and a fresh `SUCCESSFUL` backup within `max_age`
    /// exist on `instance` before executing a destructive migration.
    pub async fn verify_backup_safety(
        &self,
        instance: &str,
        max_age: Duration,
    ) -> Result<BackupSafetyReport> {
        let parsed = self.resolve_target(instance).await?;
        check_backup_safety(self, &parsed, max_age).await
    }

    /// Resolve a target string that is either a canonical `project:region:instance` name or a
    /// custom domain name backed by a Cloud SQL DNS TXT record (e.g., `primary.db.internal`).
    pub async fn resolve_target(&self, target: &str) -> Result<InstanceConnectionName> {
        resolve_instance_target(target, self.inner.dns_resolver.as_deref()).await
    }

    /// Pre-warm the certificate & connection metadata cache for an instance so subsequent
    /// [`Dialer::connect`] calls complete without waiting for Admin API round-trips.
    pub async fn warmup(&self, instance: &str) -> Result<()> {
        let parsed = self.resolve_target(instance).await?;
        let _ = self
            .inner
            .cache
            .get(&parsed, self.inner.default_auth_type)
            .await?;
        Ok(())
    }

    /// Establish an mTLS 1.3 connection to `instance` (`"project:region:instance"`) using the
    /// dialer's default options.
    pub async fn connect(&self, instance: &str) -> Result<CloudSqlStream> {
        self.connect_with_options(instance, &DialOptions::default())
            .await
    }

    /// Establish an mTLS 1.3 connection to `instance` with per-dial overrides.
    pub async fn connect_with_options(
        &self,
        instance: &str,
        options: &DialOptions,
    ) -> Result<CloudSqlStream> {
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(Error::Closed);
        }

        let parsed = self.resolve_target(instance).await?;
        let auth_type = options.auth_type.unwrap_or(self.inner.default_auth_type);
        let ip_types = options
            .ip_types
            .as_deref()
            .unwrap_or(&self.inner.default_ip_types);
        let timeout = options
            .dial_timeout
            .unwrap_or(self.inner.default_dial_timeout);

        let meta = self.inner.cache.get(&parsed, auth_type).await?;

        match self.dial_with_meta(&meta, ip_types, timeout).await {
            Ok(stream) => Ok(stream),
            Err(first_err @ Error::TlsHandshake(_)) => {
                // If TLS handshake failed (e.g. instance rotated Server CA or failover changed cert),
                // force-refresh once and retry cleanly.
                warn!(
                    instance = %parsed,
                    error = %first_err,
                    "mTLS handshake failed; forcing certificate refresh and retrying once"
                );
                let fresh_meta = self.inner.cache.force_refresh(&parsed, auth_type).await?;
                self.dial_with_meta(&fresh_meta, ip_types, timeout).await
            }
            Err(err) => Err(err),
        }
    }

    /// Spawn an in-process ephemeral loopback TCP proxy (`127.0.0.1:0`) that tunnels every
    /// accepted connection over mTLS 1.3 to `instance`.
    ///
    /// Useful for integrating drivers that require a host/port (such as `sqlx`, `diesel`,
    /// `sea-orm`, or `mysql_async`) without running a separate `cloud-sql-proxy` sidecar.
    pub async fn local_proxy(&self, instance: &str) -> Result<LocalProxy> {
        self.local_proxy_with_options(instance, DialOptions::default())
            .await
    }

    /// Spawn an in-process ephemeral loopback TCP proxy with custom per-dial options.
    pub async fn local_proxy_with_options(
        &self,
        instance: &str,
        options: DialOptions,
    ) -> Result<LocalProxy> {
        self.local_proxy_on_port(instance, options, 0).await
    }

    /// Spawn an in-process loopback TCP proxy bound to `127.0.0.1:<port>` (`0` selects a free
    /// ephemeral port).
    pub async fn local_proxy_on_port(
        &self,
        instance: &str,
        options: DialOptions,
        port: u16,
    ) -> Result<LocalProxy> {
        let parsed = self.resolve_target(instance).await?;
        LocalProxy::bind_tcp_on_port(self.clone(), parsed, options, port).await
    }

    /// Gracefully shut down all background certificate refresh tasks.
    pub async fn close(&self) {
        self.inner.closed.store(true, Ordering::Release);
        self.inner.cache.close().await;
    }

    async fn dial_with_meta(
        &self,
        meta: &InstanceMetadata,
        ip_types: &[IpType],
        timeout: Duration,
    ) -> Result<CloudSqlStream> {
        let (selected_ip_type, endpoint) = meta.resolve_endpoint(ip_types)?;
        let port = self.inner.server_port;

        debug!(
            instance = %meta.instance,
            ip_type = %selected_ip_type,
            endpoint = %endpoint,
            port = port,
            "dialing Cloud SQL mTLS endpoint"
        );

        let fut = async {
            let tcp = TcpStream::connect((endpoint.as_str(), port)).await?;
            let _ = tcp.set_nodelay(true);

            if let Some(ka_interval) = self.inner.keepalive {
                let sock_ref = SockRef::from(&tcp);
                let ka = TcpKeepalive::new()
                    .with_time(ka_interval)
                    .with_interval(ka_interval);
                if let Err(e) = sock_ref.set_tcp_keepalive(&ka) {
                    debug!(error = %e, "failed to configure TCP keepalive; continuing");
                }
            }

            let peer_addr = tcp.peer_addr().ok();
            let server_name = choose_server_name(&endpoint, meta);
            let connector = TlsConnector::from(Arc::clone(&meta.tls_config));
            let tls_stream = connector
                .connect(server_name, tcp)
                .await
                .map_err(Error::TlsHandshake)?;

            Ok(CloudSqlStream {
                inner: tls_stream,
                instance: meta.instance.clone(),
                ip_type: selected_ip_type,
                peer_addr,
            })
        };

        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| Error::DialTimeout {
                instance: meta.instance.to_string(),
                timeout,
            })?
    }
}

fn choose_server_name(endpoint: &str, meta: &InstanceMetadata) -> ServerName<'static> {
    // Prefer a verified DNS name when present (useful for SNI on PSC/CAS endpoints).
    if let Some(dns) = meta.dns_names.first() {
        if let Ok(sn) = ServerName::try_from(dns.clone()) {
            return sn;
        }
    }
    // Otherwise use the IP address directly if endpoint is an IP literal.
    if let Ok(ip) = endpoint.parse::<IpAddr>() {
        return ServerName::IpAddress(ip.into());
    }
    // Fallback to endpoint hostname or placeholder (CloudSqlServerCertVerifier enforces
    // the exact instance identity regardless of SNI string).
    ServerName::try_from(endpoint.to_string())
        .unwrap_or_else(|_| ServerName::try_from("cloudsql.invalid".to_string()).unwrap())
}

/// Fluent builder for constructing a [`Dialer`].
#[derive(Debug)]
pub struct DialerBuilder {
    ip_types: Vec<IpType>,
    auth_type: AuthType,
    refresh_strategy: RefreshStrategy,
    token_provider: Option<Arc<dyn TokenProvider>>,
    impersonate_service_account: Option<String>,
    iam_credentials_base_url: Option<String>,
    dns_resolver: Option<Arc<dyn DnsTxtResolver>>,
    admin_api_base_url: String,
    dial_timeout: Duration,
    keepalive: Option<Duration>,
    refresh_buffer: Duration,
    server_port: u16,
    user_agent_suffix: Option<String>,
    rsa_key_bits: usize,
}

impl Default for DialerBuilder {
    fn default() -> Self {
        Self {
            ip_types: vec![IpType::Public],
            auth_type: AuthType::Password,
            refresh_strategy: RefreshStrategy::Background,
            token_provider: None,
            impersonate_service_account: None,
            iam_credentials_base_url: None,
            dns_resolver: None,
            admin_api_base_url: DEFAULT_ADMIN_API_BASE_URL.to_string(),
            dial_timeout: DEFAULT_DIAL_TIMEOUT,
            keepalive: Some(DEFAULT_KEEPALIVE),
            refresh_buffer: DEFAULT_REFRESH_BUFFER,
            server_port: CLOUD_SQL_SERVER_PORT,
            user_agent_suffix: None,
            rsa_key_bits: crate::crypto::DEFAULT_RSA_KEY_BITS,
        }
    }
}

impl DialerBuilder {
    /// Configure opinionated Cloud Run / serverless defaults:
    /// - [`RefreshStrategy::Lazy`] (no background CPU polling under throttling)
    /// - [`AuthType::Iam`]
    /// - `[IpType::Private, IpType::Public]` preference order
    /// - 15-second dial timeout
    pub fn cloud_run_preset(mut self) -> Self {
        self.refresh_strategy = RefreshStrategy::Lazy;
        self.auth_type = AuthType::Iam;
        self.ip_types = vec![IpType::Private, IpType::Public];
        self.dial_timeout = Duration::from_secs(15);
        self
    }

    /// Enable or disable automatic IAM database authentication (`sqlservice.login`).
    pub fn with_iam_auth(mut self, enabled: bool) -> Self {
        self.auth_type = if enabled {
            AuthType::Iam
        } else {
            AuthType::Password
        };
        self
    }

    /// Explicitly set the default authentication mode (`Password` or `Iam`).
    pub fn with_auth_type(mut self, auth_type: AuthType) -> Self {
        self.auth_type = auth_type;
        self
    }

    /// Select the default network IP type (`Public`, `Private`, or `Psc`).
    pub fn with_ip_type(mut self, ip_type: IpType) -> Self {
        self.ip_types = vec![ip_type];
        self
    }

    /// Provide an ordered IP type fallback list (e.g., `vec![IpType::Private, IpType::Public]`).
    pub fn with_ip_types(mut self, ip_types: Vec<IpType>) -> Self {
        if !ip_types.is_empty() {
            self.ip_types = ip_types;
        }
        self
    }

    /// Choose [`RefreshStrategy::Background`] (GKE/VMs) or [`RefreshStrategy::Lazy`] (Cloud Run/serverless).
    pub fn with_refresh_strategy(mut self, strategy: RefreshStrategy) -> Self {
        self.refresh_strategy = strategy;
        self
    }

    /// Provide a custom [`TokenProvider`] instead of default GCP Application Default Credentials.
    pub fn with_token_provider(mut self, provider: Arc<dyn TokenProvider>) -> Self {
        self.token_provider = Some(provider);
        self
    }

    /// Impersonate a target GCP service account (e.g., `agent-ro@my-proj.iam.gserviceaccount.com`)
    /// using the IAM Credentials API (`generateAccessToken`), eliminating static JSON key files.
    pub fn with_impersonate_service_account(mut self, service_account: impl Into<String>) -> Self {
        self.impersonate_service_account = Some(service_account.into());
        self
    }

    /// Override the IAM Credentials API base URL used by service account impersonation.
    pub fn with_iam_credentials_base_url(mut self, url: impl Into<String>) -> Self {
        self.iam_credentials_base_url = Some(url.into());
        self
    }

    /// Supply a custom [`DnsTxtResolver`] for resolving custom domain names (e.g., DR write
    /// endpoints like `primary.db.internal` → `project:region:instance`).
    pub fn with_dns_resolver(mut self, resolver: Arc<dyn DnsTxtResolver>) -> Self {
        self.dns_resolver = Some(resolver);
        self
    }

    /// Override the Cloud SQL Admin API base URL (e.g., Private Google Access / universe domain / mock server).
    pub fn with_admin_api_base_url(mut self, url: impl Into<String>) -> Self {
        self.admin_api_base_url = url.into();
        self
    }

    /// Set the default TCP + mTLS dial timeout (default: 30 seconds).
    pub fn with_dial_timeout(mut self, timeout: Duration) -> Self {
        self.dial_timeout = timeout;
        self
    }

    /// Configure TCP keepalive interval (default: 30 seconds; pass `None` to disable).
    pub fn with_keepalive(mut self, interval: Option<Duration>) -> Self {
        self.keepalive = interval;
        self
    }

    /// Configure how early before certificate/token expiry a refresh is triggered (default: 4 minutes).
    pub fn with_refresh_buffer(mut self, buffer: Duration) -> Self {
        self.refresh_buffer = buffer;
        self
    }

    /// Override the Cloud SQL server-side proxy port (default: `3307`). Primarily used for testing.
    pub fn with_server_port(mut self, port: u16) -> Self {
        self.server_port = port;
        self
    }

    /// Append a custom product/driver identifier to the HTTP `User-Agent` header.
    pub fn with_user_agent_suffix(mut self, suffix: impl Into<String>) -> Self {
        self.user_agent_suffix = Some(suffix.into());
        self
    }

    /// Build the [`Dialer`], generating the per-process in-memory 2048-bit RSA keypair and
    /// initializing Google Cloud credentials (if no custom [`TokenProvider`] was provided).
    pub async fn build(self) -> Result<Dialer> {
        let mut token_provider: Arc<dyn TokenProvider> = match self.token_provider {
            Some(provider) => provider,
            None => {
                #[cfg(feature = "gcp-adc")]
                {
                    Arc::new(GcpAdcTokenProvider::from_adc().await?)
                }
                #[cfg(not(feature = "gcp-adc"))]
                {
                    return Err(Error::Authentication(
                        "no TokenProvider supplied and the 'gcp-adc' feature is disabled"
                            .to_string(),
                    ));
                }
            }
        };

        if let Some(target_sa) = self.impersonate_service_account {
            let mut imp = ImpersonatedTokenProvider::new(token_provider, target_sa)?;
            if let Some(base_url) = self.iam_credentials_base_url {
                imp = imp.with_base_url(base_url);
            }
            token_provider = Arc::new(imp);
        }

        #[cfg(feature = "dns-resolution")]
        let dns_resolver: Option<Arc<dyn DnsTxtResolver>> = self.dns_resolver.or_else(|| {
            SystemDnsTxtResolver::new()
                .ok()
                .map(|r| Arc::new(r) as Arc<dyn DnsTxtResolver>)
        });
        #[cfg(not(feature = "dns-resolution"))]
        let dns_resolver: Option<Arc<dyn DnsTxtResolver>> = self.dns_resolver;

        let key_pair = Arc::new(ClientKeyPair::generate_bits(self.rsa_key_bits).await?);

        let admin_api = AdminApiClient::new(
            self.admin_api_base_url,
            token_provider,
            self.user_agent_suffix.as_deref(),
        )?;

        let cache = InstanceCache::new(
            admin_api.clone(),
            key_pair,
            self.refresh_strategy,
            self.refresh_buffer,
        );

        Ok(Dialer {
            inner: Arc::new(DialerInner {
                admin_api,
                cache,
                dns_resolver,
                default_ip_types: self.ip_types,
                default_auth_type: self.auth_type,
                default_dial_timeout: self.dial_timeout,
                keepalive: self.keepalive,
                server_port: self.server_port,
                closed: AtomicBool::new(false),
            }),
        })
    }
}
