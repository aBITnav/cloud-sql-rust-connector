use std::fmt;
use std::time::Duration;

/// Default TCP port used by the Cloud SQL server-side proxy for mTLS connections.
pub const CLOUD_SQL_SERVER_PORT: u16 = 3307;

/// Default Google Cloud SQL Admin API base URL.
pub const DEFAULT_ADMIN_API_BASE_URL: &str = "https://sqladmin.googleapis.com";

/// OAuth2 scope required to call Cloud SQL Admin API (`connectSettings`, `generateEphemeralCert`).
pub const SQL_ADMIN_SCOPE: &str = "https://www.googleapis.com/auth/sqlservice.admin";

/// OAuth2 scope embedded in ephemeral certificates when IAM database authentication is enabled.
pub const SQL_LOGIN_SCOPE: &str = "https://www.googleapis.com/auth/sqlservice.login";

/// Default refresh buffer before certificate or token expiration (4 minutes, matching official connectors).
pub const DEFAULT_REFRESH_BUFFER: Duration = Duration::from_secs(4 * 60);

/// Default TCP + mTLS dial timeout.
pub const DEFAULT_DIAL_TIMEOUT: Duration = Duration::from_secs(30);

/// Default TCP keepalive interval.
pub const DEFAULT_KEEPALIVE: Duration = Duration::from_secs(30);

/// Network endpoint type used to reach a Cloud SQL instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpType {
    /// Public IPv4 (`PRIMARY`) address.
    Public,
    /// VPC Private IP (`PRIVATE`) address.
    Private,
    /// Private Service Connect (`PSC`) DNS endpoint.
    Psc,
}

impl IpType {
    /// Return the wire representation used by Cloud SQL `connectSettings` `ipAddresses[].type`.
    pub fn as_api_type(self) -> &'static str {
        match self {
            IpType::Public => "PRIMARY",
            IpType::Private => "PRIVATE",
            IpType::Psc => "PSC",
        }
    }
}

impl fmt::Display for IpType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IpType::Public => write!(f, "PUBLIC"),
            IpType::Private => write!(f, "PRIVATE"),
            IpType::Psc => write!(f, "PSC"),
        }
    }
}

/// Strategy controlling when ephemeral certificates and connection metadata are refreshed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RefreshStrategy {
    /// Proactively refreshes ephemeral certificates in a background Tokio task before expiration,
    /// using jittered exponential backoff on transient failures.
    ///
    /// Recommended for long-lived services (GKE, GCE, bare metal).
    #[default]
    Background,

    /// Refreshes ephemeral certificates strictly on demand during `connect()` when missing or
    /// within the refresh buffer of expiration. Spawns zero background polling tasks.
    ///
    /// Recommended for serverless environments with CPU throttling / scale-to-zero
    /// (Cloud Run, Cloud Functions).
    Lazy,
}

/// Database authentication mode negotiated with the Cloud SQL server-side proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum AuthType {
    /// Built-in database username/password authentication over mTLS 1.3.
    #[default]
    Password,

    /// Automatic IAM database authentication.
    ///
    /// Requests a short-lived `sqlservice.login` OAuth2 token and embeds it in the ephemeral
    /// client certificate generated via `generateEphemeralCert`.
    Iam,
}

/// Per-dial option overrides passed to [`crate::Dialer::connect_with_options`].
#[derive(Debug, Clone, Default)]
pub struct DialOptions {
    /// Override the IP type preference order for this dial.
    pub ip_types: Option<Vec<IpType>>,
    /// Override the authentication mode (`Password` vs `Iam`) for this dial.
    pub auth_type: Option<AuthType>,
    /// Override the TCP + mTLS dial timeout for this dial.
    pub dial_timeout: Option<Duration>,
}

impl DialOptions {
    /// Create empty per-dial options (inherits all settings from [`crate::Dialer`]).
    pub fn new() -> Self {
        Self::default()
    }

    /// Select a single IP type for this dial.
    pub fn with_ip_type(mut self, ip_type: IpType) -> Self {
        self.ip_types = Some(vec![ip_type]);
        self
    }

    /// Provide an ordered fallback list of IP types for this dial.
    pub fn with_ip_types(mut self, ip_types: Vec<IpType>) -> Self {
        self.ip_types = Some(ip_types);
        self
    }

    /// Enable or disable IAM authentication for this dial.
    pub fn with_iam_auth(mut self, enabled: bool) -> Self {
        self.auth_type = Some(if enabled {
            AuthType::Iam
        } else {
            AuthType::Password
        });
        self
    }

    /// Explicitly set the authentication mode for this dial.
    pub fn with_auth_type(mut self, auth_type: AuthType) -> Self {
        self.auth_type = Some(auth_type);
        self
    }

    /// Override the dial timeout for this connection attempt.
    pub fn with_dial_timeout(mut self, timeout: Duration) -> Self {
        self.dial_timeout = Some(timeout);
        self
    }
}
