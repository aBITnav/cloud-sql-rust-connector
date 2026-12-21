//! Read-replica routing and primary write-instance isolation for AI agents and read-heavy
//! workloads.
//!
//! [`ReplicaRouter`] distributes read-only traffic round-robin across configured or auto-discovered
//! Cloud SQL read replicas, automatically failing over across replicas on dial errors, and
//! optionally enforces fail-closed replica isolation (`require_replica = true`) so analytical or
//! AI agent queries never touch the primary OLTP write instance.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use tokio::sync::RwLock;
use tracing::{debug, info, warn};

use crate::config::DialOptions;
use crate::dialer::{CloudSqlStream, Dialer};
use crate::error::{Error, Result};

/// Read-replica router with round-robin balancing, failover, Admin API replica discovery,
/// and optional fail-closed primary isolation.
#[derive(Clone, Debug)]
pub struct ReplicaRouter {
    dialer: Dialer,
    primary: String,
    replicas: Arc<RwLock<Vec<String>>>,
    require_replica: bool,
    cursor: Arc<AtomicUsize>,
}

impl ReplicaRouter {
    /// Create a router anchored to `primary` (`project:region:instance` or DNS TXT alias).
    pub fn new(dialer: Dialer, primary: impl Into<String>) -> Self {
        Self {
            dialer,
            primary: primary.into(),
            replicas: Arc::new(RwLock::new(Vec::new())),
            require_replica: false,
            cursor: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Supply an explicit list of read-replica connection names.
    pub fn with_replicas(self, replicas: Vec<String>) -> Self {
        Self {
            replicas: Arc::new(RwLock::new(replicas)),
            ..self
        }
    }

    /// When `true`, [`ReplicaRouter::dial_read_only`] and [`ReplicaRouter::select_read_target`]
    /// fail closed with [`Error::NoReplicaAvailable`] instead of falling back to the write primary
    /// when no replicas are configured or reachable.
    pub fn with_require_replica(mut self, require: bool) -> Self {
        self.require_replica = require;
        self
    }

    /// Discover attached read replicas from the Cloud SQL Admin API (`instances.get`) for `primary`
    /// and replace the active replica list.
    pub async fn discover_replicas(&self) -> Result<Vec<String>> {
        let primary_parsed = self.dialer.resolve_target(&self.primary).await?;
        let resource = self
            .dialer
            .admin_api()
            .get_instance(&primary_parsed)
            .await?;

        let mut discovered = Vec::new();
        for rep_name in resource.replica_names {
            if rep_name.contains(':') {
                discovered.push(rep_name);
            } else {
                // Replicas in the same project/region can be listed by bare name; query or construct
                // connection name safely using the primary's project and region.
                discovered.push(format!(
                    "{}:{}:{}",
                    primary_parsed.project(),
                    primary_parsed.region(),
                    rep_name
                ));
            }
        }

        info!(
            primary = %self.primary,
            count = discovered.len(),
            "discovered Cloud SQL read replicas"
        );
        *self.replicas.write().await = discovered.clone();
        Ok(discovered)
    }

    /// Return the configured primary target.
    pub fn primary(&self) -> &str {
        &self.primary
    }

    /// Return a snapshot of currently configured/discovered replicas.
    pub async fn replicas(&self) -> Vec<String> {
        self.replicas.read().await.clone()
    }

    /// Select the next read-only target instance via round-robin.
    /// Respects `require_replica` fail-closed semantics.
    pub async fn select_read_target(&self) -> Result<String> {
        let replicas = self.replicas.read().await;
        if replicas.is_empty() {
            if self.require_replica {
                return Err(Error::NoReplicaAvailable {
                    primary: self.primary.clone(),
                    attempted: vec![],
                });
            }
            return Ok(self.primary.clone());
        }

        let idx = self.cursor.fetch_add(1, Ordering::Relaxed) % replicas.len();
        Ok(replicas[idx].clone())
    }

    /// Dial the primary write instance directly.
    pub async fn dial_primary(&self) -> Result<CloudSqlStream> {
        self.dialer.connect(&self.primary).await
    }

    /// Dial the primary write instance with custom per-dial options.
    pub async fn dial_primary_with_options(&self, options: &DialOptions) -> Result<CloudSqlStream> {
        self.dialer
            .connect_with_options(&self.primary, options)
            .await
    }

    /// Dial a healthy read replica via round-robin with automatic failover across all replicas.
    ///
    /// If all replicas fail (or none are configured):
    /// - When `require_replica == true`: returns [`Error::NoReplicaAvailable`] (fail-closed).
    /// - When `require_replica == false`: falls back to dialing the primary instance.
    pub async fn dial_read_only(&self) -> Result<CloudSqlStream> {
        self.dial_read_only_with_options(&DialOptions::default())
            .await
    }

    /// Dial a healthy read replica with custom per-dial options.
    pub async fn dial_read_only_with_options(
        &self,
        options: &DialOptions,
    ) -> Result<CloudSqlStream> {
        let replicas = self.replicas.read().await.clone();
        if replicas.is_empty() {
            if self.require_replica {
                return Err(Error::NoReplicaAvailable {
                    primary: self.primary.clone(),
                    attempted: vec![],
                });
            }
            return self
                .dialer
                .connect_with_options(&self.primary, options)
                .await;
        }

        let start = self.cursor.fetch_add(1, Ordering::Relaxed) % replicas.len();
        let mut attempted = Vec::with_capacity(replicas.len());

        for offset in 0..replicas.len() {
            let target = &replicas[(start + offset) % replicas.len()];
            attempted.push(target.clone());
            match self.dialer.connect_with_options(target, options).await {
                Ok(stream) => {
                    debug!(replica = %target, "routed read-only connection to Cloud SQL replica");
                    return Ok(stream);
                }
                Err(err) => {
                    warn!(
                        replica = %target,
                        error = %err,
                        "read replica dial failed; trying next replica"
                    );
                }
            }
        }

        if self.require_replica {
            return Err(Error::NoReplicaAvailable {
                primary: self.primary.clone(),
                attempted,
            });
        }

        warn!(
            primary = %self.primary,
            attempted = ?attempted,
            "all read replicas failed; falling back to primary instance"
        );
        self.dialer
            .connect_with_options(&self.primary, options)
            .await
    }
}
