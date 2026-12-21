//! DNS TXT custom domain resolution for Cloud SQL Advanced Disaster Recovery (DR) write
//! endpoints and private DNS aliases (e.g., `primary.db.internal` → `project:region:instance`).

use std::collections::HashMap;
use std::fmt;
use std::sync::RwLock;

use async_trait::async_trait;
use tracing::debug;

use crate::error::{Error, Result};
use crate::instance::InstanceConnectionName;

/// Asynchronous DNS TXT record resolver mapping custom domain names to Cloud SQL instance
/// connection names (`project:region:instance`).
#[async_trait]
pub trait DnsTxtResolver: Send + Sync + fmt::Debug {
    /// Look up TXT records for `domain` and return their string contents.
    async fn lookup_txt(&self, domain: &str) -> Result<Vec<String>>;
}

/// Deterministic in-memory DNS TXT resolver for testing DR switchovers and custom domain setups.
#[derive(Debug, Default)]
pub struct StaticDnsTxtResolver {
    records: RwLock<HashMap<String, Vec<String>>>,
}

impl StaticDnsTxtResolver {
    /// Create an empty static DNS TXT resolver.
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert or update the TXT records for `domain` (simulates a live DNS failover switchover!).
    pub fn set_records(&self, domain: impl Into<String>, txt_records: Vec<String>) {
        let key = normalize_domain(&domain.into());
        self.records.write().unwrap().insert(key, txt_records);
    }
}

#[async_trait]
impl DnsTxtResolver for StaticDnsTxtResolver {
    async fn lookup_txt(&self, domain: &str) -> Result<Vec<String>> {
        let key = normalize_domain(domain);
        let guard = self.records.read().unwrap();
        guard
            .get(&key)
            .cloned()
            .ok_or_else(|| Error::DnsResolution {
                domain: domain.to_string(),
                reason: "NXDOMAIN (no TXT record registered)".to_string(),
            })
    }
}

/// System DNS TXT resolver backed by `hickory-resolver` (reads `/etc/resolv.conf` / OS DNS).
#[cfg(feature = "dns-resolution")]
pub struct SystemDnsTxtResolver {
    resolver: hickory_resolver::TokioResolver,
}

#[cfg(feature = "dns-resolution")]
impl fmt::Debug for SystemDnsTxtResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemDnsTxtResolver").finish()
    }
}

#[cfg(feature = "dns-resolution")]
impl SystemDnsTxtResolver {
    /// Construct a resolver using system DNS configuration (falling back to default Google/Cloudflare DNS).
    pub fn new() -> Result<Self> {
        let resolver = hickory_resolver::TokioResolver::builder_tokio()
            .map(|b| b.build())
            .unwrap_or_else(|_| {
                hickory_resolver::TokioResolver::builder_with_config(
                    hickory_resolver::config::ResolverConfig::default(),
                    hickory_resolver::name_server::TokioConnectionProvider::default(),
                )
                .build()
            });
        Ok(Self { resolver })
    }
}

#[cfg(feature = "dns-resolution")]
#[async_trait]
impl DnsTxtResolver for SystemDnsTxtResolver {
    async fn lookup_txt(&self, domain: &str) -> Result<Vec<String>> {
        let fqdn = if domain.ends_with('.') {
            domain.to_string()
        } else {
            format!("{domain}.")
        };
        let lookup = self
            .resolver
            .txt_lookup(&fqdn)
            .await
            .map_err(|e| Error::DnsResolution {
                domain: domain.to_string(),
                reason: e.to_string(),
            })?;

        let mut results = Vec::new();
        for record in lookup.iter() {
            let joined: String = record
                .txt_data()
                .iter()
                .map(|chunk| String::from_utf8_lossy(chunk))
                .collect();
            if !joined.trim().is_empty() {
                results.push(joined.trim().to_string());
            }
        }
        Ok(results)
    }
}

/// Resolve a target string that may be EITHER a canonical `project:region:instance` connection
/// name OR a custom domain name (e.g., `primary.db.internal`) backed by a Cloud SQL DNS TXT record.
pub async fn resolve_instance_target(
    target: &str,
    resolver: Option<&dyn DnsTxtResolver>,
) -> Result<InstanceConnectionName> {
    let trimmed = target.trim();
    if let Ok(parsed) = InstanceConnectionName::parse(trimmed) {
        return Ok(parsed);
    }

    // If it looks like a DNS hostname (contains '.' and no ':'), attempt DNS TXT resolution.
    if trimmed.contains('.') && !trimmed.contains(':') {
        let Some(resolver) = resolver else {
            return Err(Error::DnsResolution {
                domain: trimmed.to_string(),
                reason: "no DNS TXT resolver configured on Dialer".to_string(),
            });
        };

        let records = resolver.lookup_txt(trimmed).await?;
        for record in &records {
            if let Ok(parsed) = InstanceConnectionName::parse(record) {
                debug!(domain = %trimmed, resolved = %parsed, "resolved Cloud SQL DNS TXT record");
                return Ok(parsed);
            }
        }

        return Err(Error::DnsResolution {
            domain: trimmed.to_string(),
            reason: format!(
                "TXT lookup returned {} record(s), none of which were a valid 'project:region:instance'",
                records.len()
            ),
        });
    }

    Err(Error::InvalidInstanceName(target.to_string()))
}

fn normalize_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn resolves_static_txt_and_handles_dr_failover_flip() {
        let dns = StaticDnsTxtResolver::new();
        dns.set_records(
            "primary.db.internal",
            vec!["my-proj:us-central1:primary-a".to_string()],
        );

        let before = resolve_instance_target("primary.db.internal", Some(&dns))
            .await
            .unwrap();
        assert_eq!(before.to_string(), "my-proj:us-central1:primary-a");

        // Simulate Advanced DR switchover updating the DNS TXT record!
        dns.set_records(
            "primary.db.internal.",
            vec!["my-proj:us-east1:primary-b".to_string()],
        );

        let after = resolve_instance_target("primary.db.internal", Some(&dns))
            .await
            .unwrap();
        assert_eq!(after.to_string(), "my-proj:us-east1:primary-b");
    }
}
