use std::fmt;
use std::str::FromStr;

use crate::error::{Error, Result};

/// Parsed Google Cloud SQL instance connection name (`project:region:instance`).
///
/// Correctly handles both standard projects (`my-project:us-central1:prod-pg`)
/// and domain-scoped projects (`example.com:my-project:us-central1:prod-pg`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct InstanceConnectionName {
    project: String,
    region: String,
    name: String,
}

impl InstanceConnectionName {
    /// Parse a Cloud SQL instance connection name string.
    ///
    /// # Examples
    /// ```
    /// use cloudsql_dialer::InstanceConnectionName;
    ///
    /// let standard = InstanceConnectionName::parse("my-proj:us-central1:prod-pg").unwrap();
    /// assert_eq!(standard.project(), "my-proj");
    /// assert_eq!(standard.region(), "us-central1");
    /// assert_eq!(standard.name(), "prod-pg");
    /// assert_eq!(standard.common_name(), "my-proj:prod-pg");
    ///
    /// let domain_scoped = InstanceConnectionName::parse("example.com:my-proj:us-east1:db1").unwrap();
    /// assert_eq!(domain_scoped.project(), "example.com:my-proj");
    /// assert_eq!(domain_scoped.region(), "us-east1");
    /// assert_eq!(domain_scoped.name(), "db1");
    /// assert_eq!(domain_scoped.common_name(), "example.com:my-proj:db1");
    /// ```
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
            return Err(Error::InvalidInstanceName(raw.to_string()));
        }

        // Split from the right so domain-scoped projects like "example.com:my-proj:region:inst"
        // preserve "example.com:my-proj" as the project identifier.
        let mut parts = trimmed.rsplitn(3, ':');
        let name = parts
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::InvalidInstanceName(raw.to_string()))?;
        let region = parts
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::InvalidInstanceName(raw.to_string()))?;
        let project = parts
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::InvalidInstanceName(raw.to_string()))?;

        // A project can contain at most one ':' (for domain-scoped projects like domain.com:proj).
        if project.matches(':').count() > 1 || project.starts_with(':') || project.ends_with(':') {
            return Err(Error::InvalidInstanceName(raw.to_string()));
        }

        Ok(Self {
            project: project.to_string(),
            region: region.to_string(),
            name: name.to_string(),
        })
    }

    /// Construct from explicit `(project, region, name)` components.
    pub fn new(
        project: impl Into<String>,
        region: impl Into<String>,
        name: impl Into<String>,
    ) -> Result<Self> {
        let combined = format!("{}:{}:{}", project.into(), region.into(), name.into());
        Self::parse(&combined)
    }

    /// Google Cloud project ID (including domain prefix if domain-scoped).
    pub fn project(&self) -> &str {
        &self.project
    }

    /// Google Cloud region (e.g., `us-central1`).
    pub fn region(&self) -> &str {
        &self.region
    }

    /// Cloud SQL instance name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Full canonical instance connection name (`project:region:instance`).
    pub fn connection_name(&self) -> String {
        format!("{}:{}:{}", self.project, self.region, self.name)
    }

    /// Expected X.509 Subject Common Name (`project:instance`) used by Cloud SQL's
    /// `GOOGLE_MANAGED_INTERNAL_CA` server certificates.
    pub fn common_name(&self) -> String {
        format!("{}:{}", self.project, self.name)
    }
}

impl FromStr for InstanceConnectionName {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl TryFrom<&str> for InstanceConnectionName {
    type Error = Error;

    fn try_from(value: &str) -> Result<Self> {
        Self::parse(value)
    }
}

impl TryFrom<String> for InstanceConnectionName {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        Self::parse(&value)
    }
}

impl fmt::Display for InstanceConnectionName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}", self.project, self.region, self.name)
    }
}

/// Format an IAM principal (user email or service account email) into the database username
/// expected by **Cloud SQL for PostgreSQL** IAM authentication.
///
/// - Service accounts (`sa@my-proj.iam.gserviceaccount.com`) have the `.gserviceaccount.com`
///   suffix stripped (`sa@my-proj.iam`).
/// - User emails (`alice@example.com`) and already-formatted SA usernames (`sa@my-proj.iam`)
///   are returned unchanged.
///
/// # Examples
/// ```
/// use cloudsql_dialer::format_postgres_iam_user;
///
/// assert_eq!(
///     format_postgres_iam_user("app-sa@my-proj.iam.gserviceaccount.com"),
///     "app-sa@my-proj.iam"
/// );
/// assert_eq!(
///     format_postgres_iam_user("alice@example.com"),
///     "alice@example.com"
/// );
/// ```
pub fn format_postgres_iam_user(principal: &str) -> String {
    let trimmed = principal.trim();
    if let Some(stripped) = trimmed.strip_suffix(".gserviceaccount.com") {
        stripped.to_string()
    } else {
        trimmed.to_string()
    }
}

/// Format an IAM principal (user email or service account email) into the database username
/// expected by **Cloud SQL for MySQL** IAM authentication.
///
/// Cloud SQL for MySQL strips `@domain` from both user emails and service accounts.
///
/// # Examples
/// ```
/// use cloudsql_dialer::format_mysql_iam_user;
///
/// assert_eq!(
///     format_mysql_iam_user("app-sa@my-proj.iam.gserviceaccount.com"),
///     "app-sa"
/// );
/// assert_eq!(format_mysql_iam_user("alice@example.com"), "alice");
/// ```
pub fn format_mysql_iam_user(principal: &str) -> String {
    let trimmed = principal.trim();
    match trimmed.split_once('@') {
        Some((local, _)) => local.to_string(),
        None => trimmed.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_and_domain_scoped_names() {
        let std_name = InstanceConnectionName::parse("my-proj:us-central1:prod-db").unwrap();
        assert_eq!(std_name.project(), "my-proj");
        assert_eq!(std_name.region(), "us-central1");
        assert_eq!(std_name.name(), "prod-db");
        assert_eq!(std_name.common_name(), "my-proj:prod-db");
        assert_eq!(std_name.to_string(), "my-proj:us-central1:prod-db");

        let domain =
            InstanceConnectionName::parse("example.com:my-proj:europe-west1:analytics").unwrap();
        assert_eq!(domain.project(), "example.com:my-proj");
        assert_eq!(domain.region(), "europe-west1");
        assert_eq!(domain.name(), "analytics");
        assert_eq!(domain.common_name(), "example.com:my-proj:analytics");
    }

    #[test]
    fn rejects_malformed_names() {
        for bad in [
            "",
            "only-one",
            "two:parts",
            ":us-central1:inst",
            "proj::inst",
            "proj:us-central1:",
            "a:b:c:d:e",
            "proj:us-central1:inst with space",
        ] {
            assert!(
                InstanceConnectionName::parse(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn formats_iam_usernames() {
        assert_eq!(
            format_postgres_iam_user("svc@proj-123.iam.gserviceaccount.com"),
            "svc@proj-123.iam"
        );
        assert_eq!(
            format_postgres_iam_user("svc@proj-123.iam"),
            "svc@proj-123.iam"
        );
        assert_eq!(format_postgres_iam_user("dev@google.com"), "dev@google.com");

        assert_eq!(
            format_mysql_iam_user("svc@proj-123.iam.gserviceaccount.com"),
            "svc"
        );
        assert_eq!(format_mysql_iam_user("dev@google.com"), "dev");
        assert_eq!(format_mysql_iam_user("plainuser"), "plainuser");
    }
}
