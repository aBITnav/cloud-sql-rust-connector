# `cloudsql-dialer`

Async Rust dialer for Google Cloud SQL: ephemeral mTLS client certificates from the Cloud SQL Admin API, automatic IAM database authentication, Public / Private / PSC IP selection, server identity verification (CN or CAS DNS SANs), lazy or background refresh, service account impersonation, a loopback proxy, and `diagnose()` connectivity checks.

Optional features: `dns-resolution`, `replica-router`, `alloydb` (experimental), `admin-ops`.

> Pre-release: not yet validated against a live Cloud SQL instance.

See the [workspace README](../../README.md) for examples.
