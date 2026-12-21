# Security Policy

## Security model

1. **In-memory key material:** 2048-bit RSA private keys are generated in memory and never written to disk.
2. **Mutual TLS with server verification:** every connection verifies the server certificate chain against the instance's `serverCaCert` from the Cloud SQL Admin API, and checks identity: `CN == "{project}:{instance}"` for `GOOGLE_MANAGED_INTERNAL_CA`, or normalized DNS SANs for CAS-backed CAs. Verification is never bypassed.
3. **Least-privilege credentials:** prefer Workload Identity / ADC or service account impersonation (`ImpersonatedTokenProvider`) over JSON key files.
4. **Loopback bridges:** the `sqlx` / SeaORM adapters bind an in-process proxy on `127.0.0.1` only; the inner driver uses `sslmode=disable` because the outer mTLS tunnel already encrypts and authenticates the stream.

> This project is pre-release and has not been independently audited or validated against live Cloud SQL. See the README warning.

## Supported versions

| Version | Supported |
| :--- | :---: |
| `0.4.x` (unreleased) | ✅ |
| `< 0.4.0` | ❌ |

## Reporting a vulnerability

Please **do not** open public GitHub issues for vulnerabilities. Report them privately via GitHub Security Advisories: `https://github.com/aBITnav/cloud-sql-rust-connector/security/advisories/new`.
