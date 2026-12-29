# Security Policy

## Supported Scope
**Quesitor** is built for open-source intelligence research, media provenance verification, security literacy, and authorized defensive assessments of owned systems.

## Reporting a Vulnerability
Please do **not** open a public GitHub issue for security vulnerabilities. Report privately to the repository maintainer with:
- Affected component/endpoint
- Steps to reproduce on a local instance
- Impact and suggested remediation

## Built-In Safety Controls
- Optional hierarchical API-key RBAC (`VIEWER_API_KEY`, `ANALYST_API_KEY`, `ADMIN_API_KEY`)
- SSRF guards blocking private/loopback targets by default in defensive web and TLS audits
- Redaction of matched secrets in static config/source scans before report storage
- SHA-256 hashing of phone numbers in Authorized Discovery audit logs
- XXE and control-character sanitization in RSS XML parsing
- Localhost-first defaults (`127.0.0.1`) with zero automatic third-party image uploads
