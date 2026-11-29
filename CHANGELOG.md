# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-11-29

First public release.

### Added

- **Collection**: read-only RBAC manifest for monitored clusters; cluster registration with
  encrypted ServiceAccount tokens (AES-256-GCM, key rotation); a collector that lists
  `VulnerabilityReport` and `ClusterVulnerabilityReport` resources page by page and stores a
  consistent snapshot per cluster, with retries, locking, and connection tests.
- **Dashboard**: fleet overview, cluster and namespace drill-down, findings, vulnerabilities,
  and images, with filters in the URL, CVE and package search, 7/30/90-day trends, package
  ecosystems and versions, image OS and end-of-life flag, and CSV export.
- **Sign-in**: local accounts (Argon2id, lockout, forced password change), optional OpenID
  Connect single sign-on (backend-for-frontend, back-channel logout), server-side sessions,
  and a CLI to create and reset admins.
- **Permissions**: groups with whole-cluster and namespace grants, enforced on every query,
  total, trend, and export; user access view; audit log of sign-ins, changes, and exports.
- **Branding**: product name, tagline, sign-in message, accent color, default theme, logos,
  and favicon, editable by platform admins.
- **Operations**: Helm chart with a migration hook, Ingress, PDB, HPA, deny-by-default
  NetworkPolicies, optional ServiceMonitor and PrometheusRule; Prometheus metrics on the api
  and collector; health probes; hardened non-root container images.
- **Quality**: unit, integration (Testcontainers), end-to-end (Playwright), Helm, kind, and
  load tests; route inventory test for authentication, authorization, and CSRF.

[Unreleased]: https://github.com/devaiops-labs/vulnfleet/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/devaiops-labs/vulnfleet/releases/tag/v0.1.0
