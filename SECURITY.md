# Security policy

Vulnfleet handles credentials for Kubernetes clusters and vulnerability data, so we take
security reports seriously.

## Supported versions

| Version                 | Supported          |
| ----------------------- | ------------------ |
| Latest release (0.10.x) | Yes                |
| Older releases          | No; please upgrade |

## Reporting a vulnerability

**Please do not report security vulnerabilities through public issues, discussions, or pull
requests.**

Report them privately through GitHub:
[**Report a vulnerability**](https://github.com/devaiops-labs/vulnfleet/security/advisories/new)
(repository **Security** tab > **Advisories** > **Report a vulnerability**).

If you cannot use GitHub, write to [devaiopslabs@gmail.com](mailto:devaiopslabs@gmail.com) with "Vulnfleet security" in the
subject. Do not include tokens, passwords, or other secrets.

Please include:

- the affected version or commit, and how Vulnfleet is deployed (Helm, Docker Compose, ...);
- the type of issue and its impact (for example authorization bypass, token disclosure, XSS);
- step-by-step instructions to reproduce, with a proof of concept if possible;
- any suggested fix or mitigation.

## What to expect

- We acknowledge your report within **3 business days**.
- We send a first assessment within **10 business days**.
- We keep you informed while we work on a fix, and agree on a disclosure date with you.
  We aim to release fixes for critical issues within 30 days.
- We credit you in the advisory unless you prefer to stay anonymous.

## Scope

In scope: the code in this repository (api, collector, web, Helm chart, RBAC manifests, and
Dockerfiles).

Out of scope:

- vulnerabilities in the Trivy Operator itself (report them to the
  [Trivy Operator project](https://github.com/aquasecurity/trivy-operator/security));
- findings that only affect the development setup (`docker-compose.yml`, `deploy/keycloak`,
  `.env.example`), whose credentials are documented as development-only;
- reports produced only by automated scanners without a demonstrated impact.

## Security design

See the [Security section of the README](README.md#security), the architecture decision
records in [`docs/adr`](docs/adr), and the
[security and load test report](docs/security/security-and-load-tests.md).
