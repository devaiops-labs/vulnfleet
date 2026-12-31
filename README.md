<p align="center">
  <img src="docs/images/banner.svg" alt="Vulnfleet: Every Trivy report. One fleet-wide view." width="100%">
</p>

<p align="center">
  <a href="https://github.com/devaiops-labs/vulnfleet/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/devaiops-labs/vulnfleet/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue.svg"></a>
  <img alt="Node.js 26" src="https://img.shields.io/badge/node-26-339933?logo=node.js&logoColor=white">
  <img alt="Kubernetes 1.29+" src="https://img.shields.io/badge/kubernetes-1.29%2B-326CE5?logo=kubernetes&logoColor=white">
  <img alt="Helm chart" src="https://img.shields.io/badge/helm-chart-0F1689?logo=helm&logoColor=white">
  <a href="CONTRIBUTING.md"><img alt="PRs welcome" src="https://img.shields.io/badge/PRs-welcome-brightgreen.svg"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#installing-on-kubernetes-with-helm">Helm</a> ·
  <a href="#registering-a-cluster">Register a cluster</a> ·
  <a href="#configuration">Configuration</a> ·
  <a href="#faq">FAQ</a>
</p>

**Vulnfleet** is a self-hosted vulnerability portal for Kubernetes fleets. It reads the
reports that the [Trivy Operator](https://github.com/aquasecurity/trivy-operator) already
produces in each of your clusters (vulnerabilities, SBOMs, exposed secrets, and config audit),
consolidates them in PostgreSQL, and gives your teams one place to see them by cluster,
namespace, workload, image, and CVE, with history, filters, CSV export, and PDF reports.

It is **read-only towards your clusters**: a ServiceAccount that can only `get`, `list`, and
`watch` those report types. Vulnfleet never triggers scans and never changes anything in a
cluster. Users sign in with a local account or with single sign-on (OpenID Connect, for
example Keycloak), and each user only sees the clusters and namespaces granted to their groups.

> [!NOTE]
> Vulnfleet is an independent project. It is not affiliated with, endorsed by, or sponsored
> by Aqua Security. "Trivy" is a trademark of its owner.

<p align="center">
  <img src="docs/images/demo.gif" alt="A tour of Vulnfleet 0.10.0 with fictional data: the loading screen while single sign-on redirects, the vulnerabilities overview, findings of one namespace with Export PDF and Export CSV, the SBOM, exposed secrets, and config audit overviews, the Trivy Operator pages with a diagram of a scan and the installation guide, registering a cluster with its setup commands, a suppression limited to a cluster and a package, a new API token, and the dark theme" width="100%">
</p>

## Contents

- [Why Vulnfleet](#why-vulnfleet)
- [Features](#features)
- [Architecture](#architecture)
- [Quick start](#quick-start)
- [Installing on Kubernetes with Helm](#installing-on-kubernetes-with-helm)
- [Registering a cluster](#registering-a-cluster)
- [Users, groups, and permissions](#users-groups-and-permissions)
- [Configuration](#configuration)
- [Metrics and health checks](#metrics-and-health-checks)
- [Security](#security)
- [Development](#development)
- [Roadmap](#roadmap)
- [FAQ](#faq)
- [Contributing](#contributing)
- [License](#license)

## Why Vulnfleet

The Trivy Operator scans every workload in a cluster and stores the results as Kubernetes
resources. That works well for one cluster, but with many clusters there is no single place
to answer simple questions: _Which clusters run an image with this CVE? Which team has the
most critical findings? Are we getting better or worse?_ Giving every team `kubectl` access
to every cluster to find out is not an option either.

Vulnfleet collects those reports centrally with minimal, read-only permissions, keeps a daily
history, and shows each team only what belongs to them.

## Features

- **Vulnerabilities overview**, under the Branding tagline: totals, occurrences by severity,
  unique vulnerabilities, fixable findings, 7/30/90-day trends, most affected namespaces and images, and the freshness of
  every cluster (stale when the last successful sync is older than three intervals). A
  **Cluster** picker narrows the whole overview to one cluster; the choice stays in the URL
  (`/?clusterId=...`), so it can be bookmarked or shared.
- **Drill-down** by cluster and namespace, including cluster-scoped reports (nodes, control plane).
- **Findings**: every vulnerability occurrence with its package and ecosystem (from the
  package URL), installed and fixed versions, workload, image, and OS. Filter by cluster,
  namespace, severity, fix availability, or free text, export to CSV, or, for one namespace,
  email the vulnerability report or download it as a **PDF**.
- **Vulnerabilities**: each CVE once, with where it occurs and every affected package version.
- **Images**: OS (with end-of-life flag), digest, scanner version, last scan, and vulnerabilities.
  Each image has its own page with **Vulnerabilities**, **SBOM**, and **Exposed secrets** tabs.
- **Side menu** (0.7.0): groups that expand in place. **Overview** has one overview per
  report type (Vulnerabilities, SBOM, Exposed Secrets, Config Audit); then one group per report
  type, **Vulnerabilities** (Findings, Vulnerabilities, Images), **SBOM** (Components, Images),
  **Exposed Secrets** (Findings, Images), and **Config Audit** (Misconfigurations,
  Resources); then **System** for platform admins. The group of the current page opens by
  itself, and the arrow at the bottom collapses the menu to icons (remembered in the
  browser), next to the release of the portal; on small screens the menu is a drawer behind
  the menu button.
- **SBOM** (0.7.0): **Overview > SBOM** and the **SBOM** group of the side menu open the
  software bill of materials the Trivy Operator generates for each image. **Overview** with
  counters (images, clusters, components, licenses, license coverage), components by type,
  ecosystem, and license, the most used components, and the largest images, and **Export
  PDF** with the complete SBOM of the selected namespace; **Components**,
  one row per component, version, and image, with search ("where does this library run?"),
  filters by type, license, and vulnerabilities, a **CVE?** column that links to the findings
  of that package in that image, and CSV export; **Images**, with the CycloneDX document of
  each image to download. Each image's SBOM is stored once, by digest, however many
  workloads run it ([details](#sbom-reports)).
- **Exposed Secrets** (0.8.0): **Overview > Exposed Secrets** and the **Exposed Secrets** group
  of the side menu show the credentials and keys the Trivy Operator finds in the files of each
  image (cloud keys, tokens, private keys, passwords). **Overview** with counters (exposed
  secrets, rules, images, workloads without secrets, namespaces, clusters), the split by
  severity, categories, the most affected namespaces, the rules matched most, and the most
  affected images, and **Export PDF** with the exposed secrets of the selected namespace;
  **Findings**, one row per secret with its rule, category, file, and the matching line
  **masked**, filters by severity, category, rule, and text, counters for the filters, and CSV
  export; **Images**, the images with secrets by severity. Secret values never reach the
  portal: the collector masks them before storing anything ([details](#exposed-secrets)).
- **Config Audit** (0.9.0): **Overview > Config Audit** and the **Config Audit** group of the
  side menu show the misconfigurations the Trivy Operator finds in the Kubernetes resources
  themselves (privileged containers, missing limits, wide RBAC roles...). **Overview** with
  counters (failed checks, resources with failures, share of resources passing every check,
  namespaces, clusters), the split by severity, failed checks by resource kind, the most
  affected namespaces, the checks failed most, and the most affected resources, and **Export
  PDF** with the config audit of the selected namespace; **Misconfigurations**, one row per
  failed check with what failed and how to fix it, filters by severity, category, check,
  resource kind, and text, counters for the filters, and CSV export; **Resources**, every
  audited resource with its failed and passed checks ([details](#config-audit)).
- **Profile menu** (0.9.0): the avatar in the header opens the account menu with the name,
  email, access, sign-in method, theme (Light, Dark, or Auto), Change password, and Sign out.
- **Shareable views**: filters live in the URL.
- **Sign-in**: local accounts (Argon2id, lockout, forced password change) and optional
  Keycloak single sign-on (OpenID Connect) with back-channel logout, set up in the portal:
  button text, automatic redirect with a loading screen, and a connection test before it goes
  live.
- **Access control**: groups with grants on whole clusters or single namespaces. Totals,
  trends, and exports are always limited to the caller's scope.
- **Latest scan only**: each workload counts once, from the operator's newest report. Reports
  the operator keeps for older Deployment revisions are left out ([details](#which-reports-are-counted)).
- **Severity levels**: choose which severities count across the portal (Critical and High by
  default). Totals, lists, charts, and exports follow the setting.
- **Suppressions**: leave an accepted or not applicable CVE out of every number until an
  expiry date, with an optional reason, everywhere or (0.10.0) only in one cluster, namespace,
  image, or package. It is counted again when the date passes.
- **Namespace exclusions**: leave a whole namespace (platform components, test workloads) out
  of every number, list, chart, and export, in one cluster or in every cluster.
- **Email reports**: with an SMTP server configured in the portal, anyone can email the
  vulnerability report of a namespace they can see, filtered, in the body of the message
  (with the Branding logo, totals by severity, the most affected images and packages, and
  the 50 most severe findings) and every finding in a CSV attachment.
- **PDF reports** (0.7.0): the vulnerability report, the complete SBOM, (0.8.0) the exposed
  secrets, and (0.9.0) the config audit of a namespace, as professional documents about the project, with the Branding logo
  ([details](#pdf-reports)).
- **API tokens** (0.10.0): read-only tokens with an expiry date, for scripts, dashboards, and
  pipelines, limited to what their groups are granted ([details](#api-tokens)).
- **Trivy Operator** (0.10.0): two pages in the portal, one that explains Trivy and the Trivy
  Operator with diagrams, and an installation guide for its Helm chart with values to copy.
- **System area** for platform admins: clusters, users, groups, audit log, and settings
  (branding, severity levels, suppressions, single sign-on, email, API tokens) in one group of
  the side menu.
- **Audit log** of every sign-in, change, and export.
- **Branding**: product name, tagline, sign-in message, footer, accent color, logos, and favicon,
  changed from the UI.
- **Operations**: Prometheus metrics, health probes, a hardened Helm chart with deny-by-default
  NetworkPolicies, non-root containers with read-only root filesystems.

## Architecture

```mermaid
flowchart LR
    user([Browser]) -->|HTTPS| web

    subgraph central["Central cluster (Helm chart)"]
        web["web<br/>nginx + React SPA"] -->|/api, /health| api["api<br/>NestJS"]
        collector["collector<br/>same image as api"]
        migrate["migrate<br/>Job, pre-install/upgrade"]
    end

    api --> db[(PostgreSQL 15+)]
    collector --> db
    migrate --> db
    api -. optional OIDC .-> idp["Identity provider<br/>(e.g. Keycloak)"]

    subgraph fleet["Monitored clusters"]
        k1["Cluster A<br/>Trivy Operator CRDs"]
        k2["Cluster B<br/>Trivy Operator CRDs"]
        k3["Cluster N ..."]
    end

    collector -->|"HTTPS, read-only<br/>ServiceAccount token"| k1
    collector --> k2
    collector --> k3
```

| Component     | Role                                                                                                                                                                         |
| ------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **web**       | React single-page app served by unprivileged nginx. Proxies `/api` and `/health` to the api, so the browser talks to one origin.                                             |
| **api**       | NestJS HTTP API. Reads only from PostgreSQL and **never calls a cluster**.                                                                                                   |
| **collector** | Same image as the api, different entrypoint. The only component that talks to the clusters: lists the report CRDs page by page and writes a consistent snapshot per cluster. |
| **migrate**   | One-shot job that applies database migrations.                                                                                                                               |

Cluster tokens are encrypted at rest with AES-256-GCM (key rotation supported) and are never
returned by the API. The design decisions are recorded in [`docs/adr`](docs/adr).

**Stack:** TypeScript, Node.js 26, NestJS, Prisma 7, PostgreSQL, React, Vite, TanStack
Query and Table, Tailwind, shadcn/ui, Recharts, Vitest, Testcontainers, Playwright.

## Quick start

Try Vulnfleet locally with Docker Compose (PostgreSQL, Keycloak, api, collector, and web).

**Requirements:** Docker with Compose v2 and Node.js 26 (only to generate the local `.env`).

```bash
git clone https://github.com/devaiops-labs/vulnfleet.git
cd vulnfleet
node scripts/setup-env.ts      # creates .env with a random TOKEN_ENCRYPTION_KEYS
docker compose up --build
```

| URL                                | What                                    |
| ---------------------------------- | --------------------------------------- |
| http://localhost:8080              | Vulnfleet                               |
| http://localhost:8080/api/docs     | OpenAPI UI                              |
| http://localhost:8080/health/ready | Readiness                               |
| http://keycloak.localhost:8180     | Keycloak (admin / `vulnfleet-dev-only`) |

Then create the first platform admin. The password is read from a hidden prompt (or from
standard input when piped), never from the command line:

```bash
docker compose exec api node dist/cli.js users create --username admin --admin
```

Sign in at http://localhost:8080 with that account. To try single sign-on with the development
Keycloak, open **System > Settings > Single sign on** and enter:

| Field         | Value                                             |
| ------------- | ------------------------------------------------- |
| Issuer URL    | `http://keycloak.localhost:8180/realms/vulnfleet` |
| Client ID     | `vulnfleet`                                       |
| Client secret | `vulnfleet-dev-only-client-secret`                |

Its test users `alice` and `bob` (password `vulnfleet-dev-only`) start without any access, like
every new user: add them to a group, or make one a platform admin, in **System > Users**.

> [!WARNING]
> Every credential in `docker-compose.yml`, `.env.example`, and `deploy/keycloak` is for local
> development only. Ports are bound to `127.0.0.1`.

Local accounts work without Keycloak; single sign-on stays off until you enable it. To see data, [register a cluster](#registering-a-cluster) that runs the Trivy
Operator.

## Installing on Kubernetes with Helm

The chart in [`deploy/helm/vulnfleet`](deploy/helm/README.md) installs web, api, collector,
and the migration Job, with an optional Ingress or Gateway API HTTPRoute and optional
NetworkPolicies that deny all traffic by default. PostgreSQL 15+ is external by default; for
evaluation and small installations, `postgresql.enabled=true` runs PostgreSQL (`postgres:16`)
in the release and sets `DATABASE_URL` for you
([bundled PostgreSQL](deploy/helm/README.md#bundled-postgresql)). The chart never creates a
Secret.

From 0.5.0, every release publishes the chart as an OCI artifact to the GitHub Container
Registry, with the chart version and `appVersion` equal to the release, next to the three
images (`linux/amd64` and `linux/arm64`, scanned with Trivy, with an SBOM and BuildKit build
provenance):

```bash
helm show values oci://ghcr.io/devaiops-labs/charts/vulnfleet --version 0.10.0
docker buildx imagetools inspect ghcr.io/devaiops-labs/vulnfleet-api:0.10.0 --format '{{ json .Provenance }}'
```

1. Create the namespace and the Secret. **Back up the encryption key**: cluster tokens cannot
   be decrypted without it.

   ```bash
   kubectl create namespace vulnfleet
   kubectl -n vulnfleet create secret generic vulnfleet \
     --from-literal=DATABASE_URL='postgresql://vulnfleet:<password>@db.example.com:5432/vulnfleet?sslmode=verify-full' \
     --from-literal=TOKEN_ENCRYPTION_KEYS="v1:$(openssl rand -base64 32)"
   ```

2. Write a values file. The smallest one that works:

   ```yaml
   secrets:
     existingSecret: vulnfleet
   config:
     publicUrl: https://vulnfleet.example.com
   ingress:
     enabled: true
     className: nginx
     host: vulnfleet.example.com
     tls: { secretName: vulnfleet-tls }
   ```

   Images come from `ghcr.io/devaiops-labs` with the chart version as tag, so
   `--version` picks the matching images. To pin them by digest or use your own registry,
   set `imageRegistry` and `api.image.digest`, `web.image.digest`, and
   `migrate.image.digest` (the tags stay optional).

   With the [Gateway API](https://gateway-api.sigs.k8s.io/) instead of an Ingress, attach an
   HTTPRoute to your Gateway (the host defaults to the one of `config.publicUrl`):

   ```yaml
   httpRoute:
     enabled: true
     parentRefs:
       - { name: public, namespace: gateway-system, sectionName: https }
   ```

   NetworkPolicies are off by default. To deny all traffic except what Vulnfleet needs
   (requires a CNI that enforces them), add:

   ```yaml
   networkPolicy:
     enabled: true
     database:
       to: [{ ipBlock: { cidr: 10.20.0.5/32 } }] # your PostgreSQL
     clusterApis:
       to: [{ ipBlock: { cidr: 10.30.0.0/16 } }] # API servers of the monitored clusters
     smtp: # only with email enabled in System > Settings > Email
       to: [{ ipBlock: { cidr: 10.40.0.25/32 } }] # your SMTP server (ports 587 and 465)
   ```

3. Install (Helm 3.8 or later). The install notes print the command that creates the first
   admin:

   ```bash
   helm upgrade --install vulnfleet oci://ghcr.io/devaiops-labs/charts/vulnfleet \
     --version 0.10.0 -n vulnfleet -f my-values.yaml
   ```

   Or from a clone of this repository:

   ```bash
   helm upgrade --install vulnfleet deploy/helm/vulnfleet -n vulnfleet -f my-values.yaml
   ```

To build the images yourself, see [`deploy/helm/README.md`](deploy/helm/README.md#building-your-own-images).
Every value, single sign-on, ServiceMonitor, PrometheusRule, HPA, and PDB are documented
there.

## Registering a cluster

Each monitored cluster needs the [Trivy Operator](https://aquasecurity.github.io/trivy-operator/)
**already installed** and a read-only ServiceAccount for Vulnfleet. To install the operator,
follow **Trivy Operator > Installation** in the portal. The collector must reach the cluster's API
server over HTTPS.

> **Quickest way:** in **System > Clusters > Register cluster**, click **Show setup commands**,
> type the kube context (and a namespace, by default `trivy-system`, the one of the Trivy Operator), and copy the
> generated shell script (POSIX `sh`, so it runs with sh, bash, or zsh; paste it into a
> terminal or save it and run `sh setup.sh`). It selects the context, checks that the Trivy Operator is installed,
> applies the same objects as `vulnfleet-reader.yaml`, checks the permissions, and prints the
> API server URL, CA certificate, and token to paste into the form. It writes nothing to disk.
> The manual steps below do the same.

### 1. Apply the read-only RBAC

[`deploy/cluster-rbac/vulnfleet-reader.yaml`](deploy/cluster-rbac/vulnfleet-reader.yaml)
creates, in the `trivy-system` namespace, a ServiceAccount, a ClusterRole with `get`, `list`, and `watch` on
`vulnerabilityreports`, `clustervulnerabilityreports`, `sbomreports`, `clustersbomreports`,
`exposedsecretreports`, `configauditreports`, and `clusterconfigauditreports` only (no
Kubernetes Secrets, no Pods), its binding, and a long-lived token. Clusters registered before
0.9.0 need the manifest (or the setup commands) applied again to show their config audit (and,
before 0.8.0, exposed secrets; before 0.7.0, SBOMs); until then their vulnerabilities are
collected as before.

> **Upgrading to 0.10.0:** clusters already registered need nothing. The setup commands now
> use `trivy-system` instead of `vulnfleet-system`. Running them again on a cluster set up
> earlier moves the access to the new namespace, and the old token stops working: paste the new
> token into the cluster, or type `vulnfleet-system` in the Namespace field to keep the old one.

```bash
kubectl config current-context        # make sure this is the cluster you are onboarding
kubectl apply -f deploy/cluster-rbac/vulnfleet-reader.yaml

SA=system:serviceaccount:trivy-system:vulnfleet-reader
kubectl auth can-i list vulnerabilityreports.aquasecurity.github.io -A --as=$SA   # yes
kubectl auth can-i list sbomreports.aquasecurity.github.io -A --as=$SA            # yes
kubectl auth can-i list exposedsecretreports.aquasecurity.github.io -A --as=$SA   # yes
kubectl auth can-i list configauditreports.aquasecurity.github.io -A --as=$SA     # yes
kubectl auth can-i list secrets -A --as=$SA                                      # no
```

### 2. Collect the API URL, CA certificate, and token

<details open>
<summary><strong>Any Kubernetes cluster</strong></summary>

```bash
kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}'; echo   # API URL
kubectl -n trivy-system get secret vulnfleet-reader-token \
  -o jsonpath='{.data.ca\.crt}' | base64 -d > cluster-ca.pem                     # CA (PEM)
kubectl -n trivy-system get secret vulnfleet-reader-token \
  -o jsonpath='{.data.token}' | base64 -d > cluster-token.txt                    # token
```

</details>

<details>
<summary><strong>Amazon EKS</strong></summary>

The ServiceAccount token works on EKS as on any cluster: Vulnfleet needs no IAM credentials
and no `aws-auth` or access entry. Take the endpoint and CA from EKS:

```bash
CLUSTER=my-cluster
aws eks describe-cluster --name $CLUSTER --query 'cluster.endpoint' --output text          # API URL
aws eks describe-cluster --name $CLUSTER \
  --query 'cluster.certificateAuthority.data' --output text | base64 -d > cluster-ca.pem  # CA (PEM)
kubectl -n trivy-system get secret vulnfleet-reader-token \
  -o jsonpath='{.data.token}' | base64 -d > cluster-token.txt                             # token
```

If the endpoint is private, the collector must run in a network that can reach it (same VPC,
VPC peering, or Transit Gateway), and the cluster security group must allow HTTPS from the
collector. With the chart's NetworkPolicies on, add the endpoint's CIDR to
`networkPolicy.clusterApis.to`.

</details>

### 3. Register it in Vulnfleet

As a platform admin, open **System > Clusters**, register the cluster with the URL, the CA certificate,
and the token, then click **Test connection**. Or use the API (every state-changing request
needs the header `X-Vulnfleet-CSRF: 1`):

```bash
curl -sS -c cookies.txt -X POST https://vulnfleet.example.com/api/v1/auth/login \
  -H 'Content-Type: application/json' -H 'X-Vulnfleet-CSRF: 1' --data @login.json
curl -sS -b cookies.txt -X POST https://vulnfleet.example.com/api/v1/admin/clusters \
  -H 'Content-Type: application/json' -H 'X-Vulnfleet-CSRF: 1' --data @cluster.json
```

`cluster.json` holds `name`, `displayName`, `apiUrl`, `caCertPem`, `token`, and optionally
`syncIntervalSeconds` (default 900) and `enabled`. The token is encrypted at rest and is
write-only. **Delete the local token and CA files afterwards.** Token rotation and removal are
described in [`deploy/cluster-rbac/README.md`](deploy/cluster-rbac/README.md).

## Users, groups, and permissions

| Role                    | Sees                         | Can do                                                                             |
| ----------------------- | ---------------------------- | ---------------------------------------------------------------------------------- |
| **Platform admin**      | Every cluster and namespace  | Everything in **System**: clusters, users, groups, grants, audit log, and settings |
| **User**                | Only what their groups grant | Browse every report area; export CSV and PDF; email reports                        |
| **User without groups** | Nothing                      | Sign in                                                                            |

Administration lives in **System** (a group of the side menu, platform admins only), which
expands to Clusters, Users, Groups, Audit, and Settings (Branding, Severity levels,
Suppressions, Single sign on, Email, API tokens).

1. **Users**: admins create local users with a temporary password that must be changed at
   first sign-in. Single sign-on users appear at their first sign-in. Every new user, local
   or single sign-on, starts with no access: no cluster, no namespace, and no admin role.
2. **Groups**: create a group and add **grants** (a whole cluster, including nodes and the
   control plane, or one namespace) and **members**.
3. **System > Users > Access** shows a user's groups and their effective scope.

Access is the union of all of a user's groups and applies from the next request.

### What is counted

Three installation-wide settings, under **System > Settings**, decide what every user sees.
They apply to totals, lists, rankings, charts, searches, and CSV exports alike:

- **Severity levels**: the counted severities. Critical and High by default; Medium, Low,
  and Unknown can be added. Findings of other severities are kept, just not shown, so
  adding a level back brings them back at once.
- **Suppressions**: a vulnerability id (CVE, GHSA, ...) with a required expiry date and an
  optional description. While active, the vulnerability is left out everywhere, or only in the
  cluster, namespace, image, and package filled in under **Limit to** (all of them must match).
  An image without a tag covers every tag. After the expiry date it is counted again; expired suppressions stay listed and
  can be renewed. Every change is in the audit log.
- **Namespace exclusions** (Suppressions page, **Namespaces** tab): a namespace left out
  everywhere, in one cluster or in every cluster (including clusters registered later), with
  an optional description. Its reports keep being collected, so removing the exclusion
  brings them back at once. A user whose grants only cover excluded namespaces sees nothing.

The collector applies a change to the stored data within one tick (15 seconds by default),
without contacting the clusters; the Severity levels page shows when that is done. Trend
points of earlier days keep the counts recorded that day.

### API tokens

Read-only tokens let scripts, dashboards, and pipelines read the same data as the portal,
without a user's password.

1. In **System > Settings > API tokens** (platform admins), click **New token**.
2. Name it after what will use it, choose when it expires (at most 366 days), and what it
   reads: every cluster, or what the chosen groups are granted.
3. Copy the token. It is shown once; Vulnfleet stores only its hash.

Send it in the `Authorization` header of each request:

```bash
export VULNFLEET_URL='https://vulnfleet.example.com'
export VULNFLEET_TOKEN='vfl_...'

# Totals and the clusters the token can read, with their ids
curl -fsS -H "Authorization: Bearer $VULNFLEET_TOKEN" "$VULNFLEET_URL/api/v1/overview" |
  jq '.clusters[] | {id, name}'

# Critical vulnerabilities with a fix in one namespace, as JSON
curl -fsS -H "Authorization: Bearer $VULNFLEET_TOKEN" \
  "$VULNFLEET_URL/api/v1/findings?severity=CRITICAL&fixable=true&namespace=payments&pageSize=50"

# The same list as a CSV file
curl -fsS -H "Authorization: Bearer $VULNFLEET_TOKEN" -o findings.csv \
  "$VULNFLEET_URL/api/v1/findings/export.csv?severity=CRITICAL&fixable=true&namespace=payments"

# The PDF report of a namespace (cluster id and namespace are required)
curl -fsS -H "Authorization: Bearer $VULNFLEET_TOKEN" -o report.pdf \
  "$VULNFLEET_URL/api/v1/findings/report.pdf?clusterId=<cluster id>&namespace=payments"
```

| Data            | Endpoints under `/api/v1`                                                                                                                 |
| --------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| Vulnerabilities | `overview`, `trends`, `findings`, `vulnerabilities`, `images`, `findings/export.csv`, `findings/report.pdf`                               |
| SBOM            | `sbom/overview`, `sbom/components`, `sbom/images`, `sbom/components/export.csv`, `sbom/images/<id>/cyclonedx.json`                        |
| Exposed secrets | `secrets/overview`, `secrets/findings`, `secrets/images`, `secrets/findings/export.csv`, `secrets/report.pdf`                             |
| Config audit    | `config-audit/overview`, `config-audit/findings`, `config-audit/resources`, `config-audit/findings/export.csv`, `config-audit/report.pdf` |

Every parameter is in the OpenAPI UI (`/api/docs`, when `API_DOCS_ENABLED` is on). Lists are
paged with `page` and `pageSize`.

A token only works on `GET` requests: it cannot change anything, send email, or open the
System area. `401` means that it is wrong, expired, or deleted; `403`, that the route is not
open to tokens. Exports appear in the audit log as `token:<name>`. Keep the token in a secret
manager, and delete it in the portal to stop it from the next request on.

### Which reports are counted

The Trivy Operator writes one report per workload revision and container. After a
Deployment rollout it scans the new ReplicaSet, but the report of the previous ReplicaSet
stays until its TTL expires (`scannerReportTTL`, 24 hours by default) or the ReplicaSet is
deleted (Kubernetes keeps 10 old ReplicaSets per Deployment). Counting all of them would show
vulnerabilities that are no longer deployed, more than once.

Vulnfleet counts only the newest report (by the operator's `updateTimestamp`) of each
workload and container: ReplicaSets of the same Deployment, and Jobs of the same CronJob,
are recognized by their generated name suffix. Older reports are kept but left out. A
vulnerability listed twice in the same report, with the same package, version, and
location, counts once. Details in [ADR 0016](docs/adr/0016-latest-report-per-workload.md).

**The first admin** is a local account created with the CLI
(`node dist/cli.js users create --username admin --admin` in the api container). Every other
platform admin, local or single sign-on, is promoted explicitly in **System > Users**; signing
in through Keycloak never grants a role.

### SBOM reports

The Trivy Operator writes an `SbomReport` (CycloneDX) for each workload container, and a
`ClusterSbomReport` for node and control plane components, when SBOM generation is on (its
`sbomGenerationEnabled` setting, on by default). The collector lists them after the
vulnerability reports, in a separate stage with a smaller page (`SYNC_SBOM_PAGE_SIZE`, 10 by
default), because one SBOM can be close to 1.5 MB.

- **Stored once per image.** Components are stored by image digest (or by reference when a
  report has no digest): the same image in 50 pods is one SBOM. The CycloneDX document is
  kept gzip-compressed for the download, exactly as the operator reported it.
- **Same rules as vulnerabilities.** Access by cluster and namespace, only the newest report
  of each workload, and namespace exclusions apply to SBOMs too.
- **CVE? column.** A component is matched to the findings of the same image by package name
  and installed version (maven `group:name` and npm `@scope/name` included; an rpm epoch is
  ignored).
- **SBOM unavailable.** A cluster whose reader cannot list `sbomreports` (HTTP 403: apply the
  current RBAC) or that has no SBOM CRD (HTTP 404: SBOM generation off or an old operator)
  shows "SBOM unavailable" in the SBOM area. Any other failure keeps the SBOMs of the previous
  sync. Neither ever fails the sync of vulnerabilities.
- **Off switch.** `SBOM_ENABLED=false` (`config.sbom.enabled: false` in the Helm chart) stops
  the listing and hides the SBOM area. Stored SBOMs are kept.

Details in [ADR 0021](docs/adr/0021-sbom-reports.md).

### Exposed secrets

The Trivy Operator writes an `ExposedSecretReport` for each workload container when secret
scanning is on (its `operator.exposedSecretScannerEnabled` setting, on by default): plaintext
credentials found in the files of the image, such as cloud access keys, tokens, private keys,
and passwords. The collector lists them after the SBOM reports, in a
separate stage with `SYNC_PAGE_SIZE`.

- **Values are never stored.** Trivy masks the secret in the matching line it reports. The
  collector masks it again before anything is written: a line without Trivy's mask keeps only
  what comes before the first `=` or `:`, any remaining run of 16 or more letters and digits
  becomes `********`, and control characters are removed. Lists, CSV exports, PDFs, logs, and
  audit records only ever see the masked line.
- **Every severity is shown.** Secrets are few and always worth a look, so the counted
  severities and the CVE suppressions of the vulnerability settings do not apply to them.
- **Same rules as vulnerabilities.** Access by cluster and namespace, only the newest report
  of each workload, and namespace exclusions apply to exposed secrets too.
- **Exposed secrets unavailable.** A cluster whose reader cannot list `exposedsecretreports`
  (HTTP 403: apply the current RBAC) or that has no such CRD (HTTP 404) shows "exposed secrets
  unavailable". Any other failure keeps the reports of the previous sync. Neither ever fails
  the sync of vulnerabilities.
- **PDF, no email.** **Export PDF** on the overview needs a cluster and a namespace, like the
  SBOM PDF. Exposed secrets are not emailed: a list of leaked credentials should not travel by
  email.
- **Off switch.** `SECRETS_ENABLED=false` (`config.secrets.enabled: false` in the Helm chart)
  stops the listing and hides the Exposed Secrets area. Stored reports are kept.

Details in [ADR 0023](docs/adr/0023-exposed-secrets.md).

### Config audit

The Trivy Operator audits the Kubernetes resources of each cluster against its built-in
checks when its config audit scanner is on (its `operator.configAuditScannerEnabled` setting,
on by default), and writes a `ConfigAuditReport` per namespaced resource and a
`ClusterConfigAuditReport` per cluster-scoped resource (ClusterRoles, Nodes...).

- **Failed checks are listed, passed checks are counted.** Each failed check keeps its id,
  title, category, severity, what failed, and how to fix it.
- **Every severity is shown**, as for exposed secrets: the counted severities and CVE
  suppressions are about vulnerabilities. Only the newest report of each workload counts,
  and namespace exclusions apply.
- **Cluster-scoped resources** are visible only to people with a whole-cluster grant, and
  are never excluded with a namespace.
- **Config audit unavailable.** A cluster whose reader cannot list `configauditreports`
  (HTTP 403: apply the current RBAC) or that has no such CRD (HTTP 404) shows "config audit
  unavailable"; other errors keep the previous reports. Neither fails the sync.
- **Off switch.** `CONFIG_AUDIT_ENABLED=false` (`config.configAudit.enabled: false` in the
  Helm chart) stops the listing and hides the Config Audit area. Stored reports are kept.

Details in [ADR 0024](docs/adr/0024-config-audit-reports.md).

### Email reports

A platform admin sets up outgoing email in **System > Settings > Email**: the SMTP server
and port, the security (STARTTLS, TLS, or none for a local relay; credentials are only sent
over TLS), an optional user name and password, the sender, and optionally the domains reports
may be sent to. **Send test message** tries the values in the form before saving. The
password is encrypted with `TOKEN_ENCRYPTION_KEYS` and never shown again or returned by the
API, and TLS certificates are always verified (a private CA goes in `NODE_EXTRA_CA_CERTS`).
With the Helm chart and its NetworkPolicies on, the api needs `networkPolicy.smtp.to`.

On the **Findings** page, select a cluster **and** a namespace (both are required, to keep
reports small), set any other filter, add an optional note, and choose **Email report**. The
recipient gets the vulnerability report of the project (the namespace) in the body of the
message, with the layout of the PDF: the logo configured in **Branding** (attached inline, so
no remote image is loaded), the namespace as the title, the filters, the totals by severity
and fixable findings, findings by severity, the most affected images and packages, the note,
and a table of the 50 most severe findings with the columns **Severity**, **Vulnerability**,
**Package**, **Workload**, and **Image**. The subject is
`Vulnerability report: <namespace> (<date>)`; the cluster and the product name are not
mentioned. The message also has a plain-text version for mail clients without HTML, and every
matching finding in a CSV attachment with the same columns as the export. Reports only cover what the
sender can see, are limited in size and per person and hour (`EMAIL_REPORT_MAX_ROWS`,
`EMAIL_REPORT_MAX_BYTES`, `EMAIL_REPORTS_PER_HOUR`), and each one is in the audit log with
its recipient and filters.

### PDF reports

With a cluster and a namespace selected, **Export PDF** downloads a report about the project,
the namespace, in landscape A4:

- **Findings > Export PDF**: the vulnerability report. Cover with the facts (findings,
  unique vulnerabilities, fixable, filters), then **1. Executive summary** (totals by
  severity, findings by severity, the most affected images and packages), **2. Most severe
  findings** (the 50 most severe), and **3. About this report**. It does not need email.
- **SBOM overview > Export PDF**: the complete software bill of materials. Cover with the
  facts (images, workloads, components, licenses, CycloneDX version), then **1. Executive
  summary** (counters, license coverage, components by type and ecosystem), **2. Licenses**,
  **3. Images and workloads**, **4. Component inventory** (one section per image with every
  component, its version, package URL, licenses, and known CVEs), and **5. About this
  report**.
- **Exposed Secrets overview > Export PDF** (0.8.0): the exposed secrets of the namespace.
  Cover with the facts (exposed secrets, Critical and High, rules, images and workloads with
  secrets out of those scanned), then **1. Executive summary** (counters, secrets by severity
  and category, rules matched), **2. Images and workloads**, **3. Exposed secrets** (one
  section per image with every secret: severity, rule, file, the masked line, and workload),
  and **4. About this report**. Secret values are never printed.
- **Config Audit overview > Export PDF** (0.9.0): the config audit of the namespace. Cover
  with the facts (failed checks, Critical and High, resources with failures out of those
  audited), then **1. Executive summary**, **2. Resources**, **3. Failed checks** (every
  failed check with what failed and its remediation), and **4. About this report**.

Each report has the logo configured in **Branding** on the cover and on every page (PNG or
JPEG; otherwise the built-in mark), bookmarks per chapter, and page numbers. The cluster and
the product name are not printed. PDFs are built by the api with the standard PDF fonts
(characters outside Latin-1 print as "?"), only cover what the person can see, and every
download is in the audit log (`report.downloaded`). Details in
[ADR 0022](docs/adr/0022-pdf-reports.md).

### Single sign-on (Keycloak)

A platform admin sets it up in **System > Settings > Single sign on**. The page lists the
provider types this version supports (today **Keycloak (OpenID Connect)**) and the addresses
to register in a confidential Keycloak client (Client authentication on, Standard flow only):

| Keycloak client setting        | Value                                              |
| ------------------------------ | -------------------------------------------------- |
| Valid redirect URI             | `<PUBLIC_URL>/api/v1/auth/oidc/callback`           |
| Valid post logout redirect URI | `<PUBLIC_URL>/login`                               |
| Backchannel logout URL         | `<PUBLIC_URL>/api/v1/auth/oidc/backchannel-logout` |

Keycloak calls the back-channel logout URL itself: if it cannot reach `PUBLIC_URL`, use the
api's internal address instead. Then enter the issuer URL (`https://<keycloak>/realms/<realm>`), the client ID, and the client
secret. **Test connection** reads the discovery document and checks the client ID and secret
without saving; enabling single sign-on runs the same test and refuses settings that fail it.
The client secret is encrypted with `TOKEN_ENCRYPTION_KEYS` and never shown again or returned
by the API. `PUBLIC_URL` must be set, a private CA goes in `NODE_EXTRA_CA_CERTS`, and with the
Helm chart and its NetworkPolicies on, the api needs `networkPolicy.oidc.to` to reach Keycloak.

On the same page:

- **Button text**: the label of the Keycloak button on the sign-in page.
- **Hide the local sign-in form and redirect to Keycloak automatically**: people who open
  Vulnfleet go straight to Keycloak. Local accounts keep working at `/login?local=1` (also
  linked from the sign-in page), so keep at least one local platform admin. After a failed
  single sign-on or a sign-out, the sign-in page waits instead of redirecting again.

If Keycloak is unreachable or misconfigured, turn single sign-on off from the api container:
`node dist/cli.js sso disable`. `LOCAL_LOGIN_ENABLED=false` turns local accounts off once
single sign-on is enabled (they keep working until then, so the first admin can set it up).

Upgrading from 0.2: the `OIDC_*` variables are imported into this page at the first start and
ignored afterwards; `BOOTSTRAP_ADMIN_SUBS` is no longer read. See the
[upgrade notes](CHANGELOG.md#030---2026-12-03).

## Configuration

Everything is configured with environment variables, validated at startup: the process
refuses to start on an invalid value and never prints secrets. The full list with defaults
and comments is in [`.env.example`](.env.example); the Helm chart maps them to values.

| Variable                                          | Default                     | Description                                                                                          |
| ------------------------------------------------- | --------------------------- | ---------------------------------------------------------------------------------------------------- |
| `DATABASE_URL`                                    |                             | PostgreSQL 15+ connection string. **Required.**                                                      |
| `TOKEN_ENCRYPTION_KEYS`                           |                             | `version:base64key` pairs (32 random bytes each) that encrypt cluster tokens. **Required.**          |
| `TOKEN_ENCRYPTION_ACTIVE_KEY_VERSION`             | `v1`                        | Key used for new tokens; keep old keys listed while rotating.                                        |
| `PUBLIC_URL`                                      |                             | Browser-facing origin. Required in production and for single sign-on.                                |
| `AUTH_MODE`                                       | `session`                   | `session` for real sign-in. `dev` (every request is an admin) is refused in production.              |
| `LOCAL_LOGIN_ENABLED`                             | `true`                      | Username and password sign-in; `false` turns it off once single sign-on is enabled.                  |
| `SESSION_IDLE_MINUTES` / `SESSION_ABSOLUTE_HOURS` | `30` / `12`                 | Session lifetime.                                                                                    |
| `LOGIN_MAX_FAILURES` / `LOGIN_LOCK_MINUTES`       | `5` / `15`                  | Local account lockout.                                                                               |
| `SYNC_CONCURRENCY`                                | `4`                         | Clusters synced in parallel by one collector.                                                        |
| `SYNC_PAGE_SIZE`                                  | `100`                       | Items per Kubernetes list request.                                                                   |
| `SBOM_ENABLED`                                    | `true`                      | List SBOM reports and show the SBOM area ([SBOM reports](#sbom-reports)).                            |
| `SECRETS_ENABLED`                                 | `true`                      | List exposed secret reports and show the Exposed Secrets area ([Exposed secrets](#exposed-secrets)). |
| `CONFIG_AUDIT_ENABLED`                            | `true`                      | List config audit reports and show the Config Audit area ([Config audit](#config-audit)).            |
| `SYNC_SBOM_PAGE_SIZE`                             | `10`                        | SBOM reports per list request (1-100).                                                               |
| `SYNC_REQUEST_TIMEOUT_MS`                         | `30000`                     | Timeout of each request to a cluster API.                                                            |
| `EXPORT_MAX_ROWS`                                 | `200000`                    | Largest CSV export.                                                                                  |
| `EMAIL_REPORT_MAX_ROWS`                           | `20000`                     | Largest findings report sent by email, in rows.                                                      |
| `EMAIL_REPORT_MAX_BYTES`                          | `10485760`                  | Largest CSV attachment of an emailed report (10 MB).                                                 |
| `EMAIL_REPORTS_PER_HOUR`                          | `20`                        | Reports one person may email per hour.                                                               |
| `RETENTION_*_DAYS`                                | `400` / `90` / `30` / `365` | Retention of daily stats, daily CVE sets, sync runs, and audit events.                               |
| `METRICS_ENABLED`                                 | `true`                      | Prometheus metrics on the api and collector ports.                                                   |
| `API_DOCS_ENABLED`                                | `true`                      | OpenAPI UI at `/api/docs`.                                                                           |
| `LOG_LEVEL`                                       | `info`                      | `fatal`, `error`, `warn`, `info`, `debug`, or `trace`.                                               |

The web container reads `VULNFLEET_API_UPSTREAM` (api `host:port`),
`VULNFLEET_TRUSTED_PROXIES` (CIDRs whose `X-Forwarded-For` is trusted), and
`VULNFLEET_SIGNIN_RATE_PER_MINUTE` (sign-in rate limit per client, default 10).

## Metrics and health checks

The api (port 3000) and the collector (port 3001) serve Prometheus metrics at `/metrics`. The
web never proxies `/metrics`. Labels never carry ids, tokens, or URLs.

| Metric                                                                          | Description                                                    |
| ------------------------------------------------------------------------------- | -------------------------------------------------------------- |
| `vulnfleet_http_requests_total`, `vulnfleet_http_request_duration_seconds`      | HTTP requests by route template and status                     |
| `vulnfleet_sync_runs_total`, `vulnfleet_sync_duration_seconds`                  | Sync runs by outcome, and their duration                       |
| `vulnfleet_sync_invalid_reports_total`                                          | Reports skipped because they were malformed                    |
| `vulnfleet_sbom_syncs_total`                                                    | SBOM stages by outcome (available, unavailable, failed)        |
| `vulnfleet_secret_syncs_total`                                                  | Exposed secret stages by outcome                               |
| `vulnfleet_config_audit_syncs_total`                                            | Config audit stages by outcome                                 |
| `vulnfleet_cluster_up`, `vulnfleet_cluster_last_success_timestamp_seconds`      | Per-cluster health and freshness                               |
| `vulnfleet_cluster_reports`, `vulnfleet_cluster_findings`, `vulnfleet_clusters` | Per-cluster and fleet size (current reports, counted findings) |

The chart can create a ServiceMonitor and alert rules.

| Endpoint            | Meaning                                                       |
| ------------------- | ------------------------------------------------------------- |
| `GET /health/live`  | The process is running (never depends on the database).       |
| `GET /health/ready` | The database answers within `HEALTH_DB_TIMEOUT_MS`, else 503. |
| `GET /healthz`      | web container only: nginx is serving.                         |

## Security

- **Read-only, least privilege** in the monitored clusters. Only the collector reaches them,
  enforced by NetworkPolicies. Cluster URLs on link-local and cloud metadata addresses are refused.
- **Secrets**: cluster tokens are encrypted with AES-256-GCM and never returned; the chart
  takes an existing Secret; logs redact credentials.
- **Web**: server-side sessions in `__Host-` cookies, a CSRF header plus `Origin` checks, a
  strict Content Security Policy and security headers, and sign-in rate limiting.
- **Authorization**: deny by default. A route inventory test fails the build when a new
  route lacks authentication, admin checks, or CSRF protection.
- **Containers**: numeric non-root users, read-only root filesystem, no capabilities, and base
  images pinned by digest.

Test results: [`docs/security/security-and-load-tests.md`](docs/security/security-and-load-tests.md).
To report a vulnerability, see [SECURITY.md](SECURITY.md). Please do not open a public issue.

## Development

Requirements: Node.js 26 (`.nvmrc`), pnpm 12 (`npm install --global pnpm@12.31.0`), and Docker.

```bash
pnpm install
pnpm setup:env                       # .env with a random development key
docker compose up -d postgres keycloak
pnpm db:migrate
pnpm dev                             # api :3000, collector :3001, web :5173
```

| Command             | Description                                                |
| ------------------- | ---------------------------------------------------------- |
| `pnpm lint`         | ESLint (type-aware), zero warnings                         |
| `pnpm format:check` | Prettier                                                   |
| `pnpm typecheck`    | TypeScript in every package                                |
| `pnpm test`         | Unit and integration tests (Testcontainers, needs Docker)  |
| `pnpm build`        | Build shared, api, and web                                 |
| `pnpm test:e2e`     | Playwright against a running `docker compose up`           |
| `pnpm test:helm`    | Helm lint, rendering, and security invariants (no cluster) |
| `pnpm test:kind`    | Collector against a disposable kind cluster                |
| `pnpm test:load`    | Load smoke test with a synthetic fleet and k6              |

On Windows, work inside WSL 2 (for example `~/src/vulnfleet`, not under `/mnt/c`). Repository
layout, conventions, and the definition of done are in [CONTRIBUTING.md](CONTRIBUTING.md).

## Roadmap

Done ([changelog](CHANGELOG.md)):

- 0.1.0: collection, dashboards, sign-in, groups and grants, audit, branding, Helm chart,
  metrics, and security and load tests.
- 0.2.0: System area, counted severity levels, CVE suppressions with expiry, and only the
  latest scan of each workload.
- 0.2.1: security release (container image updates for OpenSSL, BusyBox, and
  `cross-spawn`) and prebuilt multi-arch images on GHCR.
- 0.3.0: Keycloak single sign-on configured in the portal (button text, automatic redirect,
  connection test), new single sign-on users start without any role, and the arm64 build of
  the api images is fixed, so all three images are published (0.2.1 published only the web
  image).
- 0.4.0: a redesigned overview (total exposure with 7- and 30-day change, severity ledger,
  key figures with sparklines, leaderboards), counters for the filters on the
  Vulnerabilities and Images pages, a footer editable in the branding, and a clean sign-in
  page when a session expires.
- 0.5.0: namespace exclusions (per cluster or fleet-wide), outgoing email configured in the
  portal, and findings reports of a namespace sent by email.
- 0.6.0: the Helm chart can run PostgreSQL itself (`postgresql.enabled`), and a
  trademark policy (`TRADEMARKS.md`). 0.6.1 fixes the first-install migration with it.
- 0.7.0: SBOM reports of the Trivy Operator: an SBOM area (overview, components, images),
  SBOM and vulnerability tabs on each image, CycloneDX download, and CSV export; PDF reports
  of a namespace (vulnerabilities and SBOM) with the Branding logo, an emailed report with
  the same layout, and a side menu with one group per report type.
- 0.8.0: exposed secrets of the Trivy Operator: an Exposed Secrets area (overview, findings,
  images), an Exposed secrets tab on each image, CSV export, and a PDF report of a namespace,
  with every secret value masked by the collector before it is stored.
- 0.9.0: config audit of the Trivy Operator: a Config Audit area (overview,
  misconfigurations, resources), CSV export, and a PDF report of a namespace; a profile menu
  in the header, the release in the side menu, and dependency and base image updates.
- 0.10.0: suppressions limited to a cluster, namespace, image, or package; read-only API
  tokens; a loading screen while single sign-on redirects; Trivy Operator pages with an
  installation guide; cluster setup in the `trivy-system` namespace; dependency updates.

Planned or under consideration (contributions welcome):

- Other Trivy Operator reports (compliance, RBAC assessment, infra assessment)
- Notifications (Slack, Microsoft Teams, email, webhooks) for new critical findings, and
  scheduled email reports
- Group sync from OIDC claims
- Faster search on very large fleets (`pg_trgm` index, summary tables)

Have an idea? Open a [feature request](https://github.com/devaiops-labs/vulnfleet/issues/new/choose).

## FAQ

<details>
<summary><strong>Does Vulnfleet scan images?</strong></summary>

No. It reads the reports the Trivy Operator already produces in each cluster. Install and
configure the Trivy Operator as usual; Vulnfleet shows its results.

</details>

<details>
<summary><strong>Does Vulnfleet change anything in my clusters?</strong></summary>

No. Its ServiceAccount can only `get`, `list`, and `watch` the Trivy Operator reports. It cannot
read Secrets or Pods and cannot create, update, or delete anything.

</details>

<details>
<summary><strong>Do I need an agent in each cluster?</strong></summary>

No, only the RBAC manifest. The collector pulls the reports through the Kubernetes API, so
the API server must be reachable from where Vulnfleet runs.

</details>

<details>
<summary><strong>How fresh is the data?</strong></summary>

Each cluster is synced on its own interval (15 minutes by default, from 1 minute to 24 hours),
and admins can request a sync at any time. A cluster is shown as stale when its last
successful sync is older than three intervals.

</details>

<details>
<summary><strong>Why do I see fewer vulnerabilities than the Trivy Operator reports?</strong></summary>

Four reasons, all on purpose: only the counted severity levels are shown (Critical and High
by default, see **System > Settings > Severity levels**), suppressed vulnerabilities are left
out until their expiry date, excluded namespaces are left out, and only the newest report of
each workload counts (older Deployment revisions are not deployed anymore). See [What is counted](#what-is-counted).

</details>

<details>
<summary><strong>Which Trivy Operator versions are supported?</strong></summary>

Reports of the `aquasecurity.github.io/v1alpha1` API. Malformed reports are skipped, counted
in `vulnfleet_sync_invalid_reports_total`, and never break a sync.

</details>

<details>
<summary><strong>How big a fleet can it handle?</strong></summary>

The load test seeds 20 clusters with about one million vulnerability occurrences, and syncs
run page by page with bounded memory. See the
[load test report](docs/security/security-and-load-tests.md) for the numbers and tuning options.

</details>

<details>
<summary><strong>What happens if I lose <code>TOKEN_ENCRYPTION_KEYS</code>?</strong></summary>

The stored cluster tokens can no longer be decrypted, so syncs fail until you set a new token
for each cluster. Back up the key together with your database backups.

</details>

<details>
<summary><strong>Can I use it without Keycloak?</strong></summary>

Yes. Local accounts work on their own, and single sign-on is off until a platform admin
enables it. Keycloak is the provider type supported today; others may follow.

</details>

## Contributing

Contributions are welcome: bug reports, documentation, and code. Please read
[CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md) first. For
questions, use [GitHub Discussions](https://github.com/devaiops-labs/vulnfleet/discussions).
For anything that should not be public, write to [devaiopslabs@gmail.com](mailto:devaiopslabs@gmail.com). Report
security vulnerabilities as described in [SECURITY.md](SECURITY.md).

## License

Vulnfleet is licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE). The
Vulnfleet name and the DevAIOps Labs logo are not licensed under it: see
[TRADEMARKS.md](TRADEMARKS.md).

---

<p align="center">
  <a href="https://github.com/devaiops-labs"><img src="docs/images/devaiops-labs-logo-dark.svg" alt="DevAIOps Labs" width="48"></a><br>
  Maintained by <a href="https://github.com/devaiops-labs">DevAIOps Labs</a>: Cloud Architecture, DevOps, and AI Engineering.<br>
  <a href="mailto:devaiopslabs@gmail.com">devaiopslabs@gmail.com</a>
</p>
