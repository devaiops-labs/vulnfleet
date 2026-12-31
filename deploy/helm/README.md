# Helm chart

`deploy/helm/vulnfleet` installs the central portal: web, api, collector, and a migration
Job, with an optional Ingress or Gateway API HTTPRoute, and optional network policies that
deny everything by default ([ADR 0014](../../docs/adr/0014-helm-chart-and-network-policies.md)).
PostgreSQL 15+ is external by default; from 0.6.0 the chart can also run one for you
([bundled PostgreSQL](#bundled-postgresql)). The chart never creates a Secret.

From 0.5.0, each release publishes the chart to `oci://ghcr.io/devaiops-labs/charts/vulnfleet`
(chart version and `appVersion` equal to the release), so you can
install it without cloning the repository. The images default to
`ghcr.io/devaiops-labs/vulnfleet-*` tagged with the chart's `appVersion`, so `--version`
also selects the matching images:

```bash
helm show values oci://ghcr.io/devaiops-labs/charts/vulnfleet --version 0.10.0
helm pull oci://ghcr.io/devaiops-labs/charts/vulnfleet --version 0.10.0   # optional: keep the .tgz
```

## Before installing

1. Create the namespace and the Secret (keep the key: tokens cannot be decrypted without it):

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
   ```

3. Install, then create the first admin (the command is in the install notes). From the
   published chart (Helm 3.8 or later):

   ```bash
   helm upgrade --install vulnfleet oci://ghcr.io/devaiops-labs/charts/vulnfleet \
     --version 0.10.0 -n vulnfleet -f my-values.yaml
   ```

   Or from a clone of this repository:

   ```bash
   helm upgrade --install vulnfleet deploy/helm/vulnfleet -n vulnfleet -f my-values.yaml
   ```

Upgrades run the migration Job first (`pre-upgrade` hook); pods roll only if it succeeds.

## Bundled PostgreSQL

Without a PostgreSQL of your own, set `postgresql.enabled=true`: the chart runs one
PostgreSQL (official `postgres:16` image by default) as a StatefulSet with an 8Gi persistent
volume, and points `DATABASE_URL` of api, collector, and migrate to it
([ADR 0020](../../docs/adr/0020-bundled-postgresql.md)). It fits evaluation and small
installations; it is a single instance without replication or backups, so for production
prefer a managed or self-hosted PostgreSQL with backups.

1. Put the database password in the Secret instead of `DATABASE_URL`. It goes into the
   connection URL as is, so use URL-safe characters (hex is):

   ```bash
   kubectl -n vulnfleet create secret generic vulnfleet \
     --from-literal=POSTGRES_PASSWORD="$(openssl rand -hex 24)" \
     --from-literal=TOKEN_ENCRYPTION_KEYS="v1:$(openssl rand -base64 32)"
   ```

2. Enable it in the values file:

   ```yaml
   secrets:
     existingSecret: vulnfleet
   postgresql:
     enabled: true
     # Optional:
     # image: { tag: '16', digest: sha256:... }
     # persistence: { size: 20Gi, storageClass: fast-ssd }
     # auth: { existingSecret: vulnfleet-db, passwordKey: password }
   config:
     publicUrl: https://vulnfleet.example.com
   ```

The api, collector, and migrate pods then get
`DATABASE_URL=postgresql://vulnfleet:$(DATABASE_PASSWORD)@<release>-vulnfleet-postgresql.<namespace>.svc:5432/vulnfleet`,
with `DATABASE_PASSWORD` read from the Secret (the kubelet expands it, so the password is not
in any manifest). The `DATABASE_URL` key of the Secret is not read.

- **Security**: PostgreSQL runs as the non-root `postgres` user (UID 999; set
  `postgresql.uid: 70` for the `-alpine` tags) with the chart's restricted security context
  (read-only root filesystem, no capabilities, `RuntimeDefault` seccomp), no service account
  token, and `pg_isready` startup, liveness, and readiness probes. With
  `networkPolicy.enabled`, only api, collector, and migrate reach it, on 5432, and
  `networkPolicy.database.to` is not needed. List the Kubernetes API server in
  `networkPolicy.kubernetesApi.to` (the addresses of
  `kubectl get endpoints kubernetes -n default`), so the migrate Job can wait for
  PostgreSQL on the first install.
- **Migrations**: on the first install the database is created with the release, so the
  migration Job runs after it (`post-install`). An init container first waits until the
  PostgreSQL StatefulSet is Ready (`kubectl rollout status`, image
  `registry.k8s.io/kubectl`, `postgresql.wait.image`), with a ServiceAccount
  (`<release>-vulnfleet-migrate`) that can only `get`, `list`, and `watch` that StatefulSet;
  its token is mounted in that init container only. Upgrades run the Job first again
  (`pre-upgrade`, without the wait) once the StatefulSet exists. Until the first migration finishes,
  api and collector may restart once or twice.
- **Data**: the volume claim is kept when the release is uninstalled (delete the PVC
  `data-<release>-vulnfleet-postgresql-0` to remove the data). `persistence.existingClaim`
  uses a claim of yours, and `persistence.enabled=false` keeps the data in an `emptyDir`
  (tests only). Kubernetes does not allow changing `persistence.size`, `storageClass`, or
  `accessModes` after the first install.
- **Password**: `POSTGRES_PASSWORD` is only applied when the volume is first initialized.
  To change it later, run `ALTER USER vulnfleet PASSWORD '...'` in PostgreSQL and update the
  Secret, then restart the pods.
- **Backups**: for example
  `kubectl -n vulnfleet exec statefulset/<release>-vulnfleet-postgresql -- pg_dump -U vulnfleet -Fc vulnfleet > vulnfleet.dump`.
- **Major versions**: PostgreSQL does not upgrade a data directory across major versions
  (16 to 17) by itself. Dump and restore into a new volume before changing `image.tag` to
  another major version.

## Building your own images

```bash
REGISTRY=registry.example.com/platform
docker build -f apps/api/Dockerfile -t $REGISTRY/vulnfleet-api:0.10.0 .
docker build -f apps/api/Dockerfile --target migrate -t $REGISTRY/vulnfleet-api-migrate:0.10.0 .
docker build -f apps/web/Dockerfile -t $REGISTRY/vulnfleet-web:0.10.0 .
for image in vulnfleet-api vulnfleet-api-migrate vulnfleet-web; do
  docker push $REGISTRY/$image:0.10.0      # note each digest for the values file
done
```

Then set `imageRegistry: registry.example.com/platform` and, to pin them, the digests
(`api.image.digest`, `web.image.digest`, `migrate.image.digest`).

## Values

| Value                                                                                                                        | Default                                                                           | Description                                                                                                                                                                                                                                                                                                         |
| ---------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `imageRegistry`                                                                                                              | `ghcr.io/devaiops-labs`                                                           | Registry of the three images (the published ones by default). `''`: no prefix                                                                                                                                                                                                                                       |
| `api.image`, `web.image`, `migrate.image`                                                                                    | `vulnfleet-api`, `vulnfleet-web`, `vulnfleet-api-migrate`                         | `repository`, `tag` (default: chart appVersion), `digest` (optional, pins the image), `pullPolicy`. The collector uses the api image.                                                                                                                                                                               |
| `imagePullSecrets`                                                                                                           | `[]`                                                                              | Pull secrets for every pod                                                                                                                                                                                                                                                                                          |
| `secrets.existingSecret`                                                                                                     | required                                                                          | Secret with the keys below                                                                                                                                                                                                                                                                                          |
| `secrets.databaseUrlKey`, `tokenEncryptionKeysKey`, `oidcClientSecretKey`                                                    | `DATABASE_URL`, `TOKEN_ENCRYPTION_KEYS`, `OIDC_CLIENT_SECRET`                     | Key names in that Secret                                                                                                                                                                                                                                                                                            |
| `tokenEncryptionActiveKeyVersion`                                                                                            | `v1`                                                                              | Key version used for new tokens (rotation: README)                                                                                                                                                                                                                                                                  |
| `extraCaCertificates.existingConfigMap`, `.key`                                                                              | `''`, `ca.crt`                                                                    | Extra CA (PEM) for a private OIDC issuer or SMTP server, as `NODE_EXTRA_CA_CERTS`                                                                                                                                                                                                                                   |
| `config.publicUrl`                                                                                                           | required                                                                          | Browser-facing `https://` origin                                                                                                                                                                                                                                                                                    |
| `config.*`                                                                                                                   | see `values.yaml`                                                                 | Log level, API docs, local sign-in, sessions, lockout, pool size, metrics, export limit, email report limits (`config.emailReport`), SBOM (`config.sbom.enabled`, `config.sync.sbomPageSize`), exposed secrets (`config.secrets.enabled`), config audit (`config.configAudit.enabled`), sync and retention settings |
| `config.extraEnv`, `config.extraEnvFrom`                                                                                     | `[]`                                                                              | More environment for api and collector. Cannot override `AUTH_MODE`, `NODE_ENV`, secure cookies, or secrets.                                                                                                                                                                                                        |
| `oidc.enabled`, `issuerUrl`, `clientId`, `displayName`, `scopes`                                                             | `false`, ...                                                                      | **Deprecated.** Imported once into System > Settings > Single sign on on upgrade from 0.2; configure it there.                                                                                                                                                                                                      |
| `api.replicas`, `api.autoscaling.*`                                                                                          | `2`, off                                                                          | Replicas or CPU-based HPA                                                                                                                                                                                                                                                                                           |
| `collector.replicas`                                                                                                         | `1`                                                                               | More are safe (one lock per cluster)                                                                                                                                                                                                                                                                                |
| `web.replicas`                                                                                                               | `2`                                                                               |                                                                                                                                                                                                                                                                                                                     |
| `web.trustedProxies`                                                                                                         | private ranges                                                                    | CIDRs whose `X-Forwarded-For` is trusted (Ingress controller or Gateway). Default: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `fc00::/7`                                                                                                                                                     |
| `web.signinRatePerMinute`                                                                                                    | `10`                                                                              | Sign-in attempts per client address a minute (burst 10), then 429                                                                                                                                                                                                                                                   |
| `*.resources`                                                                                                                | see `values.yaml`                                                                 | Requests and limits per component                                                                                                                                                                                                                                                                                   |
| `*.podDisruptionBudget`                                                                                                      | on, `minAvailable: 1`                                                             | api and web, when more than one replica                                                                                                                                                                                                                                                                             |
| `*.nodeSelector`, `tolerations`, `affinity`, `topologySpreadConstraints`, `priorityClassName`, `podAnnotations`, `podLabels` | empty                                                                             | Scheduling                                                                                                                                                                                                                                                                                                          |
| `podSecurityContext`, `containerSecurityContext`                                                                             | hardened                                                                          | Non-root, read-only root, no capabilities, `RuntimeDefault` seccomp. The schema refuses weaker settings.                                                                                                                                                                                                            |
| `postgresql.enabled`                                                                                                         | `false`                                                                           | Runs PostgreSQL in the release and sets `DATABASE_URL` to it ([bundled PostgreSQL](#bundled-postgresql))                                                                                                                                                                                                            |
| `postgresql.image`                                                                                                           | `postgres`, `16`                                                                  | `repository`, `tag`, `digest` (optional), `pullPolicy`. Not prefixed with `imageRegistry`.                                                                                                                                                                                                                          |
| `postgresql.uid`                                                                                                             | `999`                                                                             | UID and GID PostgreSQL runs as (`70` for the `-alpine` tags). Never root.                                                                                                                                                                                                                                           |
| `postgresql.auth.username`, `database`                                                                                       | `vulnfleet`, `vulnfleet`                                                          | Lower-case letters, digits, and underscores                                                                                                                                                                                                                                                                         |
| `postgresql.auth.existingSecret`, `passwordKey`                                                                              | `secrets.existingSecret`, `POSTGRES_PASSWORD`                                     | Secret and key with the password (URL-safe characters)                                                                                                                                                                                                                                                              |
| `postgresql.service.port`                                                                                                    | `5432`                                                                            | Port of the ClusterIP Service                                                                                                                                                                                                                                                                                       |
| `postgresql.persistence.*`                                                                                                   | on, `8Gi`, default StorageClass                                                   | `enabled`, `existingClaim`, `storageClass` (`-`: none), `accessModes`, `size`, `annotations`                                                                                                                                                                                                                        |
| `postgresql.wait.image`, `resources`                                                                                         | `registry.k8s.io/kubectl`, `v1.37.4`                                              | Image of the init container that waits for the StatefulSet on the first install                                                                                                                                                                                                                                     |
| `postgresql.shmSizeLimit`, `resources`                                                                                       | `256Mi`; 100m/256Mi to 1 CPU/1Gi                                                  | Shared memory and requests and limits                                                                                                                                                                                                                                                                               |
| `serviceAccount.create`, `name`, `annotations`                                                                               | `true`                                                                            | The token is never mounted                                                                                                                                                                                                                                                                                          |
| `service.type`, `service.port`                                                                                               | `ClusterIP`, `80`                                                                 | Web service                                                                                                                                                                                                                                                                                                         |
| `ingress.*`                                                                                                                  | off                                                                               | `className`, `host`, `annotations`, `tls.enabled`, `tls.secretName`                                                                                                                                                                                                                                                 |
| `httpRoute.enabled`, `parentRefs`, `hostnames`, `annotations`, `labels`, `apiVersion`                                        | off, `[]`, host of `config.publicUrl`, `{}`, `{}`, `gateway.networking.k8s.io/v1` | Gateway API HTTPRoute to the web Service. `parentRefs` (the Gateway) is required when enabled. Works alongside the Ingress.                                                                                                                                                                                         |
| `networkPolicy.enabled`                                                                                                      | `false`                                                                           | Deny by default, then the rules below                                                                                                                                                                                                                                                                               |
| `networkPolicy.ingressController`, `.prometheus`                                                                             | namespaces `ingress-nginx`, `monitoring`                                          | `namespaceSelector` and `podSelector` allowed to reach web (the Ingress controller or the Gateway data plane), and to scrape metrics                                                                                                                                                                                |
| `networkPolicy.dns`                                                                                                          | kube-dns in `kube-system`                                                         | DNS for every pod                                                                                                                                                                                                                                                                                                   |
| `networkPolicy.kubernetesApi`                                                                                                | `to: []`, ports 443 and 6443                                                      | Kubernetes API server, for the migrate Job only, with `postgresql.enabled`                                                                                                                                                                                                                                          |
| `networkPolicy.database`, `.oidc`, `.smtp`, `.clusterApis`                                                                   | `to: []`                                                                          | Destinations (NetworkPolicy peers) and `ports`. Empty: nothing allowed. `.oidc` is your identity provider (Keycloak), `.smtp` your mail server (ports 587 and 465 by default).                                                                                                                                      |
| `serviceMonitor.*`                                                                                                           | off                                                                               | Prometheus Operator scrape of api and collector `/metrics`                                                                                                                                                                                                                                                          |
| `prometheusRule.*`                                                                                                           | off                                                                               | Alerts: sync failing, stale cluster, API 5xx, collector down (`staleSyncSeconds`)                                                                                                                                                                                                                                   |

## Testing the chart

`pnpm test:helm` lints and renders the chart with `ci/minimal-values.yaml`,
`ci/full-values.yaml`, and `ci/postgresql-values.yaml` (bundled PostgreSQL), checks the security invariants and the refused values, and validates
the manifests with kubeconform when it is on PATH. It uses a local `helm` or the pinned
`alpine/helm` image, and never talks to a cluster.
