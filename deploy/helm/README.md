# Helm chart

`deploy/helm/vulnfleet` installs the central portal: web, api, collector, and a migration
Job, with an optional Ingress or Gateway API HTTPRoute, and optional network policies that
deny everything by default ([ADR 0014](../../docs/adr/0014-helm-chart-and-network-policies.md)).
PostgreSQL 15+ is external. The chart never creates a Secret.

From 0.5.0, each release publishes the chart to `oci://ghcr.io/devaiops-labs/charts/vulnfleet`
(chart version and `appVersion` equal to the release, with build provenance), so you can
install it without cloning the repository. The images default to
`ghcr.io/devaiops-labs/vulnfleet-*` tagged with the chart's `appVersion`, so `--version`
also selects the matching images:

```bash
helm show values oci://ghcr.io/devaiops-labs/charts/vulnfleet --version 0.5.0
helm pull oci://ghcr.io/devaiops-labs/charts/vulnfleet --version 0.5.0   # optional: keep the .tgz
gh attestation verify oci://ghcr.io/devaiops-labs/charts/vulnfleet:0.5.0 --owner devaiops-labs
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
     --version 0.5.0 -n vulnfleet -f my-values.yaml
   ```

   Or from a clone of this repository:

   ```bash
   helm upgrade --install vulnfleet deploy/helm/vulnfleet -n vulnfleet -f my-values.yaml
   ```

Upgrades run the migration Job first (`pre-upgrade` hook); pods roll only if it succeeds.

## Building your own images

```bash
REGISTRY=registry.example.com/platform
docker build -f apps/api/Dockerfile -t $REGISTRY/vulnfleet-api:0.5.0 .
docker build -f apps/api/Dockerfile --target migrate -t $REGISTRY/vulnfleet-api-migrate:0.5.0 .
docker build -f apps/web/Dockerfile -t $REGISTRY/vulnfleet-web:0.5.0 .
for image in vulnfleet-api vulnfleet-api-migrate vulnfleet-web; do
  docker push $REGISTRY/$image:0.5.0      # note each digest for the values file
done
```

Then set `imageRegistry: registry.example.com/platform` and, to pin them, the digests
(`api.image.digest`, `web.image.digest`, `migrate.image.digest`).

## Values

| Value                                                                                                                        | Default                                                                           | Description                                                                                                                                                                    |
| ---------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `imageRegistry`                                                                                                              | `ghcr.io/devaiops-labs`                                                           | Registry of the three images (the published ones by default). `''`: no prefix                                                                                                  |
| `api.image`, `web.image`, `migrate.image`                                                                                    | `vulnfleet-api`, `vulnfleet-web`, `vulnfleet-api-migrate`                         | `repository`, `tag` (default: chart appVersion), `digest` (optional, pins the image), `pullPolicy`. The collector uses the api image.                                          |
| `imagePullSecrets`                                                                                                           | `[]`                                                                              | Pull secrets for every pod                                                                                                                                                     |
| `secrets.existingSecret`                                                                                                     | required                                                                          | Secret with the keys below                                                                                                                                                     |
| `secrets.databaseUrlKey`, `tokenEncryptionKeysKey`, `oidcClientSecretKey`                                                    | `DATABASE_URL`, `TOKEN_ENCRYPTION_KEYS`, `OIDC_CLIENT_SECRET`                     | Key names in that Secret                                                                                                                                                       |
| `tokenEncryptionActiveKeyVersion`                                                                                            | `v1`                                                                              | Key version used for new tokens (rotation: README)                                                                                                                             |
| `extraCaCertificates.existingConfigMap`, `.key`                                                                              | `''`, `ca.crt`                                                                    | Extra CA (PEM) for a private OIDC issuer or SMTP server, as `NODE_EXTRA_CA_CERTS`                                                                                              |
| `config.publicUrl`                                                                                                           | required                                                                          | Browser-facing `https://` origin                                                                                                                                               |
| `config.*`                                                                                                                   | see `values.yaml`                                                                 | Log level, API docs, local sign-in, sessions, lockout, pool size, metrics, export limit, email report limits (`config.emailReport`), sync and retention settings               |
| `config.extraEnv`, `config.extraEnvFrom`                                                                                     | `[]`                                                                              | More environment for api and collector. Cannot override `AUTH_MODE`, `NODE_ENV`, secure cookies, or secrets.                                                                   |
| `oidc.enabled`, `issuerUrl`, `clientId`, `displayName`, `scopes`                                                             | `false`, ...                                                                      | **Deprecated.** Imported once into System > Settings > Single sign on on upgrade from 0.2; configure it there.                                                                 |
| `api.replicas`, `api.autoscaling.*`                                                                                          | `2`, off                                                                          | Replicas or CPU-based HPA                                                                                                                                                      |
| `collector.replicas`                                                                                                         | `1`                                                                               | More are safe (one lock per cluster)                                                                                                                                           |
| `web.replicas`                                                                                                               | `2`                                                                               |                                                                                                                                                                                |
| `web.trustedProxies`                                                                                                         | private ranges                                                                    | CIDRs whose `X-Forwarded-For` is trusted (Ingress controller or Gateway). Default: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `fc00::/7`                |
| `web.signinRatePerMinute`                                                                                                    | `10`                                                                              | Sign-in attempts per client address a minute (burst 10), then 429                                                                                                              |
| `*.resources`                                                                                                                | see `values.yaml`                                                                 | Requests and limits per component                                                                                                                                              |
| `*.podDisruptionBudget`                                                                                                      | on, `minAvailable: 1`                                                             | api and web, when more than one replica                                                                                                                                        |
| `*.nodeSelector`, `tolerations`, `affinity`, `topologySpreadConstraints`, `priorityClassName`, `podAnnotations`, `podLabels` | empty                                                                             | Scheduling                                                                                                                                                                     |
| `podSecurityContext`, `containerSecurityContext`                                                                             | hardened                                                                          | Non-root, read-only root, no capabilities, `RuntimeDefault` seccomp. The schema refuses weaker settings.                                                                       |
| `serviceAccount.create`, `name`, `annotations`                                                                               | `true`                                                                            | The token is never mounted                                                                                                                                                     |
| `service.type`, `service.port`                                                                                               | `ClusterIP`, `80`                                                                 | Web service                                                                                                                                                                    |
| `ingress.*`                                                                                                                  | off                                                                               | `className`, `host`, `annotations`, `tls.enabled`, `tls.secretName`                                                                                                            |
| `httpRoute.enabled`, `parentRefs`, `hostnames`, `annotations`, `labels`, `apiVersion`                                        | off, `[]`, host of `config.publicUrl`, `{}`, `{}`, `gateway.networking.k8s.io/v1` | Gateway API HTTPRoute to the web Service. `parentRefs` (the Gateway) is required when enabled. Works alongside the Ingress.                                                    |
| `networkPolicy.enabled`                                                                                                      | `false`                                                                           | Deny by default, then the rules below                                                                                                                                          |
| `networkPolicy.ingressController`, `.prometheus`                                                                             | namespaces `ingress-nginx`, `monitoring`                                          | `namespaceSelector` and `podSelector` allowed to reach web (the Ingress controller or the Gateway data plane), and to scrape metrics                                           |
| `networkPolicy.dns`                                                                                                          | kube-dns in `kube-system`                                                         | DNS for every pod                                                                                                                                                              |
| `networkPolicy.database`, `.oidc`, `.smtp`, `.clusterApis`                                                                   | `to: []`                                                                          | Destinations (NetworkPolicy peers) and `ports`. Empty: nothing allowed. `.oidc` is your identity provider (Keycloak), `.smtp` your mail server (ports 587 and 465 by default). |
| `serviceMonitor.*`                                                                                                           | off                                                                               | Prometheus Operator scrape of api and collector `/metrics`                                                                                                                     |
| `prometheusRule.*`                                                                                                           | off                                                                               | Alerts: sync failing, stale cluster, API 5xx, collector down (`staleSyncSeconds`)                                                                                              |

## Testing the chart

`pnpm test:helm` lints and renders the chart with `ci/minimal-values.yaml` and
`ci/full-values.yaml`, checks the security invariants and the refused values, and validates
the manifests with kubeconform when it is on PATH. It uses a local `helm` or the pinned
`alpine/helm` image, and never talks to a cluster.
