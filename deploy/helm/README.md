# Helm chart

`deploy/helm/vulnfleet` installs the central portal: web, api, collector, a migration Job,
and network policies that deny everything by default ([ADR 0014](../../docs/adr/0014-helm-chart-and-network-policies.md)).
PostgreSQL 15+ is external. The chart never creates a Secret.

From 0.4.1, each release publishes the chart to `oci://ghcr.io/devaiops-labs/charts/vulnfleet`
(chart version and `appVersion` equal to the release, with build provenance), so you can
install it without cloning the repository:

```bash
helm show values oci://ghcr.io/devaiops-labs/charts/vulnfleet --version 0.4.1
helm pull oci://ghcr.io/devaiops-labs/charts/vulnfleet --version 0.4.1   # optional: keep the .tgz
gh attestation verify oci://ghcr.io/devaiops-labs/charts/vulnfleet:0.4.1 --owner devaiops-labs
```

## Before installing

1. Use the published images (`ghcr.io/devaiops-labs/vulnfleet-api`, `vulnfleet-api-migrate`,
   and `vulnfleet-web`, from 0.2.1), or build and push the three to your registry. Note
   their digests.
2. Create the namespace and the Secret (keep the key: tokens cannot be decrypted without it):

   ```bash
   kubectl create namespace vulnfleet
   kubectl -n vulnfleet create secret generic vulnfleet \
     --from-literal=DATABASE_URL='postgresql://vulnfleet:<password>@db.example.com:5432/vulnfleet?sslmode=verify-full' \
     --from-literal=TOKEN_ENCRYPTION_KEYS="v1:$(openssl rand -base64 32)"
   ```

3. Write a values file. The smallest one that works:

   ```yaml
   imageRegistry: ghcr.io/devaiops-labs # or your registry
   api:
     image: { tag: 0.4.0, digest: sha256:... }
   web:
     image: { tag: 0.4.0, digest: sha256:... }
     trustedProxies: 10.42.0.0/16 # pod network of the Ingress controller
   migrate:
     image: { tag: 0.4.0, digest: sha256:... }
   secrets:
     existingSecret: vulnfleet
   config:
     publicUrl: https://vulnfleet.example.com
   ingress:
     enabled: true
     className: nginx
     host: vulnfleet.example.com
     annotations: { cert-manager.io/cluster-issuer: letsencrypt }
     tls: { secretName: vulnfleet-tls }
   networkPolicy:
     database:
       to: [{ ipBlock: { cidr: 10.20.0.5/32 } }]
     clusterApis:
       to: [{ ipBlock: { cidr: 10.30.0.0/16 } }, { ipBlock: { cidr: 198.51.100.0/24 } }]
   ```

4. Install, then create the first admin (the command is in the install notes). From the
   published chart (Helm 3.8 or later):

   ```bash
   helm upgrade --install vulnfleet oci://ghcr.io/devaiops-labs/charts/vulnfleet \
     --version 0.4.1 -n vulnfleet -f my-values.yaml
   ```

   Or from a clone of the repository:

   ```bash
   helm upgrade --install vulnfleet deploy/helm/vulnfleet -n vulnfleet -f my-values.yaml
   ```

Upgrades run the migration Job first (`pre-upgrade` hook); pods roll only if it succeeds.

## Values

| Value                                                                                                                        | Default                                                       | Description                                                                                                              |
| ---------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| `imageRegistry`                                                                                                              | `''`                                                          | Registry prefix of the three images                                                                                      |
| `api.image`, `web.image`, `migrate.image`                                                                                    | `vulnfleet-api`, `vulnfleet-web`, `vulnfleet-api-migrate`     | `repository`, `tag` (default: chart appVersion), `digest` (recommended), `pullPolicy`. The collector uses the api image. |
| `imagePullSecrets`                                                                                                           | `[]`                                                          | Pull secrets for every pod                                                                                               |
| `secrets.existingSecret`                                                                                                     | required                                                      | Secret with the keys below                                                                                               |
| `secrets.databaseUrlKey`, `tokenEncryptionKeysKey`, `oidcClientSecretKey`                                                    | `DATABASE_URL`, `TOKEN_ENCRYPTION_KEYS`, `OIDC_CLIENT_SECRET` | Key names in that Secret                                                                                                 |
| `tokenEncryptionActiveKeyVersion`                                                                                            | `v1`                                                          | Key version used for new tokens (rotation: README)                                                                       |
| `extraCaCertificates.existingConfigMap`, `.key`                                                                              | `''`, `ca.crt`                                                | Extra CA (PEM) for a private OIDC issuer, as `NODE_EXTRA_CA_CERTS`                                                       |
| `config.publicUrl`                                                                                                           | required                                                      | Browser-facing `https://` origin                                                                                         |
| `config.*`                                                                                                                   | see `values.yaml`                                             | Log level, API docs, local sign-in, sessions, lockout, pool size, metrics, export limit, sync and retention settings     |
| `config.extraEnv`, `config.extraEnvFrom`                                                                                     | `[]`                                                          | More environment for api and collector. Cannot override `AUTH_MODE`, `NODE_ENV`, secure cookies, or secrets.             |
| `oidc.enabled`, `issuerUrl`, `clientId`, `displayName`, `scopes`                                                             | `false`, ...                                                  | **Deprecated.** Imported once into System > Settings > Single sign on on upgrade from 0.2; configure it there.           |
| `api.replicas`, `api.autoscaling.*`                                                                                          | `2`, off                                                      | Replicas or CPU-based HPA                                                                                                |
| `collector.replicas`                                                                                                         | `1`                                                           | More are safe (one lock per cluster)                                                                                     |
| `web.replicas`                                                                                                               | `2`                                                           |                                                                                                                          |
| `web.trustedProxies`                                                                                                         | `''`                                                          | CIDRs whose `X-Forwarded-For` is trusted (the Ingress controller)                                                        |
| `web.signinRatePerMinute`                                                                                                    | `10`                                                          | Sign-in attempts per client address a minute (burst 10), then 429                                                        |
| `*.resources`                                                                                                                | see `values.yaml`                                             | Requests and limits per component                                                                                        |
| `*.podDisruptionBudget`                                                                                                      | on, `minAvailable: 1`                                         | api and web, when more than one replica                                                                                  |
| `*.nodeSelector`, `tolerations`, `affinity`, `topologySpreadConstraints`, `priorityClassName`, `podAnnotations`, `podLabels` | empty                                                         | Scheduling                                                                                                               |
| `podSecurityContext`, `containerSecurityContext`                                                                             | hardened                                                      | Non-root, read-only root, no capabilities, `RuntimeDefault` seccomp. The schema refuses weaker settings.                 |
| `serviceAccount.create`, `name`, `annotations`                                                                               | `true`                                                        | The token is never mounted                                                                                               |
| `service.type`, `service.port`                                                                                               | `ClusterIP`, `80`                                             | Web service                                                                                                              |
| `ingress.*`                                                                                                                  | off                                                           | `className`, `host`, `annotations`, `tls.enabled`, `tls.secretName`                                                      |
| `networkPolicy.enabled`                                                                                                      | `true`                                                        | Deny by default, then the rules below                                                                                    |
| `networkPolicy.ingressController`, `.prometheus`                                                                             | namespaces `ingress-nginx`, `monitoring`                      | `namespaceSelector` and `podSelector` allowed to reach web, and to scrape metrics                                        |
| `networkPolicy.dns`                                                                                                          | kube-dns in `kube-system`                                     | DNS for every pod                                                                                                        |
| `networkPolicy.database`, `.oidc`, `.clusterApis`                                                                            | `to: []`                                                      | Destinations (NetworkPolicy peers) and `ports`. Empty: nothing allowed. `.oidc` is your identity provider (Keycloak).    |
| `serviceMonitor.*`                                                                                                           | off                                                           | Prometheus Operator scrape of api and collector `/metrics`                                                               |
| `prometheusRule.*`                                                                                                           | off                                                           | Alerts: sync failing, stale cluster, API 5xx, collector down (`staleSyncSeconds`)                                        |

## Testing the chart

`pnpm test:helm` lints and renders the chart with `ci/minimal-values.yaml` and
`ci/full-values.yaml`, checks the security invariants and the refused values, and validates
the manifests with kubeconform when it is on PATH. It uses a local `helm` or the pinned
`alpine/helm` image, and never talks to a cluster.
