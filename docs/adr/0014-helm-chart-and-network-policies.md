# 0014. Helm chart: existing Secrets, migrations as a hook, deny-by-default network

- Status: accepted
- Date: 2026-11-29

## Context

The portal runs in a central cluster next to an external PostgreSQL and, optionally, an
existing OIDC provider. Secrets must never be in values files or in git, and only the
collector may reach the monitored clusters.

## Decision

- One chart, `deploy/helm/vulnfleet`: web (2 replicas), api (2, optional HPA), collector (1),
  PodDisruptionBudgets, optional Ingress, ServiceMonitor, and PrometheusRule.
- The chart creates no Secret. `secrets.existingSecret` names one with `DATABASE_URL`,
  `TOKEN_ENCRYPTION_KEYS`, and (with OIDC) `OIDC_CLIENT_SECRET`; rendering fails without it.
  `NODE_ENV=production`, `AUTH_MODE=session`, and secure cookies are fixed, not values;
  `values.schema.json` refuses `extraEnv` overrides of them and weaker security contexts.
- Migrations run in a `pre-install,pre-upgrade` Job with the `migrate` image, using the
  namespace's default ServiceAccount without a token (hooks run before chart resources).
- Every pod: non-root numeric UID, read-only root filesystem, no capabilities,
  `RuntimeDefault` seccomp, no service account token, requests and limits, probes.
- NetworkPolicies deny everything, then allow: Ingress controller to web:8080; web to
  api:3000; Prometheus to api:3000 and collector:3001; DNS; database (api, collector,
  migrate); OIDC issuer (api); monitored cluster APIs (collector only). Destinations are
  values in NetworkPolicy peer format; when empty nothing is allowed and the install notes
  say so.
- Sign-in rate limit per client address in the web's nginx (`limit_req`, 10 a minute with a
  burst of 10), with `VULNFLEET_TRUSTED_PROXIES` to trust the Ingress controller's
  `X-Forwarded-For`. Closes the open point of ADR 0010.
- Tested without a cluster: `pnpm test:helm` (lint, rendering, invariants, refused values,
  kubeconform when installed).

## Consequences

- Operators create the Secret and list network destinations before installing.
- A NetworkPolicy-capable CNI is required for the policies to have any effect.
- Probes come from the kubelet, which most CNIs exempt from NetworkPolicy.

## Update (0.5.0)

To make the first install shorter, `networkPolicy.enabled` defaults to `false` and
`web.trustedProxies` to the private ranges. The policies themselves are unchanged and stay
deny-by-default once enabled; production installs on a CNI that enforces them should turn
them on. An HTTPRoute (Gateway API) can replace or join the Ingress; with policies on,
`networkPolicy.ingressController` selects the Gateway's data plane.

## Update (0.6.0)

`postgresql.enabled` can run PostgreSQL in the release ([ADR 0020](0020-bundled-postgresql.md)).
The chart still creates no Secret: the password is a key of an existing Secret. With it, the
migration Job runs `post-install` on the first install (the database does not exist before)
and the network policies allow api, collector, and migrate to reach the PostgreSQL pods.
From 0.6.1 that first-install Job waits for the StatefulSet through the Kubernetes API with a
ServiceAccount limited to it, and `networkPolicy.kubernetesApi` opens the API server to it.
