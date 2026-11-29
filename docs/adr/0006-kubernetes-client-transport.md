# 0006. Kubernetes client with a custom HTTP transport

- Status: accepted
- Date: 2026-11-28

## Context

The collector reads Trivy reports with `@kubernetes/client-node` (`CustomObjectsApi`).
Its default transport builds the TLS and HTTP settings from a kubeconfig and cannot
enforce what Vulnfleet needs for every request to a cluster API:

- trust only the CA stored for that cluster (never the system store, never disabled);
- re-check the resolved IP address against the address policy at connect time, so a
  hostname that later resolves to loopback, link-local, or a metadata endpoint is refused
  (DNS rebinding);
- bounded connect, header, and body timeouts;
- a cap on response size, so a hostile or broken API server cannot exhaust memory;
- errors mapped to safe messages that never include the token or raw remote output.

## Decision

Keep the generated client and its typed API, and plug in our own `HttpLibrary` built on
undici 8 (`src/k8s/cluster-client.ts`): one undici `Agent` per cluster with the cluster CA
as the only trust root, a guarded DNS `lookup` that applies `AddressPolicy`, the timeouts
above, and a streaming size limit (`SYNC_MAX_RESPONSE_BYTES`). Requests are only `list`
calls with `limit` and `continue`. Retries (429, 5xx, timeouts, network errors) use
exponential backoff with jitter, `SYNC_MAX_RETRIES` times.

## Consequences

- TLS verification cannot be turned off by configuration: there is no option for it.
- Upgrading `@kubernetes/client-node` needs a check that the `HttpLibrary` contract did not
  change; the version is pinned.
- Loopback API servers are refused unless `CLUSTER_URL_ALLOW_LOOPBACK=true`, which is
  refused when `NODE_ENV=production`. Tests (fake API server, kind) use it.
