# 0020. Optional bundled PostgreSQL in the Helm chart

- Status: accepted
- Date: 2026-12-09

## Context

Vulnfleet needs PostgreSQL. Until 0.5 the chart expected an external one and read
`DATABASE_URL` from the existing Secret. For evaluation and small installations, operators
asked for a one-step install where the chart also runs the database. The chart's rules
stay: it never creates a Secret, every pod is non-root with a read-only root filesystem, and
network policies deny by default.

## Decision

- **`postgresql.enabled`** (default `false`) adds a StatefulSet with one PostgreSQL instance
  (official `postgres:16` image by default, not prefixed with `imageRegistry`), a ClusterIP
  Service, and a `volumeClaimTemplates` volume (8Gi, kept on uninstall and scale-down).
  `persistence.existingClaim` and `persistence.enabled=false` (emptyDir) are supported. No
  subchart: a few templates are simpler to keep hardened and tested than a dependency.
- **Credentials**: the password comes from an existing Secret (`postgresql.auth.existingSecret`,
  default `secrets.existingSecret`, key `POSTGRES_PASSWORD`). The chart still creates no
  Secret. api, collector, and migrate get `DATABASE_PASSWORD` from that Secret and
  `DATABASE_URL=postgresql://<user>:$(DATABASE_PASSWORD)@<service>.<namespace>.svc:<port>/<db>`,
  which the kubelet expands, so the password is never in a manifest. User and database names
  are limited by the schema to characters that are safe in a URL; the password must be
  URL-safe (documented; the chart cannot read it).
- **Hardening**: runs as UID/GID 999 (`postgresql.uid`, 70 for the Alpine images) with the
  chart's `containerSecurityContext`; the socket directory, `/tmp`, and `/dev/shm` are
  `emptyDir` volumes; `PGDATA` is a subdirectory of the volume; `fsGroupChangePolicy:
OnRootMismatch` avoids re-labelling the data directory at every start; `pg_isready` startup,
  liveness, and readiness probes; `pg_ctl stop -m fast` before termination.
- **Migrations**: the migration Job is a `pre-install` hook, which runs before the chart's
  resources exist, so it could not reach a bundled database on the first install. With
  `postgresql.enabled`, when the StatefulSet does not exist yet (`lookup`), the Job is a
  `post-install,post-upgrade` hook with an init container that waits until the StatefulSet
  is Ready (see the 0.6.1 update below); otherwise it stays `pre-install,pre-upgrade`. Until the first migration finishes, api and
  collector may restart; the api readiness only needs a reachable database, so `helm
install --wait` does not deadlock. Tools without `lookup` (`helm template`, Argo CD) always
  get the post hooks, so there migrations run after the new pods on upgrades too.
- **Network policies**: when enabled, api, collector, and migrate may reach the PostgreSQL
  pods on 5432, the PostgreSQL pod accepts only them and has no egress. The external
  `networkPolicy.database.to` keeps working and is not needed for the bundled database.

## Consequences

- A single instance without replication, automated backups, or major-version upgrades: the
  documentation recommends an external PostgreSQL with backups in production and explains
  `pg_dump` and dump-and-restore for a major version change.
- `postgresql.persistence.size`, `storageClass`, and `accessModes` cannot change after the
  first install (StatefulSet volume claims are immutable).
- `POSTGRES_PASSWORD` only applies when the data directory is initialized; rotating it needs
  `ALTER USER` as well.

## Update (0.6.1)

The 0.6.0 wait looped forever even with PostgreSQL ready. It ran `pg_isready` in the
`postgres` image as UID 10001, which has no entry in `/etc/passwd`: without `-U`, libpq cannot
find a user name and `pg_isready` answers "no attempt" (exit code 3) without ever connecting.

- The init container no longer talks to PostgreSQL. It runs
  `kubectl rollout status statefulset/<release>-vulnfleet-postgresql` (image
  `registry.k8s.io/kubectl`, `postgresql.wait.image`), which returns as soon as the
  PostgreSQL pod is Ready; its readiness probe already runs `pg_isready` inside the PostgreSQL
  container. The migration then runs.
- RBAC: a dedicated ServiceAccount `<release>-vulnfleet-migrate` (no automounted token) with a
  Role that can only `get`, `list`, and `watch` that one StatefulSet (`resourceNames`). The
  token comes from a projected volume mounted in the wait container only, so the migrate
  container still has no token. These resources are rendered only with
  `postgresql.enabled`, as regular chart resources: they exist when the `post-install` Job
  runs. On `pre-upgrade` (StatefulSet already there) the Job has no wait and keeps using the
  default ServiceAccount, so upgrades from 0.6.0 work.
- Network policies: the migrate pods may reach `networkPolicy.kubernetesApi.to` (ports 443 and 6443) with the bundled PostgreSQL; the install notes warn when it is empty.
- The PostgreSQL probes now pass `-U` and `-d`, so they also work with a `postgresql.uid` that
  is not in the image's `/etc/passwd`.
